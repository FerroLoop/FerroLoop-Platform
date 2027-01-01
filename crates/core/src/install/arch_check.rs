//! Checks the manifest's product table against `.fl/architecture.toml`, which
//! stays the architecture model. Products only NAME the components that
//! implement them ([`Product::arch_components`]); this module compares those
//! names and the declared dependencies with the model, and enforces the
//! dependency-inversion boundary between `fl_hub`, `fl_wire`, `fl_host` and
//! `fl_vendor_adapters`, and keeps `ferrohost_contracts` free of FerroLoop dependencies.

use super::{Product, ReleaseManifest};
use crate::arch::{ArchitectureModel, PackageDep};
use std::collections::{BTreeMap, BTreeSet};

/// Components that belong to no product: the ones that serve every product (the binary's entry
/// point, the MCP catalog writer and the installer's I/O), FerroBrowse, which ships inside
/// the `fl` binary and has no product of its own, the standalone host crates, the concrete
/// adapter composition at `fl_cli`, and the adapter contracts and libraries from FerroHost.
pub const SHARED_COMPONENTS: &[&str] = &[
    "fl_cli",
    "fl_mcp",
    "fl_install",
    "fl_browse",
    "fl_host",
    "fl_host_proto",
    VENDOR_ADAPTER_COMPONENT,
    VENDOR_ADAPTER_COMPAT_COMPONENT,
    NATIVE_ADAPTER_REGISTRY_COMPONENT,
    "ferrohost_adapter_antigravity",
    "ferrohost_adapter_claude",
    CLAUDE_SESSION_MAINTENANCE_COMPONENT,
    CLAUDE_TERMINAL_COMPONENT,
    ANTIGRAVITY_ACP_CLIENT_COMPONENT,
    ANTIGRAVITY_ACP_PROTOCOL_COMPONENT,
    ANTIGRAVITY_CONNECT_RPC_COMPONENT,
    ANTIGRAVITY_MODEL_EVIDENCE_COMPONENT,
    "ferrohost_antigravity_permission_syntax",
    ANTIGRAVITY_ROUTE_EVIDENCE_COMPONENT,
    ANTIGRAVITY_TERMINAL_COMPONENT,
    ANTIGRAVITY_TRANSCRIPT_EVIDENCE_COMPONENT,
    ALLOWANCE_WINDOW_EVIDENCE_COMPONENT,
    CLAUDE_MODEL_EVIDENCE_COMPONENT,
    CLAUDE_QUOTA_EVIDENCE_COMPONENT,
    CLAUDE_ROUTE_EVIDENCE_COMPONENT,
    CLAUDE_TRANSCRIPT_EVIDENCE_COMPONENT,
    CODEX_MODEL_EVIDENCE_COMPONENT,
    CODEX_ROUTE_EVIDENCE_COMPONENT,
    CODEX_TRANSCRIPT_EVIDENCE_COMPONENT,
    CODEX_USAGE_EVIDENCE_COMPONENT,
    GROK_MODEL_EVIDENCE_COMPONENT,
    GROK_QUOTA_EVIDENCE_COMPONENT,
    GROK_ROUTE_EVIDENCE_COMPONENT,
    GROK_TRANSCRIPT_EVIDENCE_COMPONENT,
    MUSE_MODEL_EVIDENCE_COMPONENT,
    MUSE_QUOTA_EVIDENCE_COMPONENT,
    MUSE_ROUTE_EVIDENCE_COMPONENT,
    MUSE_TRANSCRIPT_EVIDENCE_COMPONENT,
    "ferrohost_claude_settings_syntax",
    "ferrohost_codex_permission_syntax",
    "ferrohost_grok_permission_syntax",
    "ferrohost_muse_permission_syntax",
    TOOL_PERMISSION_SYNTAX_COMPONENT,
    "ferrohost_adapter_codex",
    CODEX_APP_SERVER_CLIENT_COMPONENT,
    CODEX_APP_SERVER_PROTOCOL_COMPONENT,
    CODEX_CONFIG_SYNTAX_COMPONENT,
    CODEX_TERMINAL_COMPONENT,
    "ferrohost_adapter_grok",
    GROK_TERMINAL_COMPONENT,
    "ferrohost_adapter_lemonade",
    LEMONADE_MODEL_EVIDENCE_COMPONENT,
    LEMONADE_TERMINAL_COMPONENT,
    "ferrohost_adapter_local",
    "ferrohost_adapter_muse",
    MUSE_TERMINAL_COMPONENT,
    "ferrohost_adapter_ollama",
    OLLAMA_MODEL_EVIDENCE_COMPONENT,
    OLLAMA_TERMINAL_COMPONENT,
    "ferrohost_adapter_support",
    MCP_RENDERING_COMPONENT,
    "ferrohost_antigravity_mcp_target",
    "ferrohost_claude_mcp_target",
    "ferrohost_codex_mcp_target",
    "ferrohost_grok_mcp_target",
    "ferrohost_muse_mcp_target",
    "ferrohost_antigravity_attempt",
    "ferrohost_claude_attempt",
    "ferrohost_codex_attempt",
    "ferrohost_grok_attempt",
    "ferrohost_muse_attempt",
    "ferrohost_anthropic_messages",
    "ferrohost_gemini_generate_content",
    "ferrohost_openai_chat_completions",
    "ferrohost_contracts",
];

/// Architecture component id of the CLI adapter composition facade.
pub const VENDOR_ADAPTER_COMPONENT: &str = "fl_vendor_adapters";

/// Workspace Cargo package name of the CLI adapter composition facade.
pub const VENDOR_ADAPTER_PACKAGE: &str = "fl-vendor-adapters";

const VENDOR_ADAPTER_COMPAT_COMPONENT: &str = "fl_vendor_adapter_compat";
const VENDOR_ADAPTER_COMPAT_PACKAGE: &str = "fl-vendor-adapter-compat";
const NATIVE_ADAPTER_REGISTRY_COMPONENT: &str = "ferrohost_adapter_registry";
const NATIVE_ADAPTER_REGISTRY_PACKAGE: &str = "ferrohost-adapter-registry";
const CLI_COMPONENT: &str = "fl_cli";
const CLI_PACKAGE: &str = "fl-cli";

/// Architecture component id of the FerroHost vendor adapter contracts crate.
pub const CONTRACTS_COMPONENT: &str = "ferrohost_contracts";

/// Workspace Cargo package name of the FerroHost vendor adapter contracts crate.
pub const CONTRACTS_PACKAGE: &str = "ferrohost-contracts";

const ANTIGRAVITY_ACP_CLIENT_COMPONENT: &str = "ferrohost_antigravity_acp_client";
const ANTIGRAVITY_ACP_PROTOCOL_COMPONENT: &str = "ferrohost_antigravity_acp_protocol";

/// Workspace Cargo package name of the supervised Antigravity ACP client.
pub const ANTIGRAVITY_ACP_CLIENT_PACKAGE: &str = "ferrohost-antigravity-acp-client";
/// Workspace Cargo package name of the pure Antigravity ACP protocol codec.
pub const ANTIGRAVITY_ACP_PROTOCOL_PACKAGE: &str = "ferrohost-antigravity-acp-protocol";

const ANTIGRAVITY_CONNECT_RPC_COMPONENT: &str = "ferrohost_antigravity_connect_rpc";
const ANTIGRAVITY_MODEL_EVIDENCE_COMPONENT: &str = "ferrohost_antigravity_model_evidence";

/// Workspace package for Antigravity language-server requests and loopback transport.
pub const ANTIGRAVITY_CONNECT_RPC_PACKAGE: &str = "ferrohost-antigravity-connect-rpc";

/// Workspace package for native Antigravity model ID and observation decoding.
pub const ANTIGRAVITY_MODEL_EVIDENCE_PACKAGE: &str = "ferrohost-antigravity-model-evidence";

const ANTIGRAVITY_ROUTE_EVIDENCE_COMPONENT: &str = "ferrohost_antigravity_route_evidence";
const CLAUDE_ROUTE_EVIDENCE_COMPONENT: &str = "ferrohost_claude_route_evidence";
const CODEX_ROUTE_EVIDENCE_COMPONENT: &str = "ferrohost_codex_route_evidence";
const GROK_ROUTE_EVIDENCE_COMPONENT: &str = "ferrohost_grok_route_evidence";
const MUSE_ROUTE_EVIDENCE_COMPONENT: &str = "ferrohost_muse_route_evidence";

const ROUTE_EVIDENCE_COMPONENTS: &[&str] = &[
    ANTIGRAVITY_ROUTE_EVIDENCE_COMPONENT,
    CLAUDE_ROUTE_EVIDENCE_COMPONENT,
    CODEX_ROUTE_EVIDENCE_COMPONENT,
    GROK_ROUTE_EVIDENCE_COMPONENT,
    MUSE_ROUTE_EVIDENCE_COMPONENT,
];

/// Workspace Cargo package name of the Antigravity hosted route evidence leaf.
pub const ANTIGRAVITY_ROUTE_EVIDENCE_PACKAGE: &str = "ferrohost-antigravity-route-evidence";

const ANTIGRAVITY_TRANSCRIPT_EVIDENCE_COMPONENT: &str = "ferrohost_antigravity_transcript_evidence";

/// Workspace Cargo package name of the native Antigravity transcript envelope and rewind evidence leaf.
pub const ANTIGRAVITY_TRANSCRIPT_EVIDENCE_PACKAGE: &str =
    "ferrohost-antigravity-transcript-evidence";

const CLAUDE_ROUTE_EVIDENCE_PACKAGE: &str = "ferrohost-claude-route-evidence";
const CODEX_ROUTE_EVIDENCE_PACKAGE: &str = "ferrohost-codex-route-evidence";
const GROK_ROUTE_EVIDENCE_PACKAGE: &str = "ferrohost-grok-route-evidence";
const MUSE_ROUTE_EVIDENCE_PACKAGE: &str = "ferrohost-muse-route-evidence";

/// Workspace Cargo package names of the native route evidence leaves.
pub const ROUTE_EVIDENCE_PACKAGES: &[&str] = &[
    ANTIGRAVITY_ROUTE_EVIDENCE_PACKAGE,
    CLAUDE_ROUTE_EVIDENCE_PACKAGE,
    CODEX_ROUTE_EVIDENCE_PACKAGE,
    GROK_ROUTE_EVIDENCE_PACKAGE,
    MUSE_ROUTE_EVIDENCE_PACKAGE,
];

const CLAUDE_MODEL_EVIDENCE_COMPONENT: &str = "ferrohost_claude_model_evidence";

/// Workspace Cargo package name of the Claude model and effort evidence leaf.
pub const CLAUDE_MODEL_EVIDENCE_PACKAGE: &str = "ferrohost-claude-model-evidence";

const CLAUDE_QUOTA_EVIDENCE_COMPONENT: &str = "ferrohost_claude_quota_evidence";

/// Workspace Cargo package name of the Claude account quota evidence leaf.
pub const CLAUDE_QUOTA_EVIDENCE_PACKAGE: &str = "ferrohost-claude-quota-evidence";

const CLAUDE_TRANSCRIPT_EVIDENCE_COMPONENT: &str = "ferrohost_claude_transcript_evidence";

/// Workspace Cargo package name of the Claude transcript evidence leaf.
pub const CLAUDE_TRANSCRIPT_EVIDENCE_PACKAGE: &str = "ferrohost-claude-transcript-evidence";

const CODEX_MODEL_EVIDENCE_COMPONENT: &str = "ferrohost_codex_model_evidence";

/// Workspace Cargo package name of the Codex rollout and model-cache evidence leaf.
pub const CODEX_MODEL_EVIDENCE_PACKAGE: &str = "ferrohost-codex-model-evidence";

const CODEX_TRANSCRIPT_EVIDENCE_COMPONENT: &str = "ferrohost_codex_transcript_evidence";

/// Workspace Cargo package name of the Codex rollout transcript evidence leaf.
pub const CODEX_TRANSCRIPT_EVIDENCE_PACKAGE: &str = "ferrohost-codex-transcript-evidence";

const CODEX_USAGE_EVIDENCE_COMPONENT: &str = "ferrohost_codex_usage_evidence";

/// Workspace Cargo package name of the Codex transcript usage observation leaf.
pub const CODEX_USAGE_EVIDENCE_PACKAGE: &str = "ferrohost-codex-usage-evidence";

const GROK_MODEL_EVIDENCE_COMPONENT: &str = "ferrohost_grok_model_evidence";

/// Workspace Cargo package name of the Grok session model observation leaf.
pub const GROK_MODEL_EVIDENCE_PACKAGE: &str = "ferrohost-grok-model-evidence";

const GROK_QUOTA_EVIDENCE_COMPONENT: &str = "ferrohost_grok_quota_evidence";

/// Workspace Cargo package name of the Grok account quota observation leaf.
pub const GROK_QUOTA_EVIDENCE_PACKAGE: &str = "ferrohost-grok-quota-evidence";

const GROK_TRANSCRIPT_EVIDENCE_COMPONENT: &str = "ferrohost_grok_transcript_evidence";

/// Workspace Cargo package name of the native Grok prompt envelope evidence leaf.
pub const GROK_TRANSCRIPT_EVIDENCE_PACKAGE: &str = "ferrohost-grok-transcript-evidence";

const MUSE_MODEL_EVIDENCE_COMPONENT: &str = "ferrohost_muse_model_evidence";
const MUSE_QUOTA_EVIDENCE_COMPONENT: &str = "ferrohost_muse_quota_evidence";
const MUSE_TRANSCRIPT_EVIDENCE_COMPONENT: &str = "ferrohost_muse_transcript_evidence";

/// Workspace Cargo package name of the Muse model catalog evidence leaf.
pub const MUSE_MODEL_EVIDENCE_PACKAGE: &str = "ferrohost-muse-model-evidence";

/// Workspace Cargo package name of the Muse account quota evidence leaf.
pub const MUSE_QUOTA_EVIDENCE_PACKAGE: &str = "ferrohost-muse-quota-evidence";

/// Workspace Cargo package name of the Muse transcript observation leaf.
pub const MUSE_TRANSCRIPT_EVIDENCE_PACKAGE: &str = "ferrohost-muse-transcript-evidence";

const ALLOWANCE_WINDOW_EVIDENCE_COMPONENT: &str = "ferrohost_allowance_window_evidence";
const ALLOWANCE_WINDOW_EVIDENCE_PACKAGE: &str = "ferrohost-allowance-window-evidence";

/// Native evidence leaves with Hub as their only permitted consumer.
pub const HUB_ONLY_EVIDENCE_PACKAGES: &[&str] = &[
    ALLOWANCE_WINDOW_EVIDENCE_PACKAGE,
    CLAUDE_MODEL_EVIDENCE_PACKAGE,
    CLAUDE_QUOTA_EVIDENCE_PACKAGE,
    CODEX_USAGE_EVIDENCE_PACKAGE,
    GROK_MODEL_EVIDENCE_PACKAGE,
    GROK_QUOTA_EVIDENCE_PACKAGE,
    GROK_TRANSCRIPT_EVIDENCE_PACKAGE,
    MUSE_QUOTA_EVIDENCE_PACKAGE,
];

/// Native HTTP wire formats with fl-exec as their only permitted consumer.
pub const HTTP_COMPLETION_PACKAGES: &[&str] = &[
    "ferrohost-anthropic-messages",
    "ferrohost-gemini-generate-content",
    "ferrohost-openai-chat-completions",
];

const CLAUDE_SESSION_MAINTENANCE_COMPONENT: &str = "ferrohost_claude_session_maintenance";

/// Workspace Cargo package name of the shared Claude transcript maintenance leaf.
pub const CLAUDE_SESSION_MAINTENANCE_PACKAGE: &str = "ferrohost-claude-session-maintenance";

const CLAUDE_TERMINAL_COMPONENT: &str = "ferrohost_claude_terminal";

/// Workspace Cargo package name of the shared Claude terminal leaf.
pub const CLAUDE_TERMINAL_PACKAGE: &str = "ferrohost-claude-terminal";

const CODEX_APP_SERVER_CLIENT_COMPONENT: &str = "ferrohost_codex_app_server_client";
const CODEX_APP_SERVER_PROTOCOL_COMPONENT: &str = "ferrohost_codex_app_server_protocol";

/// Workspace Cargo package name of the native Codex local control client.
pub const CODEX_APP_SERVER_CLIENT_PACKAGE: &str = "ferrohost-codex-app-server-client";
/// Workspace Cargo package name of the native Codex app-server framing leaf.
pub const CODEX_APP_SERVER_PROTOCOL_PACKAGE: &str = "ferrohost-codex-app-server-protocol";

const CODEX_TERMINAL_COMPONENT: &str = "ferrohost_codex_terminal";

/// Workspace Cargo package name of the shared Codex terminal leaf.
pub const CODEX_TERMINAL_PACKAGE: &str = "ferrohost-codex-terminal";

const CODEX_CONFIG_SYNTAX_COMPONENT: &str = "ferrohost_codex_config_syntax";

/// Workspace Cargo package name of the TOML-only Codex configuration leaf.
pub const CODEX_CONFIG_SYNTAX_PACKAGE: &str = "ferrohost-codex-config-syntax";

const ANTIGRAVITY_TERMINAL_COMPONENT: &str = "ferrohost_antigravity_terminal";

/// Workspace Cargo package name of the shared Antigravity terminal leaf.
pub const ANTIGRAVITY_TERMINAL_PACKAGE: &str = "ferrohost-antigravity-terminal";

const GROK_TERMINAL_COMPONENT: &str = "ferrohost_grok_terminal";

/// Workspace Cargo package name of the shared Grok terminal leaf.
pub const GROK_TERMINAL_PACKAGE: &str = "ferrohost-grok-terminal";

const LEMONADE_TERMINAL_COMPONENT: &str = "ferrohost_lemonade_terminal";
const LEMONADE_MODEL_EVIDENCE_COMPONENT: &str = "ferrohost_lemonade_model_evidence";

/// Workspace Cargo package name of the shared Lemonade terminal leaf.
pub const LEMONADE_TERMINAL_PACKAGE: &str = "ferrohost-lemonade-terminal";

const MUSE_TERMINAL_COMPONENT: &str = "ferrohost_muse_terminal";

/// Workspace Cargo package name of the shared Muse terminal leaf.
pub const MUSE_TERMINAL_PACKAGE: &str = "ferrohost-muse-terminal";

const OLLAMA_TERMINAL_COMPONENT: &str = "ferrohost_ollama_terminal";
const OLLAMA_MODEL_EVIDENCE_COMPONENT: &str = "ferrohost_ollama_model_evidence";

/// Workspace Cargo package name of the shared Ollama terminal leaf.
pub const OLLAMA_TERMINAL_PACKAGE: &str = "ferrohost-ollama-terminal";

/// Cargo packages whose dependency boundary includes development and target manifests.
pub const PERMISSION_SYNTAX_PACKAGES: &[&str] = &[
    "ferrohost-antigravity-permission-syntax",
    "ferrohost-claude-settings-syntax",
    "ferrohost-codex-permission-syntax",
    "ferrohost-grok-permission-syntax",
    "ferrohost-muse-permission-syntax",
    TOOL_PERMISSION_SYNTAX_PACKAGE,
];

const TOOL_PERMISSION_SYNTAX_COMPONENT: &str = "ferrohost_tool_permission_syntax";

/// Workspace package for the shared Claude and Grok tool-rule grammar.
pub const TOOL_PERMISSION_SYNTAX_PACKAGE: &str = "ferrohost-tool-permission-syntax";

fn uses_shared_tool_grammar(package: &str) -> bool {
    matches!(
        package,
        "ferrohost-claude-settings-syntax" | "ferrohost-grok-permission-syntax"
    )
}

/// Keep permission syntax declarations independent of policy, launch, and executable adapters.
pub fn check_permission_syntax_isolation(
    package_deps: &[PackageDep],
    model: &ArchitectureModel,
) -> Vec<String> {
    let mut problems = Vec::new();
    for dep in package_deps {
        let from = dep.from_package.trim();
        let to = dep.to_package.trim();
        if !PERMISSION_SYNTAX_PACKAGES.contains(&from)
            || to == from
            || (to == CONTRACTS_PACKAGE && from != TOOL_PERMISSION_SYNTAX_PACKAGE)
            || (to == TOOL_PERMISSION_SYNTAX_PACKAGE && uses_shared_tool_grammar(from))
        {
            continue;
        }
        let native_config_format = matches!(
            (from, to),
            (
                "ferrohost-claude-settings-syntax"
                    | "ferrohost-antigravity-permission-syntax"
                    | "ferrohost-muse-permission-syntax",
                "serde_json"
            ) | ("ferrohost-grok-permission-syntax", "toml")
        );
        if !native_config_format {
            problems.push(format!(
                "package `{from}` must not depend on `{to}` (in `{}`)",
                dep.manifest_path
            ));
        }
    }
    for component in &model.components {
        if let Some(package) = component
            .package
            .as_deref()
            .map(str::trim)
            .filter(|package| PERMISSION_SYNTAX_PACKAGES.contains(package))
        {
            for edge in model.edges.iter().filter(|edge| {
                edge.from == component.id
                    && !(edge.to == CONTRACTS_COMPONENT
                        && package != TOOL_PERMISSION_SYNTAX_PACKAGE)
                    && !(edge.to == TOOL_PERMISSION_SYNTAX_COMPONENT
                        && uses_shared_tool_grammar(package))
            }) {
                problems.push(format!(
                    "component `{}` must not depend on `{}`",
                    edge.from, edge.to
                ));
            }
        }
    }
    problems.sort();
    problems.dedup();
    problems
}

/// Cargo packages that only interpret native local model-list JSON.
pub const LOCAL_MODEL_EVIDENCE_PACKAGES: &[&str] = &[
    "ferrohost-lemonade-model-evidence",
    "ferrohost-ollama-model-evidence",
];

/// Keep native configuration syntax, evidence and Antigravity terminal leaves isolated.
pub(crate) fn check_config_and_evidence_isolation(
    package_deps: &[PackageDep],
    model: &ArchitectureModel,
) -> Vec<String> {
    let mut problems = BTreeSet::new();
    for dep in package_deps {
        let from = dep.from_package.trim();
        let to = dep.to_package.trim();
        let allowed = match from {
            CODEX_CONFIG_SYNTAX_PACKAGE => to == from || to == "toml",
            ANTIGRAVITY_TERMINAL_PACKAGE => matches!(
                to,
                "" | CONTRACTS_PACKAGE
                    | ANTIGRAVITY_MODEL_EVIDENCE_PACKAGE
                    | ANTIGRAVITY_ROUTE_EVIDENCE_PACKAGE
            ),
            ANTIGRAVITY_CONNECT_RPC_PACKAGE => matches!(to, "" | "serde_json" | "ureq"),
            ALLOWANCE_WINDOW_EVIDENCE_PACKAGE
            | ANTIGRAVITY_MODEL_EVIDENCE_PACKAGE
            | ANTIGRAVITY_TRANSCRIPT_EVIDENCE_PACKAGE
            | CLAUDE_MODEL_EVIDENCE_PACKAGE
            | CLAUDE_QUOTA_EVIDENCE_PACKAGE
            | CLAUDE_TRANSCRIPT_EVIDENCE_PACKAGE
            | CODEX_MODEL_EVIDENCE_PACKAGE
            | CODEX_TRANSCRIPT_EVIDENCE_PACKAGE
            | GROK_QUOTA_EVIDENCE_PACKAGE
            | GROK_TRANSCRIPT_EVIDENCE_PACKAGE
            | MUSE_MODEL_EVIDENCE_PACKAGE
            | MUSE_QUOTA_EVIDENCE_PACKAGE
            | MUSE_TRANSCRIPT_EVIDENCE_PACKAGE => to.is_empty() || to == "serde_json",
            CLAUDE_ROUTE_EVIDENCE_PACKAGE => matches!(to, "" | "serde" | "serde_json" | "sha2"),
            ANTIGRAVITY_ROUTE_EVIDENCE_PACKAGE | CODEX_ROUTE_EVIDENCE_PACKAGE => {
                matches!(to, "" | "serde" | "serde_json")
            }
            CODEX_USAGE_EVIDENCE_PACKAGE => matches!(to, "" | "base64" | "libc" | "serde_json"),
            _ if HTTP_COMPLETION_PACKAGES.contains(&from) => {
                matches!(to, "" | CONTRACTS_PACKAGE | "serde_json")
            }
            _ if HTTP_COMPLETION_PACKAGES.contains(&to) => from == "fl-exec",
            GROK_ROUTE_EVIDENCE_PACKAGE | MUSE_ROUTE_EVIDENCE_PACKAGE => {
                matches!(to, "" | CONTRACTS_PACKAGE | "serde" | "serde_json")
            }
            GROK_MODEL_EVIDENCE_PACKAGE => {
                matches!(to, "" | CONTRACTS_PACKAGE | "serde_json" | "toml")
            }
            CODEX_APP_SERVER_PROTOCOL_PACKAGE => to.is_empty(),
            CODEX_APP_SERVER_CLIENT_PACKAGE => matches!(
                to,
                "" | CONTRACTS_PACKAGE
                    | "base64"
                    | CODEX_APP_SERVER_PROTOCOL_PACKAGE
                    | "libc"
                    | "ring"
                    | "semver"
                    | "serde"
                    | "serde_json"
                    | "socket2"
                    | "tempfile"
            ),
            ANTIGRAVITY_ACP_PROTOCOL_PACKAGE => matches!(
                to,
                "" | CONTRACTS_PACKAGE | "serde" | "serde_json" | "thiserror"
            ),
            ANTIGRAVITY_ACP_CLIENT_PACKAGE => matches!(
                to,
                "" | CONTRACTS_PACKAGE
                    | ANTIGRAVITY_ACP_PROTOCOL_PACKAGE
                    | "libc"
                    | "serde"
                    | "serde_json"
                    | "sha2"
                    | "tempfile"
                    | "thiserror"
            ),
            _ if HUB_ONLY_EVIDENCE_PACKAGES.contains(&to) => from == "fl-hub",
            _ if matches!(
                to,
                ANTIGRAVITY_CONNECT_RPC_PACKAGE
                    | ANTIGRAVITY_TRANSCRIPT_EVIDENCE_PACKAGE
                    | CLAUDE_TRANSCRIPT_EVIDENCE_PACKAGE
                    | CODEX_TRANSCRIPT_EVIDENCE_PACKAGE
                    | MUSE_TRANSCRIPT_EVIDENCE_PACKAGE
            ) =>
            {
                matches!(from, "fl-hub" | "fl-wire")
            }
            _ if to == CODEX_APP_SERVER_CLIENT_PACKAGE => {
                matches!(from, "fl-wire" | "ferrohost-adapter-codex")
            }
            _ if to == CODEX_APP_SERVER_PROTOCOL_PACKAGE => {
                matches!(
                    from,
                    "ferrohost-adapter-codex" | CODEX_APP_SERVER_CLIENT_PACKAGE
                )
            }
            _ if to == ANTIGRAVITY_ACP_CLIENT_PACKAGE => from == VENDOR_ADAPTER_COMPAT_PACKAGE,
            _ if to == ANTIGRAVITY_ACP_PROTOCOL_PACKAGE => {
                matches!(
                    from,
                    VENDOR_ADAPTER_COMPAT_PACKAGE | ANTIGRAVITY_ACP_CLIENT_PACKAGE
                )
            }
            _ if to == CODEX_MODEL_EVIDENCE_PACKAGE => {
                matches!(from, "ferrohost-adapter-codex" | "fl-hub")
            }
            _ if to == ANTIGRAVITY_TERMINAL_PACKAGE => {
                matches!(from, "ferrohost-adapter-antigravity" | "fl-wire")
            }
            _ if ROUTE_EVIDENCE_PACKAGES.contains(&from) => to.is_empty(),
            _ if LOCAL_MODEL_EVIDENCE_PACKAGES.contains(&from) => to == from || to == "serde_json",
            _ => continue,
        };
        if !allowed {
            problems.insert(format!(
                "package `{from}` must not depend on `{to}` (in `{}`)",
                dep.manifest_path
            ));
        }
    }
    for component in &model.components {
        let package = component.package.as_deref().map(str::trim);
        let is_http_completion = package.is_some_and(|p| HTTP_COMPLETION_PACKAGES.contains(&p));
        let is_antigravity_terminal = component.id == ANTIGRAVITY_TERMINAL_COMPONENT
            || package == Some(ANTIGRAVITY_TERMINAL_PACKAGE);
        let permitted_incoming: Option<&[&str]> = if is_antigravity_terminal {
            Some(&["ferrohost_adapter_antigravity", "fl_wire"])
        } else if is_http_completion {
            Some(&["fl_exec"])
        } else if matches!(
            component.id.as_str(),
            ALLOWANCE_WINDOW_EVIDENCE_COMPONENT
                | CLAUDE_MODEL_EVIDENCE_COMPONENT
                | CLAUDE_QUOTA_EVIDENCE_COMPONENT
                | CODEX_USAGE_EVIDENCE_COMPONENT
                | GROK_MODEL_EVIDENCE_COMPONENT
                | GROK_QUOTA_EVIDENCE_COMPONENT
                | GROK_TRANSCRIPT_EVIDENCE_COMPONENT
                | MUSE_QUOTA_EVIDENCE_COMPONENT
        ) || package.is_some_and(|p| HUB_ONLY_EVIDENCE_PACKAGES.contains(&p))
        {
            Some(&["fl_hub"])
        } else if matches!(
            component.id.as_str(),
            ANTIGRAVITY_CONNECT_RPC_COMPONENT
                | ANTIGRAVITY_TRANSCRIPT_EVIDENCE_COMPONENT
                | CLAUDE_TRANSCRIPT_EVIDENCE_COMPONENT
                | CODEX_TRANSCRIPT_EVIDENCE_COMPONENT
                | MUSE_TRANSCRIPT_EVIDENCE_COMPONENT
        ) || matches!(
            package,
            Some(
                ANTIGRAVITY_CONNECT_RPC_PACKAGE
                    | ANTIGRAVITY_TRANSCRIPT_EVIDENCE_PACKAGE
                    | CLAUDE_TRANSCRIPT_EVIDENCE_PACKAGE
                    | CODEX_TRANSCRIPT_EVIDENCE_PACKAGE
                    | MUSE_TRANSCRIPT_EVIDENCE_PACKAGE
            )
        ) {
            Some(&["fl_hub", "fl_wire"])
        } else if component.id == CODEX_APP_SERVER_CLIENT_COMPONENT
            || package == Some(CODEX_APP_SERVER_CLIENT_PACKAGE)
        {
            Some(&["fl_wire", "ferrohost_adapter_codex"])
        } else if component.id == CODEX_APP_SERVER_PROTOCOL_COMPONENT
            || package == Some(CODEX_APP_SERVER_PROTOCOL_PACKAGE)
        {
            Some(&["ferrohost_adapter_codex", CODEX_APP_SERVER_CLIENT_COMPONENT])
        } else if component.id == ANTIGRAVITY_ACP_CLIENT_COMPONENT
            || package == Some(ANTIGRAVITY_ACP_CLIENT_PACKAGE)
        {
            Some(&[VENDOR_ADAPTER_COMPAT_COMPONENT])
        } else if component.id == ANTIGRAVITY_ACP_PROTOCOL_COMPONENT
            || package == Some(ANTIGRAVITY_ACP_PROTOCOL_PACKAGE)
        {
            Some(&[
                VENDOR_ADAPTER_COMPAT_COMPONENT,
                ANTIGRAVITY_ACP_CLIENT_COMPONENT,
            ])
        } else if component.id == CODEX_MODEL_EVIDENCE_COMPONENT
            || package == Some(CODEX_MODEL_EVIDENCE_PACKAGE)
        {
            Some(&["ferrohost_adapter_codex", "fl_hub"])
        } else {
            None
        };
        if let Some(permitted) = permitted_incoming {
            for edge in model
                .edges
                .iter()
                .filter(|edge| edge.to == component.id && !permitted.contains(&edge.from.as_str()))
            {
                problems.insert(format!(
                    "component `{}` must not depend on `{}`",
                    edge.from, edge.to
                ));
            }
        }
        if permitted_incoming.is_some()
            || matches!(
                component.id.as_str(),
                ANTIGRAVITY_MODEL_EVIDENCE_COMPONENT
                    | CODEX_CONFIG_SYNTAX_COMPONENT
                    | LEMONADE_MODEL_EVIDENCE_COMPONENT
                    | MUSE_MODEL_EVIDENCE_COMPONENT
                    | OLLAMA_MODEL_EVIDENCE_COMPONENT
            )
            || ROUTE_EVIDENCE_COMPONENTS.contains(&component.id.as_str())
            || package.is_some_and(|package| {
                package == ANTIGRAVITY_MODEL_EVIDENCE_PACKAGE
                    || package == CODEX_CONFIG_SYNTAX_PACKAGE
                    || package == MUSE_MODEL_EVIDENCE_PACKAGE
                    || ROUTE_EVIDENCE_PACKAGES.contains(&package)
                    || LOCAL_MODEL_EVIDENCE_PACKAGES.contains(&package)
            })
        {
            let permits_codex_protocol = component.id == CODEX_APP_SERVER_CLIENT_COMPONENT
                || package == Some(CODEX_APP_SERVER_CLIENT_PACKAGE);
            let permits_antigravity_acp_protocol = component.id == ANTIGRAVITY_ACP_CLIENT_COMPONENT
                || package == Some(ANTIGRAVITY_ACP_CLIENT_PACKAGE);
            let is_antigravity_acp_protocol = component.id == ANTIGRAVITY_ACP_PROTOCOL_COMPONENT
                || package == Some(ANTIGRAVITY_ACP_PROTOCOL_PACKAGE);
            let permits_contracts = permits_codex_protocol
                || permits_antigravity_acp_protocol
                || is_antigravity_acp_protocol
                || is_http_completion
                || is_antigravity_terminal
                || matches!(
                    component.id.as_str(),
                    GROK_MODEL_EVIDENCE_COMPONENT
                        | GROK_ROUTE_EVIDENCE_COMPONENT
                        | MUSE_ROUTE_EVIDENCE_COMPONENT
                )
                || matches!(
                    package,
                    Some(
                        GROK_MODEL_EVIDENCE_PACKAGE
                            | GROK_ROUTE_EVIDENCE_PACKAGE
                            | MUSE_ROUTE_EVIDENCE_PACKAGE
                    )
                );
            for edge in model.edges.iter().filter(|edge| {
                edge.from == component.id
                    && !(permits_codex_protocol && edge.to == CODEX_APP_SERVER_PROTOCOL_COMPONENT)
                    && !(permits_antigravity_acp_protocol
                        && edge.to == ANTIGRAVITY_ACP_PROTOCOL_COMPONENT)
                    && !(permits_contracts && edge.to == CONTRACTS_COMPONENT)
                    && !(is_antigravity_terminal
                        && matches!(
                            edge.to.as_str(),
                            ANTIGRAVITY_MODEL_EVIDENCE_COMPONENT
                                | ANTIGRAVITY_ROUTE_EVIDENCE_COMPONENT
                        ))
            }) {
                problems.insert(format!(
                    "component `{}` must not depend on `{}`",
                    edge.from, edge.to
                ));
            }
        }
    }
    problems.into_iter().collect()
}

/// Keep Claude transcript mechanics independent of composition and runtime authority.
pub(crate) fn check_claude_session_maintenance_isolation(
    package_deps: &[PackageDep],
    model: &ArchitectureModel,
) -> Vec<String> {
    let mut problems = BTreeSet::new();
    for dep in package_deps {
        let from = dep.from_package.trim();
        let to = dep.to_package.trim();
        if from == CLAUDE_SESSION_MAINTENANCE_PACKAGE
            && !matches!(
                to,
                CLAUDE_SESSION_MAINTENANCE_PACKAGE
                    | CLAUDE_TERMINAL_PACKAGE
                    | CONTRACTS_PACKAGE
                    | "serde_json"
            )
        {
            problems.insert(format!(
                "package `{from}` must not depend on `{to}` (in `{}`)",
                dep.manifest_path
            ));
        }
    }
    for component in &model.components {
        if component.id == CLAUDE_SESSION_MAINTENANCE_COMPONENT
            || component.package.as_deref().map(str::trim)
                == Some(CLAUDE_SESSION_MAINTENANCE_PACKAGE)
        {
            for edge in model.edges.iter().filter(|edge| {
                edge.from == component.id
                    && !matches!(
                        edge.to.as_str(),
                        CLAUDE_TERMINAL_COMPONENT | CONTRACTS_COMPONENT
                    )
            }) {
                problems.insert(format!(
                    "component `{}` must not depend on `{}`",
                    edge.from, edge.to
                ));
            }
        }
    }
    problems.into_iter().collect()
}

/// Native project MCP target metadata and rendering packages.
pub const MCP_TARGET_PACKAGES: &[&str] = &[
    "ferrohost-antigravity-mcp-target",
    "ferrohost-claude-mcp-target",
    "ferrohost-codex-mcp-target",
    "ferrohost-grok-mcp-target",
    "ferrohost-muse-mcp-target",
];

const MCP_RENDERING_COMPONENT: &str = "ferrohost_mcp_rendering";

/// The contracts-only helper for shared MCP field layouts.
pub const MCP_RENDERING_PACKAGE: &str = "ferrohost-mcp-rendering";

const MCP_TARGETS_USING_SHARED_RENDERING: &[&str] = &[
    "ferrohost-claude-mcp-target",
    "ferrohost-codex-mcp-target",
    "ferrohost-grok-mcp-target",
    "ferrohost-muse-mcp-target",
];

/// Cargo packages that implement standalone CLI attempt dialects.
pub const ATTEMPT_DIALECT_PACKAGES: &[&str] = &[
    "ferrohost-antigravity-attempt",
    "ferrohost-claude-attempt",
    "ferrohost-codex-attempt",
    "ferrohost-grok-attempt",
    "ferrohost-muse-attempt",
];

/// Keep native attempt formatting and parsing independent of process runners and host adapters.
pub(crate) fn check_attempt_dialect_isolation(
    package_deps: &[PackageDep],
    model: &ArchitectureModel,
) -> Vec<String> {
    check_contract_leaf_isolation(package_deps, model, ATTEMPT_DIALECT_PACKAGES, None)
}

/// Keep project target metadata and rendering independent of the MCP writer and executable adapters.
pub fn check_mcp_target_isolation(
    package_deps: &[PackageDep],
    model: &ArchitectureModel,
) -> Vec<String> {
    let leaves = [MCP_TARGET_PACKAGES, &[MCP_RENDERING_PACKAGE]].concat();
    check_contract_leaf_isolation(
        package_deps,
        model,
        &leaves,
        Some(ContractLeafDependency {
            from_packages: MCP_TARGETS_USING_SHARED_RENDERING,
            to_package: MCP_RENDERING_PACKAGE,
            to_component: MCP_RENDERING_COMPONENT,
        }),
    )
}

struct ContractLeafDependency {
    from_packages: &'static [&'static str],
    to_package: &'static str,
    to_component: &'static str,
}

fn check_contract_leaf_isolation(
    package_deps: &[PackageDep],
    model: &ArchitectureModel,
    leaf_packages: &[&str],
    allowed_dependency: Option<ContractLeafDependency>,
) -> Vec<String> {
    let extra_dependency = |package: &str| {
        allowed_dependency
            .as_ref()
            .filter(|extra| extra.from_packages.contains(&package))
    };
    let mut problems: Vec<_> = leaf_packages
        .iter()
        .flat_map(|package| {
            let extra_package = extra_dependency(package).map(|extra| extra.to_package);
            check_contract_leaf_dependencies(package_deps, package, extra_package)
        })
        .collect();
    for component in &model.components {
        let Some(package) = component.package.as_deref().map(str::trim) else {
            continue;
        };
        if leaf_packages.contains(&package) {
            let extra_component = extra_dependency(package).map(|extra| extra.to_component);
            for edge in model.edges.iter().filter(|edge| {
                edge.from == component.id
                    && edge.to != CONTRACTS_COMPONENT
                    && Some(edge.to.as_str()) != extra_component
            }) {
                problems.push(format!(
                    "component `{}` must not depend on `{}`",
                    edge.from, edge.to
                ));
            }
        }
    }
    problems.sort();
    problems.dedup();
    problems
}

const VENDOR_COMPOSITION_TARGETS: &[(&str, &str)] = &[
    (CLI_COMPONENT, CLI_PACKAGE),
    (VENDOR_ADAPTER_COMPONENT, VENDOR_ADAPTER_PACKAGE),
    (
        VENDOR_ADAPTER_COMPAT_COMPONENT,
        VENDOR_ADAPTER_COMPAT_PACKAGE,
    ),
    (
        NATIVE_ADAPTER_REGISTRY_COMPONENT,
        NATIVE_ADAPTER_REGISTRY_PACKAGE,
    ),
    (
        "ferrohost_adapter_antigravity",
        "ferrohost-adapter-antigravity",
    ),
    (
        ANTIGRAVITY_ACP_CLIENT_COMPONENT,
        ANTIGRAVITY_ACP_CLIENT_PACKAGE,
    ),
    (
        ANTIGRAVITY_ACP_PROTOCOL_COMPONENT,
        ANTIGRAVITY_ACP_PROTOCOL_PACKAGE,
    ),
    ("ferrohost_adapter_claude", "ferrohost-adapter-claude"),
    ("ferrohost_adapter_codex", "ferrohost-adapter-codex"),
    ("ferrohost_adapter_grok", "ferrohost-adapter-grok"),
    ("ferrohost_adapter_lemonade", "ferrohost-adapter-lemonade"),
    ("ferrohost_adapter_local", "ferrohost-adapter-local"),
    ("ferrohost_adapter_muse", "ferrohost-adapter-muse"),
    ("ferrohost_adapter_ollama", "ferrohost-adapter-ollama"),
];

/// Components (`(component_id, package_name)`) isolated from executable adapter composition.
/// They can use `ferrohost-contracts` and the shared terminal leaves. The hosted adapter
/// registry and `RuntimePort` live in `fl-core`.
pub const FORBIDDEN_VENDOR_ADAPTER_CONSUMERS: &[(&str, &str)] = &[
    ("fl_exec", "fl-exec"),
    ("fl_hub", "fl-hub"),
    ("fl_wire", "fl-wire"),
    ("fl_host", "fl-host"),
];

/// Non-growing allowlist of pre-existing legacy vendor module paths in `crates/hub`,
/// `crates/wire`, and the FerroHost daemon. No new vendor-specific module files may be added to
/// those crates; new native vendor adapters belong in FerroHost.
pub const LEGACY_VENDOR_MODULE_ALLOWLIST: &[&str] = &[
    "crates/hub/src/cloud_adapters.rs",
    "crates/hub/src/lifecycle/muse_launch_tests.rs",
    "crates/hub/src/lifecycle/vendor_registry_tests.rs",
    "crates/wire/src/codex_control.rs",
    "crates/wire/src/vendor_adapter.rs",
];

/// Dependencies that are real at run time but have no edge in the model: the
/// dependant reaches the store through its caller (the CLI or the hub), not
/// through a crate dependency. The check pins that they stay edge-less, so an
/// edge added later makes this list stale instead of silently wrong.
pub const RUNTIME_ONLY: &[(Product, Product)] = &[
    (Product::Ferroloop, Product::Ferrostore),
    (Product::Ferrotrack, Product::Ferrostore),
];

fn reaches_in_graph<'a>(
    adj: &BTreeMap<&'a str, BTreeSet<&'a str>>,
    start: &'a str,
    target: &'a str,
) -> Option<Vec<String>> {
    let mut visited = BTreeSet::new();
    let mut queue = std::collections::VecDeque::new();
    let mut parent: BTreeMap<&'a str, &'a str> = BTreeMap::new();
    visited.insert(start);
    queue.push_back(start);
    while let Some(curr) = queue.pop_front() {
        let Some(neighbors) = adj.get(curr) else {
            continue;
        };
        for &next in neighbors {
            if !visited.insert(next) {
                continue;
            }
            parent.insert(next, curr);
            if next == target {
                let mut chain = vec![target.to_string()];
                let mut step = target;
                while let Some(&prev) = parent.get(step) {
                    chain.push(prev.to_string());
                    if prev == start {
                        break;
                    }
                    step = prev;
                }
                chain.reverse();
                return Some(chain);
            }
            queue.push_back(next);
        }
    }
    None
}

/// Verify that Hub, Wire, and Host cannot reach executable composition or full vendor adapters.
pub fn check_package_dependency_isolation(package_deps: &[PackageDep]) -> Vec<String> {
    let mut adj: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for dep in package_deps {
        let from = dep.from_package.trim();
        let to = dep.to_package.trim();
        if !from.is_empty() && !to.is_empty() && from != to {
            adj.entry(from).or_default().insert(to);
        }
    }
    let mut problems = Vec::new();
    for &(_comp, pkg) in FORBIDDEN_VENDOR_ADAPTER_CONSUMERS {
        for &(_, target) in VENDOR_COMPOSITION_TARGETS {
            if let Some(chain) = reaches_in_graph(&adj, pkg, target) {
                problems.push(format!(
                    "package `{pkg}` must not depend on `{target}` (found path `{}`)",
                    chain.join(" -> ")
                ));
            }
        }
    }
    problems.sort();
    problems.dedup();
    problems
}

/// Keep the native registry on the CLI -> facade -> registry composition path.
pub fn check_native_registry_isolation<'a>(
    package_deps: impl IntoIterator<Item = &'a PackageDep>,
    model: &ArchitectureModel,
) -> Vec<String> {
    let mut problems = native_registry_ingress_problems(
        package_deps
            .into_iter()
            .map(|dep| (dep.from_package.trim(), dep.to_package.trim(), dep)),
        |dep| {
            format!(
                "package `{}` must not depend on `{}` (in `{}`)",
                dep.from_package, dep.to_package, dep.manifest_path
            )
        },
    );
    let packages: BTreeMap<_, _> = model
        .components
        .iter()
        .map(|component| {
            let id = component.id.as_str();
            let package = component
                .package
                .as_deref()
                .map(str::trim)
                .unwrap_or(match id {
                    CLI_COMPONENT => CLI_PACKAGE,
                    VENDOR_ADAPTER_COMPONENT => VENDOR_ADAPTER_PACKAGE,
                    NATIVE_ADAPTER_REGISTRY_COMPONENT => NATIVE_ADAPTER_REGISTRY_PACKAGE,
                    _ => id,
                });
            (id, package)
        })
        .collect();
    problems.extend(native_registry_ingress_problems(
        model.edges.iter().filter_map(|edge| {
            Some((
                *packages.get(edge.from.as_str())?,
                *packages.get(edge.to.as_str())?,
                edge,
            ))
        }),
        |edge| format!("component `{}` must not depend on `{}`", edge.from, edge.to),
    ));
    problems.sort();
    problems.dedup();
    problems
}

fn native_registry_ingress_problems<'a, T>(
    edges: impl IntoIterator<Item = (&'a str, &'a str, T)>,
    evidence: impl Fn(T) -> String,
) -> Vec<String> {
    let mut incoming = BTreeMap::<_, Vec<_>>::new();
    for (from, to, edge) in edges {
        if from != to
            && matches!(
                to,
                NATIVE_ADAPTER_REGISTRY_PACKAGE | VENDOR_ADAPTER_PACKAGE | CLI_PACKAGE
            )
        {
            incoming.entry(to).or_default().push((from, edge));
        }
    }

    // Report the first edge that crosses the boundary on each path into the registry.
    let mut problems = Vec::new();
    let mut targets = vec![NATIVE_ADAPTER_REGISTRY_PACKAGE];
    while let Some(target) = targets.pop() {
        for (from, edge) in incoming.remove(target).into_iter().flatten() {
            if matches!(
                (from, target),
                (VENDOR_ADAPTER_PACKAGE, NATIVE_ADAPTER_REGISTRY_PACKAGE)
                    | (CLI_PACKAGE, VENDOR_ADAPTER_PACKAGE)
            ) {
                targets.push(from);
            } else {
                problems.push(evidence(edge));
            }
        }
    }
    problems
}

/// Verify that [`CONTRACTS_PACKAGE`] has no Cargo dependency on a FerroLoop package (`fl-*`) or
/// on another FerroHost package (`ferrohost-*`). The contracts sit below both, so adapters and
/// FerroLoop can depend on them without either reaching the other.
///
/// The architecture scan records `[dependencies]` and `[build-dependencies]`, including the
/// `[target.<cfg>]` forms of both. It never reads dev-dependencies, so this check does not see
/// them: tests of the contracts may use FerroLoop crates.
pub fn check_contracts_isolation(package_deps: &[PackageDep]) -> Vec<String> {
    let mut problems: Vec<String> = package_deps
        .iter()
        .filter(|dep| dep.from_package.trim() == CONTRACTS_PACKAGE)
        .filter_map(|dep| {
            let to = dep.to_package.trim();
            let forbidden =
                to != CONTRACTS_PACKAGE && (to.starts_with("fl-") || to.starts_with("ferrohost-"));
            forbidden.then(|| {
                format!(
                    "package `{CONTRACTS_PACKAGE}` must not depend on `{to}` (in `{}`)",
                    dep.manifest_path
                )
            })
        })
        .collect();
    problems.sort();
    problems.dedup();
    problems
}

/// Verify that the Claude terminal leaf has no Cargo dependencies beyond the adapter contracts.
pub fn check_claude_terminal_isolation(package_deps: &[PackageDep]) -> Vec<String> {
    check_contract_leaf_dependencies(package_deps, CLAUDE_TERMINAL_PACKAGE, None)
}

/// Verify that the Codex terminal leaf has no Cargo dependencies beyond the adapter contracts.
pub fn check_codex_terminal_isolation(package_deps: &[PackageDep]) -> Vec<String> {
    check_contract_leaf_dependencies(package_deps, CODEX_TERMINAL_PACKAGE, None)
}

/// Verify that the Grok terminal leaf has no Cargo dependencies beyond the adapter contracts.
pub fn check_grok_terminal_isolation(package_deps: &[PackageDep]) -> Vec<String> {
    check_contract_leaf_dependencies(package_deps, GROK_TERMINAL_PACKAGE, None)
}

/// Verify that the Muse terminal leaf has no Cargo dependencies beyond the adapter contracts.
pub fn check_muse_terminal_isolation(package_deps: &[PackageDep]) -> Vec<String> {
    check_contract_leaf_dependencies(package_deps, MUSE_TERMINAL_PACKAGE, None)
}

/// Verify that the Lemonade and Ollama terminal leaves depend only on the adapter contracts.
pub fn check_local_terminal_isolation(package_deps: &[PackageDep]) -> Vec<String> {
    [LEMONADE_TERMINAL_PACKAGE, OLLAMA_TERMINAL_PACKAGE]
        .into_iter()
        .flat_map(|package| check_contract_leaf_dependencies(package_deps, package, None))
        .collect()
}

fn check_contract_leaf_dependencies(
    package_deps: &[PackageDep],
    leaf_package: &str,
    extra_package: Option<&str>,
) -> Vec<String> {
    let mut problems: Vec<_> = package_deps
        .iter()
        .filter(|dep| dep.from_package.trim() == leaf_package)
        .filter_map(|dep| {
            let to = dep.to_package.trim();
            (to != leaf_package && to != CONTRACTS_PACKAGE && Some(to) != extra_package).then(
                || {
                    format!(
                        "package `{leaf_package}` must not depend on `{to}` (in `{}`)",
                        dep.manifest_path
                    )
                },
            )
        })
        .collect();
    problems.sort();
    problems.dedup();
    problems
}

/// Verify that no new vendor-specific module files are introduced under `crates/hub/src`,
/// `crates/wire/src`, or the FerroHost daemon beyond [`LEGACY_VENDOR_MODULE_ALLOWLIST`].
pub fn check_legacy_vendor_module_allowlist(repo_files: &[String]) -> Vec<String> {
    const VENDOR_TOKENS: &[&str] = &[
        "codex",
        "antigravity",
        "agy",
        "claude",
        "muse",
        "grok",
        "ollama",
        "lemonade",
        "vendor",
    ];
    let allowed: BTreeSet<&str> = LEGACY_VENDOR_MODULE_ALLOWLIST.iter().copied().collect();
    let mut problems = Vec::new();
    for raw in repo_files {
        let norm = raw.trim().trim_start_matches("./").trim_matches('/');
        if !(norm.starts_with("crates/hub/src/")
            || norm.starts_with("crates/wire/src/")
            || norm.starts_with("crates/host/src/")
            || norm.starts_with("submodules/FerroHost/host/src/")
            || norm.starts_with("components/FerroHost/host/src/"))
            || !norm.ends_with(".rs")
        {
            continue;
        }
        let file_stem = norm
            .rsplit('/')
            .next()
            .unwrap_or_default()
            .trim_end_matches(".rs")
            .to_ascii_lowercase();
        let is_vendor_named = VENDOR_TOKENS.iter().any(|tok| {
            file_stem == *tok
                || file_stem.starts_with(&format!("{tok}_"))
                || file_stem.ends_with(&format!("_{tok}"))
                || file_stem.contains(&format!("_{tok}_"))
        });
        if is_vendor_named && !allowed.contains(norm) {
            problems.push(format!(
                "unallowed vendor module `{norm}` in hub/wire/host; add native vendor adapters to FerroHost or FerroLoop wrappers to `crates/vendor-adapter-compat`"
            ));
        }
    }
    problems.sort();
    problems.dedup();
    problems
}

pub struct ArchitectureCheck<'a> {
    manifest: &'a ReleaseManifest,
    model: &'a ArchitectureModel,
}

impl<'a> ArchitectureCheck<'a> {
    pub fn new(manifest: &'a ReleaseManifest, model: &'a ArchitectureModel) -> Self {
        Self { manifest, model }
    }

    fn has_edge(&self, from: Product, to: Product) -> bool {
        from.arch_components().iter().any(|a| {
            to.arch_components()
                .iter()
                .any(|b| self.model.edges.iter().any(|e| e.from == *a && e.to == *b))
        })
    }

    /// Every disagreement, sorted. Empty means the two agree.
    pub fn problems(&self) -> Vec<String> {
        let mut out = Vec::new();
        let ids: BTreeSet<&str> = self
            .model
            .components
            .iter()
            .map(|c| c.id.as_str())
            .collect();
        let mut claimed: BTreeSet<&str> = SHARED_COMPONENTS.iter().copied().collect();
        for p in Product::ALL {
            for c in p.arch_components() {
                claimed.insert(c);
                if !ids.contains(c) {
                    out.push(format!(
                        "product `{p}` names component `{c}`, which .fl/architecture.toml lacks"
                    ));
                }
            }
        }
        for c in &ids {
            if !claimed.contains(c) {
                out.push(format!(
                    "component `{c}` belongs to no product (and is not a shared component)"
                ));
            }
        }
        for e in &self.manifest.products {
            let Some(p) = e.product() else { continue };
            let deps = e
                .required_products()
                .into_iter()
                .chain(e.optional_products());
            for d in deps {
                if p.arch_components().is_empty() || d.arch_components().is_empty() {
                    continue;
                }
                let edge = self.has_edge(p, d);
                let runtime_only = RUNTIME_ONLY.contains(&(p, d));
                if !edge && !runtime_only {
                    out.push(format!(
                        "`{p}` depends on `{d}` but the model has no edge between their components"
                    ));
                }
                if edge && runtime_only {
                    out.push(format!(
                        "`{p}` -> `{d}` is listed as runtime-only but the model has an edge now"
                    ));
                }
            }
        }

        // Keep the executable's adapter composition above Hub, Wire, and Host.
        let mut adj: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
        for edge in &self.model.edges {
            adj.entry(edge.from.as_str())
                .or_default()
                .insert(edge.to.as_str());
        }
        for &(comp, _pkg) in FORBIDDEN_VENDOR_ADAPTER_CONSUMERS {
            for &(target, _) in VENDOR_COMPOSITION_TARGETS {
                if let Some(chain) = reaches_in_graph(&adj, comp, target) {
                    out.push(format!(
                        "component `{comp}` must not depend on `{target}` (found path `{}`)",
                        chain.join(" -> ")
                    ));
                }
            }
        }

        out.extend(check_native_registry_isolation(
            std::iter::empty(),
            self.model,
        ));

        // The contracts depend on nothing else in the model.
        for edge in self
            .model
            .edges
            .iter()
            .filter(|e| e.from == CONTRACTS_COMPONENT)
        {
            out.push(format!(
                "component `{CONTRACTS_COMPONENT}` must not depend on `{}`; it depends on no FerroLoop component",
                edge.to
            ));
        }

        for edge in self.model.edges.iter().filter(|edge| {
            matches!(
                edge.from.as_str(),
                CLAUDE_TERMINAL_COMPONENT
                    | CODEX_TERMINAL_COMPONENT
                    | GROK_TERMINAL_COMPONENT
                    | LEMONADE_TERMINAL_COMPONENT
                    | MUSE_TERMINAL_COMPONENT
                    | OLLAMA_TERMINAL_COMPONENT
            ) && edge.to != CONTRACTS_COMPONENT
        }) {
            out.push(format!(
                "component `{}` must not depend on `{}`",
                edge.from, edge.to
            ));
        }

        out.sort();
        out.dedup();
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arch::{ArchComponent, ArchComponentKind, ArchEdge};
    use crate::install::default_manifest;

    fn component(id: &str) -> ArchComponent {
        ArchComponent {
            id: id.into(),
            title: id.into(),
            kind: ArchComponentKind::Crate,
            description: String::new(),
            package: None,
            paths: vec![],
        }
    }

    fn edge(a: &str, b: &str) -> ArchEdge {
        ArchEdge {
            from: a.into(),
            to: b.into(),
            label: String::new(),
        }
    }

    /// A model with every component the products name, and every edge the
    /// default manifest's dependencies need.
    fn good_model() -> ArchitectureModel {
        let mut ids: BTreeSet<&str> = SHARED_COMPONENTS.iter().copied().collect();
        for p in Product::ALL {
            ids.extend(p.arch_components());
        }
        ArchitectureModel {
            system_id: "t".into(),
            title: "t".into(),
            strict_coverage: false,
            components: ids.into_iter().map(component).collect(),
            edges: vec![
                edge("fl_wire", "fl_store"),
                edge("fl_watch", "fl_store"),
                edge("fl_hub", "fl_store"),
                edge("fl_hub", "fl_wire"),
                edge("fl_hub", "fl_gate"),
                edge("fl_hub", "fl_watch"),
                edge("fl_hub", "fl_github"),
                edge("fl_vendor_adapters", "fl_core"),
                edge("fl_cli", "fl_vendor_adapters"),
            ],
        }
    }

    #[test]
    fn a_consistent_model_has_no_problems() {
        let m = default_manifest();
        assert_eq!(
            ArchitectureCheck::new(&m, &good_model()).problems(),
            Vec::<String>::new()
        );
    }

    #[test]
    fn each_kind_of_disagreement_is_reported() {
        let m = default_manifest();
        let mut model = good_model();
        model.components.retain(|c| c.id != "fl_gate");
        model.components.push(component("fl_orphan"));
        model
            .edges
            .retain(|e| !(e.from == "fl_hub" && e.to == "fl_wire"));
        model.edges.push(edge("fl_github", "fl_store"));
        let problems = ArchitectureCheck::new(&m, &model).problems();
        let has = |needle: &str| problems.iter().any(|p| p.contains(needle));
        assert!(has("names component `fl_gate`"), "{problems:?}");
        assert!(
            has("component `fl_orphan` belongs to no product"),
            "{problems:?}"
        );
        assert!(has("`ferrodeck` depends on `ferrowire`"), "{problems:?}");
        assert!(
            has("`ferrotrack` -> `ferrostore` is listed as runtime-only"),
            "{problems:?}"
        );
    }

    #[test]
    fn direct_or_transitive_edge_from_hub_wire_or_host_to_vendor_adapters_is_rejected() {
        let m = default_manifest();
        let mut direct = good_model();
        direct.edges.push(edge("fl_wire", "fl_vendor_adapters"));
        let problems = ArchitectureCheck::new(&m, &direct).problems();
        assert!(
            problems.iter().any(|p| p.contains(
                "component `fl_wire` must not depend on `fl_vendor_adapters` (found path `fl_wire -> fl_vendor_adapters`)"
            )),
            "{problems:?}"
        );
        assert!(
            problems.iter().any(|p| p.contains(
                "component `fl_hub` must not depend on `fl_vendor_adapters` (found path `fl_hub -> fl_wire -> fl_vendor_adapters`)"
            )),
            "{problems:?}"
        );

        let mut host_edge = good_model();
        host_edge.edges.push(edge("fl_host", "fl_vendor_adapters"));
        let host_problems = ArchitectureCheck::new(&m, &host_edge).problems();
        assert!(
            host_problems.iter().any(|p| p.contains(
                "component `fl_host` must not depend on `fl_vendor_adapters` (found path `fl_host -> fl_vendor_adapters`)"
            )),
            "{host_problems:?}"
        );
    }

    #[test]
    fn an_outgoing_edge_from_the_contracts_component_is_rejected() {
        let m = default_manifest();
        let mut model = good_model();
        model
            .edges
            .push(edge("fl_vendor_adapters", CONTRACTS_COMPONENT));
        model.edges.push(edge("fl_cli", CONTRACTS_COMPONENT));
        assert_eq!(
            ArchitectureCheck::new(&m, &model).problems(),
            Vec::<String>::new(),
            "edges into the contracts are allowed"
        );

        model.edges.push(edge(CONTRACTS_COMPONENT, "fl_core"));
        let problems = ArchitectureCheck::new(&m, &model).problems();
        assert_eq!(
            problems,
            vec![
                "component `ferrohost_contracts` must not depend on `fl_core`; it depends on no FerroLoop component"
                    .to_string()
            ]
        );
    }

    #[test]
    fn contracts_isolation_rejects_fl_and_ferrohost_dependencies() {
        let dep = |from: &str, to: &str| PackageDep {
            from_package: from.into(),
            to_package: to.into(),
            manifest_path: "ferrohost/contracts/Cargo.toml".into(),
        };
        let clean = vec![
            // a package with no dependencies is recorded as depending on itself
            dep(CONTRACTS_PACKAGE, CONTRACTS_PACKAGE),
            dep(CONTRACTS_PACKAGE, "serde"),
            dep(CONTRACTS_PACKAGE, "thiserror"),
            dep(CONTRACTS_PACKAGE, "semver"),
            // consumers may depend on the contracts
            dep("fl-vendor-adapters", CONTRACTS_PACKAGE),
            dep("ferrohost-claude", CONTRACTS_PACKAGE),
            // only the contracts package is constrained
            dep("fl-cli", "fl-core"),
        ];
        assert_eq!(check_contracts_isolation(&clean), Vec::<String>::new());

        let mut bad = clean.clone();
        bad.push(dep(CONTRACTS_PACKAGE, "fl-core"));
        bad.push(dep(CONTRACTS_PACKAGE, "ferrohost-adapters"));
        bad.push(dep(CONTRACTS_PACKAGE, "fl-core"));
        assert_eq!(
            check_contracts_isolation(&bad),
            vec![
                "package `ferrohost-contracts` must not depend on `ferrohost-adapters` (in `ferrohost/contracts/Cargo.toml`)".to_string(),
                "package `ferrohost-contracts` must not depend on `fl-core` (in `ferrohost/contracts/Cargo.toml`)".to_string(),
            ]
        );
    }

    #[test]
    fn permission_syntax_only_allows_each_native_config_format() {
        for (vendor, allowed, disallowed) in [
            ("grok", "toml", "serde_json"),
            ("muse", "serde_json", "toml"),
        ] {
            let package = format!("ferrohost-{vendor}-permission-syntax");
            let id = format!("ferrohost_{vendor}_permission_syntax");
            let dep = |to: &str| PackageDep {
                from_package: package.clone(),
                to_package: to.into(),
                manifest_path: "Cargo.toml".into(),
            };
            let mut model = good_model();
            let mut leaf = component(&id);
            leaf.package = Some(package.clone());
            model.components.push(leaf);
            model.edges.push(edge(&id, CONTRACTS_COMPONENT));
            let mut deps = vec![dep(CONTRACTS_PACKAGE), dep(allowed)];
            assert!(check_permission_syntax_isolation(&deps, &model).is_empty());

            deps.push(dep(disallowed));
            model.edges.push(edge(&id, "fl_core"));
            assert_eq!(
                check_permission_syntax_isolation(&deps, &model),
                [
                    format!("component `{id}` must not depend on `fl_core`"),
                    format!(
                        "package `{package}` must not depend on `{disallowed}` (in `Cargo.toml`)"
                    ),
                ]
            );
        }
    }

    #[test]
    fn native_prompt_evidence_leaves_only_reach_contracts_and_serde() {
        for (package, component) in [
            (GROK_ROUTE_EVIDENCE_PACKAGE, GROK_ROUTE_EVIDENCE_COMPONENT),
            (MUSE_ROUTE_EVIDENCE_PACKAGE, MUSE_ROUTE_EVIDENCE_COMPONENT),
        ] {
            let dep = |to: &str| PackageDep {
                from_package: package.into(),
                to_package: to.into(),
                manifest_path: "Cargo.toml".into(),
            };
            let mut model = good_model();
            model.edges.push(edge(component, CONTRACTS_COMPONENT));
            let mut deps = [CONTRACTS_PACKAGE, "serde", "serde_json"].map(dep).to_vec();
            assert!(check_config_and_evidence_isolation(&deps, &model).is_empty());

            deps.push(dep("fl-wire"));
            model.edges.push(edge(component, "fl_wire"));
            assert_eq!(
                check_config_and_evidence_isolation(&deps, &model),
                [
                    format!("component `{component}` must not depend on `fl_wire`"),
                    format!("package `{package}` must not depend on `fl-wire` (in `Cargo.toml`)"),
                ]
            );
        }
    }

    #[test]
    fn interrupt_transport_is_shared_only_by_the_native_adapter_and_wire() {
        let dep = |from: &str, to: &str| PackageDep {
            from_package: from.into(),
            to_package: to.into(),
            manifest_path: "Cargo.toml".into(),
        };
        let client = CODEX_APP_SERVER_CLIENT_PACKAGE;
        let component = CODEX_APP_SERVER_CLIENT_COMPONENT;
        let mut model = good_model();
        model.edges.extend([
            edge("fl_wire", component),
            edge("ferrohost_adapter_codex", component),
            edge(component, CONTRACTS_COMPONENT),
        ]);
        let mut deps = vec![
            dep("fl-wire", client),
            dep("ferrohost-adapter-codex", client),
            dep(client, CONTRACTS_PACKAGE),
        ];
        assert!(check_config_and_evidence_isolation(&deps, &model).is_empty());
        deps.extend([dep("fl-hub", client), dep(client, "fl-wire")]);
        model
            .edges
            .extend([edge("fl_hub", component), edge(component, "fl_wire")]);
        assert_eq!(check_config_and_evidence_isolation(&deps, &model).len(), 4);
    }

    #[test]
    fn antigravity_acp_client_and_protocol_are_isolated_from_hub_wire_host_and_exec() {
        let dep = |from: &str, to: &str| PackageDep {
            from_package: from.into(),
            to_package: to.into(),
            manifest_path: "Cargo.toml".into(),
        };
        let manifest = default_manifest();
        let client_pkg = ANTIGRAVITY_ACP_CLIENT_PACKAGE;
        let client_comp = ANTIGRAVITY_ACP_CLIENT_COMPONENT;
        let proto_pkg = ANTIGRAVITY_ACP_PROTOCOL_PACKAGE;
        let proto_comp = ANTIGRAVITY_ACP_PROTOCOL_COMPONENT;

        // Valid composition: only `fl-vendor-adapter-compat` depends on ACP client & protocol,
        // and ACP client depends on ACP protocol + contracts.
        let mut model = good_model();
        model.edges.extend([
            edge(VENDOR_ADAPTER_COMPAT_COMPONENT, client_comp),
            edge(VENDOR_ADAPTER_COMPAT_COMPONENT, proto_comp),
            edge(client_comp, proto_comp),
            edge(client_comp, CONTRACTS_COMPONENT),
            edge(proto_comp, CONTRACTS_COMPONENT),
        ]);
        let deps = vec![
            dep(VENDOR_ADAPTER_COMPAT_PACKAGE, client_pkg),
            dep(VENDOR_ADAPTER_COMPAT_PACKAGE, proto_pkg),
            dep(client_pkg, proto_pkg),
            dep(client_pkg, CONTRACTS_PACKAGE),
            dep(client_pkg, "serde"),
            dep(client_pkg, "serde_json"),
            dep(client_pkg, "sha2"),
            dep(client_pkg, "thiserror"),
            dep(client_pkg, "libc"),
            dep(proto_pkg, CONTRACTS_PACKAGE),
            dep(proto_pkg, "serde"),
            dep(proto_pkg, "serde_json"),
            dep(proto_pkg, "thiserror"),
        ];
        assert!(check_config_and_evidence_isolation(&deps, &model).is_empty());
        assert!(check_package_dependency_isolation(&deps).is_empty());
        assert!(
            ArchitectureCheck::new(&manifest, &model)
                .problems()
                .is_empty()
        );

        // Hub, Wire, Host, and Exec MUST NEVER depend on `ferrohost-antigravity-acp-client`
        // or `ferrohost-antigravity-acp-protocol`.
        for (forbidden_comp, forbidden_pkg) in [
            ("fl_hub", "fl-hub"),
            ("fl_wire", "fl-wire"),
            ("fl_host", "fl-host"),
            ("fl_exec", "fl-exec"),
        ] {
            let mut bad_model = model.clone();
            bad_model.edges.push(edge(forbidden_comp, client_comp));
            let mut bad_deps = deps.clone();
            bad_deps.push(dep(forbidden_pkg, client_pkg));

            let iso = check_config_and_evidence_isolation(&bad_deps, &bad_model);
            assert!(
                iso.contains(&format!(
                    "component `{forbidden_comp}` must not depend on `{client_comp}`"
                )),
                "expected component ingress violation for {forbidden_comp}: {iso:?}"
            );
            assert!(
                iso.contains(&format!(
                    "package `{forbidden_pkg}` must not depend on `{client_pkg}` (in `Cargo.toml`)"
                )),
                "expected package ingress violation for {forbidden_pkg}: {iso:?}"
            );
            assert!(
                !check_package_dependency_isolation(&bad_deps).is_empty(),
                "expected package isolation failure for {forbidden_pkg} -> {client_pkg}"
            );
            assert!(
                !ArchitectureCheck::new(&manifest, &bad_model)
                    .problems()
                    .is_empty(),
                "expected model isolation failure for {forbidden_comp} -> {client_comp}"
            );

            let mut bad_proto_model = model.clone();
            bad_proto_model.edges.push(edge(forbidden_comp, proto_comp));
            let mut bad_proto_deps = deps.clone();
            bad_proto_deps.push(dep(forbidden_pkg, proto_pkg));
            let proto_iso = check_config_and_evidence_isolation(&bad_proto_deps, &bad_proto_model);
            assert!(
                proto_iso.contains(&format!(
                    "component `{forbidden_comp}` must not depend on `{proto_comp}`"
                )),
                "expected component ingress violation for {forbidden_comp} -> {proto_comp}: {proto_iso:?}"
            );
            assert!(
                proto_iso.contains(&format!(
                    "package `{forbidden_pkg}` must not depend on `{proto_pkg}` (in `Cargo.toml`)"
                )),
                "expected package ingress violation for {forbidden_pkg} -> {proto_pkg}: {proto_iso:?}"
            );
        }

        // Neither ACP crate may depend back on `fl-core` or `fl-hub`.
        let mut bad_out_model = model.clone();
        bad_out_model.edges.push(edge(client_comp, "fl_core"));
        bad_out_model.edges.push(edge(proto_comp, "fl_hub"));
        let mut bad_out_deps = deps.clone();
        bad_out_deps.push(dep(client_pkg, "fl-core"));
        bad_out_deps.push(dep(proto_pkg, "fl-hub"));
        let out_iso = check_config_and_evidence_isolation(&bad_out_deps, &bad_out_model);
        assert_eq!(out_iso.len(), 4, "{out_iso:?}");
    }

    #[test]
    fn quota_evidence_uses_json_and_only_hub_ingress() {
        let dep = |from: &str, to: &str| PackageDep {
            from_package: from.into(),
            to_package: to.into(),
            manifest_path: "Cargo.toml".into(),
        };
        for (package, component) in [
            (
                CLAUDE_QUOTA_EVIDENCE_PACKAGE,
                CLAUDE_QUOTA_EVIDENCE_COMPONENT,
            ),
            (
                ALLOWANCE_WINDOW_EVIDENCE_PACKAGE,
                ALLOWANCE_WINDOW_EVIDENCE_COMPONENT,
            ),
        ] {
            let mut model = good_model();
            model.edges.push(edge("fl_hub", component));
            let mut deps = vec![dep("fl-hub", package), dep(package, "serde_json")];
            assert!(check_config_and_evidence_isolation(&deps, &model).is_empty());

            deps.extend([
                dep(package, "serde"),
                dep(package, CONTRACTS_PACKAGE),
                dep("fl-wire", package),
            ]);
            model.edges.push(edge("fl_wire", component));
            assert_eq!(
                check_config_and_evidence_isolation(&deps, &model),
                [
                    format!("component `fl_wire` must not depend on `{component}`"),
                    format!(
                        "package `{package}` must not depend on `{CONTRACTS_PACKAGE}` (in `Cargo.toml`)"
                    ),
                    format!("package `{package}` must not depend on `serde` (in `Cargo.toml`)"),
                    format!("package `fl-wire` must not depend on `{package}` (in `Cargo.toml`)"),
                ],
            );
        }
    }

    #[test]
    fn grok_terminal_can_be_shared_but_reaches_only_the_contracts() {
        let dep = |from: &str, to: &str| PackageDep {
            from_package: from.into(),
            to_package: to.into(),
            manifest_path: "Cargo.toml".into(),
        };
        let manifest = default_manifest();
        let mut model = good_model();
        model.edges.extend([
            edge("fl_wire", GROK_TERMINAL_COMPONENT),
            edge(GROK_TERMINAL_COMPONENT, CONTRACTS_COMPONENT),
        ]);
        let mut deps = vec![
            dep("fl-hub", "fl-wire"),
            dep("fl-wire", GROK_TERMINAL_PACKAGE),
            dep(GROK_TERMINAL_PACKAGE, CONTRACTS_PACKAGE),
        ];
        assert!(
            ArchitectureCheck::new(&manifest, &model)
                .problems()
                .is_empty()
        );
        assert!(check_grok_terminal_isolation(&deps).is_empty());
        assert!(check_package_dependency_isolation(&deps).is_empty());

        deps.push(dep(GROK_TERMINAL_PACKAGE, "ferrohost-adapter-grok"));
        model
            .edges
            .push(edge(GROK_TERMINAL_COMPONENT, "ferrohost_adapter_grok"));
        let problems = ArchitectureCheck::new(&manifest, &model).problems();
        assert!(problems.iter().any(|p| p.starts_with(
            "component `ferrohost_grok_terminal` must not depend on `ferrohost_adapter_grok`"
        )));
        assert!(problems.iter().any(|p| {
            p.starts_with("component `fl_hub` must not depend on `ferrohost_adapter_grok`")
        }));
        assert_eq!(
            check_grok_terminal_isolation(&deps),
            [
                "package `ferrohost-grok-terminal` must not depend on `ferrohost-adapter-grok` (in `Cargo.toml`)"
            ]
        );
        assert_eq!(
            check_package_dependency_isolation(&deps),
            [
                "package `fl-hub` must not depend on `ferrohost-adapter-grok` (found path `fl-hub -> fl-wire -> ferrohost-grok-terminal -> ferrohost-adapter-grok`)",
                "package `fl-wire` must not depend on `ferrohost-adapter-grok` (found path `fl-wire -> ferrohost-grok-terminal -> ferrohost-adapter-grok`)",
            ]
        );
    }

    #[test]
    fn local_terminals_only_depend_on_contracts() {
        let dep = |from: &str, to: &str| PackageDep {
            from_package: from.into(),
            to_package: to.into(),
            manifest_path: "Cargo.toml".into(),
        };
        let manifest = default_manifest();
        let mut model = good_model();
        model.edges.extend([
            edge("fl_wire", LEMONADE_TERMINAL_COMPONENT),
            edge("fl_wire", OLLAMA_TERMINAL_COMPONENT),
            edge(LEMONADE_TERMINAL_COMPONENT, CONTRACTS_COMPONENT),
            edge(OLLAMA_TERMINAL_COMPONENT, CONTRACTS_COMPONENT),
        ]);
        let mut deps = vec![
            dep("fl-wire", LEMONADE_TERMINAL_PACKAGE),
            dep("fl-wire", OLLAMA_TERMINAL_PACKAGE),
            dep(LEMONADE_TERMINAL_PACKAGE, CONTRACTS_PACKAGE),
            dep(OLLAMA_TERMINAL_PACKAGE, CONTRACTS_PACKAGE),
        ];
        assert!(
            ArchitectureCheck::new(&manifest, &model)
                .problems()
                .is_empty()
        );
        assert!(check_local_terminal_isolation(&deps).is_empty());
        assert!(check_package_dependency_isolation(&deps).is_empty());

        model.edges.extend([
            edge(LEMONADE_TERMINAL_COMPONENT, "ferrohost_adapter_lemonade"),
            edge(OLLAMA_TERMINAL_COMPONENT, "ferrohost_adapter_ollama"),
        ]);
        deps.extend([
            dep(LEMONADE_TERMINAL_PACKAGE, "ferrohost-adapter-lemonade"),
            dep(OLLAMA_TERMINAL_PACKAGE, "ferrohost-adapter-ollama"),
        ]);
        let problems = ArchitectureCheck::new(&manifest, &model).problems();
        for (component, catalog) in [
            (LEMONADE_TERMINAL_COMPONENT, "ferrohost_adapter_lemonade"),
            (OLLAMA_TERMINAL_COMPONENT, "ferrohost_adapter_ollama"),
        ] {
            assert!(problems.contains(&format!(
                "component `{component}` must not depend on `{catalog}`"
            )));
            assert!(problems.contains(&format!(
                "component `fl_wire` must not depend on `{catalog}` (found path `fl_wire -> {component} -> {catalog}`)"
            )));
        }
        for (package, catalog) in [
            (LEMONADE_TERMINAL_PACKAGE, "ferrohost-adapter-lemonade"),
            (OLLAMA_TERMINAL_PACKAGE, "ferrohost-adapter-ollama"),
        ] {
            assert!(check_local_terminal_isolation(&deps).contains(&format!(
                "package `{package}` must not depend on `{catalog}` (in `Cargo.toml`)"
            )));
            assert!(check_package_dependency_isolation(&deps).contains(&format!(
                "package `fl-wire` must not depend on `{catalog}` (found path `fl-wire -> {package} -> {catalog}`)"
            )));
        }
    }

    #[test]
    fn claude_session_maintenance_stays_below_composition() {
        let dependency = |to: &str| PackageDep {
            from_package: CLAUDE_SESSION_MAINTENANCE_PACKAGE.into(),
            to_package: to.into(),
            manifest_path: "Cargo.toml".into(),
        };
        let mut model = good_model();
        model
            .components
            .iter_mut()
            .find(|component| component.id == CLAUDE_SESSION_MAINTENANCE_COMPONENT)
            .unwrap()
            .package = Some(CLAUDE_SESSION_MAINTENANCE_PACKAGE.into());
        model.edges.extend([
            edge(
                CLAUDE_SESSION_MAINTENANCE_COMPONENT,
                CLAUDE_TERMINAL_COMPONENT,
            ),
            edge(CLAUDE_SESSION_MAINTENANCE_COMPONENT, CONTRACTS_COMPONENT),
        ]);
        let mut deps = vec![
            dependency(CLAUDE_TERMINAL_PACKAGE),
            dependency(CONTRACTS_PACKAGE),
            dependency("serde_json"),
        ];
        assert!(check_claude_session_maintenance_isolation(&deps, &model).is_empty());

        deps.push(dependency("ferrohost-adapter-claude"));
        model
            .edges
            .push(edge(CLAUDE_SESSION_MAINTENANCE_COMPONENT, "fl_wire"));
        assert_eq!(
            check_claude_session_maintenance_isolation(&deps, &model),
            [
                "component `ferrohost_claude_session_maintenance` must not depend on `fl_wire`",
                "package `ferrohost-claude-session-maintenance` must not depend on `ferrohost-adapter-claude` (in `Cargo.toml`)",
            ],
        );
    }

    #[test]
    fn claude_terminal_only_depends_on_contracts() {
        let dependency = |to: &str| PackageDep {
            from_package: CLAUDE_TERMINAL_PACKAGE.into(),
            to_package: to.into(),
            manifest_path: "Cargo.toml".into(),
        };
        let manifest = default_manifest();
        let mut model = good_model();
        model.edges.extend([
            edge("fl_wire", CLAUDE_TERMINAL_COMPONENT),
            edge(CLAUDE_TERMINAL_COMPONENT, CONTRACTS_COMPONENT),
        ]);
        assert!(
            ArchitectureCheck::new(&manifest, &model)
                .problems()
                .is_empty()
        );
        assert!(check_claude_terminal_isolation(&[dependency(CONTRACTS_PACKAGE)]).is_empty());

        model.edges.push(edge(CLAUDE_TERMINAL_COMPONENT, "fl_core"));
        assert!(
            ArchitectureCheck::new(&manifest, &model)
                .problems()
                .iter()
                .any(|problem| {
                    problem == "component `ferrohost_claude_terminal` must not depend on `fl_core`"
                })
        );
        assert_eq!(
            check_claude_terminal_isolation(&[
                dependency(CONTRACTS_PACKAGE),
                dependency("fl-core")
            ]),
            ["package `ferrohost-claude-terminal` must not depend on `fl-core` (in `Cargo.toml`)"],
        );
    }

    #[test]
    fn codex_terminal_only_depends_on_contracts() {
        let dep = |from: &str, to: &str| PackageDep {
            from_package: from.into(),
            to_package: to.into(),
            manifest_path: "Cargo.toml".into(),
        };
        let manifest = default_manifest();
        let mut model = good_model();
        model.edges.extend([
            edge("fl_hub", "fl_wire"),
            edge("fl_wire", CODEX_TERMINAL_COMPONENT),
            edge("fl_vendor_adapters", CODEX_TERMINAL_COMPONENT),
            edge(CODEX_TERMINAL_COMPONENT, CONTRACTS_COMPONENT),
        ]);
        let mut deps = vec![
            dep("fl-hub", "fl-wire"),
            dep("fl-wire", CODEX_TERMINAL_PACKAGE),
            dep("fl-vendor-adapters", CODEX_TERMINAL_PACKAGE),
            dep(CODEX_TERMINAL_PACKAGE, CONTRACTS_PACKAGE),
        ];
        assert!(
            ArchitectureCheck::new(&manifest, &model)
                .problems()
                .is_empty()
        );
        assert!(check_codex_terminal_isolation(&deps).is_empty());
        assert!(check_package_dependency_isolation(&deps).is_empty());

        deps.push(dep(CODEX_TERMINAL_PACKAGE, "fl-vendor-adapters"));
        model
            .edges
            .push(edge(CODEX_TERMINAL_COMPONENT, "fl_vendor_adapters"));
        let problems = ArchitectureCheck::new(&manifest, &model).problems();
        assert!(problems.iter().any(|p| p.starts_with(
            "component `ferrohost_codex_terminal` must not depend on `fl_vendor_adapters`"
        )));
        assert!(
            problems.iter().any(
                |p| p.starts_with("component `fl_hub` must not depend on `fl_vendor_adapters`")
            )
        );
        assert_eq!(
            check_codex_terminal_isolation(&deps),
            [
                "package `ferrohost-codex-terminal` must not depend on `fl-vendor-adapters` (in `Cargo.toml`)"
            ]
        );
        assert_eq!(
            check_package_dependency_isolation(&deps),
            [
                "package `fl-hub` must not depend on `fl-vendor-adapters` (found path `fl-hub -> fl-wire -> ferrohost-codex-terminal -> fl-vendor-adapters`)",
                "package `fl-wire` must not depend on `fl-vendor-adapters` (found path `fl-wire -> ferrohost-codex-terminal -> fl-vendor-adapters`)",
            ]
        );
    }

    #[test]
    fn muse_terminal_only_depends_on_contracts() {
        let dep = |from: &str, to: &str| PackageDep {
            from_package: from.into(),
            to_package: to.into(),
            manifest_path: "Cargo.toml".into(),
        };
        let manifest = default_manifest();
        let mut model = good_model();
        model.edges.extend([
            edge("fl_wire", MUSE_TERMINAL_COMPONENT),
            edge("ferrohost_adapter_muse", MUSE_TERMINAL_COMPONENT),
            edge(MUSE_TERMINAL_COMPONENT, CONTRACTS_COMPONENT),
        ]);
        let mut deps = vec![
            dep("fl-wire", MUSE_TERMINAL_PACKAGE),
            dep("ferrohost-adapter-muse", MUSE_TERMINAL_PACKAGE),
            dep(MUSE_TERMINAL_PACKAGE, CONTRACTS_PACKAGE),
        ];
        assert!(
            ArchitectureCheck::new(&manifest, &model)
                .problems()
                .is_empty()
        );
        assert!(check_muse_terminal_isolation(&deps).is_empty());
        assert!(check_package_dependency_isolation(&deps).is_empty());

        deps.push(dep(MUSE_TERMINAL_PACKAGE, "ferrohost-adapter-muse"));
        model
            .edges
            .push(edge(MUSE_TERMINAL_COMPONENT, "ferrohost_adapter_muse"));
        let problems = ArchitectureCheck::new(&manifest, &model).problems();
        assert!(problems.iter().any(|p| p.starts_with(
            "component `ferrohost_muse_terminal` must not depend on `ferrohost_adapter_muse`"
        )));
        assert_eq!(
            check_muse_terminal_isolation(&deps),
            [
                "package `ferrohost-muse-terminal` must not depend on `ferrohost-adapter-muse` (in `Cargo.toml`)"
            ]
        );
        assert_eq!(
            check_package_dependency_isolation(&deps),
            [
                "package `fl-wire` must not depend on `ferrohost-adapter-muse` (found path `fl-wire -> ferrohost-muse-terminal -> ferrohost-adapter-muse`)"
            ]
        );
    }

    #[test]
    fn package_dependency_isolation_and_legacy_vendor_allowlist_enforce_boundary() {
        let clean_deps = vec![
            PackageDep {
                from_package: "fl-vendor-adapters".into(),
                to_package: "fl-core".into(),
                manifest_path: "crates/vendor-adapters/Cargo.toml".into(),
            },
            PackageDep {
                from_package: "fl-cli".into(),
                to_package: "fl-vendor-adapters".into(),
                manifest_path: "crates/cli/Cargo.toml".into(),
            },
            PackageDep {
                from_package: "fl-hub".into(),
                to_package: "fl-wire".into(),
                manifest_path: "crates/hub/Cargo.toml".into(),
            },
        ];
        assert!(check_package_dependency_isolation(&clean_deps).is_empty());

        let mut bad_deps = clean_deps.clone();
        bad_deps.push(PackageDep {
            from_package: "fl-wire".into(),
            to_package: "fl-vendor-adapters".into(),
            manifest_path: "crates/wire/Cargo.toml".into(),
        });
        let violations = check_package_dependency_isolation(&bad_deps);
        assert_eq!(
            violations,
            vec![
                "package `fl-hub` must not depend on `fl-vendor-adapters` (found path `fl-hub -> fl-wire -> fl-vendor-adapters`)".to_string(),
                "package `fl-wire` must not depend on `fl-vendor-adapters` (found path `fl-wire -> fl-vendor-adapters`)".to_string(),
            ]
        );

        let mut allowed_files: Vec<String> = LEGACY_VENDOR_MODULE_ALLOWLIST
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        allowed_files.push("crates/vendor-adapter-compat/src/codex.rs".into());
        assert!(check_legacy_vendor_module_allowlist(&allowed_files).is_empty());

        allowed_files.push("crates/wire/src/agy_adapter.rs".into());
        let mod_violations = check_legacy_vendor_module_allowlist(&allowed_files);
        assert_eq!(mod_violations.len(), 1);
        assert!(mod_violations[0].contains("crates/wire/src/agy_adapter.rs"));

        let tracked_host_vendor = "components/FerroHost/host/src/codex_adapter.rs";
        let mod_violations = check_legacy_vendor_module_allowlist(&[tracked_host_vendor.into()]);
        assert_eq!(mod_violations.len(), 1);
        assert!(mod_violations[0].contains(tracked_host_vendor));
    }
}
