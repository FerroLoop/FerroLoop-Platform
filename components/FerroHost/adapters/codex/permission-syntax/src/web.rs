//! Native Codex network and WebSearch behavior for one canonical web rule.

use crate::{ENABLE_SEARCH_ARG, SandboxMode};

/// Native receipt for commands granted open network access.
pub const ENABLED_NETWORK_RECEIPT: &str = "network_access=true";

/// The effect and scope of a rule already normalized by the caller.
#[derive(Clone, Copy)]
pub enum WebRuleIntent {
    Deny { broad: bool },
    Ask,
    Allow { broad: bool },
}

/// Native fidelity, separate from the caller's admission and enforcement evidence.
#[derive(Clone, Copy)]
pub enum WebFidelity {
    Exact,
    Stricter,
    Unsupported,
}

/// One native surface of a web rule, in receipt order.
pub struct WebLeg {
    pub name: &'static str,
    pub native: &'static [&'static str],
    pub fidelity: WebFidelity,
    pub note: &'static str,
}

/// Changes a rule requests to the caller's accumulated controls.
#[derive(Clone, Copy)]
pub enum WebControlUpdate {
    Keep,
    DisableSearch,
    OpenNetworkAndEnableSearch,
}

/// The native outcome when the caller admits an explicit web rule.
pub enum WebRuleTranslation {
    Report {
        legs: [WebLeg; 3],
        controls: WebControlUpdate,
        /// The domain scope is unenforced because sandbox off leaves the transport open.
        open_scoped: bool,
    },
    DropAllow(&'static str),
}

/// Codex selects live search with a flag, and disabled search with a config key.
#[derive(Clone, Copy, Default)]
pub enum WebSearch {
    #[default]
    Unchanged,
    Live,
    Disabled,
}

impl WebSearch {
    pub fn launch_arg(self) -> Option<&'static str> {
        match self {
            Self::Live => Some(ENABLE_SEARCH_ARG),
            Self::Unchanged | Self::Disabled => None,
        }
    }

    pub fn config_value(self) -> Option<&'static str> {
        match self {
            Self::Disabled => Some("disabled"),
            Self::Unchanged | Self::Live => None,
        }
    }
}

type Receipt = (&'static [&'static str], WebFidelity, &'static str);

fn report(
    controls: WebControlUpdate,
    open_scoped: bool,
    transport: Receipt,
    approvals: Receipt,
    search: Receipt,
) -> WebRuleTranslation {
    WebRuleTranslation::Report {
        legs: [
            ("sandbox network transport", transport),
            ("host approvals", approvals),
            ("WebSearch tool", search),
        ]
        .map(|(name, (native, fidelity, note))| WebLeg {
            name,
            native,
            fidelity,
            note,
        }),
        controls,
        open_scoped,
    }
}

/// Describe a web rule after the caller rejects restrictions with the sandbox off and
/// withdraws allows superseded by restrictions. A scoped allow leaves existing controls alone.
pub fn translate_web_rule(
    intent: WebRuleIntent,
    sandbox: SandboxMode,
    remote_app_server: bool,
) -> WebRuleTranslation {
    use WebControlUpdate::{DisableSearch, Keep, OpenNetworkAndEnableSearch};
    use WebFidelity::{Exact, Stricter, Unsupported};

    const HOST_SCOPE_UNPROVEN: &str = "host approvals are decisions answered at runtime, not pre-seedable config; complete domain enforcement is unproven";
    const SEARCH_UNMANAGED: &str = "search tool not managed under sandbox off";

    match (intent, sandbox) {
        (WebRuleIntent::Deny { .. } | WebRuleIntent::Ask, _) => {
            let fidelity = if matches!(intent, WebRuleIntent::Deny { broad: true }) {
                Exact
            } else {
                Stricter
            };
            report(
                DisableSearch,
                false,
                (
                    &["network_access=false"],
                    fidelity,
                    "sandbox network off (all hosts: stricter for a domain or an ask)",
                ),
                (
                    &[],
                    fidelity,
                    "no host approvals are pre-seeded; a host-scoped deny is not expressible",
                ),
                (
                    &["web_search=\"disabled\""],
                    fidelity,
                    if remote_app_server {
                        "requests disabled web search; app-server launch responses omit search mode"
                    } else {
                        "search tool disabled (key unverified until runtime-proven)"
                    },
                ),
            )
        }
        (WebRuleIntent::Allow { broad: true }, SandboxMode::WorkspaceWrite) => {
            // A hosted launch discloses the open network without claiming the server applies it.
            let transport_note = if remote_app_server {
                "sandbox network on: passed to the shared app-server with --remote; not runtime-proven that the server applies it"
            } else {
                "sandbox network on"
            };
            report(
                OpenNetworkAndEnableSearch,
                false,
                (&[ENABLED_NETWORK_RECEIPT], Exact, transport_note),
                (&[], Exact, "all hosts allowed; no host rules"),
                (
                    &[ENABLE_SEARCH_ARG],
                    Exact,
                    if remote_app_server {
                        "requests live web search; app-server launch responses omit search mode"
                    } else {
                        "search tool enabled"
                    },
                ),
            )
        }
        (WebRuleIntent::Allow { broad: true }, SandboxMode::DangerFullAccess) => report(
            Keep,
            false,
            (&[], Exact, "sandbox off: network already open"),
            (&[], Exact, "no host rules"),
            (&[], Unsupported, SEARCH_UNMANAGED),
        ),
        (WebRuleIntent::Allow { broad: true }, SandboxMode::ReadOnly) => {
            WebRuleTranslation::DropAllow(
                "network needs the workspace-write sandbox, which this policy does not select",
            )
        }
        (WebRuleIntent::Allow { broad: false }, SandboxMode::DangerFullAccess) => report(
            Keep,
            true,
            (
                &[],
                Unsupported,
                "sandbox off: the network is open to every host, so the domain scope is not enforced",
            ),
            (&[], Unsupported, HOST_SCOPE_UNPROVEN),
            (&[], Unsupported, SEARCH_UNMANAGED),
        ),
        (WebRuleIntent::Allow { broad: false }, _) => report(
            Keep,
            false,
            (
                &[],
                Stricter,
                "transport stays off: a domain allow is not granted",
            ),
            (&[], Unsupported, HOST_SCOPE_UNPROVEN),
            (&[], Stricter, "search tool not enabled"),
        ),
    }
}
