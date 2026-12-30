//! Antigravity's native model catalog, terminal launch and CLI version policy.

mod catalog;
mod cli_models;
mod hosted_launch;
mod mcp;

use std::path::Path;

use ferrohost_antigravity_route_evidence::AGY_BINARY as CLI_BINARY_NAME;
use ferrohost_contracts::{Doctor, VendorCliVersionProbe, valid_release_version};

pub use catalog::AntigravityCatalogAdapter;
pub use ferrohost_antigravity_model_evidence::{agy_cli_model_id, split_agy_thinking_suffix};
pub use ferrohost_antigravity_terminal::{AGY_PROJECT_TRUST_PROMPT, AntigravityTerminalAdapter};
pub use hosted_launch::HostedAntigravityAdapter;
pub use mcp::AntigravityMcpAdapter;

/// Linux CLI version represented by the registry's help fixtures. This is syntax evidence only.
pub const CLI_SURFACE_VERSION: &str = "1.6.4";

const AUTO_UPDATE_DISABLED: (&str, &str) = ("AGY_CLI_DISABLE_AUTO_UPDATE", "true");

/// Version and update policy for the native `agy` CLI.
#[derive(Debug)]
pub struct AntigravityVersionAdapter;

impl Doctor for AntigravityVersionAdapter {
    fn vendor_id(&self) -> &'static str {
        "antigravity"
    }

    fn cli_binary_name(&self) -> &'static str {
        CLI_BINARY_NAME
    }

    fn auto_update_disable_env(&self) -> Option<(&'static str, &'static str)> {
        Some(AUTO_UPDATE_DISABLED)
    }

    fn version_from_executable(&self, _executable: &Path) -> Option<String> {
        // The native installer overwrites a plain `agy` executable. Its updater status
        // records the last check, which does not identify the currently selected image.
        None
    }

    fn manual_cli_version_probe(&self, executable: &Path) -> Option<VendorCliVersionProbe> {
        (executable.file_name()? == CLI_BINARY_NAME).then_some(VendorCliVersionProbe {
            env: &[AUTO_UPDATE_DISABLED],
            parse: valid_release_version,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_installed_image_provides_no_passive_version_evidence() {
        let adapter = AntigravityVersionAdapter;
        assert_eq!(
            adapter.version_from_executable(Path::new("/home/owner/.local/bin/agy")),
            None
        );
    }

    #[test]
    fn manual_probe_requires_the_native_name_and_disables_updates() {
        let adapter = AntigravityVersionAdapter;
        assert!(
            adapter
                .manual_cli_version_probe(Path::new("/usr/bin/sh"))
                .is_none()
        );
        let probe = adapter
            .manual_cli_version_probe(Path::new("/home/owner/.local/bin/agy"))
            .unwrap();
        assert_eq!(probe.env, &[("AGY_CLI_DISABLE_AUTO_UPDATE", "true")]);
        assert_eq!((probe.parse)("1.5.18"), Some("1.5.18"));
        assert_eq!((probe.parse)("agy says 1.5.18"), None);
        assert_eq!((probe.parse)("1.5.invalid"), None);
    }
}
