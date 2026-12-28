//! Native Antigravity startup modes and inline permission settings.

use ferrohost_contracts::{AutoApproval, NativePermissionSupport, Transport};
use serde_json::json;

/// Native transports and automatic reviewer choices supported by the permission compiler.
pub const PERMISSION_SUPPORT: NativePermissionSupport =
    NativePermissionSupport::new(&[Transport::Pty], &[AutoApproval::Native]);

/// Arguments for the native accept-edits startup mode.
pub const ACCEPT_EDITS_ARGS: &[&str] = &["--mode", "accept-edits"];
/// Arguments for the native auto startup mode.
pub const AUTO_ARGS: &[&str] = &["--mode", "auto"];
/// Arguments for the native plan startup mode.
pub const PLAN_ARGS: &[&str] = &["--mode", "plan"];
/// Argument that bypasses native permission prompts.
pub const BYPASS_ARGS: &[&str] = &["--dangerously-skip-permissions"];

/// Render the session-only external access setting when selected.
pub fn settings_args(
    allow_external: Option<bool>,
) -> Result<Option<[String; 2]>, serde_json::Error> {
    allow_external
        .map(|allowed| {
            let inline = serde_json::to_string(&json!({ "allowNonWorkspaceAccess": allowed }))?;
            Ok(["--settings".to_owned(), inline])
        })
        .transpose()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_omit_unselected_fields_and_preserve_an_explicit_false() {
        assert_eq!(settings_args(None).unwrap(), None);
        assert_eq!(
            settings_args(Some(false)).unwrap().unwrap(),
            ["--settings", r#"{"allowNonWorkspaceAccess":false}"#],
        );
        assert_eq!(
            settings_args(Some(true)).unwrap().unwrap(),
            ["--settings", r#"{"allowNonWorkspaceAccess":true}"#],
        );
    }
}
