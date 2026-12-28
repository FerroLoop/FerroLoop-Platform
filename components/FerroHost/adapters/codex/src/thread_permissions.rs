//! Permission arguments shared by the remote TUI and native thread allocation.

use std::collections::BTreeMap;

use ferrohost_codex_permission_syntax::{ApprovalPolicy, ApprovalReviewer, SandboxMode};
use serde_json::{Value, json};

#[derive(Default)]
pub(super) struct ThreadPermissions {
    approval: Option<ApprovalPolicy>,
    reviewer: Option<ApprovalReviewer>,
    sandbox: Option<SandboxMode>,
    workspace: BTreeMap<WorkspaceSetting, bool>,
    web_search: Option<WebSearchMode>,
}

#[derive(Clone, Copy)]
enum WebSearchMode {
    Live,
    Disabled,
}

impl WebSearchMode {
    fn as_str(self) -> &'static str {
        match self {
            Self::Live => "live",
            Self::Disabled => "disabled",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum WorkspaceSetting {
    NetworkAccess,
    ExcludeSlashTmp,
    ExcludeTmpdirEnvVar,
}

impl WorkspaceSetting {
    fn config_key(self) -> &'static str {
        match self {
            Self::NetworkAccess => "sandbox_workspace_write.network_access",
            Self::ExcludeSlashTmp => "sandbox_workspace_write.exclude_slash_tmp",
            Self::ExcludeTmpdirEnvVar => "sandbox_workspace_write.exclude_tmpdir_env_var",
        }
    }

    fn readback_key(self) -> &'static str {
        match self {
            Self::NetworkAccess => "networkAccess",
            Self::ExcludeSlashTmp => "excludeSlashTmp",
            Self::ExcludeTmpdirEnvVar => "excludeTmpdirEnvVar",
        }
    }
}

impl ThreadPermissions {
    pub(super) fn from_args(args: &[String]) -> Result<Self, &'static str> {
        let mut request = Self::default();
        let mut args = args.iter().map(String::as_str);
        while let Some(flag) = args.next() {
            match flag {
                "--approve-for-me" => {
                    set_once(&mut request.approval, ApprovalPolicy::OnRequest)?;
                    set_once(&mut request.reviewer, ApprovalReviewer::Vendor)?;
                    set_once(&mut request.sandbox, SandboxMode::WorkspaceWrite)?;
                }
                "-a" | "--ask-for-approval" => {
                    let Some(policy) = args.next().and_then(|value| {
                        [ApprovalPolicy::OnRequest, ApprovalPolicy::Never]
                            .into_iter()
                            .find(|policy| policy.as_str() == value)
                    }) else {
                        return Err("unsupported approval policy for a managed thread");
                    };
                    set_once(&mut request.approval, policy)?;
                }
                "-s" | "--sandbox" => {
                    let Some(mode) = args.next().and_then(|value| {
                        [
                            SandboxMode::ReadOnly,
                            SandboxMode::WorkspaceWrite,
                            SandboxMode::DangerFullAccess,
                        ]
                        .into_iter()
                        .find(|mode| mode.as_str() == value)
                    }) else {
                        return Err("unsupported sandbox mode for a managed thread");
                    };
                    set_once(&mut request.sandbox, mode)?;
                }
                "--search" => set_once(&mut request.web_search, WebSearchMode::Live)?,
                "-c" | "--config" => request.add_config(args.next())?,
                _ => return Err("managed Codex cannot verify this launch permission argument"),
            }
        }
        if !request.workspace.is_empty() && request.sandbox != Some(SandboxMode::WorkspaceWrite) {
            return Err("workspace sandbox settings require an explicit workspace-write sandbox");
        }
        Ok(request)
    }

    fn add_config(&mut self, argument: Option<&str>) -> Result<(), &'static str> {
        if argument == Some(r#"approvals_reviewer="user""#) {
            return set_once(&mut self.reviewer, ApprovalReviewer::Human);
        }
        if argument == Some(r#"web_search="disabled""#) {
            return set_once(&mut self.web_search, WebSearchMode::Disabled);
        }
        let Some((key, value)) = argument.and_then(|arg| arg.split_once('=')) else {
            return Err("missing or invalid managed Codex permission override");
        };
        let setting = [
            WorkspaceSetting::NetworkAccess,
            WorkspaceSetting::ExcludeSlashTmp,
            WorkspaceSetting::ExcludeTmpdirEnvVar,
        ]
        .into_iter()
        .find(|setting| setting.config_key() == key)
        .ok_or("managed Codex cannot verify this launch permission override")?;
        let value = value
            .parse::<bool>()
            .map_err(|_| "managed Codex workspace permission override must be a boolean")?;
        if self.workspace.insert(setting, value).is_some() {
            return Err("duplicate managed Codex launch permission");
        }
        Ok(())
    }

    fn reviewer_name(&self) -> Option<&'static str> {
        match self.reviewer {
            Some(ApprovalReviewer::Human) => Some("user"),
            Some(ApprovalReviewer::Vendor) => Some("auto_review"),
            Some(ApprovalReviewer::Inherit) | None => None,
        }
    }

    pub(super) fn apply(&self, params: &mut Value) {
        if let Some(policy) = self.approval {
            params["approvalPolicy"] = json!(policy.as_str());
        }
        if let Some(reviewer) = self.reviewer_name() {
            params["approvalsReviewer"] = json!(reviewer);
        }
        if let Some(sandbox) = self.sandbox {
            params["sandbox"] = json!(sandbox.as_str());
        }
        for (setting, value) in &self.workspace {
            params["config"][setting.config_key()] = json!(value);
        }
        if let Some(mode) = self.web_search {
            params["config"]["web_search"] = json!(mode.as_str());
        }
    }

    pub(super) fn has_web_search_override(&self) -> bool {
        self.web_search.is_some()
    }

    // The start/resume results expose the approval and sandbox axes, but omit web search.
    // Check managed constraints separately before sending the native config override.
    pub(super) fn check_web_search_requirements(
        &self,
        response: &Value,
    ) -> Result<(), &'static str> {
        let Some(mode) = self.web_search else {
            return Ok(());
        };
        let allowed = match response.get("requirements") {
            Some(Value::Null) => return Ok(()),
            Some(Value::Object(requirements)) => requirements.get("allowedWebSearchModes"),
            _ => return Err("managed Codex returned invalid web-search requirements"),
        };
        match allowed {
            None | Some(Value::Null) => Ok(()),
            Some(Value::Array(modes)) if modes.iter().all(Value::is_string) => {
                if modes
                    .iter()
                    .any(|entry| entry.as_str() == Some(mode.as_str()))
                {
                    Ok(())
                } else {
                    Err("managed Codex requirements forbid the requested web-search mode")
                }
            }
            _ => Err("managed Codex returned invalid web-search requirements"),
        }
    }

    pub(super) fn verify(&self, response: &Value) -> Result<(), &'static str> {
        if self
            .approval
            .is_some_and(|policy| response["approvalPolicy"].as_str() != Some(policy.as_str()))
        {
            return Err("managed Codex did not confirm the requested approval policy");
        }
        if self
            .reviewer_name()
            .is_some_and(|reviewer| response["approvalsReviewer"].as_str() != Some(reviewer))
        {
            return Err("managed Codex did not confirm the requested approvals reviewer");
        }
        let sandbox = &response["sandbox"];
        let mode = self.sandbox.map(|mode| match mode {
            SandboxMode::ReadOnly => "readOnly",
            SandboxMode::WorkspaceWrite => "workspaceWrite",
            SandboxMode::DangerFullAccess => "dangerFullAccess",
        });
        if mode.is_some_and(|mode| sandbox["type"].as_str() != Some(mode))
            || self
                .workspace
                .iter()
                .any(|(setting, value)| sandbox[setting.readback_key()].as_bool() != Some(*value))
        {
            return Err("managed Codex did not confirm the requested sandbox");
        }
        Ok(())
    }
}

fn set_once<T>(field: &mut Option<T>, value: T) -> Result<(), &'static str> {
    if field.replace(value).is_some() {
        return Err("duplicate managed Codex launch permission");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_workspace_restrictions_must_survive_native_configuration() {
        let permission = ThreadPermissions::from_args(
            &[
                "-s",
                "workspace-write",
                "-c",
                "sandbox_workspace_write.exclude_slash_tmp=true",
                "-c",
                "sandbox_workspace_write.exclude_tmpdir_env_var=true",
                "-c",
                "sandbox_workspace_write.network_access=false",
            ]
            .map(str::to_owned),
        )
        .unwrap();
        let mut request = json!({"config":{"model_reasoning_effort":"high"}});
        permission.apply(&mut request);
        assert_eq!(
            request,
            json!({"sandbox":"workspace-write","config":{
                "model_reasoning_effort":"high",
                "sandbox_workspace_write.exclude_slash_tmp":true,
                "sandbox_workspace_write.exclude_tmpdir_env_var":true,
                "sandbox_workspace_write.network_access":false
            }})
        );
        let mut readback = json!({"sandbox":{
            "type":"workspaceWrite","excludeSlashTmp":true,"excludeTmpdirEnvVar":true,
            "networkAccess":false
        }});
        assert!(permission.verify(&readback).is_ok());
        readback["sandbox"]["excludeSlashTmp"] = json!(false);
        assert!(permission.verify(&readback).is_err());
        readback["sandbox"]["excludeSlashTmp"] = Value::Null;
        assert!(permission.verify(&readback).is_err());
    }

    #[test]
    fn shipped_web_permission_arguments_preserve_live_and_disabled_modes() {
        for (args, expected) in [
            (&["--search"][..], "live"),
            (&["-c", r#"web_search="disabled""#][..], "disabled"),
        ] {
            let args = args.iter().map(|arg| (*arg).to_owned()).collect::<Vec<_>>();
            let permission = ThreadPermissions::from_args(&args).unwrap();
            let mut request = json!({"config":{"model_reasoning_effort":"high"}});
            permission.apply(&mut request);
            assert_eq!(request["config"]["web_search"], expected);
            assert_eq!(request["config"]["model_reasoning_effort"], "high");
            for requirements in [
                Value::Null,
                json!({}),
                json!({"allowedWebSearchModes":null}),
                json!({"allowedWebSearchModes":[expected]}),
            ] {
                assert!(
                    permission
                        .check_web_search_requirements(&json!({"requirements":requirements}))
                        .is_ok()
                );
            }
            for response in [
                json!({}),
                json!({"requirements":true}),
                json!({"requirements":{"allowedWebSearchModes":["cached"]}}),
                json!({"requirements":{"allowedWebSearchModes":[expected,true]}}),
            ] {
                assert!(permission.check_web_search_requirements(&response).is_err());
            }
            // Codex includes disabled in the advertised allowlist even if the administrator
            // configured only cached search.
            let cached_only =
                json!({"requirements":{"allowedWebSearchModes":["cached","disabled"]}});
            assert_eq!(
                permission
                    .check_web_search_requirements(&cached_only)
                    .is_ok(),
                expected == "disabled"
            );
        }
    }

    #[test]
    fn ambiguous_or_unverified_native_permission_arguments_are_refused() {
        for args in [
            &["--approve-for-me", "-a", "never"][..],
            &["-a", "untrusted"][..],
            &["-s"][..],
            &["--search", "-c", r#"web_search="disabled""#][..],
            &["-c", r#"web_search="cached""#][..],
            &[
                "-c",
                r#"sandbox_workspace_write.writable_roots=["/fixture"]"#,
            ][..],
            &["-c", "sandbox_workspace_write.exclude_slash_tmp=true"][..],
            &[
                "-s",
                "workspace-write",
                "-c",
                "sandbox_workspace_write.network_access=other",
            ][..],
        ] {
            let args = args.iter().map(|arg| (*arg).to_owned()).collect::<Vec<_>>();
            assert!(ThreadPermissions::from_args(&args).is_err(), "{args:?}");
        }
    }
}
