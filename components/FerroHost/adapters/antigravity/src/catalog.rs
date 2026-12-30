use ferrohost_antigravity_model_evidence::{DEFAULT_EFFORT, EFFORTS, MEDIUM_ONLY_MODEL};
use ferrohost_contracts::{
    Adapter, AdapterDescriptor, Catalog, CatalogContext, CatalogPermissionMetadata, ColourToken,
    EffortOption, ModelOption, PermissionAxis, Posture, Provenance, SandboxChoice,
    TailoredPermissionPreset, TailoredPresetNote, VendorAdapterError, VendorCatalog,
};

use crate::cli_models::{query_cli_models, resolve_binary_from_context};

const BUILT_IN_MODELS: [&str; 5] = [
    "gemini-4-argon",
    "gemini-3.8-flash",
    "claude-opus-5-5",
    "claude-sonnet-5-5",
    MEDIUM_ONLY_MODEL,
];

/// The Antigravity model catalog compiled into the adapter. The application supplies permissions.
#[derive(Debug, Default, Clone, Copy)]
pub struct AntigravityCatalogAdapter;

impl AntigravityCatalogAdapter {
    /// Native launch facts and candidate presets for the permission catalog compiler.
    pub const PERMISSION_METADATA: CatalogPermissionMetadata = CatalogPermissionMetadata {
        remote_app_server: false,
        tailored_presets: &Self::TAILORED_PERMISSION_PRESETS,
    };

    /// These presets request a starting mode; native configuration governs tool approvals.
    const TAILORED_PERMISSION_PRESETS: [TailoredPermissionPreset; 2] = [
        TailoredPermissionPreset {
            id: "antigravity-plan-first",
            label: "Plan first",
            description: "Requests Plan as the starting mode. You or the agent can leave it in the chat, \
                          and FerroLoop cannot stop writes.",
            notes: &[TailoredPresetNote::Text(
                "Native settings govern tool approvals, including MCP.",
            )],
            posture: Posture::Plan,
            sandbox: SandboxChoice::VendorDefault,
            auto_approval: None,
            describes: &[(PermissionAxis::Posture, &["--mode", "plan"])],
        },
        TailoredPermissionPreset {
            id: "antigravity-accept-edits",
            label: "Accept edits",
            description: "Requests Accept Edits at startup, which generally approves workspace edits. \
                          You or the agent can change modes in chat.",
            notes: &[TailoredPresetNote::Text(
                "Native settings govern tool approvals, including MCP.",
            )],
            posture: Posture::AcceptEdits,
            sandbox: SandboxChoice::VendorDefault,
            auto_approval: None,
            describes: &[(PermissionAxis::Posture, &["--mode", "accept-edits"])],
        },
    ];
}

impl Adapter for AntigravityCatalogAdapter {
    fn vendor_id(&self) -> &'static str {
        "antigravity"
    }
}

impl Catalog for AntigravityCatalogAdapter {
    fn descriptor(&self) -> AdapterDescriptor {
        AdapterDescriptor {
            label: "Google Antigravity".to_owned(),
            colour: ColourToken::Violet,
        }
    }

    fn built_in(&self) -> VendorCatalog {
        VendorCatalog {
            models: BUILT_IN_MODELS.into_iter().map(built_in_model).collect(),
            models_source: Provenance::built_in(),
            permission_modes: Vec::new(),
            permission_presets: Vec::new(),
            permission_source: Provenance::built_in(),
        }
    }

    fn catalog(&self, cx: &CatalogContext<'_>) -> Result<VendorCatalog, VendorAdapterError> {
        let Some(binary) = resolve_binary_from_context(cx) else {
            return Ok(self.built_in());
        };
        let discovered = query_cli_models(&binary, cx.home, cx.deadline)
            .map_err(|error| error.into_catalog_error())?;
        let catalog = discovered.to_vendor_catalog();
        catalog
            .validate()
            .map_err(|_| VendorAdapterError::Protocol {
                vendor: self.vendor_id().to_owned(),
                reason: "antigravity CLI model list gave an invalid catalog".to_owned(),
            })?;
        Ok(catalog)
    }
}

fn built_in_model(id: &str) -> ModelOption {
    let efforts: Vec<_> = EFFORTS
        .into_iter()
        .filter(|&(effort, _)| id != MEDIUM_ONLY_MODEL || effort == DEFAULT_EFFORT)
        .map(|(id, label)| EffortOption {
            id: id.to_owned(),
            label: Some(label.to_owned()),
        })
        .collect();
    ModelOption {
        id: id.to_owned(),
        label: None,
        is_default: false,
        effort_required: efforts.len() > 1,
        efforts,
        default_effort: Some(DEFAULT_EFFORT.to_owned()),
        context_window: None,
        selectable_windows: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ferrohost_antigravity_model_evidence::{agy_cli_model_id, split_agy_thinking_suffix};
    use ferrohost_contracts::CatalogContext;
    use std::path::Path;
    use std::time::Instant;

    #[test]
    fn built_in_catalog_preserves_model_order_and_effort_choices() {
        let adapter = AntigravityCatalogAdapter;
        assert_eq!(adapter.vendor_id(), "antigravity");
        assert_eq!(
            adapter.descriptor(),
            AdapterDescriptor {
                label: "Google Antigravity".into(),
                colour: ColourToken::Violet,
            }
        );

        let catalog = adapter.built_in();
        assert_eq!(catalog.models_source, Provenance::built_in());
        assert_eq!(catalog.permission_source, Provenance::built_in());
        assert!(catalog.permission_modes.is_empty());
        assert!(catalog.permission_presets.is_empty());
        assert_eq!(
            catalog
                .models
                .iter()
                .map(|model| model.id.as_str())
                .collect::<Vec<_>>(),
            [
                "gemini-4-argon",
                "gemini-3.8-flash",
                "claude-opus-5-5",
                "claude-sonnet-5-5",
                "gpt-oss-120b",
            ]
        );
        for model in &catalog.models {
            let medium_only = model.id == "gpt-oss-120b";
            let expected: &[(&str, Option<&str>)] = if medium_only {
                &[("medium", Some("Medium"))]
            } else {
                &[
                    ("low", Some("Low")),
                    ("medium", Some("Medium")),
                    ("high", Some("High")),
                    ("xhigh", Some("Extra high")),
                ]
            };
            assert_eq!(
                model
                    .efforts
                    .iter()
                    .map(|effort| (effort.id.as_str(), effort.label.as_deref()))
                    .collect::<Vec<_>>(),
                expected,
            );
            assert_eq!(model.default_effort.as_deref(), Some("medium"));
            assert_eq!(model.effort_required, !medium_only);
            assert!(!model.is_default);
            assert!(model.label.is_none());
            assert!(model.context_window.is_none());
            assert!(model.selectable_windows.is_empty());
        }
        assert_eq!(catalog.validate(), Ok(()));
    }

    #[test]
    fn catalog_returns_the_built_in_answer_when_no_cli_is_present() {
        let adapter = AntigravityCatalogAdapter;
        let context = CatalogContext::new(
            Some(Path::new("unused-vendor-home")),
            &|_| None,
            Instant::now() + std::time::Duration::from_secs(2),
        );
        assert!(!adapter.reads_vendor_files());
        assert_eq!(adapter.catalog(&context).unwrap(), adapter.built_in());
    }

    #[cfg(unix)]
    #[test]
    fn catalog_discovers_live_models_including_xhigh_and_unsuffixed_orchestrators() {
        use ferrohost_contracts::CatalogSource;
        use std::ffi::OsString;
        use std::os::unix::fs::PermissionsExt;
        use std::time::Duration;

        let dir = crate::cli_models::TestDir::new("catalog");
        let script = dir.path().join("agy");
        std::fs::write(
            &script,
            "#!/bin/sh\n\
             test \"$1\" = --no-server -a \"$2\" = models || exit 2\n\
             printf 'gemini-helium-xhigh\\tGemini Helium (XHigh)\\n'\n\
             printf 'gemini-helium-high\\tGemini Helium (High)\\n'\n\
             printf 'gemini-4-carbon-low\\tGemini Carbon (Low)\\n'\n\
             printf 'gemini-pro-orchestrator-neon\\tOrchestrator (Neon)\\n'\n",
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();

        let adapter = AntigravityCatalogAdapter;
        let env =
            |key: &str| (key == "FL_WIRE_AGY_BIN").then(|| OsString::from(script.as_os_str()));
        let context = CatalogContext::new(
            Some(dir.path()),
            &env,
            Instant::now() + Duration::from_secs(5),
        );
        let catalog = adapter.catalog(&context).unwrap();
        assert_eq!(catalog.models_source.source, CatalogSource::Live);
        assert_eq!(
            catalog
                .models
                .iter()
                .map(|m| m.id.as_str())
                .collect::<Vec<_>>(),
            [
                "gemini-helium",
                "gemini-4-carbon",
                "gemini-pro-orchestrator-neon"
            ]
        );
        assert_eq!(
            catalog.models[0]
                .efforts
                .iter()
                .map(|e| e.id.as_str())
                .collect::<Vec<_>>(),
            ["high", "xhigh"]
        );
        assert!(catalog.models[2].efforts.is_empty());
        assert!(!catalog.models[2].effort_required);
        assert_eq!(catalog.models[2].default_effort, None);
    }

    #[test]
    fn launch_model_id_applies_the_same_effort_rules() {
        let cases = [
            ("", None, ""),
            ("  \t", Some("low"), ""),
            ("  Gemini-4-Argon-Low  ", None, "gemini-4-argon-low"),
            ("argon-4.0-low", Some(" HIGH "), "gemini-4-argon-high"),
            ("gemini-helium-xhigh", None, "gemini-helium-xhigh"),
            ("gemini-helium", Some("XHIGH"), "gemini-helium-xhigh"),
            (
                "gemini-pro-orchestrator-neon",
                None,
                "gemini-pro-orchestrator-neon",
            ),
            (
                "gemini-pro-orchestrator",
                Some("high"),
                "gemini-pro-orchestrator",
            ),
            ("gemini-4.0-argon", Some("unknown"), "gemini-4-argon-medium"),
            (
                "gemini-3.8-flash-low",
                Some("unknown"),
                "gemini-3.8-flash-low",
            ),
            ("gpt-oss-120b-high", Some("low"), "gpt-oss-120b-medium"),
            ("future-model", None, "future-model-medium"),
        ];
        for (id, effort, expected) in cases {
            assert_eq!(agy_cli_model_id(id, effort), expected);
        }
    }

    #[test]
    fn thinking_suffix_parsing_preserves_unknown_and_empty_bases() {
        let cases = [
            ("gemini-4-argon-high", "gemini-4-argon", Some("high")),
            ("gemini-helium-xhigh", "gemini-helium", Some("xhigh")),
            (
                "gemini-3.8-flash-medium",
                "gemini-3.8-flash",
                Some("medium"),
            ),
            (
                "gemini-pro-orchestrator-neon",
                "gemini-pro-orchestrator-neon",
                None,
            ),
            ("future-model-low", "future-model", Some("low")),
            ("future-model", "future-model", None),
            ("future-model-HIGH", "future-model-HIGH", None),
            ("-high", "-high", None),
        ];
        for (id, base, effort) in cases {
            let (actual_base, actual_effort) = split_agy_thinking_suffix(id);
            assert_eq!(actual_base, base);
            assert_eq!(actual_effort.as_deref(), effort);
        }
    }
}
