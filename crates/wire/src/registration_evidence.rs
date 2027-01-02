//! Strict, pinned source-derived registration evidence.
//!
//! This deliberately does not use `RouteTable::load`: permissive legacy recovery and
//! passive discovery cannot establish the provenance needed for terminal mutation.
use std::fmt;
use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::identity::{
    RouteEntry, RouteTable, extract_unsupported_route_protocols, normalize_persona,
    parse_hosted_identity, persisted, route_entry_proven_live, validate_typed_route_entries,
};

const INVALID_SOURCE: &str = "invalid registration source; re-register and resubmit";
pub(crate) const BLOCKED_REGISTRATION: &str = "registration uses an unsupported session protocol";

fn strict_table(source: &Path) -> Result<RouteTable, &'static str> {
    let raw = std::fs::read(source)
        .map_err(|_| "registration source unavailable; re-register and resubmit")?;
    let mut value = crate::unique_json::from_slice(&raw)
        .map_err(|_| "invalid or ambiguous registration source; re-register and resubmit")?;
    let versioned = persisted::is_versioned_route_snapshot(&value);
    if !versioned {
        let entries = value
            .get("entries")
            .and_then(Value::as_object)
            .ok_or(INVALID_SOURCE)?;
        validate_typed_route_entries(entries)?;
    }
    let blocked = extract_unsupported_route_protocols(&mut value, versioned, true)
        .map_err(|_| INVALID_SOURCE)?;
    let table = if versioned {
        persisted::decode_versioned_route_snapshot(value).ok_or(INVALID_SOURCE)?
    } else {
        serde_json::from_value::<RouteTable>(value).map_err(|_| INVALID_SOURCE)?
    };
    Ok(table.with_protocol_blocks(blocked))
}

/// A source failure is distinct from a source-backed identity refusal, so an
/// independently classified non-Claude request can only bypass the former.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegistrationError {
    Source(&'static str),
    Refused(&'static str),
    UnknownSessionProtocol,
}
impl From<&'static str> for RegistrationError {
    fn from(message: &'static str) -> Self {
        Self::Refused(message)
    }
}
impl fmt::Display for RegistrationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Source(message) | Self::Refused(message) => f.write_str(message),
            Self::UnknownSessionProtocol => f.write_str(BLOCKED_REGISTRATION),
        }
    }
}
impl std::error::Error for RegistrationError {}

/// A source-backed registration snapshot. Only the adapter facade can acquire one;
/// raw inputs express intent and never constitute authority.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct RegistrationBinding {
    source: PathBuf,
    entry: RouteEntry,
    persona: String,
    native_id: String,
}
impl fmt::Debug for RegistrationBinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RegistrationBinding(<redacted>)")
    }
}
impl RegistrationBinding {
    pub(crate) fn validate_source(source: &Path) -> Result<(), RegistrationError> {
        strict_table(source)
            .map(|_| ())
            .map_err(RegistrationError::Source)
    }
    pub(crate) fn from_intent(
        source: PathBuf,
        intent: &str,
        policy: &crate::vendor_adapter::HostedPastePolicy,
    ) -> Result<Option<Self>, RegistrationError> {
        let adapter = policy.adapter();
        let table = strict_table(&source).map_err(RegistrationError::Source)?;
        let intent = intent.trim();
        let canonical = parse_hosted_identity(intent).ok();
        let bare = normalize_persona(intent);
        if table.is_protocol_blocked_selector(intent) {
            return Err(RegistrationError::UnknownSessionProtocol);
        }
        let mut found = Vec::new();
        for (key, entry) in &table.entries {
            let entry_persona = normalize_persona(&entry.persona);
            let key_persona = normalize_persona(key);
            let matches = entry
                .route
                .session_identity()
                .is_some_and(|(_, id)| id == intent)
                || bare.as_ref().is_some_and(|name| {
                    key_persona.as_ref() == Some(name) || entry_persona.as_ref() == Some(name)
                })
                || canonical.as_ref().is_some_and(|(_, name)| {
                    key_persona.as_ref() == Some(name) || entry_persona.as_ref() == Some(name)
                });
            if matches {
                found.push((entry, entry_persona));
            }
        }
        if found.len() > 1 {
            return Err("ambiguous registration; re-register and resubmit".into());
        }
        if canonical
            .as_ref()
            .is_some_and(|(vendor, _)| vendor != adapter.vendor_id())
        {
            return Ok(None);
        }
        if !found
            .iter()
            .any(|(entry, _)| entry.route.canonical_vendor() == adapter.vendor_id())
        {
            return Ok(None);
        }
        let (entry, persona) = &found[0];
        let persona = persona
            .as_deref()
            .ok_or("invalid registration; re-register and resubmit")?;
        let native_id = adapter
            .registration_native_id(&entry.route)
            .ok_or("unsupported registration; re-register and resubmit")?;
        #[cfg(test)]
        AFTER_INTENT_SELECTION.with(|hook| {
            if let Some(hook) = hook.borrow_mut().take() {
                hook();
            }
        });
        let acquired = Self::acquire(source, native_id, persona, policy)?;
        if !entry.same_registration_identity(&acquired.entry)
            || entry.persona != acquired.entry.persona
        {
            return Err("registration changed; re-register and resubmit".into());
        }
        Ok(Some(acquired))
    }
    pub(crate) fn acquire(
        source: PathBuf,
        native_id: &str,
        persona: &str,
        policy: &crate::vendor_adapter::HostedPastePolicy,
    ) -> Result<Self, RegistrationError> {
        let native_id = native_id.trim();
        let persona =
            normalize_persona(persona).ok_or("invalid target; re-register and resubmit")?;
        let entry = Self::select(&source, native_id, &persona, policy)?;
        Ok(Self {
            source,
            entry,
            persona,
            native_id: native_id.to_string(),
        })
    }
    fn select(
        source: &Path,
        native_id: &str,
        persona: &str,
        policy: &crate::vendor_adapter::HostedPastePolicy,
    ) -> Result<RouteEntry, RegistrationError> {
        let adapter = policy.adapter();
        let table = strict_table(source).map_err(RegistrationError::Source)?;
        if table.is_protocol_blocked(persona)
            || table.is_native_session_protocol_blocked(adapter.vendor_id(), native_id)
        {
            return Err(RegistrationError::UnknownSessionProtocol);
        }
        // Find every full-intent collision before checking vendor or invoking policy.
        let mut candidates = table.entries.into_iter().filter(|(key, entry)| {
            normalize_persona(key).as_deref() == Some(persona)
                || normalize_persona(&entry.persona).as_deref() == Some(persona)
                || entry
                    .route
                    .session_identity()
                    .is_some_and(|(_, id)| id.trim() == native_id)
        });
        let (key, entry) = candidates
            .next()
            .ok_or("registration missing; re-register and resubmit")?;
        if candidates.next().is_some() {
            return Err("ambiguous registration; re-register and resubmit".into());
        }
        let valid = entry.route.canonical_vendor() == adapter.vendor_id()
            && entry.explicit
            && normalize_persona(&key).as_deref() == Some(persona)
            && normalize_persona(&entry.persona).as_deref() == Some(persona)
            && entry
                .hydration_generation
                .as_deref()
                .is_some_and(|v| !v.trim().is_empty())
            && adapter.validate_registration(&entry, persona, native_id)
            && route_entry_proven_live(&entry, None, None);
        if !valid {
            return Err(
                "registration is incomplete or no longer current; re-register and resubmit".into(),
            );
        }
        Ok(entry)
    }
    pub(crate) fn revalidate(
        &self,
        policy: &crate::vendor_adapter::HostedPastePolicy,
    ) -> Result<&RouteEntry, RegistrationError> {
        let current = Self::select(&self.source, &self.native_id, &self.persona, policy)?;
        if !self.entry.same_registration_identity(&current) || self.entry.persona != current.persona
        {
            return Err("registration changed; re-register and resubmit".into());
        }
        Ok(&self.entry)
    }
    pub(crate) fn persona(&self) -> &str {
        &self.persona
    }
    pub(crate) fn native_session(&self) -> &str {
        &self.native_id
    }
}

#[cfg(test)]
thread_local! {
    static AFTER_INTENT_SELECTION: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        std::cell::RefCell::new(None);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::VendorRoute;
    use crate::identity::proc_start_time_ticks;
    use crate::vendor_adapter::ClaudeRegistrationBinding;
    use fl_core::at::At;

    fn fixture() -> (tempfile::TempDir, PathBuf, RouteEntry) {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("routes.json");
        let pid = std::process::id();
        let entry = RouteEntry {
            persona: "ada".into(),
            route: VendorRoute::Claude {
                pid,
                session_id: "dce797a0-d963-4c1b-a06b-7fa6bffda7fa".into(),
                socket_path: dir.path().join("peer.sock"),
                key_path: None,
            },
            updated_at: At::from_unix_millis(1),
            identity_at: None,
            explicit: true,
            hosted_id: Some("claude:ada".into()),
            hydration_generation: Some("generation".into()),
            registered_hosted_native_id: None,
            external_rebind_from: None,
            pid_start_time: proc_start_time_ticks(pid),
        };
        (dir, source, entry)
    }
    fn write_entry(source: &Path, entry: &RouteEntry) {
        let mut table = RouteTable::default();
        table.entries.insert("ada".into(), entry.clone());
        std::fs::write(source, serde_json::to_vec(&table).unwrap()).unwrap();
    }

    #[cfg(target_os = "linux")]
    fn envelope_entry(entry: &RouteEntry) -> Value {
        let VendorRoute::Claude {
            pid,
            session_id,
            socket_path,
            key_path,
        } = &entry.route
        else {
            panic!("expected the fixture's Claude route");
        };
        let mut value = serde_json::to_value(entry).unwrap();
        value["route"] = serde_json::json!({
            "vendor":"claude", "native_id":session_id,
            "payload":{"pid":pid, "socket_path":socket_path, "key_path":key_path},
        });
        value
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn r1_protocol_quarantine_refuses_registration_and_native_id_collision() {
        let (_dir, source, ada) = fixture();
        let mut bea = ada.clone();
        bea.persona = "bea".into();
        bea.hosted_id = Some("claude:bea".into());
        let VendorRoute::Claude { session_id, .. } = &mut bea.route else {
            unreachable!()
        };
        *session_id = "b30e4502-e379-4d68-ad4e-a240bb24d0ac".into();
        let bea_id = session_id.clone();
        let (_, ada_id) = ada.route.session_identity().unwrap();
        for versioned in [false, true] {
            let mut blocked = if versioned {
                envelope_entry(&ada)
            } else {
                serde_json::to_value(&ada).unwrap()
            };
            let healthy = if versioned {
                envelope_entry(&bea)
            } else {
                serde_json::to_value(&bea).unwrap()
            };
            if versioned {
                blocked["route"]["payload"]["session_protocol"] = serde_json::json!("future_v2");
            } else {
                blocked["route"]["session_protocol"] = serde_json::json!("future_v2");
            }
            let mut snapshot = serde_json::json!({"entries": {"ada": blocked, "bea": healthy}});
            if versioned {
                snapshot["route_format"] = serde_json::json!("ferrowire-route-envelope-v1");
            }
            std::fs::write(&source, snapshot.to_string()).unwrap();
            for intent in ["ada", "claude:ada", ada_id] {
                assert!(
                    matches!(
                        ClaudeRegistrationBinding::from_intent(source.clone(), intent),
                        Err(RegistrationError::UnknownSessionProtocol)
                    ),
                    "{versioned} {intent}"
                );
            }
            assert!(matches!(
                ClaudeRegistrationBinding::acquire(source.clone(), ada_id, "ada"),
                Err(RegistrationError::UnknownSessionProtocol)
            ));
            let healthy = ClaudeRegistrationBinding::from_intent(source.clone(), "claude:bea")
                .unwrap()
                .unwrap();
            assert_eq!(healthy.native_session(), bea_id);
            healthy.revalidate().unwrap();

            let native_field = if versioned { "native_id" } else { "session_id" };
            snapshot["entries"]["ada"]["route"][native_field] = serde_json::json!(bea_id);
            std::fs::write(&source, snapshot.to_string()).unwrap();
            for intent in ["bea", bea_id.as_str()] {
                assert!(
                    matches!(
                        ClaudeRegistrationBinding::from_intent(source.clone(), intent),
                        Err(RegistrationError::UnknownSessionProtocol)
                    ),
                    "{versioned} alias {intent}"
                );
            }
            assert!(matches!(
                healthy.revalidate(),
                Err(RegistrationError::UnknownSessionProtocol)
            ));
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn exact_registration_only_ignores_proven_different_vendor_quarantine() {
        let (_dir, source, healthy) = fixture();
        let (_, native_id) = healthy.route.session_identity().unwrap();
        write_entry(&source, &healthy);
        let binding = ClaudeRegistrationBinding::acquire(source.clone(), native_id, "ada").unwrap();

        for (kind, declared_vendor, versioned, allowed) in [
            (Some("codex"), None, true, true),
            (Some("claude"), None, true, false),
            (Some("host_cli"), Some("codex"), true, true),
            (Some("host_cli"), None, true, false),
            (Some("host_cli"), Some("future_vendor"), true, false),
            (Some("codex"), Some("claude"), false, false),
            (Some("future_kind"), None, false, false),
            (None, None, false, false),
        ] {
            let mut blocked = serde_json::to_value(&healthy).unwrap();
            blocked["persona"] = serde_json::json!("bea");
            blocked["hosted_id"] = Value::Null;
            let snapshot = if versioned {
                blocked["route"] = serde_json::json!({
                    "vendor": kind, "native_id": native_id,
                    "payload": {"session_protocol": "future_v2"}
                });
                if let Some(declared_vendor) = declared_vendor {
                    blocked["route"]["payload"]["vendor"] = serde_json::json!(declared_vendor);
                }
                serde_json::json!({
                    "route_format": "ferrowire-route-envelope-v1",
                    "entries": {"ada": envelope_entry(&healthy), "bea": blocked}
                })
            } else {
                blocked["route"] = serde_json::json!({
                    "native_session_id": native_id, "session_protocol": "future_v2"
                });
                if let Some(kind) = kind {
                    blocked["route"]["kind"] = serde_json::json!(kind);
                }
                if let Some(declared_vendor) = declared_vendor {
                    blocked["route"]["vendor"] = serde_json::json!(declared_vendor);
                }
                serde_json::json!({"entries": {"ada": healthy, "bea": blocked}})
            };
            std::fs::write(&source, snapshot.to_string()).unwrap();

            assert!(matches!(
                ClaudeRegistrationBinding::from_intent(source.clone(), native_id),
                Err(RegistrationError::UnknownSessionProtocol)
            ));
            let exact = ClaudeRegistrationBinding::acquire(source.clone(), native_id, "ada");
            let qualified = ClaudeRegistrationBinding::from_intent(source.clone(), "claude:ada");
            if allowed {
                assert_eq!(exact.unwrap().native_session(), native_id);
                assert_eq!(qualified.unwrap().unwrap().native_session(), native_id);
                binding.revalidate().unwrap();
            } else {
                assert!(matches!(
                    exact,
                    Err(RegistrationError::UnknownSessionProtocol)
                ));
                assert!(matches!(
                    qualified,
                    Err(RegistrationError::UnknownSessionProtocol)
                ));
                assert!(matches!(
                    binding.revalidate(),
                    Err(RegistrationError::UnknownSessionProtocol)
                ));
            }
        }

        // A reserved persona that happens to look like Ada's bound UUID is
        // ambiguous only to raw selectors. The acquired identity names Ada.
        let mut blocked = envelope_entry(&healthy);
        blocked["persona"] = serde_json::json!(native_id);
        blocked["hosted_id"] = Value::Null;
        blocked["route"] = serde_json::json!({
            "vendor": "codex", "native_id": "unrelated-conversation",
            "payload": {"session_protocol": "future_v2"}
        });
        let snapshot = serde_json::json!({
            "route_format": "ferrowire-route-envelope-v1",
            "entries": {"ada": envelope_entry(&healthy), native_id: blocked}
        });
        std::fs::write(&source, snapshot.to_string()).unwrap();
        assert!(matches!(
            ClaudeRegistrationBinding::from_intent(source.clone(), native_id),
            Err(RegistrationError::UnknownSessionProtocol)
        ));
        assert_eq!(
            ClaudeRegistrationBinding::from_intent(source, "claude:ada")
                .unwrap()
                .unwrap()
                .native_session(),
            native_id
        );
        binding.revalidate().unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn versioned_route_registration_pins_the_same_identity_and_revalidates() {
        let (_dir, source, mut entry) = fixture();
        write_entry(&source, &entry);
        let original = ClaudeRegistrationBinding::from_intent(source.clone(), "ada")
            .unwrap()
            .unwrap();
        let snapshot = |entry: &RouteEntry| {
            serde_json::json!({
                "route_format":"ferrowire-route-envelope-v1",
                "entries":{"AdA":envelope_entry(entry)},
            })
        };
        std::fs::write(&source, snapshot(&entry).to_string()).unwrap();
        ClaudeRegistrationBinding::validate_source(&source).unwrap();
        let binding =
            ClaudeRegistrationBinding::acquire(source.clone(), original.native_session(), "ada")
                .unwrap();
        assert_eq!(binding.native_session(), original.native_session());
        assert!(original.revalidate().is_ok());
        entry.updated_at = At::from_unix_millis(2);
        std::fs::write(&source, snapshot(&entry).to_string()).unwrap();
        assert!(binding.revalidate().is_ok());
        entry.hydration_generation = Some("new-generation".into());
        std::fs::write(&source, snapshot(&entry).to_string()).unwrap();
        assert!(matches!(
            binding.revalidate(),
            Err(RegistrationError::Refused(_))
        ));

        let mut ambiguous = snapshot(&entry);
        ambiguous["entries"]["ada"] = envelope_entry(&entry);
        let mut malformed = snapshot(&entry);
        malformed["entries"]["AdA"]["route"]["payload"]["hosted_id"] =
            serde_json::json!("claude:ada");
        for invalid in [ambiguous, malformed] {
            std::fs::write(&source, invalid.to_string()).unwrap();
            assert!(matches!(
                ClaudeRegistrationBinding::validate_source(&source),
                Err(RegistrationError::Source(_))
            ));
            assert!(matches!(
                binding.revalidate(),
                Err(RegistrationError::Source(_))
            ));
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn versioned_registration_refuses_unknown_null_row_metadata() {
        let (_dir, source, entry) = fixture();
        let mut legacy_entry = serde_json::to_value(&entry).unwrap();
        legacy_entry["future"] = serde_json::Value::Null;
        let legacy = serde_json::json!({"entries":{"ada":legacy_entry}});
        std::fs::write(&source, legacy.to_string()).unwrap();
        let binding = ClaudeRegistrationBinding::from_intent(source.clone(), "ada")
            .unwrap()
            .unwrap();
        assert!(RouteTable::load_for_write(Some(&source)).is_err());

        let mut versioned_entry = envelope_entry(&entry);
        versioned_entry["future"] = serde_json::Value::Null;
        let versioned = serde_json::json!({
            "route_format":"ferrowire-route-envelope-v1",
            "entries":{"ada":versioned_entry},
        });
        std::fs::write(&source, versioned.to_string()).unwrap();
        assert!(matches!(
            binding.revalidate(),
            Err(RegistrationError::Source(_))
        ));
        assert!(RouteTable::load_for_write(Some(&source)).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn wrapped_route_format_rejects_malformed_markers_for_registration() {
        let (_dir, source, entry) = fixture();
        write_entry(&source, &entry);
        let binding = ClaudeRegistrationBinding::from_intent(source.clone(), "ada")
            .unwrap()
            .unwrap();
        let entries = serde_json::json!({"ada": entry});
        for marker in ["{}", "1e10000"] {
            for raw in [
                format!(r#"{{"route_format":{marker},"entries":{entries}}}"#),
                format!(r#"{{"entries":{entries},"route_format":{marker}}}"#),
            ] {
                std::fs::write(&source, raw).unwrap();
                assert!(
                    matches!(
                        ClaudeRegistrationBinding::validate_source(&source),
                        Err(RegistrationError::Source(_))
                    ),
                    "{marker}"
                );
                assert!(
                    matches!(binding.revalidate(), Err(RegistrationError::Source(_))),
                    "{marker}"
                );
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn strict_primary_pins_identity_ignores_legacy_and_allows_restamps() {
        let (dir, source, mut entry) = fixture();
        let legacy = dir.path().join("legacy.json");
        write_entry(&legacy, &entry);
        write_entry(&source, &entry);
        let binding = ClaudeRegistrationBinding::from_intent(source.clone(), "ada")
            .unwrap()
            .unwrap();
        assert_eq!(
            binding.native_session(),
            "dce797a0-d963-4c1b-a06b-7fa6bffda7fa"
        );
        entry.updated_at = At::from_unix_millis(2);
        write_entry(&source, &entry);
        assert!(binding.revalidate().is_ok());
        entry.hydration_generation = Some("replacement".into());
        write_entry(&source, &entry);
        assert!(binding.revalidate().is_err());
        std::fs::remove_file(&source).unwrap();
        assert!(binding.revalidate().is_err());
        std::fs::write(&source, "{broken").unwrap();
        assert!(binding.revalidate().is_err());
        std::fs::remove_file(&source).unwrap();
        std::fs::create_dir(&source).unwrap();
        assert!(binding.revalidate().is_err());
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn intent_acquisition_refuses_replaced_registration_but_accepts_restamp() {
        let (_dir, source, original) = fixture();
        write_entry(&source, &original);
        let mut replacement = original.clone();
        replacement.hydration_generation = Some("replacement".into());
        let hook_source = source.clone();
        AFTER_INTENT_SELECTION.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || write_entry(&hook_source, &replacement)));
        });
        assert!(matches!(
            ClaudeRegistrationBinding::from_intent(source.clone(), "ada"),
            Err(RegistrationError::Refused(_))
        ));

        write_entry(&source, &original);
        let mut restamped = original;
        restamped.updated_at = At::from_unix_millis(2);
        restamped.identity_at = Some(At::from_unix_millis(2));
        let hook_source = source.clone();
        AFTER_INTENT_SELECTION.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || write_entry(&hook_source, &restamped)));
        });
        let binding = ClaudeRegistrationBinding::from_intent(source, "ada")
            .unwrap()
            .unwrap();
        assert!(binding.revalidate().is_ok());

        let (_dir, source, original) = fixture();
        write_entry(&source, &original);
        let hook_source = source.clone();
        AFTER_INTENT_SELECTION.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                std::fs::remove_file(hook_source).unwrap();
            }));
        });
        assert!(matches!(
            ClaudeRegistrationBinding::from_intent(source.clone(), "ada"),
            Err(RegistrationError::Source(_))
        ));

        write_entry(&source, &original);
        let hook_source = source.clone();
        AFTER_INTENT_SELECTION.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                std::fs::write(hook_source, r#"{"entries":{}}"#).unwrap();
            }));
        });
        assert!(matches!(
            ClaudeRegistrationBinding::from_intent(source.clone(), "ada"),
            Err(RegistrationError::Refused(_))
        ));

        write_entry(&source, &original);
        let encoded = serde_json::to_string(&original).unwrap();
        let hook_source = source.clone();
        AFTER_INTENT_SELECTION.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                std::fs::write(
                    hook_source,
                    format!(r#"{{"entries":{{"ada":{encoded},"ada":{encoded}}}}}"#),
                )
                .unwrap();
            }));
        });
        assert!(matches!(
            ClaudeRegistrationBinding::from_intent(source, "ada"),
            Err(RegistrationError::Source(_))
        ));
    }

    #[test]
    fn strict_primary_rejects_duplicate_keys_and_normalized_aliases() {
        let (_dir, source, entry) = fixture();
        let encoded = serde_json::to_string(&entry).unwrap();
        std::fs::write(
            &source,
            format!(r#"{{"entries":{{"ada":{encoded},"ada":{encoded}}}}}"#),
        )
        .unwrap();
        assert!(strict_table(&source).is_err());
        std::fs::write(
            &source,
            format!(r#"{{"entries":{{"ada":{encoded},"ADA":{encoded}}}}}"#),
        )
        .unwrap();
        assert!(strict_table(&source).is_err());
        std::fs::write(
            &source,
            format!(r#"{{"entries":{{"ada":{encoded},"bea":{encoded}}}}}"#),
        )
        .unwrap();
        assert!(strict_table(&source).is_err());
        std::fs::write(&source, r#"{"entries":{},"entries":{}}"#).unwrap();
        assert!(strict_table(&source).is_err());
    }
    #[test]
    fn unsupported_adapter_and_wrong_vendor_cannot_acquire_registration() {
        use crate::vendor_adapter::{CodexCliAdapter, VendorCliAdapter};
        let (_dir, source, entry) = fixture();
        write_entry(&source, &entry);
        let native = "dce797a0-d963-4c1b-a06b-7fa6bffda7fa";
        assert!(
            CodexCliAdapter
                .registration_native_id(&entry.route)
                .is_none()
        );
        assert!(!CodexCliAdapter.validate_registration(&entry, "ada", native));
        assert!(
            ClaudeRegistrationBinding::from_intent(source.clone(), "codex:ada")
                .unwrap()
                .is_none()
        );
        let mut wrong = entry;
        wrong.route = VendorRoute::Codex {
            thread_id: native.into(),
            cwd: None,
        };
        write_entry(&source, &wrong);
        assert!(ClaudeRegistrationBinding::acquire(source, native, "ada").is_err());
    }
    #[test]
    fn cross_vendor_native_collision_is_refused_before_vendor_filter() {
        let (_dir, source, entry) = fixture();
        let mut other = entry.clone();
        other.persona = "bea".into();
        other.hosted_id = Some("codex:bea".into());
        other.route = VendorRoute::Codex {
            thread_id: "dce797a0-d963-4c1b-a06b-7fa6bffda7fa".into(),
            cwd: None,
        };
        let mut table = RouteTable::default();
        table.entries.insert("ada".into(), entry);
        table.entries.insert("bea".into(), other);
        std::fs::write(&source, serde_json::to_vec(&table).unwrap()).unwrap();
        assert!(
            ClaudeRegistrationBinding::from_intent(
                source.clone(),
                "dce797a0-d963-4c1b-a06b-7fa6bffda7fa"
            )
            .is_err()
        );
        assert!(
            ClaudeRegistrationBinding::acquire(
                source,
                "dce797a0-d963-4c1b-a06b-7fa6bffda7fa",
                "ada"
            )
            .is_err()
        );
    }
    #[test]
    fn duplicate_identity_and_wrong_persona_are_refused_before_selection() {
        let (_dir, source, entry) = fixture();
        let mut table = RouteTable::default();
        let mut other = entry.clone();
        other.persona = "bea".into();
        other.hosted_id = Some("claude:bea".into());
        table.entries.insert("ada".into(), entry.clone());
        table.entries.insert("bea".into(), other);
        std::fs::write(&source, serde_json::to_vec(&table).unwrap()).unwrap();
        assert!(ClaudeRegistrationBinding::from_intent(source.clone(), "ada").is_err());
        let mut invalid = entry;
        invalid.hosted_id = Some("claude:bea".into());
        write_entry(&source, &invalid);
        assert!(ClaudeRegistrationBinding::from_intent(source, "ada").is_err());
    }
}
