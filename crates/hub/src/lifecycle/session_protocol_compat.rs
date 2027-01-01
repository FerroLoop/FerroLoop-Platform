//! Preserve ownership represented by a hosted record this Hub cannot decode.

use super::*;

fn is_unknown_protocol(value: &serde_json::Value) -> bool {
    value
        .get("session_protocol")
        .is_some_and(|protocol| !matches!(protocol.as_str(), Some("native" | "acp_v1_stdio")))
}

fn protocol_conflict(slug: &str) -> LifecycleError {
    LifecycleError::ProtocolConflict {
        code: "unknown_session_protocol",
        detail: format!("Hosted slot `{slug}` uses an unsupported or invalid session protocol"),
    }
}

pub(super) fn reject_unknown_protocol(
    slug: &str,
    value: &serde_json::Value,
) -> Result<(), LifecycleError> {
    if is_unknown_protocol(value) {
        return Err(protocol_conflict(slug));
    }
    Ok(())
}

fn unknown_protocol_rows<S: StateStore>(
    store: &S,
) -> Result<Vec<(String, serde_json::Value)>, LifecycleError> {
    Ok(store
        .list_state(Some(&StateScope::Workspace), Some(StateConcern::Runtime))?
        .into_iter()
        .filter_map(|entry| {
            let StatePayload::Runtime(runtime) = entry.payload else {
                return None;
            };
            (entry.slug.starts_with(HOSTED_SLUG_PREFIX) && is_unknown_protocol(&runtime.value))
                .then_some((entry.slug, runtime.value))
        })
        .collect())
}

fn occupied(value: &serde_json::Value) -> bool {
    value.get("status").and_then(serde_json::Value::as_str) != Some(STATUS_DECOMMISSIONED)
}

fn personas<'a>(slug: &'a str, value: &'a serde_json::Value) -> impl Iterator<Item = &'a str> {
    let persona = value["persona"].as_str().filter(|name| !name.is_empty());
    let id_persona = value["session_id"]
        .as_str()
        .and_then(|id| id.split_once(':'))
        .map(|(_, persona)| persona)
        .filter(|name| !name.is_empty());
    let slug_persona = if persona.is_none() && id_persona.is_none() {
        slug.strip_prefix(HOSTED_SLUG_PREFIX).and_then(|tail| {
            let vendor = vendor_of_session_id(tail)?;
            tail.strip_prefix(&vendor)?.strip_prefix('-')
        })
    } else {
        None
    };
    persona.into_iter().chain(id_persona).chain(slug_persona)
}

pub(crate) fn unknown_protocol_personas<S: StateStore>(
    store: &S,
) -> Result<BTreeSet<String>, LifecycleError> {
    let mut names = BTreeSet::new();
    for (slug, value) in unknown_protocol_rows(store)? {
        if occupied(&value) {
            names.extend(personas(&slug, &value).map(str::to_ascii_lowercase));
        }
    }
    Ok(names)
}

pub(crate) fn ensure_known_hosted_protocol<S: StateStore>(
    store: &S,
    ids: &[&str],
    persona: &str,
) -> Result<(), LifecycleError> {
    for (slug, value) in unknown_protocol_rows(store)? {
        let exact = ids
            .iter()
            .map(|id| id.trim())
            .filter(|id| !id.is_empty())
            .any(|id| {
                slug == hosted_session_slug(id)
                    || ["session_id", "vendor_session_id", "acp_session_id"]
                        .iter()
                        .any(|field| {
                            value[*field]
                                .as_str()
                                .is_some_and(|saved| saved.eq_ignore_ascii_case(id))
                        })
            });
        // A clean retired row still owns its exact bytes. It no longer reserves a
        // persona's other slots.
        if exact
            || (occupied(&value)
                && personas(&slug, &value).any(|p| p.eq_ignore_ascii_case(persona)))
        {
            return Err(protocol_conflict(&slug));
        }
    }
    Ok(())
}

pub(crate) fn ensure_known_hosted_selector<S: StateStore>(
    store: &S,
    id: &str,
) -> Result<(), LifecycleError> {
    let id = id.trim();
    let persona = id.rsplit(':').next().unwrap_or(id);
    ensure_known_hosted_protocol(store, &[id], persona)
}
