use std::path::{Path, PathBuf};

use ferrohost_contracts::{VendorAdapterError, validate_project_jsonl_transcript};

/// Check a Claude session ID as a plain CLI argument and filename stem.
pub fn is_valid_session_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

/// Trim and validate a required native session ID for an operation.
pub fn validate_session_id<'a>(
    raw: &'a str,
    operation: &str,
) -> Result<&'a str, VendorAdapterError> {
    let session_id = raw.trim();
    if session_id.is_empty() {
        return Err(VendorAdapterError::MissingSessionIdentity {
            vendor: "claude".into(),
            reason: format!(
                "Claude `{operation}` requires an explicit vendor_session_id; \
                 --continue and newest-by-mtime fallback are forbidden"
            ),
        });
    }
    if !is_valid_session_id(session_id) {
        return Err(VendorAdapterError::InvalidConfig {
            vendor: "claude".into(),
            reason: format!("invalid Claude vendor_session_id `{session_id}` for `{operation}`"),
        });
    }
    Ok(session_id)
}

/// A name is a search term for `--resume`, not a stable conversation identity.
pub fn validate_resume_uuid(raw: &str) -> Result<&str, VendorAdapterError> {
    validate_session_id(raw, "prepare_resume")?;
    if !crate::is_valid_transcript_uuid(raw) {
        return Err(VendorAdapterError::InvalidConfig {
            vendor: crate::CLAUDE_BINARY.into(),
            reason: "Claude resume requires an exact hyphenated conversation UUID".into(),
        });
    }
    Ok(raw)
}

/// Validate an active Claude project transcript and return its canonical path.
pub fn validate_transcript_path(path: &Path) -> Result<PathBuf, VendorAdapterError> {
    validate_project_jsonl_transcript(path, "claude", "Claude", ".claude")
}
