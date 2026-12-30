//! Validation of a registered Antigravity address and its paired token.

use std::path::{Path, PathBuf};

use crate::{cli_root, loopback_ls_port};

#[cfg(target_os = "linux")]
pub use crate::linux_owner::{NativeEndpointOwner, recover_endpoint};

/// Local evidence for retiring a pending conversation. This does not establish
/// registration or provide a control endpoint.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TeardownPresence {
    home: PathBuf,
    conversation_id: String,
    pid: u32,
    birth: u64,
    #[cfg(target_os = "linux")]
    owner: crate::linux_owner::PresenceOwner,
}

impl TeardownPresence {
    /// Require the selected process incarnation to hold just this conversation.
    pub fn capture(home: &Path, conversation_id: &str, pid: u32, birth: u64) -> Option<Self> {
        #[cfg(target_os = "linux")]
        {
            let owner =
                crate::linux_owner::PresenceOwner::unique(home, conversation_id, pid, birth)?;
            Some(Self {
                home: home.to_owned(),
                conversation_id: conversation_id.to_owned(),
                pid,
                birth,
                owner,
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (home, conversation_id, pid, birth);
            None
        }
    }

    pub fn conversation_id(&self) -> &str {
        &self.conversation_id
    }

    /// Check both the current Host leader and the original lock identity.
    pub fn is_current(&self, leader: Option<u32>) -> bool {
        leader == Some(self.pid)
            && Self::capture(&self.home, &self.conversation_id, self.pid, self.birth).as_ref()
                == Some(self)
    }
}

/// Return the native PID only if the exact conversation owns the loopback listener.
pub fn live_owner(home: &Path, conversation_id: &str, port: u16) -> Option<u32> {
    #[cfg(target_os = "linux")]
    {
        crate::linux_owner::live_owner(home, conversation_id, port)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (home, conversation_id, port);
        None
    }
}

/// Native Antigravity keeps an exclusive presence lock for each live conversation.
pub fn presence_lock_path(home: &Path, conversation_id: &str) -> Option<PathBuf> {
    let valid = !conversation_id.is_empty()
        && conversation_id.len() <= 255
        && conversation_id != "."
        && conversation_id != ".."
        && !conversation_id.contains(['/', '\\', '\0']);
    valid.then(|| {
        cli_root(home)
            .join("presence")
            .join(format!("{conversation_id}.lock"))
    })
}

/// Check one registered endpoint pair before constructing a native request.
/// A token from another source cannot complete an incomplete pair.
pub fn checked_endpoint<'a>(
    address: Option<&str>,
    csrf: Option<&'a str>,
    operation: &str,
) -> Result<(u16, &'a str), String> {
    let address = address
        .map(str::trim)
        .filter(|address| !address.is_empty())
        .ok_or_else(|| {
            format!("antigravity {operation} needs a registered language-server address")
        })?;
    let port = loopback_ls_port(address)
        .filter(|port| *port > 0)
        .ok_or_else(|| {
            format!("antigravity {operation} needs a valid loopback language-server address")
        })?;
    let csrf = csrf
        .map(str::trim)
        .filter(|token| !token.is_empty())
        .ok_or_else(|| format!("antigravity {operation} needs its registered csrf token"))?;
    if csrf.chars().any(|ch| ch.is_control() || ch.is_whitespace()) {
        return Err(format!(
            "antigravity {operation} csrf token is not a single header value"
        ));
    }
    Ok((port, csrf))
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    #[test]
    fn checked_endpoint_requires_a_complete_pair() {
        assert!(checked_endpoint(Some("localhost:7123"), None, "reset").is_err());
        assert!(checked_endpoint(None, Some("stale-token"), "reset").is_err());
        assert!(checked_endpoint(Some("foreign.invalid:7123"), Some("token"), "reset").is_err());
        assert!(checked_endpoint(Some("localhost:0"), Some("token"), "reset").is_err());
        assert_eq!(
            checked_endpoint(Some(" localhost:7123 "), Some(" token "), "reset"),
            Ok((7123, "token"))
        );
        for token in ["has\u{2003}space", "has\u{0085}control", "has\tspace"] {
            assert_eq!(
                checked_endpoint(Some("localhost:7123"), Some(token), "reset").unwrap_err(),
                "antigravity reset csrf token is not a single header value"
            );
        }
    }

    #[test]
    fn presence_path_rejects_non_native_path_components() {
        let home = Path::new("/fixture");
        for invalid in ["", ".", "..", "a/b", "a\\b", "a\0b"] {
            assert_eq!(presence_lock_path(home, invalid), None);
        }
        assert_eq!(
            presence_lock_path(home, "valid-native-id"),
            Some(cli_root(home).join("presence/valid-native-id.lock"))
        );
    }
}
