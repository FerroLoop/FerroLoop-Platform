use std::io::{self, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use super::peer_prompt_payload;

/// The failed stage of a Claude peer prompt write.
#[derive(Debug)]
pub enum PeerSocketError {
    Connect(io::Error),
    Write(io::Error),
}

/// Connect to a caller-selected Claude socket and send the auth and user frames.
/// Success means the frames were written and flushed. It does not imply a reply.
pub fn send_peer_prompt(
    socket_path: &Path,
    token: &str,
    sender: &str,
    body: &str,
) -> Result<(), PeerSocketError> {
    send_peer_prompt_before_write(socket_path, token, sender, body, || true).map(|_| ())
}

/// Connect first, then ask the caller to authorize the first possible write.
/// A veto closes the unwritten connection and returns `Ok(false)`.
pub fn send_peer_prompt_before_write(
    socket_path: &Path,
    token: &str,
    sender: &str,
    body: &str,
    before_write: impl FnOnce() -> bool,
) -> Result<bool, PeerSocketError> {
    let mut stream = UnixStream::connect(socket_path).map_err(PeerSocketError::Connect)?;
    if !before_write() {
        return Ok(false);
    }
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    stream
        .write_all(peer_prompt_payload(token, sender, body).as_bytes())
        .and_then(|()| stream.flush())
        .map(|()| true)
        .map_err(PeerSocketError::Write)
}
