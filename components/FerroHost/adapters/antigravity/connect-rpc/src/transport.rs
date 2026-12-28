//! HTTP framing for the native Antigravity language-server loopback endpoint.

use std::io::{self, BufRead, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

const AGY_RPC_DEADLINE_FACTOR: u32 = 4;

/// Time and size budgets for a loopback request.
pub struct Limits {
    /// Timeout for a connection and a single read or write.
    pub timeout: Duration,
    /// Overall deadline used while reading the response.
    pub overall_timeout: Duration,
    /// Maximum number of response body bytes to return.
    pub max_body_bytes: usize,
}

impl Limits {
    /// Use a response deadline four times the single-operation timeout.
    pub fn new(timeout: Duration, max_body_bytes: usize) -> Self {
        Self {
            timeout,
            overall_timeout: timeout.saturating_mul(AGY_RPC_DEADLINE_FACTOR),
            max_body_bytes,
        }
    }
}

/// Longest accepted response status, header or chunk-size line.
const MAX_AGY_HEADER_LINE_BYTES: u64 = 8 * 1024;
/// Longest accepted response header section, status line included.
const MAX_AGY_HEADER_SECTION_BYTES: usize = 64 * 1024;

/// A [`TcpStream`] reader that fails with `TimedOut` once `deadline` has passed and never
/// waits on one read for longer than the time left. `timeout` caps a single read.
struct DeadlineReader {
    inner: TcpStream,
    deadline: Instant,
    timeout: Duration,
    expired: std::cell::Cell<bool>,
}

impl Read for DeadlineReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            self.expired.set(true);
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "antigravity response deadline exceeded",
            ));
        }
        self.inner.set_read_timeout(Some(self.timeout.min(left)))?;
        let result = self.inner.read(buf);
        if result.is_err() && Instant::now() >= self.deadline {
            self.expired.set(true);
        }
        result
    }
}

/// Read one line of at most [`MAX_AGY_HEADER_LINE_BYTES`] into `line`. A longer line is an error.
fn read_bounded_agy_line<R: BufRead>(reader: &mut R, line: &mut String) -> std::io::Result<usize> {
    let read = (&mut *reader)
        .take(MAX_AGY_HEADER_LINE_BYTES)
        .read_line(line)?;
    if read as u64 >= MAX_AGY_HEADER_LINE_BYTES && !line.ends_with('\n') {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "antigravity response line is too long",
        ));
    }
    Ok(read)
}

fn read_agy_chunked_body<R: BufRead>(reader: &mut R, max_bytes: usize) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let mut size_line = String::new();
        match read_bounded_agy_line(reader, &mut size_line) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
        let hex = size_line.trim().split(';').next().unwrap_or("").trim();
        let Ok(chunk_len) = usize::from_str_radix(hex, 16) else {
            break;
        };
        if chunk_len == 0 {
            let mut trailer = String::new();
            let _ = reader.read_line(&mut trailer);
            break;
        }
        let remaining = max_bytes.saturating_sub(out.len());
        let to_read = chunk_len.min(remaining);
        if to_read == 0 {
            break;
        }
        let start = out.len();
        out.resize(start + to_read, 0);
        if reader.read_exact(&mut out[start..]).is_err() {
            out.truncate(start);
            break;
        }
        if chunk_len > to_read {
            break;
        }
        let mut crlf = [0u8; 2];
        if reader.read_exact(&mut crlf).is_err() {
            break;
        }
    }
    out
}

fn read_complete_agy_body(
    reader: &mut impl BufRead,
    content_length: Option<usize>,
    chunked: bool,
    max_bytes: usize,
) -> io::Result<Vec<u8>> {
    let invalid = |detail| io::Error::new(io::ErrorKind::InvalidData, detail);
    let mut body = Vec::new();
    if chunked {
        loop {
            let mut line = String::new();
            read_bounded_agy_line(reader, &mut line)?;
            let size = line
                .strip_suffix("\r\n")
                .and_then(|line| line.split(';').next())
                .and_then(|size| usize::from_str_radix(size.trim(), 16).ok())
                .ok_or_else(|| invalid("incomplete or invalid chunk size"))?;
            if size == 0 {
                let mut trailer_bytes = 0;
                loop {
                    line.clear();
                    trailer_bytes += read_bounded_agy_line(reader, &mut line)?;
                    if line == "\r\n" {
                        return Ok(body);
                    }
                    if !line.ends_with("\r\n") || trailer_bytes > MAX_AGY_HEADER_SECTION_BYTES {
                        return Err(invalid("incomplete or oversized chunk trailers"));
                    }
                }
            }
            let Some(end) = body.len().checked_add(size).filter(|end| *end <= max_bytes) else {
                return Err(invalid("response body exceeds its limit"));
            };
            let start = body.len();
            body.resize(end, 0);
            reader.read_exact(&mut body[start..])?;
            let mut boundary = [0; 2];
            reader.read_exact(&mut boundary)?;
            if boundary != *b"\r\n" {
                return Err(invalid("invalid chunk boundary"));
            }
        }
    }
    if let Some(size) = content_length {
        if size > max_bytes {
            return Err(invalid("response body exceeds its limit"));
        }
        body.resize(size, 0);
        reader.read_exact(&mut body)?;
    } else {
        reader.take(max_bytes as u64 + 1).read_to_end(&mut body)?;
        if body.len() > max_bytes {
            return Err(invalid("response body exceeds its limit"));
        }
    }
    Ok(body)
}

#[derive(Clone, Copy)]
enum ResponseMode {
    Bounded,
    Complete,
    #[cfg(feature = "trajectory-delete")]
    StatusOnly,
}

/// Delivery evidence when a loopback RPC cannot return an HTTP response.
#[derive(Debug, PartialEq, Eq)]
pub enum RequestFailure {
    NotSubmitted(String),
    Unconfirmed(String),
}

impl std::fmt::Display for RequestFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotSubmitted(reason) | Self::Unconfirmed(reason) => f.write_str(reason),
        }
    }
}

/// POST a JSON body to `127.0.0.1:port`, returning the status code, status line, and body.
/// `check_target` runs before connecting and again before sending any request bytes.
pub fn post_loopback(
    port: u16,
    csrf: &str,
    procedure: &str,
    body: &str,
    limits: Limits,
    check_target: impl Fn(&SocketAddr) -> io::Result<()>,
) -> Result<(u16, String, String), String> {
    post(
        port,
        Some(csrf),
        procedure,
        body,
        limits,
        ResponseMode::Bounded,
        check_target,
    )
    .map_err(|error| error.to_string())
}

/// Send a mutating RPC whose response must be complete before confirmation.
pub(crate) fn post_control(
    port: u16,
    csrf: &str,
    procedure: &str,
    body: &str,
    limits: Limits,
    check_target: impl Fn(&SocketAddr) -> io::Result<()>,
) -> Result<(u16, String, String), RequestFailure> {
    post(
        port,
        Some(csrf),
        procedure,
        body,
        limits,
        ResponseMode::Complete,
        check_target,
    )
}

/// Send a Connect RPC and read only its HTTP status and headers.
#[cfg(feature = "trajectory-delete")]
pub(crate) fn post_connect_status(
    port: u16,
    csrf: Option<&str>,
    procedure: &str,
    body: &str,
    timeout: Duration,
    check_target: impl Fn(&SocketAddr) -> io::Result<()>,
) -> Result<u16, String> {
    let limits = Limits {
        timeout,
        overall_timeout: timeout,
        max_body_bytes: 0,
    };
    post(
        port,
        csrf,
        procedure,
        body,
        limits,
        ResponseMode::StatusOnly,
        check_target,
    )
    .map(|(code, _, _)| code)
    .map_err(|error| error.to_string())
}

fn post(
    port: u16,
    csrf: Option<&str>,
    procedure: &str,
    body: &str,
    limits: Limits,
    mode: ResponseMode,
    check_target: impl Fn(&SocketAddr) -> io::Result<()>,
) -> Result<(u16, String, String), RequestFailure> {
    use RequestFailure::{NotSubmitted, Unconfirmed};
    let Limits {
        timeout,
        overall_timeout: overall,
        max_body_bytes,
    } = limits;
    let deadline = Instant::now() + overall;
    let host = format!("127.0.0.1:{port}");
    // `procedure` and `csrf` are written into the request line and a header: a CR, LF or space
    // would end that field and let the caller add headers or a second request.
    for (what, value) in [("procedure", Some(procedure)), ("csrf token", csrf)] {
        if value.is_some_and(|v| v.bytes().any(|b| b.is_ascii_control() || b == b' ')) {
            return Err(NotSubmitted(format!(
                "antigravity revert {what} is not a single header-safe token"
            )));
        }
    }
    let csrf_header = csrf.map_or_else(String::new, |csrf| {
        format!("x-codeium-csrf-token: {csrf}\r\n")
    });
    let protocol_header = match mode {
        #[cfg(feature = "trajectory-delete")]
        ResponseMode::StatusOnly => "Connect-Protocol-Version: 1\r\n",
        _ => "",
    };
    let strict = !matches!(mode, ResponseMode::Bounded);
    let request = format!(
        "POST {procedure} HTTP/1.1\r\n\
         Host: {host}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         {protocol_header}{csrf_header}\r\n\
         {body}",
        body.len()
    );
    let target = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let operation_timeout = || {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            Err(NotSubmitted("antigravity request deadline exceeded".into()))
        } else {
            Ok(timeout.min(remaining))
        }
    };
    check_target(&target).map_err(|err| NotSubmitted(err.to_string()))?;
    let mut stream = TcpStream::connect_timeout(&target, operation_timeout()?).map_err(|err| {
        NotSubmitted(format!(
            "antigravity revert connect to {host} failed: {err}"
        ))
    })?;
    stream
        .set_write_timeout(Some(operation_timeout()?))
        .map_err(|err| NotSubmitted(format!("antigravity revert write timeout failed: {err}")))?;
    check_target(&target).map_err(|err| NotSubmitted(err.to_string()))?;
    stream
        .write_all(request.as_bytes())
        .map_err(|err| Unconfirmed(format!("antigravity revert write to {host} failed: {err}")))?;
    let mut reader = std::io::BufReader::new(DeadlineReader {
        inner: stream,
        deadline,
        timeout,
        expired: std::cell::Cell::new(false),
    });
    let mut status = String::new();
    read_bounded_agy_line(&mut reader, &mut status)
        .map_err(|err| Unconfirmed(format!("antigravity revert read from {host} failed: {err}")))?;
    // A server that closes without answering is not an HTTP "status 0".
    let mut status_fields = status.split_whitespace();
    let protocol = status_fields.next();
    let code = status_fields.next().and_then(|raw| raw.parse::<u16>().ok());
    if code.is_none()
        || (strict
            && (!matches!(protocol, Some("HTTP/1.1" | "HTTP/1.0")) || !status.ends_with("\r\n")))
    {
        return Err(Unconfirmed(format!(
            "antigravity revert read from {host} returned no valid HTTP status line"
        )));
    }
    let mut header_bytes = status.len();
    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    loop {
        let mut line = String::new();
        match read_bounded_agy_line(&mut reader, &mut line) {
            Ok(0) if strict => {
                return Err(Unconfirmed(format!(
                    "antigravity response from {host} has incomplete headers"
                )));
            }
            Ok(0) => break,
            Ok(read) => {
                if strict && !line.ends_with("\r\n") {
                    return Err(Unconfirmed(format!(
                        "antigravity response from {host} has incomplete headers"
                    )));
                }
                header_bytes += read;
                if header_bytes > MAX_AGY_HEADER_SECTION_BYTES {
                    return Err(Unconfirmed(format!(
                        "antigravity revert response headers from {host} are too long"
                    )));
                }
                if line == "\r\n" || line == "\n" {
                    break;
                }
                if let Some((name, value)) = line.split_once(':') {
                    let name = name.trim();
                    let value = value.trim();
                    if name.eq_ignore_ascii_case("content-length") {
                        let length = value.parse::<usize>().ok();
                        if strict
                            && (length.is_none()
                                || content_length.is_some_and(|seen| Some(seen) != length))
                        {
                            return Err(Unconfirmed(format!(
                                "antigravity response from {host} has invalid content length"
                            )));
                        }
                        content_length = length;
                    } else if name.eq_ignore_ascii_case("transfer-encoding") {
                        if strict && (!value.eq_ignore_ascii_case("chunked") || is_chunked) {
                            return Err(Unconfirmed(format!(
                                "antigravity response from {host} has unsupported transfer encoding"
                            )));
                        }
                        is_chunked |= value.to_ascii_lowercase().contains("chunked");
                    }
                }
            }
            Err(err) if reader.get_ref().expired.get() => {
                return Err(Unconfirmed(format!(
                    "antigravity revert read from {host} failed: {err}"
                )));
            }
            Err(err) if err.kind() == std::io::ErrorKind::InvalidData => {
                return Err(Unconfirmed(format!(
                    "antigravity revert read from {host} failed: {err}"
                )));
            }
            Err(err) if strict => {
                return Err(Unconfirmed(format!(
                    "antigravity revert read from {host} failed: {err}"
                )));
            }
            Err(_) => break,
        }
    }
    if strict && is_chunked && content_length.is_some() {
        return Err(Unconfirmed(format!(
            "antigravity response from {host} has conflicting body framing"
        )));
    }
    let resp_bytes = if matches!(mode, ResponseMode::Complete) {
        read_complete_agy_body(&mut reader, content_length, is_chunked, max_body_bytes).map_err(
            |err| {
                Unconfirmed(format!(
                    "antigravity response from {host} is incomplete: {err}"
                ))
            },
        )?
    } else if max_body_bytes == 0 {
        Vec::new()
    } else if is_chunked {
        read_agy_chunked_body(&mut reader, max_body_bytes)
    } else {
        let max_body = content_length.unwrap_or(max_body_bytes).min(max_body_bytes);
        let mut buf = Vec::new();
        if max_body > 0 {
            let _ = (&mut reader).take(max_body as u64).read_to_end(&mut buf);
        }
        buf
    };
    if reader.get_ref().expired.get() {
        return Err(Unconfirmed(format!(
            "antigravity revert read from {host} exceeded its {overall:?} deadline"
        )));
    }
    let resp_body = String::from_utf8_lossy(&resp_bytes).into_owned();
    Ok((code.unwrap_or(0), status.trim().to_string(), resp_body))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn posts_the_native_request_to_the_checked_target() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let timeout = Duration::from_secs(2);
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream.set_read_timeout(Some(timeout)).unwrap();
            let expected = format!(
                "POST /sample HTTP/1.1\r\nHost: {address}\r\nContent-Type: application/json\r\n\
                 Content-Length: 4\r\nConnection: close\r\nx-codeium-csrf-token: fixture\r\n\r\n\"é\""
            );
            let mut request = vec![0; expected.len()];
            stream.read_exact(&mut request).unwrap();
            assert_eq!(request, expected.as_bytes());
            stream
                .write_all(b"HTTP/1.1 429 Too Many Requests \r\nContent-Length: 4\r\n\r\nwait")
                .unwrap();
        });
        let response = post_loopback(
            address.port(),
            "fixture",
            "/sample",
            "\"é\"",
            Limits::new(timeout, 2),
            |target| {
                assert_eq!(*target, address);
                Ok(())
            },
        )
        .unwrap();
        server.join().unwrap();
        assert_eq!(
            response,
            (429, "HTTP/1.1 429 Too Many Requests".into(), "wa".into())
        );
    }
}
