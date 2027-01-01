use super::*;
use std::ops::Deref;
use std::os::unix::net::UnixListener;
use std::thread::JoinHandle;

/// A client frame as the server saw it.
#[derive(Debug, Clone)]
pub struct Received {
    pub masked: bool,
    pub opcode: u8,
    pub payload: Vec<u8>,
}

impl Received {
    pub fn json(&self) -> Value {
        serde_json::from_slice(&self.payload).expect("client text frame is JSON")
    }
}

pub struct ServerConn {
    stream: UnixStream,
    rbuf: Vec<u8>,
    pub log: Vec<Received>,
}

impl ServerConn {
    /// Complete the upgrade with a correct `Sec-WebSocket-Accept`.
    pub fn handshake(&mut self) {
        let key = self.read_upgrade_request();
        let accept = compute_accept_key(&key);
        self.write_raw(
            format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
                 Connection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            )
            .as_bytes(),
        );
    }

    /// Read and validate the client's upgrade request; returns its `Sec-WebSocket-Key`.
    pub fn read_upgrade_request(&mut self) -> String {
        let request = read_http_headers(&mut self.stream).expect("upgrade request");
        let mut lines = request.split("\r\n");
        assert_eq!(lines.next(), Some("GET / HTTP/1.1"));
        let header = |name: &str| -> String {
            request
                .split("\r\n")
                .find_map(|l| {
                    let (n, v) = l.split_once(':')?;
                    n.trim()
                        .eq_ignore_ascii_case(name)
                        .then(|| v.trim().to_string())
                })
                .unwrap_or_else(|| panic!("missing header {name}"))
        };
        assert_eq!(header("Host"), "localhost");
        assert_eq!(header("Upgrade"), "websocket");
        assert_eq!(header("Connection"), "Upgrade");
        assert_eq!(header("Sec-WebSocket-Version"), "13");
        let key = header("Sec-WebSocket-Key");
        assert_eq!(BASE64.decode(&key).expect("base64 key").len(), 16);
        key
    }

    pub fn write_raw(&mut self, bytes: &[u8]) {
        // The client may already have hung up (timeout tests); its verdict is what counts.
        let _ = self
            .stream
            .write_all(bytes)
            .and_then(|()| self.stream.flush());
    }

    /// Send one unmasked server frame (the length form follows the payload size).
    pub fn send_frame(&mut self, fin: bool, opcode: u8, payload: &[u8]) {
        let mut out = Vec::new();
        append_server_frame(&mut out, fin, opcode, payload);
        self.write_raw(&out);
    }

    pub fn send_text(&mut self, text: &str) {
        self.send_frame(true, OP_TEXT, text.as_bytes());
    }

    /// Coalesce multiple complete text frames into one write.
    pub fn send_text_batch(&mut self, messages: &[&str]) {
        let mut out = Vec::new();
        for message in messages {
            append_server_frame(&mut out, true, OP_TEXT, message.as_bytes());
        }
        self.write_raw(&out);
    }

    /// Read one client frame (independent of the production encoder) and log it.
    pub fn read_client_frame(&mut self) -> Option<Received> {
        loop {
            if let Some((received, used)) = parse_client_frame(&self.rbuf) {
                self.rbuf.drain(..used);
                self.log.push(received.clone());
                return Some(received);
            }
            let mut chunk = [0u8; 4096];
            match self.stream.read(&mut chunk) {
                Ok(0) | Err(_) => return None,
                Ok(n) => self.rbuf.extend_from_slice(&chunk[..n]),
            }
        }
    }

    /// Read the next client text frame as JSON, skipping nothing.
    pub fn expect_json(&mut self) -> Value {
        let frame = self.read_client_frame().expect("client frame");
        assert_eq!(frame.opcode, OP_TEXT, "expected a text frame");
        frame.json()
    }

    /// Block until the client disconnects.
    pub fn drain_until_eof(&mut self) {
        while self.read_client_frame().is_some() {}
    }
}

fn append_server_frame(out: &mut Vec<u8>, fin: bool, opcode: u8, payload: &[u8]) {
    out.push(if fin { 0x80 } else { 0 } | opcode);
    if payload.len() < 126 {
        out.push(payload.len() as u8);
    } else if let Ok(n) = u16::try_from(payload.len()) {
        out.push(126);
        out.extend_from_slice(&n.to_be_bytes());
    } else {
        out.push(127);
        out.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    out.extend_from_slice(payload);
}

fn parse_client_frame(buf: &[u8]) -> Option<(Received, usize)> {
    if buf.len() < 2 {
        return None;
    }
    assert_eq!(buf[0] & 0x80, 0x80, "client frames are single (FIN) frames");
    let opcode = buf[0] & 0x0F;
    let masked = buf[1] & 0x80 != 0;
    let mut pos = 2;
    let mut len = (buf[1] & 0x7F) as usize;
    if len == 126 {
        if buf.len() < 4 {
            return None;
        }
        len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
        pos = 4;
    } else if len == 127 {
        if buf.len() < 10 {
            return None;
        }
        len = u64::from_be_bytes(buf[2..10].try_into().unwrap()) as usize;
        pos = 10;
    }
    let mut mask = [0u8; 4];
    if masked {
        if buf.len() < pos + 4 {
            return None;
        }
        mask.copy_from_slice(&buf[pos..pos + 4]);
        pos += 4;
    }
    if buf.len() < pos + len {
        return None;
    }
    let mut payload = buf[pos..pos + len].to_vec();
    if masked {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= mask[i & 3];
        }
    }
    Some((
        Received {
            masked,
            opcode,
            payload,
        },
        pos + len,
    ))
}

/// Run a script against the first connection on an already bound test listener. Own the wrapper
/// for the lifetime of the server so a caller can keep its socket registration in scope.
pub fn serve(
    listener: impl Deref<Target = UnixListener> + Send + 'static,
    script: impl FnOnce(&mut ServerConn) + Send + 'static,
) -> JoinHandle<Vec<Received>> {
    std::thread::spawn(move || {
        // Bounded, so a client that never connects fails the test instead of hanging it.
        listener
            .set_nonblocking(true)
            .expect("nonblocking listener");
        let give_up = Instant::now() + Duration::from_secs(3);
        let stream = loop {
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    assert!(
                        Instant::now() < give_up,
                        "no client connected to the fake server"
                    );
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(e) => panic!("accept: {e}"),
            }
        };
        stream.set_nonblocking(false).expect("blocking stream");
        stream
            .set_read_timeout(Some(Duration::from_secs(15)))
            .expect("server read timeout");
        let mut conn = ServerConn {
            stream,
            rbuf: Vec::new(),
            log: Vec::new(),
        };
        script(&mut conn);
        conn.log
    })
}
