//! The WebSocket client the RD Gateway transport rides (RFC 6455): the upgrade request, the
//! check of the server's 101 response, and the frame reader and writer. No extension and no
//! subprotocol is offered. The requests of the gateway's other transport, over two connections, are
//! built here too, with the same headers and no upgrade, and the cookies its first connection was
//! given are kept here for them ([`HttpCookies`]).
//!
//! [`FrameDecoder`] reads the server's frames from bytes in any split. Payload of binary frames
//! goes to the caller as it arrives, so a frame of any length is never held whole.

/// The GUID a server appends to the key before hashing it (RFC 6455 section 1.3).
const ACCEPT_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// The most bytes of an upgrade response read while looking for the end of its header.
pub const MAX_UPGRADE_RESPONSE_LEN: usize = 16 * 1024;

/// The longest payload a control frame carries (RFC 6455 section 5.5).
const MAX_CONTROL_PAYLOAD: u8 = 125;

/// The opcode of a continuation frame.
const OPCODE_CONTINUATION: u8 = 0x0;
/// The opcode of a text frame.
const OPCODE_TEXT: u8 = 0x1;
/// The opcode of a binary frame.
pub const OPCODE_BINARY: u8 = 0x2;
/// The opcode of a close frame.
pub const OPCODE_CLOSE: u8 = 0x8;
/// The opcode of a ping frame.
const OPCODE_PING: u8 = 0x9;
/// The opcode of a pong frame.
pub const OPCODE_PONG: u8 = 0xA;

/// `bytes` in base64 with padding (RFC 4648 section 4).
pub fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let group = u32::from(chunk[0]) << 16
            | u32::from(chunk.get(1).copied().unwrap_or(0)) << 8
            | u32::from(chunk.get(2).copied().unwrap_or(0));
        for position in 0..4 {
            if position <= chunk.len() {
                let index = (group >> (18 - 6 * position)) & 0x3F;
                out.push(char::from(ALPHABET[index as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// The bytes `text` holds in base64 with padding (RFC 4648 section 4). `None` for anything else.
pub fn base64_decode(text: &str) -> Option<Vec<u8>> {
    let sextet = |b: u8| -> Option<u32> {
        let index = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        Some(u32::from(index))
    };
    let digits = text
        .strip_suffix("==")
        .or_else(|| text.strip_suffix('='))
        .unwrap_or(text);
    if !text.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::with_capacity(digits.len() * 3 / 4);
    for chunk in digits.as_bytes().chunks(4) {
        let mut group = 0;
        for b in chunk {
            group = group << 6 | sextet(*b)?;
        }
        group <<= 6 * (4 - chunk.len());
        let [_, bytes @ ..] = group.to_be_bytes();
        let (kept, spare) = bytes.split_at(chunk.len() - 1);
        if spare.iter().any(|b| *b != 0) {
            return None;
        }
        out.extend_from_slice(kept);
    }
    Some(out)
}

/// The `Sec-WebSocket-Accept` value a server derives from `key` (RFC 6455 section 4.2.2).
pub fn accept_for(key: &str) -> String {
    let mut context = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA1_FOR_LEGACY_USE_ONLY);
    context.update(key.as_bytes());
    context.update(ACCEPT_GUID.as_bytes());
    base64(context.finish().as_ref())
}

/// A request to the RD Gateway (MS-TSGU 3.3.5.1), and the headers it is told apart by.
#[derive(Debug, Clone, Copy)]
pub enum RequestKind<'a> {
    /// `RDG_OUT_DATA` that asks for a WebSocket, with this `Sec-WebSocket-Key`.
    Upgrade { key: &'a str },
    /// `RDG_OUT_DATA` that does not.
    #[cfg(test)]
    Out,
    /// `RDG_IN_DATA` with an empty body, which signs the IN connection in, with `cookies`.
    InSignIn { cookies: &'a HttpCookies },
    /// `RDG_IN_DATA` whose chunked body the client's packets are, with `cookies`.
    InData { cookies: &'a HttpCookies },
}

/// How a request to the RD Gateway authenticates (MS-TSGU 3.3.5.1).
#[derive(Debug, Clone, Copy)]
pub enum UpgradeAuth<'a> {
    /// With a PAA cookie later, in the tunnel create: `RDG-Auth-Scheme: PAA`.
    Paa,
    /// Not at all: the request that asks the server which schemes it offers.
    Unauthenticated,
    /// With this `Authorization` header value.
    Authorization(&'a str),
}

/// The request `kind` names (MS-TSGU 3.3.5.1): its method on `/remoteDesktopGateway/`, accepting
/// `*/*` and disallowing caching, with the one header `auth` adds.
/// `host` is the `Host` header's value, and `connection_id` the GUID of `RDG-Connection-Id`, without braces. `correlation_id`, a GUID without braces, adds
/// `RDG-Correlation-Id` (MS-TSGU 2.2.3.2.2) after `RDG-Connection-Id`, and `user_id`, a user's
/// name, adds `RDG-User-Id` (MS-TSGU 2.2.3.2.3) after that. The cookies in `kind`, where there are
/// any, add `Cookie` at the end.
pub fn gateway_request(
    kind: RequestKind<'_>,
    host: &str,
    connection_id: &str,
    correlation_id: Option<&str>,
    user_id: Option<&str>,
    auth: UpgradeAuth<'_>,
) -> Vec<u8> {
    let auth = match auth {
        UpgradeAuth::Paa => "RDG-Auth-Scheme: PAA\r\n".to_string(),
        UpgradeAuth::Unauthenticated => String::new(),
        UpgradeAuth::Authorization(value) => format!("Authorization: {value}\r\n"),
    };
    let correlation = correlation_id
        .map(|id| format!("RDG-Correlation-Id: {{{id}}}\r\n"))
        .unwrap_or_default();
    let user = user_id
        .map(|name| {
            let name: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
            format!("RDG-User-Id: {}\r\n", base64(&name))
        })
        .unwrap_or_default();
    let (method, transport, cookies) = match kind {
        RequestKind::Upgrade { key } => (
            "RDG_OUT_DATA",
            format!(
                "Connection: Upgrade\r\n\
                 Upgrade: websocket\r\n\
                 Sec-WebSocket-Version: 13\r\n\
                 Sec-WebSocket-Key: {key}\r\n"
            ),
            None,
        ),
        #[cfg(test)]
        RequestKind::Out => ("RDG_OUT_DATA", String::new(), None),
        RequestKind::InSignIn { cookies } => (
            "RDG_IN_DATA",
            "Content-Length: 0\r\n".to_string(),
            Some(cookies),
        ),
        RequestKind::InData { cookies } => (
            "RDG_IN_DATA",
            "Transfer-Encoding: chunked\r\n".to_string(),
            Some(cookies),
        ),
    };
    let mut request = format!(
        "{method} /remoteDesktopGateway/ HTTP/1.1\r\n\
         Host: {host}\r\n\
         Accept: */*\r\n\
         Cache-Control: no-cache\r\n\
         Pragma: no-cache\r\n\
         {transport}\
         RDG-Connection-Id: {{{connection_id}}}\r\n\
         {correlation}\
         {user}\
         {auth}"
    )
    .into_bytes();
    if let Some(cookies) = cookies {
        cookies.write_header(&mut request);
    }
    request.extend_from_slice(b"\r\n");
    request
}

/// The most cookies kept, and the most bytes in the name and value of one: what RFC 6265 section 6.1
/// asks a client to have room for.
const MAX_COOKIES: usize = 50;
const MAX_COOKIE_LEN: usize = 4096;

/// The cookies responses set (RFC 6265), for the requests on the gateway's other connection.
#[derive(Default)]
pub struct HttpCookies {
    pairs: Vec<(Vec<u8>, Vec<u8>)>,
}

impl HttpCookies {
    /// Keep the cookies of the response whose whole header is at the front of `buf`.
    pub fn collect(&mut self, buf: &[u8]) {
        let Ok(Some(header)) = ResponseHeader::read(buf) else {
            return;
        };
        for (name, value) in header.fields() {
            if name.eq_ignore_ascii_case(b"Set-Cookie") {
                self.set(value);
            }
        }
    }

    fn set(&mut self, set_cookie: &[u8]) {
        if set_cookie
            .iter()
            .any(|b| b.is_ascii_control() && *b != b'\t')
        {
            return;
        }
        let pair = set_cookie.split(|b| *b == b';').next().unwrap_or_default();
        let Some(equals) = pair.iter().position(|b| *b == b'=') else {
            return;
        };
        let (name, value) = (pair[..equals].trim_ascii(), pair[equals + 1..].trim_ascii());
        if name.is_empty() || name.len() + value.len() > MAX_COOKIE_LEN {
            return;
        }
        match self.pairs.iter().position(|(set, _)| set == name) {
            Some(at) => self.pairs[at].1 = value.to_vec(),
            None if self.pairs.len() < MAX_COOKIES => {
                self.pairs.push((name.to_vec(), value.to_vec()));
            }
            None => {}
        }
    }

    /// Append the `Cookie` header that returns them, and nothing where there are none.
    pub fn write_header(&self, out: &mut Vec<u8>) {
        for (at, (name, value)) in self.pairs.iter().enumerate() {
            out.extend_from_slice(if at == 0 { b"Cookie: " } else { b"; " });
            out.extend_from_slice(name);
            out.push(b'=');
            out.extend_from_slice(value);
        }
        if !self.pairs.is_empty() {
            out.extend_from_slice(b"\r\n");
        }
    }
}

impl std::fmt::Debug for HttpCookies {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "HttpCookies({})", self.pairs.len())
    }
}

/// Why the RD Gateway's answer to an HTTP request is not the one that opens the transport.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpgradeError {
    /// No end of header within the first 16 KiB.
    TooLong,
    /// The bytes do not start with an HTTP/1.x status line.
    NotHttp,
    /// The server answered with another status than the request needs: 101, or 200 with a body the
    /// gateway's packets can follow in, to the first request, and 200 to the one on the second
    /// connection.
    Status(u16),
    /// A 101 response that RFC 6455 section 4.1 does not admit.
    NotWebSocket(&'static str),
}

impl std::fmt::Display for UpgradeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            UpgradeError::TooLong => write!(
                f,
                "the response header is longer than {MAX_UPGRADE_RESPONSE_LEN} bytes"
            ),
            UpgradeError::NotHttp => f.write_str("the response is not HTTP"),
            UpgradeError::Status(status) => write!(f, "the server answered HTTP {status}"),
            UpgradeError::NotWebSocket(reason) => {
                write!(f, "the 101 response is not a WebSocket upgrade: {reason}")
            }
        }
    }
}

impl std::error::Error for UpgradeError {}

/// Check the server's answer to the upgrade request at the front of `buf`. `Ok(None)` means the
/// header has not ended yet; `Ok(Some(n))` means a valid upgrade whose header is the first `n`
/// bytes, so WebSocket frames start at `buf[n..]`. `expected_accept` is `accept_for` the key
/// that was sent.
pub fn parse_upgrade_response(
    buf: &[u8],
    expected_accept: &str,
) -> Result<Option<usize>, UpgradeError> {
    let Some(header) = ResponseHeader::read(buf)? else {
        return Ok(None);
    };
    if header.status != 101 {
        return Err(UpgradeError::Status(header.status));
    }

    let mut upgrade = false;
    let mut connection = false;
    let mut accept = false;
    for (name, value) in header.fields() {
        if name.eq_ignore_ascii_case(b"Upgrade") {
            upgrade |= value.eq_ignore_ascii_case(b"websocket");
        } else if name.eq_ignore_ascii_case(b"Connection") {
            connection |= has_token(value, b"upgrade");
        } else if name.eq_ignore_ascii_case(b"Sec-WebSocket-Accept") {
            if value != expected_accept.as_bytes() {
                return Err(UpgradeError::NotWebSocket(
                    "Sec-WebSocket-Accept does not match the key",
                ));
            }
            accept = true;
        } else if name.eq_ignore_ascii_case(b"Sec-WebSocket-Extensions") {
            return Err(UpgradeError::NotWebSocket(
                "the server selected an extension that was not offered",
            ));
        } else if name.eq_ignore_ascii_case(b"Sec-WebSocket-Protocol") {
            return Err(UpgradeError::NotWebSocket(
                "the server selected a subprotocol that was not offered",
            ));
        }
    }
    if !upgrade {
        return Err(UpgradeError::NotWebSocket("no Upgrade: websocket header"));
    }
    if !connection {
        return Err(UpgradeError::NotWebSocket("no Connection: Upgrade header"));
    }
    if !accept {
        return Err(UpgradeError::NotWebSocket("no Sec-WebSocket-Accept header"));
    }
    Ok(Some(header.len))
}

pub(crate) struct ResponseHeader<'a> {
    pub(crate) status: u16,
    pub(crate) len: usize,
    lines: &'a [u8],
}

impl<'a> ResponseHeader<'a> {
    pub(crate) fn read(buf: &'a [u8]) -> Result<Option<Self>, UpgradeError> {
        let window = &buf[..buf.len().min(MAX_UPGRADE_RESPONSE_LEN)];
        let Some(end) = window.windows(4).position(|w| w == b"\r\n\r\n") else {
            return if buf.len() >= MAX_UPGRADE_RESPONSE_LEN {
                Err(UpgradeError::TooLong)
            } else {
                Ok(None)
            };
        };
        let mut header = Self {
            status: 0,
            len: end + 4,
            lines: &buf[..end],
        };
        header.status = header
            .lines()
            .next()
            .and_then(parse_status_line)
            .ok_or(UpgradeError::NotHttp)?;
        Ok(Some(header))
    }

    fn lines(&self) -> impl Iterator<Item = &'a [u8]> + use<'a> {
        self.lines
            .split(|b| *b == b'\n')
            .map(|line| line.strip_suffix(b"\r").unwrap_or(line))
    }

    pub(crate) fn fields(&self) -> impl Iterator<Item = (&'a [u8], &'a [u8])> + use<'a> {
        self.lines().skip(1).filter_map(|line| {
            let colon = line.iter().position(|b| *b == b':')?;
            Some((&line[..colon], line[colon + 1..].trim_ascii()))
        })
    }
}

fn has_token(value: &[u8], token: &[u8]) -> bool {
    value
        .split(|b| *b == b',')
        .any(|member| member.trim_ascii().eq_ignore_ascii_case(token))
}

const MAX_UNAUTHORIZED_BODY_LEN: usize = 64 * 1024;

/// A 401 answer to the upgrade request: what it asks for, and where the next response starts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unauthorized {
    /// The length of the header, the empty line included.
    pub header_len: usize,
    /// How many body bytes follow the header, when another request can follow on this
    /// connection. `None` when the server closes it, or gives no `Content-Length` of at most
    /// 64 KiB.
    pub body_len: Option<usize>,
    challenges: Vec<String>,
}

impl Unauthorized {
    /// What follows `scheme` in the `WWW-Authenticate` challenge that names it, empty for a
    /// challenge that is the scheme alone. `None` when no challenge names it.
    pub fn challenge(&self, scheme: &str) -> Option<&str> {
        self.challenges.iter().find_map(|challenge| {
            let (name, rest) = challenge.split_once(' ').unwrap_or((challenge, ""));
            name.eq_ignore_ascii_case(scheme).then(|| rest.trim())
        })
    }
}

/// Read a response `parse_upgrade_response` refused with `UpgradeError::Status(401)`. `None`
/// when `buf` holds no whole header of one.
pub fn parse_unauthorized(buf: &[u8]) -> Option<Unauthorized> {
    let header = ResponseHeader::read(buf).ok()??;
    if header.status != 401 {
        return None;
    }
    let mut kept = buf.starts_with(b"HTTP/1.1");
    let mut lengths = Vec::new();
    let mut challenges = Vec::new();
    for (name, value) in header.fields() {
        if name.eq_ignore_ascii_case(b"WWW-Authenticate") {
            challenges.extend(split_list(&String::from_utf8_lossy(value)));
        } else if name.eq_ignore_ascii_case(b"Connection") {
            kept &= !has_token(value, b"close");
        } else if name.eq_ignore_ascii_case(b"Transfer-Encoding") {
            kept = false;
        } else if name.eq_ignore_ascii_case(b"Content-Length") {
            lengths.push(parse_length(value));
        }
    }
    let body_len = match lengths.as_slice() {
        [Some(len)] if kept && *len <= MAX_UNAUTHORIZED_BODY_LEN => Some(*len),
        _ => None,
    };
    Some(Unauthorized {
        header_len: header.len,
        body_len,
        challenges,
    })
}

/// A `Content-Length` value: digits alone (RFC 9110 section 8.6).
fn parse_length(value: &[u8]) -> Option<usize> {
    if !value.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(value).ok()?.parse().ok()
}

fn split_list(value: &str) -> Vec<String> {
    let mut quoted = false;
    let mut escaped = false;
    value
        .split(|c| {
            if escaped {
                escaped = false;
                return false;
            }
            escaped = quoted && c == '\\';
            quoted ^= c == '"';
            c == ',' && !quoted
        })
        .map(|member| member.trim().to_string())
        .collect()
}

/// The status code of an `HTTP/1.x` status line.
fn parse_status_line(line: &[u8]) -> Option<u16> {
    let rest = line.strip_prefix(b"HTTP/1.")?;
    let (version, rest) = rest.split_first()?;
    if !version.is_ascii_digit() {
        return None;
    }
    let rest = rest.strip_prefix(b" ")?;
    let code = rest.get(..3)?;
    if !code.iter().all(u8::is_ascii_digit) || rest.get(3).is_some_and(|b| *b != b' ') {
        return None;
    }
    Some(
        code.iter()
            .fold(0u16, |acc, digit| acc * 10 + u16::from(digit - b'0')),
    )
}

/// Append one final frame with `opcode` and `payload`, masked with `mask` as every client frame
/// is (RFC 6455 section 5.3).
pub fn encode_frame(opcode: u8, payload: &[u8], mask: [u8; 4], out: &mut Vec<u8>) {
    out.reserve(payload.len() + 14);
    out.push(0x80 | opcode);
    match payload.len() {
        #[expect(clippy::cast_possible_truncation, reason = "the arm takes at most 125")]
        len @ 0..=125 => out.push(0x80 | len as u8),
        len @ 126..=0xFFFF => {
            out.push(0x80 | 126);
            #[expect(
                clippy::cast_possible_truncation,
                reason = "the arm takes at most 0xFFFF"
            )]
            out.extend_from_slice(&(len as u16).to_be_bytes());
        }
        len => {
            out.push(0x80 | 127);
            out.extend_from_slice(&(len as u64).to_be_bytes());
        }
    }
    out.extend_from_slice(&mask);
    out.extend(
        payload
            .iter()
            .zip(mask.iter().cycle())
            .map(|(byte, key)| byte ^ key),
    );
}

/// A control frame the server sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Control {
    /// A ping, with the payload the pong echoes.
    Ping(Vec<u8>),
    /// A close frame. [`FrameDecoder`] reads nothing after it.
    Close,
}

/// A frame RFC 6455 does not admit from a server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameError {
    /// A reserved bit is set, and no extension was negotiated (section 5.2).
    ReservedBits,
    /// The frame is masked; a server's frames are not (section 5.1).
    Masked,
    /// A reserved opcode (section 5.2).
    ReservedOpcode(u8),
    /// A control frame that is fragmented or longer than 125 bytes (section 5.5).
    BadControlFrame,
    /// A continuation frame with no message to continue, or a new message inside an unfinished
    /// one (section 5.4).
    BadFragmentation,
    /// A 64-bit payload length with its top bit set (section 5.2).
    LengthOutOfRange,
}

impl std::fmt::Display for FrameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FrameError::ReservedBits => f.write_str("a WebSocket frame sets a reserved bit"),
            FrameError::Masked => f.write_str("the server sent a masked WebSocket frame"),
            FrameError::ReservedOpcode(opcode) => {
                write!(f, "a WebSocket frame has the reserved opcode {opcode:#x}")
            }
            FrameError::BadControlFrame => {
                f.write_str("a WebSocket control frame is fragmented or over 125 bytes")
            }
            FrameError::BadFragmentation => {
                f.write_str("a WebSocket message is fragmented out of order")
            }
            FrameError::LengthOutOfRange => {
                f.write_str("a WebSocket frame length has its top bit set")
            }
        }
    }
}

impl std::error::Error for FrameError {}

/// Where a frame's payload goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Sink {
    /// A binary message: to the caller.
    Data,
    /// A text message or a pong: nowhere.
    Dropped,
    /// A ping or a close: into the control buffer.
    Control(u8),
}

/// The server's WebSocket frames, read from bytes in any split.
#[derive(Debug, Default)]
pub struct FrameDecoder {
    /// The header bytes of the frame being read: two, then the extended length.
    header: [u8; 10],
    header_len: usize,
    /// The payload bytes still to come of the frame being read, and where they go.
    payload: Option<(u64, Sink)>,
    /// The sink of the fragmented data message in progress.
    message: Option<Sink>,
    /// The payload of the control frame being read.
    control: Vec<u8>,
    closed: bool,
    /// The error that ended the stream; every later call returns it.
    failed: Option<FrameError>,
}

impl FrameDecoder {
    /// A decoder at the start of the frame stream.
    pub fn new() -> Self {
        Self::default()
    }

    /// Read `input`: the payload of binary messages is appended to `data`, and each ping or
    /// close to `control`. Bytes after a close frame are not read. After an error nothing more
    /// is read, and every call returns that error.
    pub fn feed(
        &mut self,
        mut input: &[u8],
        data: &mut Vec<u8>,
        control: &mut Vec<Control>,
    ) -> Result<(), FrameError> {
        if let Some(error) = self.failed {
            return Err(error);
        }
        while !self.closed && !input.is_empty() {
            let Some((remaining, sink)) = self.payload else {
                input = match self.read_header(input) {
                    Ok(rest) => rest,
                    Err(error) => {
                        self.failed = Some(error);
                        return Err(error);
                    }
                };
                if let Some((0, sink)) = self.payload {
                    self.finish_frame(sink, control);
                }
                continue;
            };
            let take = usize::try_from(remaining)
                .unwrap_or(usize::MAX)
                .min(input.len());
            let (chunk, rest) = input.split_at(take);
            match sink {
                Sink::Data => data.extend_from_slice(chunk),
                Sink::Dropped => {}
                Sink::Control(_) => self.control.extend_from_slice(chunk),
            }
            input = rest;
            let remaining = remaining - take as u64;
            self.payload = Some((remaining, sink));
            if remaining == 0 {
                self.finish_frame(sink, control);
            }
        }
        Ok(())
    }

    /// Take header bytes from the front of `input`, and once the header is whole set
    /// `self.payload`. Returns the input after the bytes taken.
    fn read_header<'a>(&mut self, mut input: &'a [u8]) -> Result<&'a [u8], FrameError> {
        while let Some((byte, rest)) = input.split_first() {
            self.header[self.header_len] = *byte;
            self.header_len += 1;
            input = rest;

            if self.header_len == 1 && self.header[0] & 0x70 != 0 {
                return Err(FrameError::ReservedBits);
            }
            if self.header_len < 2 {
                continue;
            }
            if self.header[1] & 0x80 != 0 {
                return Err(FrameError::Masked);
            }
            let len7 = self.header[1] & 0x7F;
            let extended = match len7 {
                126 => 2,
                127 => 8,
                _ => 0,
            };
            if self.header_len < 2 + extended {
                continue;
            }
            let len = match extended {
                0 => u64::from(len7),
                2 => u64::from(u16::from_be_bytes([self.header[2], self.header[3]])),
                _ => {
                    let mut be = [0u8; 8];
                    be.copy_from_slice(&self.header[2..10]);
                    u64::from_be_bytes(be)
                }
            };
            if len >> 63 != 0 {
                return Err(FrameError::LengthOutOfRange);
            }
            let fin = self.header[0] & 0x80 != 0;
            let opcode = self.header[0] & 0x0F;
            let sink = self.sink_for(opcode, fin, len7)?;
            self.header_len = 0;
            self.payload = Some((len, sink));
            break;
        }
        Ok(input)
    }

    /// Where the payload of a frame with this header goes, tracking message fragmentation.
    fn sink_for(&mut self, opcode: u8, fin: bool, len7: u8) -> Result<Sink, FrameError> {
        if opcode & 0x8 != 0 {
            if !fin || len7 > MAX_CONTROL_PAYLOAD {
                return Err(FrameError::BadControlFrame);
            }
            return match opcode {
                OPCODE_CLOSE | OPCODE_PING => Ok(Sink::Control(opcode)),
                OPCODE_PONG => Ok(Sink::Dropped),
                _ => Err(FrameError::ReservedOpcode(opcode)),
            };
        }
        let sink = match (opcode, self.message) {
            (OPCODE_CONTINUATION, Some(sink)) => sink,
            (OPCODE_BINARY, None) => Sink::Data,
            (OPCODE_TEXT, None) => {
                tracing::debug!("dropping a WebSocket text message from the RD Gateway");
                Sink::Dropped
            }
            (OPCODE_CONTINUATION | OPCODE_BINARY | OPCODE_TEXT, _) => {
                return Err(FrameError::BadFragmentation);
            }
            _ => return Err(FrameError::ReservedOpcode(opcode)),
        };
        self.message = (!fin).then_some(sink);
        Ok(sink)
    }

    /// The frame's last payload byte was read.
    fn finish_frame(&mut self, sink: Sink, control: &mut Vec<Control>) {
        self.payload = None;
        match sink {
            Sink::Control(OPCODE_PING) => {
                control.push(Control::Ping(std::mem::take(&mut self.control)));
            }
            Sink::Control(_) => {
                self.control.clear();
                self.closed = true;
                control.push(Control::Close);
            }
            Sink::Data | Sink::Dropped => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    /// RFC 4648 section 10.
    #[test]
    fn base64_matches_the_rfc_4648_vectors() {
        let vectors = [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ];
        for (plain, encoded) in vectors {
            assert_eq!(base64(plain.as_bytes()), encoded);
        }
        assert_eq!(base64(&[0xFB, 0xFF, 0xFE]), "+//+");
    }

    /// RFC 6455 section 1.3's worked example.
    #[test]
    fn accept_matches_the_rfc_6455_example() {
        assert_eq!(
            accept_for("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    /// The request mstsc sends for PAA (#613): the `RDG_OUT_DATA` method, the WebSocket
    /// upgrade, `RDG-Auth-Scheme: PAA`, and no `Authorization` header. MS-TSGU 3.3.5.1 adds the
    /// accept type and the two headers that disallow caching.
    #[test]
    fn the_upgrade_request_is_rdg_out_data_with_the_paa_scheme() {
        let request = gateway_request(
            RequestKind::Upgrade {
                key: "dGhlIHNhbXBsZSBub25jZQ==",
            },
            "gw.example",
            "0f8fad5b-d9cb-469f-a165-70867728950e",
            None,
            None,
            UpgradeAuth::Paa,
        );
        assert_eq!(
            String::from_utf8(request).unwrap(),
            "RDG_OUT_DATA /remoteDesktopGateway/ HTTP/1.1\r\n\
             Host: gw.example\r\n\
             Accept: */*\r\n\
             Cache-Control: no-cache\r\n\
             Pragma: no-cache\r\n\
             Connection: Upgrade\r\n\
             Upgrade: websocket\r\n\
             Sec-WebSocket-Version: 13\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             RDG-Connection-Id: {0f8fad5b-d9cb-469f-a165-70867728950e}\r\n\
             RDG-Auth-Scheme: PAA\r\n\
             \r\n"
        );
    }

    /// A correlation id adds `RDG-Correlation-Id` in braces, after `RDG-Connection-Id`, and
    /// changes nothing else.
    #[test]
    fn a_correlation_id_adds_its_header_after_the_connection_id() {
        let request = gateway_request(
            RequestKind::Upgrade {
                key: "dGhlIHNhbXBsZSBub25jZQ==",
            },
            "gw.example",
            "0f8fad5b-d9cb-469f-a165-70867728950e",
            Some("f81d4fae-7dec-11d0-a765-00a0c91e6bf6"),
            None,
            UpgradeAuth::Paa,
        );
        assert_eq!(
            String::from_utf8(request).unwrap(),
            "RDG_OUT_DATA /remoteDesktopGateway/ HTTP/1.1\r\n\
             Host: gw.example\r\n\
             Accept: */*\r\n\
             Cache-Control: no-cache\r\n\
             Pragma: no-cache\r\n\
             Connection: Upgrade\r\n\
             Upgrade: websocket\r\n\
             Sec-WebSocket-Version: 13\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             RDG-Connection-Id: {0f8fad5b-d9cb-469f-a165-70867728950e}\r\n\
             RDG-Correlation-Id: {f81d4fae-7dec-11d0-a765-00a0c91e6bf6}\r\n\
             RDG-Auth-Scheme: PAA\r\n\
             \r\n"
        );
    }

    /// MS-TSGU 3.3.5.1: a client that signs in with HTTP authentication names no PAA scheme, and
    /// its token rides `Authorization`.
    #[test]
    fn a_request_that_signs_in_carries_authorization_and_no_paa_scheme() {
        let request = |auth| {
            let kind = RequestKind::Upgrade { key: "a2V5" };
            let bytes = gateway_request(kind, "gw.example", "id", None, None, auth);
            String::from_utf8(bytes).unwrap()
        };
        let common = "RDG_OUT_DATA /remoteDesktopGateway/ HTTP/1.1\r\n\
             Host: gw.example\r\n\
             Accept: */*\r\n\
             Cache-Control: no-cache\r\n\
             Pragma: no-cache\r\n\
             Connection: Upgrade\r\n\
             Upgrade: websocket\r\n\
             Sec-WebSocket-Version: 13\r\n\
             Sec-WebSocket-Key: a2V5\r\n\
             RDG-Connection-Id: {id}\r\n";
        assert_eq!(
            request(UpgradeAuth::Unauthenticated),
            format!("{common}\r\n")
        );
        assert_eq!(
            request(UpgradeAuth::Authorization("NTLM TlRMTQ==")),
            format!("{common}Authorization: NTLM TlRMTQ==\r\n\r\n")
        );
    }

    /// MS-TSGU 3.3.5.1 and 3.3.5.2: the second connection's requests, the one that signs in and the
    /// one whose body is the client's packets.
    #[test]
    fn the_in_requests_carry_the_same_headers_and_no_upgrade() {
        let cookies = &HttpCookies::default();
        for (kind, transport) in [
            (RequestKind::InSignIn { cookies }, "Content-Length: 0"),
            (
                RequestKind::InData { cookies },
                "Transfer-Encoding: chunked",
            ),
        ] {
            let correlation = Some("f81d4fae-7dec-11d0-a765-00a0c91e6bf6");
            let request = gateway_request(
                kind,
                "gw.example",
                "id",
                correlation,
                Some("me"),
                UpgradeAuth::Paa,
            );
            assert_eq!(
                String::from_utf8(request).unwrap(),
                format!(
                    "RDG_IN_DATA /remoteDesktopGateway/ HTTP/1.1\r\n\
                     Host: gw.example\r\n\
                     Accept: */*\r\n\
                     Cache-Control: no-cache\r\n\
                     Pragma: no-cache\r\n\
                     {transport}\r\n\
                     RDG-Connection-Id: {{id}}\r\n\
                     RDG-Correlation-Id: {{f81d4fae-7dec-11d0-a765-00a0c91e6bf6}}\r\n\
                     RDG-User-Id: bQBlAA==\r\n\
                     RDG-Auth-Scheme: PAA\r\n\
                     \r\n"
                )
            );
        }
    }

    /// RFC 4648 section 10's vectors, and texts that are not canonical base64.
    #[test]
    fn base64_is_decoded_as_the_rfc_vectors_and_nothing_else_is() {
        for (text, bytes) in [
            ("", ""),
            ("Zg==", "f"),
            ("Zm8=", "fo"),
            ("Zm9v", "foo"),
            ("Zm9vYg==", "foob"),
            ("Zm9vYmE=", "fooba"),
            ("Zm9vYmFy", "foobar"),
        ] {
            assert_eq!(base64_decode(text).as_deref(), Some(bytes.as_bytes()));
        }
        assert_eq!(base64_decode("+/+/"), Some(vec![0xFB, 0xFF, 0xBF]));
        for text in [
            "Z", "Zg", "Zg=", "Zm9", "Z===", "====", "Zh==", "Zm9=", "Zm9v\n", "Zg==Zg==", "Zm-_",
            "Zm 9",
        ] {
            assert_eq!(base64_decode(text), None, "{text:?}");
        }
    }

    /// The first 401 of the Windows Server 2019 gateway (#744), its `Date` left out.
    #[test]
    fn a_401_names_its_schemes_and_the_body_to_read_past() {
        let bytes = response(
            "HTTP/1.1 401 Access Denied",
            &[
                "Content-Length: 0",
                "Server: Microsoft-HTTPAPI/2.0",
                "WWW-Authenticate: Negotiate",
                "WWW-Authenticate: NTLM",
                "WWW-Authenticate: Digest qop=\"auth\", realm=\"a, Kerberos b\"",
                "WWW-Authenticate: Basic realm=\"\"",
                "RDG-Auth-Scheme: SMARTCARD",
            ],
        );
        let answer = parse_unauthorized(&bytes).unwrap();
        assert_eq!(answer.header_len, bytes.len());
        assert_eq!(answer.body_len, Some(0));
        assert_eq!(answer.challenge("Negotiate"), Some(""));
        assert_eq!(answer.challenge("ntlm"), Some(""));
        assert_eq!(answer.challenge("Basic"), Some("realm=\"\""));
        assert_eq!(answer.challenge("Kerberos"), None);
        assert_eq!(answer.challenge("Neg"), None);
    }

    #[test]
    fn a_401_challenge_carries_its_token_and_one_header_may_hold_several() {
        let bytes = response(
            "HTTP/1.1 401 Unauthorized",
            &[
                "www-authenticate:  Basic realm=\"x\", ntlm  TlRMTQ== ",
                "content-length:341",
                "Connection: keep-alive",
            ],
        );
        let answer = parse_unauthorized(&bytes).unwrap();
        assert_eq!(answer.challenge("NTLM"), Some("TlRMTQ=="));
        assert_eq!(answer.challenge("Negotiate"), None);
        assert_eq!(answer.body_len, Some(341));
    }

    /// RFC 9110 section 5.6.4: a backslash in a quoted string takes the next character as it is.
    #[test]
    fn a_quoted_pair_does_not_end_the_quoted_string_of_a_challenge() {
        let ntlm = |value: &str| {
            let header = format!("WWW-Authenticate: {value}");
            let answer = parse_unauthorized(&response("HTTP/1.1 401 x", &[&header])).unwrap();
            answer.challenge("NTLM").map(str::to_string)
        };
        assert_eq!(ntlm(r#"Basic realm="a\"b", NTLM"#), Some(String::new()));
        assert_eq!(ntlm(r#"Basic realm="a\", NTLM, x""#), None);
        assert_eq!(ntlm(r#"Basic realm="a\\", NTLM"#), Some(String::new()));
        assert_eq!(ntlm(r#"Basic realm=a\", NTLM, x""#), None);
    }

    #[test]
    fn a_401_after_which_no_request_can_follow_has_no_body_length() {
        const OK: &str = "HTTP/1.1 401 Unauthorized";
        let cases: [(&str, &[&str]); 10] = [
            (OK, &[]),
            (OK, &["Content-Length: 0", "Connection: close"]),
            (OK, &["Content-Length: 0", "Connection: Upgrade, Close"]),
            (OK, &["Transfer-Encoding: chunked"]),
            (OK, &["Content-Length: 0", "Transfer-Encoding: chunked"]),
            (OK, &["Content-Length: 0", "Content-Length: 5"]),
            (OK, &["Content-Length: +5"]),
            (OK, &["Content-Length: "]),
            (OK, &["Content-Length: 65537"]),
            ("HTTP/1.0 401 Unauthorized", &["Content-Length: 0"]),
        ];
        for (status_line, headers) in cases {
            let answer = parse_unauthorized(&response(status_line, headers)).unwrap();
            assert_eq!(answer.body_len, None, "{status_line} {headers:?}");
        }
        let longest = response(OK, &["Content-Length: 65536", "Connection: Upgrade"]);
        assert_eq!(parse_unauthorized(&longest).unwrap().body_len, Some(65_536));
    }

    #[test]
    fn only_a_whole_401_header_is_read_as_one() {
        let bytes = response("HTTP/1.1 401 Unauthorized", &["Content-Length: 0"]);
        assert_eq!(parse_unauthorized(&bytes[..bytes.len() - 1]), None);
        for status_line in [SWITCHING, "HTTP/1.1 403 Forbidden", "nonsense"] {
            let bytes = response(status_line, &["Content-Length: 0"]);
            assert_eq!(parse_unauthorized(&bytes), None, "{status_line}");
        }
    }

    const ACCEPT: &str = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";

    fn response(status_line: &str, headers: &[&str]) -> Vec<u8> {
        let mut text = format!("{status_line}\r\n");
        for header in headers {
            text.push_str(header);
            text.push_str("\r\n");
        }
        text.push_str("\r\n");
        text.into_bytes()
    }

    const SWITCHING: &str = "HTTP/1.1 101 Switching Protocols";
    const UPGRADE_HEADERS: [&str; 3] = [
        "Upgrade: websocket",
        "Connection: Upgrade",
        "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=",
    ];

    #[test]
    fn a_101_with_the_matching_accept_is_an_upgrade_and_frames_follow_its_header() {
        let mut bytes = response(SWITCHING, &UPGRADE_HEADERS);
        let header_len = bytes.len();
        bytes.extend([0x82, 0x01, 0xFF]);
        assert_eq!(parse_upgrade_response(&bytes, ACCEPT), Ok(Some(header_len)));
    }

    #[test]
    fn header_names_and_tokens_match_in_any_case_and_other_headers_are_passed_over() {
        let bytes = response(
            "HTTP/1.1 101 Switching Protocols",
            &[
                "Server: Microsoft-HTTPAPI/2.0",
                "UPGRADE:   WebSocket  ",
                "connection: keep-alive, UPGRADE",
                "sec-websocket-accept:s3pPLMBiTxaQ9kYGzzhZRbK+xOo=",
                "a line with no colon",
            ],
        );
        assert_eq!(
            parse_upgrade_response(&bytes, ACCEPT),
            Ok(Some(bytes.len()))
        );
    }

    #[test]
    fn a_response_whose_header_has_not_ended_asks_for_more() {
        let bytes = response(SWITCHING, &UPGRADE_HEADERS);
        for cut in 0..bytes.len() {
            assert_eq!(parse_upgrade_response(&bytes[..cut], ACCEPT), Ok(None));
        }
    }

    #[test]
    fn a_status_other_than_101_is_reported_with_its_code() {
        let bytes = response(
            "HTTP/1.1 401 Unauthorized",
            &["WWW-Authenticate: Negotiate"],
        );
        assert_eq!(
            parse_upgrade_response(&bytes, ACCEPT),
            Err(UpgradeError::Status(401))
        );
    }

    #[test]
    fn bytes_that_are_not_an_http_status_line_are_refused() {
        for status_line in [
            "",
            "HTTP/2 101",
            "HTTP/1.1 10",
            "HTTP/1.1 1010 x",
            "SSH-2.0",
        ] {
            assert_eq!(
                parse_upgrade_response(&response(status_line, &UPGRADE_HEADERS), ACCEPT),
                Err(UpgradeError::NotHttp),
                "{status_line:?}"
            );
        }
    }

    #[test]
    fn a_101_missing_any_upgrade_header_or_with_a_wrong_accept_is_refused() {
        let cases: [(&[&str], &str); 6] = [
            (
                &["Connection: Upgrade", UPGRADE_HEADERS[2]],
                "no Upgrade: websocket header",
            ),
            (
                &["Upgrade: websocket", UPGRADE_HEADERS[2]],
                "no Connection: Upgrade header",
            ),
            (
                &["Upgrade: websocket", "Connection: Upgrade"],
                "no Sec-WebSocket-Accept header",
            ),
            (
                &[
                    "Upgrade: websocket",
                    "Connection: Upgrade",
                    "Sec-WebSocket-Accept: S3PPLMBITXAQ9KYGZZHZRBK+XOO=",
                ],
                "Sec-WebSocket-Accept does not match the key",
            ),
            (
                &[
                    UPGRADE_HEADERS[0],
                    UPGRADE_HEADERS[1],
                    UPGRADE_HEADERS[2],
                    "Sec-WebSocket-Extensions: permessage-deflate",
                ],
                "the server selected an extension that was not offered",
            ),
            (
                &[
                    UPGRADE_HEADERS[0],
                    UPGRADE_HEADERS[1],
                    UPGRADE_HEADERS[2],
                    "Sec-WebSocket-Protocol: chat",
                ],
                "the server selected a subprotocol that was not offered",
            ),
        ];
        for (headers, reason) in cases {
            assert_eq!(
                parse_upgrade_response(&response(SWITCHING, headers), ACCEPT),
                Err(UpgradeError::NotWebSocket(reason))
            );
        }
    }

    #[test]
    fn a_header_that_never_ends_is_refused_at_the_limit() {
        let mut bytes = b"HTTP/1.1 101 Switching Protocols\r\nX: ".to_vec();
        bytes.resize(MAX_UPGRADE_RESPONSE_LEN - 1, b'a');
        assert_eq!(parse_upgrade_response(&bytes, ACCEPT), Ok(None));
        bytes.push(b'a');
        assert_eq!(
            parse_upgrade_response(&bytes, ACCEPT),
            Err(UpgradeError::TooLong)
        );
        // An end of header past the limit does not count.
        bytes.extend(b"\r\n\r\n");
        assert_eq!(
            parse_upgrade_response(&bytes, ACCEPT),
            Err(UpgradeError::TooLong)
        );
    }

    /// RFC 6455 section 5.7: "A single-frame masked text message" containing "Hello".
    #[test]
    fn a_client_frame_is_masked_as_the_rfc_example() {
        let mut out = Vec::new();
        encode_frame(OPCODE_TEXT, b"Hello", [0x37, 0xFA, 0x21, 0x3D], &mut out);
        assert_eq!(
            out,
            [
                0x81, 0x85, 0x37, 0xFA, 0x21, 0x3D, 0x7F, 0x9F, 0x4D, 0x51, 0x58
            ]
        );
    }

    /// RFC 6455 section 5.7's length forms: 256 bytes behind `0x7E 0x0100`, and 65536 bytes
    /// behind `0x7F 0x0000000000010000`.
    #[test]
    fn a_client_frame_uses_the_length_form_its_payload_needs() {
        let mut out = Vec::new();
        encode_frame(OPCODE_BINARY, &[0; 125], [0; 4], &mut out);
        assert_eq!(out[..2], [0x82, 0x80 | 125]);
        assert_eq!(out.len(), 2 + 4 + 125);

        out.clear();
        encode_frame(OPCODE_BINARY, &[0; 256], [0; 4], &mut out);
        assert_eq!(out[..4], [0x82, 0x80 | 0x7E, 0x01, 0x00]);
        assert_eq!(out.len(), 4 + 4 + 256);

        out.clear();
        encode_frame(OPCODE_BINARY, &[0; 65536], [0; 4], &mut out);
        assert_eq!(out[..10], [0x82, 0x80 | 0x7F, 0, 0, 0, 0, 0, 1, 0, 0]);
        assert_eq!(out.len(), 10 + 4 + 65536);
    }

    /// Feed `input` whole and return what came out.
    fn decode(input: &[u8]) -> Result<(Vec<u8>, Vec<Control>), FrameError> {
        let mut decoder = FrameDecoder::new();
        let mut data = Vec::new();
        let mut control = Vec::new();
        decoder.feed(input, &mut data, &mut control)?;
        Ok((data, control))
    }

    /// RFC 6455 section 5.7's unmasked "Hello" frame, as a binary frame.
    #[test]
    fn a_binary_frame_yields_its_payload() {
        let frame = [0x82, 0x05, 0x48, 0x65, 0x6C, 0x6C, 0x6F];
        assert_eq!(decode(&frame), Ok((b"Hello".to_vec(), vec![])));
    }

    /// RFC 6455 section 5.7: "A fragmented unmasked text message", as a binary message.
    #[test]
    fn a_fragmented_binary_message_yields_every_fragment() {
        let frames = [0x02, 0x03, 0x48, 0x65, 0x6C, 0x80, 0x02, 0x6C, 0x6F];
        assert_eq!(decode(&frames), Ok((b"Hello".to_vec(), vec![])));
    }

    #[test]
    fn the_extended_length_forms_are_read() {
        let mut frame = vec![0x82, 0x7E, 0x01, 0x00];
        frame.extend([7; 256]);
        assert_eq!(decode(&frame), Ok((vec![7; 256], vec![])));

        let mut frame = vec![0x82, 0x7F, 0, 0, 0, 0, 0, 1, 0, 0];
        frame.extend([9; 65536]);
        assert_eq!(decode(&frame), Ok((vec![9; 65536], vec![])));
    }

    /// RFC 6455 section 5.7's unmasked ping, between the fragments of a message (section 5.4
    /// allows control frames there).
    #[test]
    fn a_ping_between_fragments_is_reported_and_the_message_continues() {
        let frames = [
            0x02, 0x03, 0x48, 0x65, 0x6C, // first fragment
            0x89, 0x05, 0x48, 0x65, 0x6C, 0x6C, 0x6F, // ping "Hello"
            0x8A, 0x01, 0xEE, // pong, dropped
            0x80, 0x02, 0x6C, 0x6F, // last fragment
        ];
        assert_eq!(
            decode(&frames),
            Ok((b"Hello".to_vec(), vec![Control::Ping(b"Hello".to_vec())]))
        );
    }

    #[test]
    fn an_empty_ping_is_reported_with_an_empty_payload() {
        assert_eq!(
            decode(&[0x89, 0x00, 0x82, 0x01, 0x55]),
            Ok((vec![0x55], vec![Control::Ping(vec![])]))
        );
    }

    #[test]
    fn a_text_message_is_dropped() {
        let frames = [0x01, 0x02, b'a', b'b', 0x80, 0x01, b'c', 0x82, 0x01, 0x55];
        assert_eq!(decode(&frames), Ok((vec![0x55], vec![])));
    }

    #[test]
    fn nothing_is_read_after_a_close_frame() {
        let frames = [0x88, 0x02, 0x03, 0xE8, 0x82, 0x01, 0x55, 0xFF, 0xFF];
        assert_eq!(decode(&frames), Ok((vec![], vec![Control::Close])));

        let mut decoder = FrameDecoder::new();
        let (mut data, mut control) = (Vec::new(), Vec::new());
        decoder
            .feed(&[0x88, 0x00], &mut data, &mut control)
            .unwrap();
        decoder.feed(&[0xFF; 8], &mut data, &mut control).unwrap();
        assert_eq!((data, control), (vec![], vec![Control::Close]));
    }

    /// A refused frame ends the stream: later bytes are not read as frames.
    #[test]
    fn nothing_is_read_after_a_refused_frame() {
        let mut decoder = FrameDecoder::new();
        let (mut data, mut control) = (Vec::new(), Vec::new());
        // The 64-bit length's top bit is refused once all ten header bytes are in.
        let refused = decoder.feed(
            &[0x82, 0x7F, 0x80, 0, 0, 0, 0, 0, 0, 0],
            &mut data,
            &mut control,
        );
        assert_eq!(refused, Err(FrameError::LengthOutOfRange));
        for _ in 0..3 {
            let again = decoder.feed(&[0x82, 0x01, 0x55], &mut data, &mut control);
            assert_eq!(again, Err(FrameError::LengthOutOfRange));
        }
        assert_eq!((data, control), (vec![], vec![]));
    }

    #[test]
    fn frames_a_server_may_not_send_are_refused() {
        let cases: [(&[u8], FrameError); 10] = [
            (&[0xC2, 0x00], FrameError::ReservedBits),
            (&[0x92], FrameError::ReservedBits),
            (&[0x82, 0x81, 1, 2, 3, 4, 5], FrameError::Masked),
            (&[0x83, 0x00], FrameError::ReservedOpcode(3)),
            (&[0x8B, 0x00], FrameError::ReservedOpcode(0xB)),
            (&[0x09, 0x00], FrameError::BadControlFrame),
            (&[0x89, 0x7E, 0x00, 0x7E], FrameError::BadControlFrame),
            (&[0x80, 0x00], FrameError::BadFragmentation),
            (&[0x02, 0x00, 0x82, 0x00], FrameError::BadFragmentation),
            (
                &[0x82, 0x7F, 0x80, 0, 0, 0, 0, 0, 0, 0],
                FrameError::LengthOutOfRange,
            ),
        ];
        for (frames, error) in cases {
            assert_eq!(decode(frames), Err(error), "{frames:02X?}");
        }
    }

    /// One server frame: mostly well formed, with every header field also drawn from its whole
    /// range so the refusals are reached, and lengths that do and do not match the payload.
    fn server_frame() -> impl Strategy<Value = Vec<u8>> {
        let first = prop_oneof![
            8 => prop_oneof![Just(0x82u8), Just(0x02), Just(0x80), Just(0x00), Just(0x89),
                Just(0x8A), Just(0x88), Just(0x81), Just(0x01)],
            1 => any::<u8>(),
        ];
        let length = prop_oneof![
            6 => (0u8..=125).prop_map(|len| vec![len]),
            1 => any::<u16>().prop_map(|len| {
                let mut bytes = vec![126];
                bytes.extend(len.to_be_bytes());
                bytes
            }),
            1 => (0u64..=512).prop_map(|len| {
                let mut bytes = vec![127];
                bytes.extend(len.to_be_bytes());
                bytes
            }),
            1 => any::<u64>().prop_map(|len| {
                let mut bytes = vec![127];
                bytes.extend(len.to_be_bytes());
                bytes
            }),
            1 => any::<u8>().prop_map(|byte| vec![byte]),
        ];
        (
            first,
            length,
            proptest::collection::vec(any::<u8>(), 0..=140),
            any::<bool>(),
        )
            .prop_map(|(first, length, mut payload, exact)| {
                if exact && length.len() == 1 {
                    payload.resize(usize::from(length[0] & 0x7F), 0xA5);
                }
                let mut frame = vec![first];
                frame.extend(length);
                frame.extend(payload);
                frame
            })
    }

    fn server_stream() -> impl Strategy<Value = Vec<u8>> {
        prop_oneof![
            4 => proptest::collection::vec(server_frame(), 0..=8).prop_map(|f| f.concat()),
            1 => proptest::collection::vec(any::<u8>(), 0..=256),
        ]
    }

    /// A response to the upgrade request: a valid one with lines replaced, bytes overwritten
    /// and the end cut, or arbitrary bytes.
    fn upgrade_response_bytes() -> impl Strategy<Value = Vec<u8>> {
        let line = prop_oneof![
            Just("Upgrade: websocket".to_string()),
            Just("Connection: Upgrade".to_string()),
            Just(format!("Sec-WebSocket-Accept: {ACCEPT}")),
            Just("Sec-WebSocket-Accept: AAAA".to_string()),
            Just("Sec-WebSocket-Extensions: x".to_string()),
            Just("WWW-Authenticate: Negotiate, NTLM TlRMTQ==".to_string()),
            "WWW-Authenticate: [ -~]{0,40}",
            r#"WWW-Authenticate: Basic realm="(\\.|[a, ]){0,8}", NTLM"#,
            "Content-Length: [0-9]{0,24}",
            "[ -~]{0,40}",
            "Set-Cookie: [a-c]{0,2}[ \t]?=?[ -~\t\r\u{0}]{0,12}",
        ];
        let status = prop_oneof![
            4 => Just(SWITCHING.to_string()),
            4 => Just("HTTP/1.1 401 Unauthorized".to_string()),
            2 => r"HTTP/1\.[0-9a] ?[0-9]{0,4}[ -~]{0,3}",
            1 => "[ -~]{0,24}",
        ];
        let shaped = (
            status,
            proptest::collection::vec(line, 0..=6),
            proptest::option::of((any::<usize>(), any::<u8>())),
            proptest::option::of(any::<usize>()),
        )
            .prop_map(|(status, lines, overwrite, cut)| {
                let lines: Vec<&str> = lines.iter().map(String::as_str).collect();
                let mut bytes = response(&status, &lines);
                if let Some((at, value)) = overwrite {
                    let at = at % bytes.len();
                    bytes[at] = value;
                }
                if let Some(cut) = cut {
                    bytes.truncate(cut % (bytes.len() + 1));
                }
                bytes
            });
        prop_oneof![
            4 => shaped,
            1 => proptest::collection::vec(any::<u8>(), 0..=256),
        ]
    }

    proptest! {
        // ADR-0008: the frames and the upgrade response are the gateway's bytes.
        #![proptest_config(ProptestConfig::with_cases(2048))]

        /// The frame reader never panics, and reads the same thing from a stream however the
        /// stream is split.
        #[test]
        fn feed_never_panics_and_does_not_depend_on_the_split(
            stream in server_stream(),
            cuts in proptest::collection::vec(any::<usize>(), 0..=6),
        ) {
            let whole = decode(&stream);

            let mut cuts: Vec<usize> = cuts.iter().map(|cut| cut % (stream.len() + 1)).collect();
            cuts.sort_unstable();
            let mut decoder = FrameDecoder::new();
            let (mut data, mut control) = (Vec::new(), Vec::new());
            let mut from = 0;
            let mut split = Ok(());
            for cut in cuts.into_iter().chain([stream.len()]) {
                split = decoder.feed(&stream[from..cut], &mut data, &mut control);
                if split.is_err() {
                    // A refused stream stays refused, whatever follows.
                    prop_assert_eq!(decoder.feed(&stream, &mut data, &mut control), split);
                    break;
                }
                from = cut;
            }
            prop_assert_eq!(split.map(|()| (data, control)), whole);
        }

        /// The response check never panics, and a header it accepts ends inside the buffer.
        #[test]
        fn parse_upgrade_response_never_panics(bytes in upgrade_response_bytes()) {
            if let Ok(Some(header_len)) = parse_upgrade_response(&bytes, ACCEPT) {
                prop_assert!(header_len <= bytes.len());
                prop_assert!(bytes[..header_len].ends_with(b"\r\n\r\n"));
            }
        }

        #[test]
        fn parse_unauthorized_never_panics(bytes in upgrade_response_bytes()) {
            let checked = parse_upgrade_response(&bytes, ACCEPT);
            let read = parse_unauthorized(&bytes);
            prop_assert_eq!(read.is_some(), checked == Err(UpgradeError::Status(401)));
            if let Some(answer) = read {
                prop_assert!(bytes[..answer.header_len].ends_with(b"\r\n\r\n"));
                prop_assert!(answer.body_len.is_none_or(|len| len <= MAX_UNAUTHORIZED_BODY_LEN));
                if let Some(token) = answer.challenge("NTLM") {
                    let _ = base64_decode(token);
                }
            }
        }

        #[test]
        fn cookies_never_panic_and_stay_one_header(bytes in upgrade_response_bytes()) {
            let mut cookies = HttpCookies::default();
            cookies.collect(&bytes);
            let mut header = Vec::new();
            cookies.write_header(&mut header);
            if let Some(line) = header.strip_suffix(b"\r\n") {
                prop_assert!(line.starts_with(b"Cookie: "));
                prop_assert!(!line.iter().any(|b| b.is_ascii_control() && *b != b'\t'));
            } else {
                prop_assert!(header.is_empty());
            }
            cookies.collect(&bytes);
            let mut again = Vec::new();
            cookies.write_header(&mut again);
            prop_assert_eq!(again, header);
        }

        #[test]
        fn base64_reads_back_what_it_wrote(bytes in proptest::collection::vec(any::<u8>(), 0..64)) {
            prop_assert_eq!(base64_decode(&base64(&bytes)), Some(bytes));
        }

        #[test]
        fn base64_decode_admits_canonical_text_only(text in "[A-Za-z0-9+/=]{0,12}") {
            if let Some(bytes) = base64_decode(&text) {
                prop_assert_eq!(base64(&bytes), text);
            }
        }
    }
}
