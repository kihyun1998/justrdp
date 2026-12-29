//! The HTTP transport of an RD Gateway that does not take the WebSocket upgrade (MS-TSGU 3.3.5.1 and
//! 3.3.5.2, `docs/map/territory/rd-gateway.md`). The gateway's packets are the body of the response
//! on one connection, OUT, and the client's are the body of the request on another, IN, one chunk
//! each.

use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::gateway_http::{ResponseHeader, UpgradeError};

/// The bytes a gateway puts at the front of the OUT response's body at least. MS-TSGU 3.3.5.1 says
/// 100; Windows Server 2019 sends 10 (#825).
const MIN_SEED_LEN: usize = 10;

const CHUNK_OVERHEAD: usize = 2 * size_of::<usize>() + 4;

/// A chunk RFC 9112 section 7.1 does not admit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChunkError {
    /// The chunk's size is not a hexadecimal number of at most 64 bits.
    BadSize,
    /// The chunk's size or its data is not followed by CR LF.
    BadLineEnd,
}

impl std::fmt::Display for ChunkError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ChunkError::BadSize => f.write_str("an HTTP chunk has no readable size"),
            ChunkError::BadLineEnd => {
                f.write_str("an HTTP chunk's size or data does not end with CR LF")
            }
        }
    }
}

impl std::error::Error for ChunkError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    UntilClose,
    Size(Option<u64>),
    Extension(u64),
    SizeLf(u64),
    Data(u64),
    DataCr,
    DataLf,
    Ended,
    Failed(ChunkError),
}

/// The body of the OUT response, read from bytes in any split.
#[derive(Debug)]
pub struct BodyDecoder {
    state: State,
}

impl BodyDecoder {
    fn until_close() -> Self {
        Self {
            state: State::UntilClose,
        }
    }

    fn chunked() -> Self {
        Self {
            state: State::Size(None),
        }
    }

    /// Append the body's data in `input` to `data`. `true` when the body has ended: what follows it,
    /// a trailer section among it, is not read. An error is returned again by every later call.
    pub fn feed(&mut self, mut input: &[u8], data: &mut Vec<u8>) -> Result<bool, ChunkError> {
        while let Some((&byte, rest)) = input.split_first() {
            self.state = match self.state {
                State::UntilClose => {
                    data.extend_from_slice(input);
                    return Ok(false);
                }
                State::Data(left) => {
                    let take =
                        usize::try_from(left).map_or(input.len(), |left| left.min(input.len()));
                    data.extend_from_slice(&input[..take]);
                    input = &input[take..];
                    self.state = match left - take as u64 {
                        0 => State::DataCr,
                        left => State::Data(left),
                    };
                    continue;
                }
                State::Ended | State::Failed(_) => break,
                State::Size(size) => match ((byte as char).to_digit(16), size) {
                    (Some(digit), size) => match size.unwrap_or(0).checked_mul(16) {
                        Some(size) => State::Size(Some(size | u64::from(digit))),
                        None => State::Failed(ChunkError::BadSize),
                    },
                    (None, Some(size)) if byte == b'\r' => State::SizeLf(size),
                    (None, Some(size)) if matches!(byte, b';' | b' ' | b'\t') => {
                        State::Extension(size)
                    }
                    (None, _) => State::Failed(ChunkError::BadSize),
                },
                State::Extension(size) if byte == b'\r' => State::SizeLf(size),
                State::Extension(size) => State::Extension(size),
                State::SizeLf(0) if byte == b'\n' => State::Ended,
                State::SizeLf(size) if byte == b'\n' => State::Data(size),
                State::DataCr if byte == b'\r' => State::DataLf,
                State::DataLf if byte == b'\n' => State::Size(None),
                State::SizeLf(_) | State::DataCr | State::DataLf => {
                    State::Failed(ChunkError::BadLineEnd)
                }
            };
            input = rest;
        }
        match self.state {
            State::Failed(error) => Err(error),
            state => Ok(state == State::Ended),
        }
    }
}

/// The header length of a 200 to `RDG_OUT_DATA` and the reader of the body behind it. `None` where
/// `buf` holds no whole 200 header, or one whose body cannot carry a session: a length fixed in
/// advance, or a transfer coding other than `chunked` (RFC 9112 section 6.3).
pub fn parse_out_response(buf: &[u8]) -> Option<(usize, BodyDecoder)> {
    let header = ResponseHeader::read(buf).ok()??;
    if header.status != 200 {
        return None;
    }
    let named = |wanted: &'static [u8]| {
        header
            .fields()
            .filter(move |(name, _)| name.eq_ignore_ascii_case(wanted))
            .map(|(_, value)| value)
    };
    let mut codings = named(b"Transfer-Encoding");
    let body = match (codings.next(), codings.next()) {
        (Some(coding), None) if coding.eq_ignore_ascii_case(b"chunked") => BodyDecoder::chunked(),
        (None, _) if named(b"Content-Length").next().is_none() => BodyDecoder::until_close(),
        _ => return None,
    };
    Some((header.len, body))
}

/// The header length of the 200 to `RDG_IN_DATA`, or `None` while the header is incomplete.
pub fn parse_in_response(buf: &[u8]) -> Result<Option<usize>, UpgradeError> {
    match ResponseHeader::read(buf)? {
        Some(header) if header.status == 200 => Ok(Some(header.len)),
        Some(header) => Err(UpgradeError::Status(header.status)),
        None => Ok(None),
    }
}

/// Append `payload` to `out` as one chunk. An empty `payload` appends nothing, since a chunk of no
/// data ends the body.
pub fn encode_chunk(payload: &[u8], out: &mut Vec<u8>) {
    if payload.is_empty() {
        return;
    }
    out.reserve(payload.len() + CHUNK_OVERHEAD);
    out.extend_from_slice(format!("{:X}\r\n", payload.len()).as_bytes());
    out.extend_from_slice(payload);
    out.extend_from_slice(b"\r\n");
}

pub struct TwoConnections<S> {
    out: Shuttable<S>,
    input: Shuttable<S>,
}

struct Shuttable<S> {
    io: S,
    shut: bool,
}

impl<S: AsyncWrite + Unpin> Shuttable<S> {
    fn new(io: S) -> Self {
        Self { io, shut: false }
    }

    fn poll_shut(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        use io::ErrorKind::{BrokenPipe, ConnectionAborted, ConnectionReset, NotConnected};
        if self.shut {
            return Poll::Ready(Ok(()));
        }
        let result = ready!(Pin::new(&mut self.io).poll_shutdown(cx));
        self.shut = true;
        Poll::Ready(match result {
            Err(e)
                if matches!(
                    e.kind(),
                    BrokenPipe | ConnectionAborted | ConnectionReset | NotConnected
                ) =>
            {
                Ok(())
            }
            result => result,
        })
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> TwoConnections<S> {
    pub fn new(out: S, input: S) -> Self {
        Self {
            out: Shuttable::new(out),
            input: Shuttable::new(input),
        }
    }

    pub async fn read_past_seed(
        &mut self,
        body: &mut BodyDecoder,
        received: &[u8],
    ) -> io::Result<Result<(), ChunkError>> {
        let mut seed = Vec::new();
        let mut fed = body.feed(received, &mut seed);
        poll_fn(|cx| {
            loop {
                match fed {
                    Ok(false) => {}
                    Ok(true) => return Poll::Ready(Err(ended())),
                    Err(e) => return Poll::Ready(Ok(Err(e))),
                }
                let mut chunk = [0u8; 256];
                let mut read = ReadBuf::new(&mut chunk);
                match Pin::new(&mut *self).poll_read(cx, &mut read) {
                    Poll::Pending if seed.len() >= MIN_SEED_LEN => return Poll::Ready(Ok(Ok(()))),
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) if read.filled().is_empty() => {
                        return Poll::Ready(Err(ended()));
                    }
                    Poll::Ready(Ok(())) => fed = body.feed(read.filled(), &mut seed),
                }
            }
        })
        .await
    }
}

fn ended() -> io::Error {
    io::Error::new(
        io::ErrorKind::UnexpectedEof,
        "the gateway ended the connection",
    )
}

impl<S: AsyncRead + Unpin> AsyncRead for TwoConnections<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Poll::Ready(read) = Pin::new(&mut this.out.io).poll_read(cx, buf) {
            return Poll::Ready(read);
        }
        loop {
            let mut answer = [0u8; 256];
            let mut read = ReadBuf::new(&mut answer);
            ready!(Pin::new(&mut this.input.io).poll_read(cx, &mut read))?;
            let len = read.filled().len();
            tracing::debug!(len, "the RD Gateway answered on the IN connection");
            if len == 0 {
                return Poll::Ready(Ok(()));
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for TwoConnections<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().input.io).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().input.io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let input = this.input.poll_shut(cx);
        let out = this.out.poll_shut(cx);
        ready!(input)?;
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::time::Duration;

    use justrdp::gateway::PaaCookie;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};
    use tokio_rustls::TlsAcceptor;
    use tracing_test::traced_test;

    use crate::gateway::tests::{
        CHANNEL_CREATE, GatewayEnd, HANDSHAKE_REQUEST, P256, StandIn, TUNNEL_AUTH, TUNNEL_CREATE,
        channel_response, close_packet, close_response, config, consent_never_asked,
        cookie_never_asked, data_packet, gives, handshake_response, http_chunk, tls_acceptor,
        tunnel_auth_response, tunnel_response, within,
    };
    use crate::gateway_auth::tests::{NtlmGateway, sha_256_binding};
    use crate::{
        Credentials, GatewayFailure, GatewayFailureKind, GatewayOptions, GatewaySignIn,
        GatewaySignInError, GatewayStream, GatewayTransport, STAGE_IN_CONNECTION,
        STAGE_WEBSOCKET_UPGRADE, ServerAddr, TrustPolicy, open_gateway, open_gateway_over,
        reauthenticate_gateway_over,
    };

    fn response(status_line: &str, headers: &[&str]) -> Vec<u8> {
        let mut text = format!("{status_line}\r\n");
        for header in headers {
            text.push_str(header);
            text.push_str("\r\n");
        }
        text.push_str("\r\n");
        text.into_bytes()
    }

    const OK: &str = "HTTP/1.1 200 OK";

    fn body_of(headers: &[&str], body: &[u8]) -> Option<(Vec<u8>, bool)> {
        let mut bytes = response(OK, headers);
        let expected_len = bytes.len();
        bytes.extend_from_slice(body);
        let (header_len, mut decoder) = parse_out_response(&bytes)?;
        assert_eq!(header_len, expected_len);
        let mut data = Vec::new();
        let ended = decoder.feed(&bytes[header_len..], &mut data).unwrap();
        Some((data, ended))
    }

    /// The answer of the Windows Server 2019 gateway (#825), its `Date` left out.
    #[test]
    fn a_200_with_no_length_has_a_body_that_runs_to_the_end_of_the_connection() {
        let read = body_of(&["Server: Microsoft-HTTPAPI/2.0"], &SEED);
        assert_eq!(read, Some((SEED.to_vec(), false)));
    }

    /// RFC 9112 section 7.1: a proxy in front of a gateway may send the body in chunks.
    #[test]
    fn a_chunked_200_has_its_chunks_taken_apart() {
        let read = body_of(
            &["transfer-encoding:  Chunked "],
            b"5\r\nhello\r\n00A;name=\"v\"\r\n, gateway!\r\n0\r\n\r\n",
        );
        assert_eq!(read, Some((b"hello, gateway!".to_vec(), true)));
    }

    /// RFC 9112 section 6.3: `Transfer-Encoding` overrides `Content-Length`.
    #[test]
    fn a_200_whose_body_cannot_carry_the_session_is_not_taken() {
        for headers in [
            &["Content-Length: 1234"][..],
            &["Content-Length: 0"],
            &["Transfer-Encoding: gzip, chunked"],
            &["Transfer-Encoding: gzip"],
            &["Transfer-Encoding: gzip", "Transfer-Encoding: chunked"],
        ] {
            assert_eq!(body_of(headers, b""), None, "{headers:?}");
        }
        let both = ["Content-Length: 3", "Transfer-Encoding: chunked"];
        assert_eq!(body_of(&both, b"1\r\nx"), Some((b"x".to_vec(), false)));
    }

    #[test]
    fn only_a_whole_200_header_is_read_as_one() {
        let bytes = response(OK, &[]);
        for cut in 0..bytes.len() {
            assert!(parse_out_response(&bytes[..cut]).is_none());
            assert_eq!(parse_in_response(&bytes[..cut]), Ok(None));
        }
        for status in [101, 401, 503] {
            let bytes = response(&format!("HTTP/1.1 {status} x"), &[]);
            assert!(parse_out_response(&bytes).is_none(), "{status}");
            assert_eq!(parse_in_response(&bytes), Err(UpgradeError::Status(status)));
        }
        assert_eq!(
            parse_in_response(b"SSH-2.0\r\n\r\n"),
            Err(UpgradeError::NotHttp)
        );
    }

    #[test]
    fn the_answer_to_the_in_request_ends_with_its_header() {
        let bytes = response(OK, &["Content-Length: 0"]);
        assert_eq!(parse_in_response(&bytes), Ok(Some(bytes.len())));
    }

    fn chunks(input: &[u8]) -> Result<(Vec<u8>, bool), ChunkError> {
        let mut decoder = BodyDecoder::chunked();
        let mut data = Vec::new();
        let ended = decoder.feed(input, &mut data)?;
        Ok((data, ended))
    }

    #[test]
    fn nothing_is_read_after_the_last_chunk() {
        let (data, ended) = chunks(b"1\r\nx\r\n0\r\nTrailer: y\r\n\r\n5\r\nhello\r\n").unwrap();
        assert_eq!((data.as_slice(), ended), (&b"x"[..], true));

        let mut decoder = BodyDecoder::chunked();
        let mut data = Vec::new();
        assert_eq!(decoder.feed(b"0\r\n", &mut data), Ok(true));
        assert_eq!(decoder.feed(b"zzz", &mut data), Ok(true));
        assert!(data.is_empty());
    }

    #[test]
    fn a_chunk_that_is_malformed_is_refused_and_so_is_all_that_follows() {
        for (input, error) in [
            (&b"\r\n"[..], ChunkError::BadSize),
            (b";x\r\n", ChunkError::BadSize),
            (b"g\r\n", ChunkError::BadSize),
            (b"-1\r\n", ChunkError::BadSize),
            (b"5x", ChunkError::BadSize),
            (b"10000000000000000", ChunkError::BadSize),
            (b"5\n", ChunkError::BadSize),
            (b"5\rx", ChunkError::BadLineEnd),
            (b"1\r\nxy", ChunkError::BadLineEnd),
            (b"1\r\nx\ry", ChunkError::BadLineEnd),
        ] {
            assert_eq!(chunks(input), Err(error), "{input:?}");
            let mut decoder = BodyDecoder::chunked();
            let mut data = Vec::new();
            let _ = decoder.feed(input, &mut data);
            data.clear();
            assert_eq!(decoder.feed(b"1\r\nx\r\n", &mut data), Err(error));
            assert!(data.is_empty());
        }
        assert_eq!(chunks(b"FFFFFFFFFFFFFFFF\r\nx"), Ok((b"x".to_vec(), false)));
        assert_eq!(
            chunks(b"0000000000000000001\r\nx"),
            Ok((b"x".to_vec(), false))
        );
        assert_eq!(chunks(b"1  \r\nx"), Ok((b"x".to_vec(), false)));
    }

    #[test]
    fn a_packet_goes_out_as_one_chunk_and_nothing_goes_out_as_none() {
        let mut out = Vec::new();
        encode_chunk(&[0x5A; 26], &mut out);
        assert_eq!(out, [&b"1A\r\n"[..], &[0x5A; 26], b"\r\n"].concat());

        out.clear();
        encode_chunk(b"", &mut out);
        assert!(out.is_empty(), "an empty chunk would end the body");
    }

    /// The encoder's reallocation would leave a copy of what the buffer held, the PAA cookie among
    /// it (#658).
    #[test]
    fn a_chunk_is_written_into_a_buffer_grown_once_before_it() {
        for len in [1usize, 15, 16, 4095, 65_535] {
            let mut out = Vec::new();
            encode_chunk(&vec![7; len], &mut out);
            assert!(out.len() <= len + CHUNK_OVERHEAD, "{len}");
        }
    }

    const SEED: [u8; 10] = [0xAB, 0xCD, 0xAB, 0xCD, 0xAB, 0xCD, 0xAB, 0xCD, 0xAB, 0xCD];
    const STAGE: Duration = Duration::from_secs(5);

    fn taken() -> Vec<u8> {
        [&response(OK, &[])[..], &SEED].concat()
    }

    fn options(stage: Duration) -> GatewayOptions {
        let mut options = GatewayOptions {
            trust: TrustPolicy::DangerAcceptAny,
            ..GatewayOptions::default()
        };
        options.timeouts.stage = stage;
        options
    }

    struct InEnd {
        acceptor: TlsAcceptor,
        certificate: Vec<u8>,
        far: DuplexStream,
    }

    impl InEnd {
        async fn accept(self) -> (GatewayEnd, Vec<u8>) {
            let tls = self.acceptor.accept(self.far).await.unwrap();
            (StandIn::new(tls), self.certificate)
        }
    }

    async fn open_on_two<T>(
        sign_in: GatewaySignIn<
            impl AsyncFnMut() -> Option<PaaCookie>,
            impl AsyncFnMut() -> Option<Credentials>,
        >,
        stage: Duration,
        second: impl AsyncFnOnce(DuplexStream) -> io::Result<DuplexStream>,
        serve: impl AsyncFnOnce(GatewayEnd, Vec<u8>, InEnd) -> T,
    ) -> (Result<GatewayStream, GatewayFailure>, Vec<String>, T) {
        let (near, far) = duplex(64 * 1024);
        let (second_near, second_far) = duplex(64 * 1024);
        let mut stages = Vec::new();
        let client = open_gateway_over(
            near,
            async || second(second_near).await,
            ServerAddr::new("localhost", 443),
            config(),
            |stage| stages.push(stage.to_string()),
            sign_in,
            consent_never_asked,
            options(stage),
        );
        let gateway = serve_on(far, second_far, serve);
        let (opened, served) = tokio::join!(client, gateway);
        (opened, stages, served)
    }

    async fn serve_on<T>(
        far: DuplexStream,
        second_far: DuplexStream,
        serve: impl AsyncFnOnce(GatewayEnd, Vec<u8>, InEnd) -> T,
    ) -> T {
        let (acceptor, certificate) = tls_acceptor(P256);
        let out = StandIn::new(acceptor.accept(far).await.unwrap());
        let (acceptor, second_certificate) = tls_acceptor(P256);
        let input = InEnd {
            acceptor,
            certificate: second_certificate,
            far: second_far,
        };
        serve(out, certificate, input).await
    }

    async fn write_flushed<S: AsyncWrite + Unpin>(end: &mut StandIn<S>, bytes: &[u8]) {
        end.io.write_all(bytes).await.unwrap();
        end.io.flush().await.unwrap();
    }

    struct TwoEnds<S> {
        out: StandIn<S>,
        input: StandIn<S>,
        chunked: bool,
    }

    impl<S: AsyncRead + AsyncWrite + Unpin> TwoEnds<S> {
        async fn read_chunk(&mut self) -> Option<Vec<u8>> {
            let mut line = Vec::new();
            while !line.ends_with(b"\r\n") {
                line.push(within(self.input.io.read_u8()).await.ok()?);
            }
            let size = std::str::from_utf8(&line).unwrap().trim_end();
            let mut packet = vec![0; usize::from_str_radix(size, 16).unwrap() + 2];
            self.input.io.read_exact(&mut packet).await.unwrap();
            assert_eq!(packet.split_off(packet.len() - 2), b"\r\n");
            Some(packet)
        }

        async fn send(&mut self, packets: &[u8]) {
            let mut chunk = Vec::new();
            let bytes = if self.chunked {
                encode_chunk(packets, &mut chunk);
                &chunk
            } else {
                packets
            };
            write_flushed(&mut self.out, bytes).await;
        }

        async fn open_channel(&mut self) -> Vec<Vec<u8>> {
            let mut requests = Vec::new();
            for answer in [
                handshake_response(0),
                tunnel_response(),
                tunnel_auth_response(),
                channel_response(),
            ] {
                requests.push(self.read_chunk().await.expect("a request"));
                self.send(&answer).await;
            }
            requests
        }
    }

    async fn take_cookie_client(
        out: GatewayEnd,
        input: InEnd,
        chunked: bool,
    ) -> (
        TwoEnds<impl AsyncRead + AsyncWrite + Unpin + use<>>,
        [String; 3],
    ) {
        let answer = if chunked {
            let header = response(OK, &["Transfer-Encoding: chunked"]);
            [&header[..], b"A\r\n", &SEED, b"\r\n"].concat()
        } else {
            taken()
        };
        take_cookie_client_with(out, input, chunked, &answer).await
    }

    async fn take_cookie_client_with(
        mut out: GatewayEnd,
        input: InEnd,
        chunked: bool,
        answer: &[u8],
    ) -> (
        TwoEnds<impl AsyncRead + AsyncWrite + Unpin + use<>>,
        [String; 3],
    ) {
        let first = out.read_request().await;
        write_flushed(&mut out, answer).await;
        let (mut input, _) = input.accept().await;
        let sign_in = input.read_request().await;
        write_flushed(&mut input, &response(OK, &["Content-Length: 0"])).await;
        let data = input.read_request().await;
        let ends = TwoEnds {
            out,
            input,
            chunked,
        };
        (ends, [first, sign_in, data])
    }

    async fn opened() -> (
        GatewayStream,
        TwoEnds<impl AsyncRead + AsyncWrite + Unpin + use<>>,
    ) {
        opened_with(false).await
    }

    async fn opened_with(
        chunked: bool,
    ) -> (
        GatewayStream,
        TwoEnds<impl AsyncRead + AsyncWrite + Unpin + use<>>,
    ) {
        let (opened, _, ends) = open_on_two(
            gives("tok"),
            STAGE,
            async |near| Ok(near),
            async |out, _, input| {
                let (mut ends, _) = take_cookie_client(out, input, chunked).await;
                ends.open_channel().await;
                ends
            },
        )
        .await;
        (opened.unwrap(), ends)
    }

    fn header<'a>(request: &'a str, name: &str) -> Option<&'a str> {
        request
            .lines()
            .find_map(|line| line.strip_prefix(name)?.strip_prefix(": "))
    }

    /// MS-TSGU 3.3.5.1 and 3.3.5.2.
    #[tokio::test]
    async fn a_200_to_the_upgrade_opens_the_tunnel_over_a_second_connection() {
        let (opened, stages, (mut ends, [first, sign_in, data], packets)) = open_on_two(
            gives("tok"),
            STAGE,
            async |near| Ok(near),
            async |out, _, input| {
                let (mut ends, requests) = take_cookie_client(out, input, false).await;
                let packets = ends.open_channel().await;
                (ends, requests, packets)
            },
        )
        .await;
        let mut stream = opened.unwrap();
        assert_eq!(stream.transport(), GatewayTransport::TwoConnections);
        assert_eq!(
            stages,
            [
                "gateway-tls-handshake",
                "gateway-websocket-upgrade",
                "gateway-in-connection",
                "gateway-handshake",
                "gateway-tunnel-create",
                "gateway-tunnel-auth",
                "gateway-channel-create",
                "gateway-channel-open",
            ]
        );

        assert!(first.starts_with("RDG_OUT_DATA "), "{first}");
        assert_eq!(header(&first, "Upgrade"), Some("websocket"));
        for request in [&sign_in, &data] {
            assert!(request.starts_with("RDG_IN_DATA "), "{request}");
            assert_eq!(header(request, "Upgrade"), None);
            assert_eq!(header(request, "RDG-Auth-Scheme"), Some("PAA"));
            let id = header(request, "RDG-Connection-Id");
            assert!(id.is_some());
            assert_eq!(id, header(&first, "RDG-Connection-Id"));
        }
        assert_eq!(header(&sign_in, "Content-Length"), Some("0"));
        assert_eq!(header(&data, "Transfer-Encoding"), Some("chunked"));

        assert_eq!(packets[0], HANDSHAKE_REQUEST);
        assert_eq!(packets[1], TUNNEL_CREATE);
        assert_eq!(packets[2], TUNNEL_AUTH);
        assert_eq!(packets[3], CHANNEL_CREATE);

        stream.write_all(b"to-target").await.unwrap();
        stream.flush().await.unwrap();
        assert_eq!(ends.read_chunk().await, Some(data_packet(b"to-target")));
        let packets = [data_packet(b"from-"), data_packet(b"target")].concat();
        ends.send(&packets[..11]).await;
        ends.send(&packets[11..]).await;
        let mut received = [0; 11];
        within(stream.read_exact(&mut received)).await.unwrap();
        assert_eq!(&received, b"from-target");
    }

    fn cookie_lines(request: &str) -> Vec<&str> {
        let is_cookie = |line: &&str| line.to_ascii_lowercase().starts_with("cookie");
        request.lines().filter(is_cookie).collect()
    }

    async fn requests_after(set: &[&str]) -> [String; 3] {
        let answer = [&response(OK, set)[..], &SEED].concat();
        let serve = async |out, _, input| {
            let (mut ends, requests) = take_cookie_client_with(out, input, false, &answer).await;
            ends.open_channel().await;
            requests
        };
        let (opened, _, requests) =
            open_on_two(gives("tok"), STAGE, async |near| Ok(near), serve).await;
        opened.unwrap();
        requests
    }

    /// RFC 6265 sections 5.2 and 5.4.
    #[tokio::test]
    #[traced_test]
    async fn the_cookies_the_first_connection_is_given_go_with_the_requests_on_the_second() {
        for (set, sent) in [
            (
                &["Set-Cookie: lb=gw-2; Path=/; HttpOnly"][..],
                "Cookie: lb=gw-2",
            ),
            (&["Set-Cookie: a=1", "Set-Cookie: b=2"], "Cookie: a=1; b=2"),
            (&["set-cookie:\t a =\t1 ;b=2"], "Cookie: a=1"),
            (&["Set-Cookie: a=\"x y\"; Path=/"], "Cookie: a=\"x y\""),
            (
                &[
                    "Set-Cookie: a=b=c",
                    "Set-Cookie: e=",
                    "Set-Cookie: a=f=g, d",
                ],
                "Cookie: a=f=g, d; e=",
            ),
            (&["Set-Cookie: a=\u{BC15}"], "Cookie: a=\u{BC15}"),
        ] {
            let [first, sign_in, data] = requests_after(set).await;
            assert!(cookie_lines(&first).is_empty(), "{first}");
            assert_eq!(cookie_lines(&sign_in), [sent]);
            assert_eq!(cookie_lines(&data), [sent]);
        }
        assert!(logs_contain("cookies=HttpCookies(2)"));
        assert!(!logs_contain("gw-2"));
    }

    /// RFC 6265 section 5.2, steps 2 and 5, and `draft-ietf-httpbis-rfc6265bis-20` section 5.6,
    /// step 1, for a control character.
    #[tokio::test]
    async fn what_names_no_cookie_or_would_break_the_request_is_not_sent() {
        for set in [
            &[][..],
            &["Set-Cookie"],
            &["Set-Cookie:"],
            &["Set-Cookie: a"],
            &["Set-Cookie: a; b=1"],
            &["Set-Cookie: =1"],
            &["Set-Cookie: a=1\rRDG-User-Id: x"],
            &["Set-Cookie: a=1\0"],
            &["Set-Cookie: a\u{7F}=1"],
            &["Set-Cookie: a=1; Path=\u{1}"],
            &["Set-Cookie2: a=1"],
        ] {
            let [_, sign_in, data] = requests_after(set).await;
            for request in [&sign_in, &data] {
                assert!(cookie_lines(request).is_empty(), "{set:?}: {request}");
                assert!(!request.contains("RDG-User-Id"), "{request}");
            }
        }
    }

    /// RFC 6265 section 6.1: 50 cookies, and 4096 bytes for one.
    #[tokio::test]
    async fn at_most_fifty_cookies_are_kept_and_none_over_4096_bytes() {
        let mut set: Vec<String> = (0..52).map(|n| format!("Set-Cookie: c{n}={n}")).collect();
        set.push("Set-Cookie: c0=again".to_string());
        let set: Vec<&str> = set.iter().map(String::as_str).collect();
        let [_, _, data] = requests_after(&set).await;
        let rest: String = (1..50).map(|n| format!("; c{n}={n}")).collect();
        assert_eq!(cookie_lines(&data), [format!("Cookie: c0=again{rest}")]);

        let of = |len: usize| format!("{}={}", "n".repeat(100), "v".repeat(len - 100));
        let set =
            [of(4096), of(4097).to_ascii_uppercase()].map(|pair| format!("Set-Cookie: {pair}"));
        let [_, _, data] = requests_after(&[&set[0], &set[1]]).await;
        assert_eq!(cookie_lines(&data), [format!("Cookie: {}", of(4096))]);
    }

    /// MS-TSGU 3.3.5.1 says 100 bytes, and Windows Server 2019 sends 10 (#825).
    #[tokio::test]
    async fn the_random_bytes_before_the_first_packet_are_skipped_however_many_they_are() {
        for (chunked, len, with_header) in [
            (false, 10, 0),
            (false, 10, 4),
            (false, 100, 100),
            (false, 100, 10),
            (true, 10, 10),
            (true, 100, 0),
        ] {
            let serve = async |mut out: GatewayEnd, _: Vec<u8>, input: InEnd| {
                out.read_request().await;
                let headers: &[&str] = if chunked {
                    &["Transfer-Encoding: chunked"]
                } else {
                    &[]
                };
                write_flushed(&mut out, &response(OK, headers)).await;
                let seed = vec![0x07; len];
                let framed = |bytes: &[u8]| {
                    if !chunked {
                        return bytes.to_vec();
                    }
                    http_chunk(bytes)
                };
                write_flushed(&mut out, &framed(&seed[..with_header])).await;
                let (mut input, _) = input.accept().await;
                input.read_request().await;
                write_flushed(&mut out, &framed(&seed[with_header..])).await;
                write_flushed(&mut input, &response(OK, &["Content-Length: 0"])).await;
                input.read_request().await;
                let mut ends = TwoEnds {
                    out,
                    input,
                    chunked,
                };
                ends.open_channel().await;
                ends.send(&data_packet(b"x")).await;
                ends
            };
            let (opened, _, _ends) =
                open_on_two(gives("tok"), STAGE, async |near| Ok(near), serve).await;
            let mut stream =
                opened.unwrap_or_else(|e| panic!("{chunked} {len} {with_header}: {e}"));
            assert_eq!(within(stream.read_u8()).await.unwrap(), b'x');
        }
    }

    const USER: &str = "gwuser";
    const PASSWORD: &str = "gateway-pass-825";

    fn credentials(password: &str) -> Credentials {
        Credentials {
            username: USER.to_string(),
            password: password.to_string().into(),
            domain: None,
        }
    }

    fn ntlm(password: &'static str, certificate: &[u8]) -> NtlmGateway {
        NtlmGateway {
            offers: "Negotiate, NTLM",
            username: USER,
            password,
            channel_binding: sha_256_binding(certificate),
            headers_of_the_401s: ["", ""],
        }
    }

    /// RFC 6265 section 5.3, step 11: a cookie set again takes the place of the one before.
    #[tokio::test]
    async fn the_cookies_of_every_response_of_a_sign_in_go_and_a_later_one_replaces_an_earlier() {
        let sign_in = GatewaySignIn::with_password(async || Some(credentials(PASSWORD)));
        let serve = async |mut out: GatewayEnd, certificate: Vec<u8>, input: InEnd| {
            let gateway = NtlmGateway {
                headers_of_the_401s: [
                    "Set-Cookie: lb=gw-1\r\nSet-Cookie: first=1\r\n",
                    "Set-Cookie: second=2\r\n",
                ],
                ..ntlm(PASSWORD, &certificate)
            };
            let (first, _) = gateway.sign_in(&mut out).await;
            let answer = response(OK, &["Set-Cookie: lb=gw-2", "Set-Cookie: LB=x"]);
            write_flushed(&mut out, &[&answer[..], &SEED].concat()).await;
            let (mut input, certificate) = input.accept().await;
            let (mut second, _) = ntlm(PASSWORD, &certificate).sign_in(&mut input).await;
            write_flushed(&mut input, &response(OK, &["Content-Length: 0"])).await;
            second.push(input.read_request().await);
            (first, second)
        };
        let (_, _, (first, second)) =
            open_on_two(sign_in, STAGE, async |near| Ok(near), serve).await;
        assert_eq!((first.len(), second.len()), (3, 4));
        for request in &first {
            assert!(cookie_lines(request).is_empty(), "{request}");
        }
        for request in &second {
            let sent = "Cookie: lb=gw-2; first=1; second=2; LB=x";
            assert_eq!(cookie_lines(request), [sent]);
        }
    }

    #[tokio::test]
    async fn a_password_signs_in_on_each_connection_and_is_asked_for_once() {
        let mut asked = 0;
        let sign_in = GatewaySignIn::with_password(async || {
            asked += 1;
            Some(credentials(PASSWORD))
        });
        let serve = async |mut out: GatewayEnd, certificate: Vec<u8>, input: InEnd| {
            let (first, admitted) = ntlm(PASSWORD, &certificate).sign_in(&mut out).await;
            assert!(admitted);
            write_flushed(&mut out, &taken()).await;
            let (mut input, certificate) = input.accept().await;
            let (second, admitted) = ntlm(PASSWORD, &certificate).sign_in(&mut input).await;
            assert!(admitted);
            write_flushed(&mut input, &response(OK, &["Content-Length: 0"])).await;
            let data = input.read_request().await;
            let mut ends = TwoEnds {
                out,
                input,
                chunked: false,
            };
            let packets = ends.open_channel().await;
            (first, second, data, packets)
        };
        let (opened, _, (first, second, data, packets)) =
            open_on_two(sign_in, STAGE, async |near| Ok(near), serve).await;
        opened.unwrap();
        assert_eq!(asked, 1);
        assert_eq!((first.len(), second.len()), (3, 3));
        for request in &second {
            assert!(request.starts_with("RDG_IN_DATA "), "{request}");
            assert_eq!(header(request, "Content-Length"), Some("0"));
        }
        assert_eq!(header(&data, "Transfer-Encoding"), Some("chunked"));
        for request in first.iter().chain(&second).chain([&data]) {
            assert_eq!(header(request, "RDG-Auth-Scheme"), None);
            let id = header(request, "RDG-Connection-Id");
            assert_eq!(id, header(&data, "RDG-Connection-Id"));
        }
        assert_eq!(header(&data, "Authorization"), None);
        assert_eq!(packets[0][12..], [0x00, 0x00], "no extended authentication");
    }

    #[tokio::test]
    async fn a_password_the_second_connection_refuses_fails_there() {
        let sign_in = GatewaySignIn::with_password(async || Some(credentials(PASSWORD)));
        let serve = async |mut out: GatewayEnd, certificate: Vec<u8>, input: InEnd| {
            ntlm(PASSWORD, &certificate).sign_in(&mut out).await;
            write_flushed(&mut out, &taken()).await;
            let (mut input, certificate) = input.accept().await;
            let (_, admitted) = ntlm("another", &certificate).sign_in(&mut input).await;
            assert!(!admitted);
        };
        let (opened, _, ()) = open_on_two(sign_in, STAGE, async |near| Ok(near), serve).await;
        let failure = opened.unwrap_err();
        assert_eq!(failure.stage, STAGE_IN_CONNECTION);
        assert!(matches!(
            failure.kind,
            GatewayFailureKind::SignIn(GatewaySignInError::Refused)
        ));
    }

    async fn failure_after(
        first: &[u8],
        stage: Duration,
        second: impl AsyncFnOnce(DuplexStream) -> io::Result<DuplexStream>,
        serve: impl AsyncFnOnce(&mut GatewayEnd, InEnd),
    ) -> GatewayFailure {
        let (opened, stages, ()) = open_on_two(
            cookie_never_asked(),
            stage,
            second,
            async |mut out, _, input| {
                out.read_request().await;
                write_flushed(&mut out, first).await;
                serve(&mut out, input).await;
            },
        )
        .await;
        let failure = opened.unwrap_err();
        assert_eq!(stages.last().unwrap(), failure.stage);
        failure
    }

    #[tokio::test]
    async fn a_failure_on_the_second_connection_names_its_stage() {
        let taken = taken();
        let near = async |near| Ok(near);
        let short = Duration::from_millis(200);
        let ok = response(OK, &["Content-Length: 0"]);
        let answered = |bytes: Vec<u8>| {
            async move |_: &mut GatewayEnd, input: InEnd| {
                let (mut input, _) = input.accept().await;
                input.read_request().await;
                write_flushed(&mut input, &bytes).await;
                let _ = input.io.read_to_end(&mut Vec::new()).await;
            }
        };

        let no_connection = async |_| Err(io::Error::new(io::ErrorKind::HostUnreachable, "no way"));
        let failure = failure_after(&taken, STAGE, no_connection, async |_, _| {}).await;
        assert_eq!(failure.stage, STAGE_IN_CONNECTION);
        assert!(
            matches!(&failure.kind, GatewayFailureKind::Io(e) if e.kind() == io::ErrorKind::HostUnreachable),
            "{failure}"
        );

        let not_tls = async |_: &mut GatewayEnd, mut input: InEnd| {
            input
                .far
                .write_all(b"HTTP/1.1 400 x\r\n\r\n")
                .await
                .unwrap();
        };
        let failure = failure_after(&taken, STAGE, near, not_tls).await;
        assert_eq!(failure.stage, STAGE_IN_CONNECTION);
        assert!(
            matches!(failure.kind, GatewayFailureKind::Tls { .. }),
            "{failure}"
        );

        for status in [401, 503] {
            let refusal = response(&format!("HTTP/1.1 {status} x"), &["Content-Length: 0"]);
            let failure = failure_after(&taken, STAGE, near, answered(refusal)).await;
            assert_eq!(failure.stage, STAGE_IN_CONNECTION);
            assert!(
                matches!(failure.kind, GatewayFailureKind::Upgrade(UpgradeError::Status(s)) if s == status),
                "{failure}"
            );
        }

        let ends = async |_: &mut GatewayEnd, input: InEnd| {
            let (mut input, _) = input.accept().await;
            input.read_request().await;
        };
        let failure = failure_after(&taken, STAGE, near, ends).await;
        assert_eq!(failure.stage, STAGE_IN_CONNECTION);
        assert!(
            matches!(failure.kind, GatewayFailureKind::Io(_)),
            "{failure}"
        );

        let silent = answered(Vec::new());
        let failure = failure_after(&taken, short, near, silent).await;
        assert_eq!(failure.stage, STAGE_IN_CONNECTION);
        assert!(
            matches!(failure.kind, GatewayFailureKind::Timeout),
            "{failure}"
        );

        let no_seed = [&response(OK, &[])[..], &SEED[..9]].concat();
        let failure = failure_after(&no_seed, short, near, answered(ok.clone())).await;
        assert_eq!(failure.stage, STAGE_IN_CONNECTION);
        assert!(
            matches!(failure.kind, GatewayFailureKind::Timeout),
            "{failure}"
        );

        let malformed = [&response(OK, &["Transfer-Encoding: chunked"])[..], b"x"].concat();
        let failure = failure_after(&malformed, STAGE, near, answered(ok.clone())).await;
        assert_eq!(failure.stage, STAGE_IN_CONNECTION);
        assert!(
            matches!(failure.kind, GatewayFailureKind::Chunk(ChunkError::BadSize)),
            "{failure}"
        );

        let over = [
            &response(OK, &["Transfer-Encoding: chunked"])[..],
            b"0\r\n\r\n",
        ]
        .concat();
        let failure = failure_after(&over, STAGE, near, answered(ok)).await;
        assert_eq!(failure.stage, STAGE_IN_CONNECTION);
        assert!(
            matches!(failure.kind, GatewayFailureKind::Io(_)),
            "{failure}"
        );
    }

    #[tokio::test]
    async fn a_200_that_cannot_carry_the_session_fails_the_upgrade() {
        let page = [&response(OK, &["Content-Length: 5"])[..], b"hello"].concat();
        let never = async |_| panic!("a second connection was asked for");
        let failure = failure_after(&page, STAGE, never, async |_, _| {}).await;
        assert_eq!(failure.stage, STAGE_WEBSOCKET_UPGRADE);
        assert!(matches!(
            failure.kind,
            GatewayFailureKind::Upgrade(UpgradeError::Status(200))
        ));
    }

    #[tokio::test]
    async fn the_end_of_either_connection_ends_the_stream() {
        for out_ends in [true, false] {
            for cleanly in [true, false] {
                let (mut stream, ends) = opened().await;
                let TwoEnds {
                    mut out, mut input, ..
                } = ends;
                if !out_ends {
                    std::mem::swap(&mut out, &mut input);
                }
                let (mut ending, kept) = (out, input);
                if cleanly {
                    ending.io.shutdown().await.unwrap();
                }
                drop(ending);
                let read = within(stream.read(&mut [0; 1])).await;
                assert_eq!(read.is_ok(), cleanly, "{out_ends} {cleanly}: {read:?}");
                assert!(!matches!(read, Ok(1..)));
                let written = stream.write_all(b"x").await;
                assert!(written.is_err(), "{out_ends} {cleanly}");
                drop(kept);
            }
        }
    }

    #[tokio::test]
    async fn the_last_chunk_ends_the_stream_and_a_malformed_one_fails_it() {
        let last = [data_packet(b"x"), data_packet(b"y")];
        for (tail, clean) in [(&b"0\r\n\r\n"[..], true), (b"zz\r\n", false)] {
            let (mut stream, mut ends) = opened_with(true).await;
            let bytes = [&http_chunk(&last.concat()), tail].concat();
            write_flushed(&mut ends.out, &bytes).await;
            let mut received = [0; 2];
            within(stream.read_exact(&mut received)).await.unwrap();
            assert_eq!(&received, b"xy", "what came before it is read");
            let end = within(stream.read(&mut [0; 1])).await;
            if clean {
                assert_eq!(end.unwrap(), 0);
            } else {
                assert_eq!(
                    end.unwrap_err().to_string(),
                    "RD Gateway tunnel failed: an HTTP chunk has no readable size"
                );
            }
        }
    }

    /// MS-TSGU 3.7.5.4: what the gateway said last on OUT counts, though IN ended before it was read.
    #[tokio::test]
    async fn a_close_that_came_with_the_end_of_the_second_connection_is_read_first() {
        let (mut stream, mut ends) = opened().await;
        ends.send(&[data_packet(b"x"), close_packet()].concat())
            .await;
        ends.input.io.shutdown().await.unwrap();
        assert_eq!(within(stream.read_u8()).await.unwrap(), b'x');
        assert_eq!(within(stream.read(&mut [0; 1])).await.unwrap(), 0);
        assert_eq!(stream.close_status(), Some(0));
    }

    #[tokio::test]
    async fn what_the_gateway_answers_on_the_second_connection_is_no_data() {
        let (mut stream, mut ends) = opened().await;
        let answer = response(OK, &["Content-Length: 0"]);
        write_flushed(&mut ends.input, &answer).await;
        assert!(
            tokio::time::timeout(Duration::from_millis(50), stream.read_u8())
                .await
                .is_err()
        );
        ends.send(&data_packet(b"x")).await;
        assert_eq!(within(stream.read_u8()).await.unwrap(), b'x');
    }

    /// MS-TSGU 3.7.5.4.
    #[tokio::test]
    async fn shutting_the_stream_down_closes_the_channel_and_both_connections() {
        let (mut stream, mut ends) = opened().await;
        let gateway = async {
            assert_eq!(ends.read_chunk().await, Some(close_packet()));
            ends.send(&close_response()).await;
            let mut after = Vec::new();
            within(ends.input.io.read_to_end(&mut after)).await.unwrap();
            assert_eq!(after, b"", "nothing follows the close packet");
            within(ends.out.io.read_to_end(&mut after)).await.unwrap();
        };
        let (shut, ()) = tokio::join!(within(stream.shutdown()), gateway);
        shut.unwrap();
    }

    #[tokio::test]
    async fn shutting_the_stream_down_closes_the_first_connection_where_the_second_is_gone() {
        for read_first in [true, false] {
            let (mut stream, TwoEnds { mut out, input, .. }) = opened().await;
            drop(input);
            if read_first {
                assert!(within(stream.read_u8()).await.is_err());
            }
            let error = within(stream.shutdown()).await.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
            within(out.io.read_to_end(&mut Vec::new())).await.unwrap();
        }
    }

    #[tokio::test]
    async fn shutting_the_stream_down_closes_the_first_connection_where_the_second_takes_no_bytes()
    {
        let (mut stream, TwoEnds { mut out, input, .. }) = opened().await;
        let quiet = Duration::from_millis(50);
        while tokio::time::timeout(quiet, stream.write_all(&[0; 4096]))
            .await
            .is_ok()
        {}
        tokio::time::pause();
        let error = stream.shutdown().await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        within(out.io.read_to_end(&mut Vec::new())).await.unwrap();
        drop(input);
    }

    /// Windows Server 2019 resets both connections once one of them ends (#825).
    #[tokio::test]
    async fn a_gateway_that_drops_both_connections_after_its_answer_is_no_failed_shutdown() {
        let (mut stream, mut ends) = opened().await;
        let gateway = async move {
            assert_eq!(ends.read_chunk().await, Some(close_packet()));
            ends.send(&close_response()).await;
            drop(ends);
        };
        let (shut, ()) = tokio::join!(within(stream.shutdown()), gateway);
        shut.unwrap();
    }

    #[tokio::test]
    async fn a_reauthentication_runs_over_two_connections_too() {
        let (near, far) = duplex(64 * 1024);
        let (second_near, second_far) = duplex(64 * 1024);
        let client = reauthenticate_gateway_over(
            near,
            async || Ok(second_near),
            ServerAddr::new("localhost", 443),
            config(),
            7,
            |_| {},
            gives("new"),
            consent_never_asked,
            options(STAGE),
        );
        let gateway = serve_on(far, second_far, async |out, _, input| {
            let (mut ends, _) = take_cookie_client(out, input, false).await;
            let requests = ends.open_channel().await;
            assert_eq!(ends.read_chunk().await, Some(close_packet()));
            ends.send(&close_response()).await;
            requests
        });
        let (answered, requests) = tokio::join!(client, gateway);
        answered.unwrap();
        assert_eq!(requests.len(), 4);
        assert_ne!(requests[1], TUNNEL_CREATE, "it names the tunnel");
    }

    #[tokio::test]
    async fn open_gateway_dials_the_second_connection_where_the_first_one_went() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (acceptor, _) = tls_acceptor(P256);
        let gateway = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let _another = tokio::net::TcpListener::bind(("::1", port)).await;
            let mut out = StandIn::new(acceptor.accept(tcp).await.unwrap());
            out.read_request().await;
            write_flushed(&mut out, &taken()).await;
            let (tcp, _) = within(listener.accept()).await.unwrap();
            let mut input = StandIn::new(acceptor.accept(tcp).await.unwrap());
            input.read_request().await;
            write_flushed(&mut input, &response(OK, &["Content-Length: 0"])).await;
            input.read_request().await;
            let mut ends = TwoEnds {
                out,
                input,
                chunked: false,
            };
            ends.open_channel().await;
            ends.send(&data_packet(b"x")).await;
            ends
        });
        let client = tokio::spawn(open_gateway(
            ServerAddr::new("localhost", port),
            config(),
            |_| {},
            GatewaySignIn::with_cookie(async || PaaCookie::from_token("tok").ok()),
            async |_: &str| true,
            options(STAGE),
        ));
        let mut stream = client.await.unwrap().unwrap();
        let _ends = gateway.await.unwrap();
        assert_eq!(stream.transport(), GatewayTransport::TwoConnections);
        assert_eq!(within(stream.read_u8()).await.unwrap(), b'x');
    }

    #[tokio::test]
    async fn an_attempt_on_the_hosts_connections_can_be_spawned() {
        let (near, far) = duplex(64);
        let attempt = tokio::spawn(async move {
            let fails = || io::Error::from(io::ErrorKind::Unsupported);
            open_gateway_over(
                near,
                async || Err(fails()),
                ServerAddr::new("localhost", 443),
                config(),
                |_| {},
                GatewaySignIn::with_password(async || Some(credentials(PASSWORD))),
                async |_: &str| true,
                options(STAGE),
            )
            .await
        });
        drop(far);
        assert!(attempt.await.unwrap().is_err());
    }

    fn body_bytes() -> impl Strategy<Value = Vec<u8>> {
        let chunk = (
            prop_oneof![
                8 => proptest::collection::vec(any::<u8>(), 0..=40).prop_map(|data| (data.len() as u64, data)),
                1 => (any::<u64>(), proptest::collection::vec(any::<u8>(), 0..=40)),
            ],
            prop_oneof![4 => Just(""), 1 => Just(";a=b"), 1 => Just("  ")],
            prop_oneof![9 => Just("\r\n"), 1 => "[ -~\r\n]{0,3}".prop_map(|s| &*s.leak())],
        )
            .prop_map(|((size, data), extension, end)| {
                let mut bytes = format!("{size:x}{extension}\r\n").into_bytes();
                bytes.extend(data);
                bytes.extend(end.as_bytes());
                bytes
            });
        prop_oneof![
            4 => proptest::collection::vec(chunk, 0..=6).prop_map(|chunks| chunks.concat()),
            1 => proptest::collection::vec(any::<u8>(), 0..=128),
        ]
    }

    proptest! {
        // ADR-0008: the 200 response and its body are the gateway's bytes.
        #![proptest_config(ProptestConfig::with_cases(2048))]

        /// The body reader never panics, and reads the same thing however the body is split.
        #[test]
        fn a_body_reads_the_same_however_it_is_split(
            body in body_bytes(),
            cuts in proptest::collection::vec(any::<usize>(), 0..=6),
        ) {
            let whole = chunks(&body);
            let mut cuts: Vec<usize> = cuts.iter().map(|cut| cut % (body.len() + 1)).collect();
            cuts.sort_unstable();
            let mut decoder = BodyDecoder::chunked();
            let mut data = Vec::new();
            let mut from = 0;
            let mut split = Ok(false);
            for cut in cuts.into_iter().chain([body.len()]) {
                split = decoder.feed(&body[from..cut], &mut data);
                if split.is_err() {
                    break;
                }
                from = cut;
            }
            prop_assert_eq!(split.map(|ended| (data, ended)), whole);
        }

        /// The response check never panics, and a header it accepts ends inside the buffer.
        #[test]
        fn parse_out_response_never_panics(
            lines in proptest::collection::vec(
                prop_oneof![
                    Just("Transfer-Encoding: chunked".to_string()),
                    "Transfer-Encoding: [a-z, ]{0,16}",
                    "Content-Length: [0-9]{0,24}",
                    "[ -~]{0,40}",
                ],
                0..=4,
            ),
            overwrite in proptest::option::of((any::<usize>(), any::<u8>())),
        ) {
            let lines: Vec<&str> = lines.iter().map(String::as_str).collect();
            let mut bytes = response(OK, &lines);
            if let Some((at, value)) = overwrite {
                let at = at % bytes.len();
                bytes[at] = value;
            }
            if let Some((header_len, _)) = parse_out_response(&bytes) {
                prop_assert!(bytes[..header_len].ends_with(b"\r\n\r\n"));
                prop_assert_eq!(parse_in_response(&bytes), Ok(Some(header_len)));
            }
        }
    }
}
