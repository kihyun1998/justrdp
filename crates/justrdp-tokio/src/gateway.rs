//! The RD Gateway transport: TLS to the gateway, the WebSocket upgrade or the second connection a
//! gateway without it needs, and the stream that carries the target's bytes inside MS-TSGU data packets (`docs/map/territory/rd-gateway.md`).
//!
//! [`open_gateway`] drives [`justrdp::gateway::GatewayStateMachine`] to an open Gateway Channel
//! and returns a [`GatewayStream`], which [`crate::connect_over_gateway`] runs the connection
//! over. [`open_gateway_over`] does the same on a connection the host dialled.
//! [`reauthenticate_gateway`] and [`reauthenticate_gateway_over`] answer a gateway that asks the
//! client to authenticate again while the session runs.

use std::future::poll_fn;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Wake, Waker, ready};
use std::time::Duration;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use justrdp::ConnectConfigError;
use justrdp::advertise::check_correlation_id;
use justrdp::gateway::{
    GatewayAction, GatewayChannel, GatewayConfig, GatewayConfigError, GatewayErrorKind,
    GatewayStateMachine, MAX_DATA_LEN, PaaCookie, STAGE_CHANNEL_CREATE, STAGE_CHANNEL_OPEN,
    STAGE_HANDSHAKE, STAGE_TUNNEL_AUTH, STAGE_TUNNEL_CREATE,
};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::time::{Instant, Interval, Sleep};
use tokio_rustls::client::TlsStream;
use zeroize::{Zeroize, Zeroizing};

use crate::gateway_auth::{self, Account, Exchange, GatewaySignIn, GatewaySignInError, Received};
use crate::gateway_http::{self, RequestAuth, RequestKind, UpgradeError};
use crate::trust::{ServerTrust, TlsFailure, tls_handshake};
use crate::two_connections::{self, BodyDecoder, ChunkError, TwoConnections};
use crate::websocket::{
    self, Control, FrameDecoder, FrameError, OPCODE_BINARY, OPCODE_CLOSE, OPCODE_PONG,
};
use crate::{ConnectTimeouts, Credentials, ServerAddr, SessionTransport, TrustPolicy};

/// The stage label of the TCP dial to the gateway.
pub const STAGE_TCP_CONNECT: &str = "gateway-tcp-connect";
/// The stage label of the TLS handshake with the gateway.
pub const STAGE_TLS_HANDSHAKE: &str = "gateway-tls-handshake";
/// The stage label of the WebSocket upgrade.
pub const STAGE_WEBSOCKET_UPGRADE: &str = "gateway-websocket-upgrade";
/// The stage label of the second connection, where the gateway does not take the WebSocket upgrade
/// ([`GatewayTransport::TwoConnections`]): its dial, its TLS handshake and its sign-in.
pub const STAGE_IN_CONNECTION: &str = "gateway-in-connection";

/// The most reply bytes held unsent before reading from the gateway pauses.
const MAX_PENDING_OUT: usize = 256 * 1024;

const MAX_HELD_EVENTS: usize = 16;
const KEPT_FOR_REAUTHENTICATION: usize = 1;

/// How many bytes one read from the gateway takes.
const READ_CHUNK: usize = 16 * 1024;

const DEFAULT_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(15 * 60);

const GATEWAY_CAPTURE_FILE: &str = "JUSTRDP_GATEWAY_CAPTURE_FILE";

static CONNECTIONS_OPENED: AtomicUsize = AtomicUsize::new(0);

fn next_capture_file() -> Option<String> {
    let connection = CONNECTIONS_OPENED.fetch_add(1, Ordering::Relaxed) + 1;
    capture_file(&std::env::var(GATEWAY_CAPTURE_FILE).ok()?, connection)
}

fn capture_file(named: &str, connection: usize) -> Option<String> {
    match (named, connection) {
        ("", _) => None,
        (_, 1) => Some(named.to_string()),
        _ => Some(format!("{named}.{connection}")),
    }
}

/// The WebSocket status code of a normal closure (RFC 6455 section 7.4.1).
const CLOSE_NORMAL: [u8; 2] = 1000u16.to_be_bytes();

/// The adapter-level knobs of [`open_gateway`], [`open_gateway_over`] and the two
/// `reauthenticate_gateway` functions. The trust policy and
/// the crypto provider are the gateway's own: they are separate from the ones the target's
/// handshake uses (ADR-0005).
///
/// `Default` validates the gateway's certificate against the OS trust store and takes the
/// post-quantum default provider.
#[derive(Debug, Clone)]
pub struct GatewayOptions {
    /// The TCP dial timeout, and the timeout of each stage after it. Under
    /// [`GatewaySignIn::Password`] the WebSocket upgrade takes several requests, and the timeout
    /// bounds each wait for the gateway instead of their sum. So it does in
    /// [`STAGE_IN_CONNECTION`], whose dial has the TCP timeout. The host's PAA cookie or account, its
    /// answer to a consent message, and a [`TrustPolicy::Decider`] answer on the gateway's
    /// certificate are under neither. The stage timeout also bounds shutting down the
    /// [`GatewayStream`].
    pub timeouts: ConnectTimeouts,
    /// How to decide whether the gateway's TLS certificate is trusted.
    pub trust: TrustPolicy,
    /// The rustls crypto provider of the gateway's TLS handshake, taken verbatim as
    /// [`ConnectOptions::crypto_provider`](crate::ConnectOptions::crypto_provider) is for the
    /// target's, under each [`TrustPolicy`] as that field describes. A provider that shares no
    /// group, cipher suite or signature scheme with the gateway, or that has none, fails
    /// [`open_gateway`] and [`open_gateway_over`] with [`GatewayFailureKind::Tls`] in
    /// [`STAGE_TLS_HANDSHAKE`].
    ///
    /// The default is the same aws-lc-rs provider as the target's, which offers
    /// `X25519MLKEM768` first (ADR-0022).
    pub crypto_provider: Arc<rustls::crypto::CryptoProvider>,
    /// The connection's correlation id, sent as `RDG-Correlation-Id` (`[MS-TSGU]` 2.2.3.2.2).
    /// `None`, the default, sends no such header.
    ///
    /// 2.2.3.2.2 makes it the same id as the Connection Request's `RDP_NEG_CORRELATION_INFO`,
    /// so a host that sets it gives [`justrdp::ConnectConfig::correlation_id`] the same bytes;
    /// nothing checks that the two agree. The header writes the 16 bytes as a GUID in array
    /// order: `[0xf8, 0x1d, 0x4f, 0xae, 0x7d, 0xec, 0x11, 0xd0, 0xa7, 0x65, 0x00, 0xa0, 0xc9,
    /// 0x1e, 0x6b, 0xf6]` is `{f81d4fae-7dec-11d0-a765-00a0c91e6bf6}`, the big-endian GUID
    /// `[MS-RDPEUDP]` 2.2.2.8 sends for the same id.
    ///
    /// An id [`justrdp::advertise::check_correlation_id`] refuses fails [`open_gateway`] with
    /// [`GatewayFailureKind::CorrelationId`] before anything is dialed, and [`open_gateway_over`]
    /// before anything is written.
    pub correlation_id: Option<[u8; 16]>,
    /// The name of the user asking for the gateway, sent as `RDG-User-Id` (`[MS-TSGU]` 2.2.3.2.3),
    /// which a gateway uses for its event log only. `None`, the default, sends no such header.
    ///
    /// It is the host's to give: the account [`GatewaySignIn::Password`] signs in with is never put
    /// here for it. The header holds the base64 of the name's UTF-16LE bytes, and it is on every
    /// HTTP request, the second connection's among them and the first included, which goes out before
    /// the gateway has authenticated anyone.
    pub user_id: Option<String>,
    /// How often the client sends the gateway a keep-alive while the Gateway Channel is open, the
    /// timer of `[MS-TSGU]` 3.3.3.1. The default is its 15 minutes. `None`, or a zero
    /// interval, sends none.
    ///
    /// The gateway's own keep-alives are answered either way, except the next one to arrive after any
    /// the client sent, an answer included: that one may itself be an answer. A gateway that sends
    /// keep-alives and answers none so has every other one answered.
    ///
    /// The timer runs from the channel's opening, whatever else is sent, and is looked at while
    /// the [`GatewayStream`] is read: one that came due while nothing read it is sent once, with
    /// the next read, and the next interval starts there.
    pub keep_alive_interval: Option<Duration>,
    #[cfg(test)]
    pub(crate) without_upgrade: bool,
}

impl Default for GatewayOptions {
    fn default() -> Self {
        Self {
            timeouts: ConnectTimeouts::default(),
            trust: TrustPolicy::default(),
            crypto_provider: crate::trust::default_crypto_provider(),
            correlation_id: None,
            user_id: None,
            keep_alive_interval: Some(DEFAULT_KEEP_ALIVE_INTERVAL),
            #[cfg(test)]
            without_upgrade: false,
        }
    }
}

/// Why the tunnel to the target did not open, and the stage it failed in.
#[derive(Debug)]
pub struct GatewayFailure {
    /// The stage label: [`STAGE_TCP_CONNECT`], [`STAGE_TLS_HANDSHAKE`],
    /// [`STAGE_WEBSOCKET_UPGRADE`], [`STAGE_IN_CONNECTION`], or one of [`justrdp::gateway`]'s
    /// `STAGE_*` labels.
    pub stage: &'static str,
    /// What went wrong.
    pub kind: GatewayFailureKind,
}

/// What went wrong in a gateway stage.
#[derive(Debug)]
pub enum GatewayFailureKind {
    /// The config cannot be sent; nothing was dialed or written.
    Config(GatewayConfigError),
    /// [`GatewayOptions::correlation_id`] holds this id, which the Connection Request would
    /// refuse (`[MS-RDPBCGR]` 2.2.1.1.2); nothing was dialed or written.
    CorrelationId([u8; 16]),
    /// A socket-level error, including the gateway ending the connection.
    Io(io::Error),
    /// The stage exceeded its timeout.
    Timeout,
    /// The TLS handshake with the gateway failed, the trust policy's refusal included.
    Tls {
        /// A description of the failure.
        reason: String,
        /// `true` when the handshake completed and the host's
        /// [`TrustDecider`](crate::TrustDecider) refused the gateway's certificate
        /// ([`TrustPolicy::Decider`]); `false` for every other failure, a chain or pin refusal
        /// included.
        refused_by_host: bool,
    },
    /// The gateway did not take an HTTP request: the one that asks for the WebSocket upgrade, or the
    /// one of [`STAGE_IN_CONNECTION`].
    Upgrade(UpgradeError),
    /// Signing in with [`GatewaySignIn::Password`] failed.
    SignIn(GatewaySignInError),
    /// The gateway sent a WebSocket frame RFC 6455 does not admit.
    WebSocket(FrameError),
    /// The gateway sent an HTTP chunk RFC 9112 does not admit, over
    /// [`GatewayTransport::TwoConnections`].
    Chunk(ChunkError),
    /// The MS-TSGU sequence failed.
    Protocol(GatewayErrorKind),
    /// The gateway closed the WebSocket or the Gateway Channel.
    Closed {
        /// The `statusCode` of the gateway's close packet, when it sent one.
        status_code: Option<u32>,
    },
}

impl std::fmt::Display for GatewayFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "RD Gateway failed during {}: {}", self.stage, self.kind)
    }
}

impl std::fmt::Display for GatewayFailureKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            GatewayFailureKind::Config(e) => write!(f, "{e}"),
            GatewayFailureKind::CorrelationId(id) => {
                write!(f, "{}", ConnectConfigError::CorrelationId(*id))
            }
            GatewayFailureKind::Io(e) => write!(f, "i/o error: {e}"),
            GatewayFailureKind::Timeout => f.write_str("timed out"),
            GatewayFailureKind::Tls { reason, .. } => write!(f, "TLS handshake failed: {reason}"),
            GatewayFailureKind::Upgrade(e) => write!(f, "{e}"),
            GatewayFailureKind::SignIn(e) => write!(f, "{e}"),
            GatewayFailureKind::WebSocket(e) => write!(f, "{e}"),
            GatewayFailureKind::Chunk(e) => write!(f, "{e}"),
            GatewayFailureKind::Protocol(kind) => write!(f, "{kind}"),
            GatewayFailureKind::Closed {
                status_code: Some(code),
            } => write!(f, "the gateway closed the channel with status {code:#010x}"),
            GatewayFailureKind::Closed { status_code: None } => {
                f.write_str("the gateway closed the WebSocket")
            }
        }
    }
}

impl std::error::Error for GatewayFailure {}

/// What a [`GatewayStream`] rides: the TLS stream to the gateway, or the two of them.
trait GatewayIo: AsyncRead + AsyncWrite + Unpin + Send + Sync {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + Sync> GatewayIo for T {}

/// The HTTP transport a [`GatewayStream`] uses (`[MS-TSGU]` 3.3.5.1). The gateway's answer to the
/// WebSocket upgrade decides it. [`GatewayStream::transport`] tells which it was.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum GatewayTransport {
    /// One connection, upgraded to a WebSocket.
    WebSocket,
    /// Two connections, for a gateway that answers the upgrade with HTTP 200, as one behind a proxy
    /// that passes no WebSocket does: what the gateway sends comes on the first, and what the client
    /// sends goes on the second, in the chunks of one HTTP request. HTTP cookies set on the first go
    /// with the requests on the second.
    TwoConnections,
}

enum Framing {
    WebSocket(FrameDecoder),
    Http(BodyDecoder),
}

struct SignedIn {
    io: Box<dyn GatewayIo>,
    framing: Framing,
    received: Vec<u8>,
}

enum Question {
    Cookie,
    Consent(String),
}

/// What the RD Gateway itself tells the host, beside the bytes of the target it relays.
/// [`GatewayStream::take_events`] hands them out.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum GatewayEvent {
    /// The gateway sent its administrator's system message (`[MS-TSGU]` 2.2.10.13), such as a
    /// notice of maintenance. Showing it is the host's. The gateway may send the same one again.
    ServiceMessage {
        /// The text, which may be empty. It is what the gateway sent, unchecked, so it may hold
        /// control characters.
        message: String,
    },
    /// The gateway asks the client to authenticate again (`[MS-TSGU]` 2.2.10.12), as one does whose
    /// session timeout is set to reauthenticate. [`reauthenticate_gateway`] answers it, on a
    /// connection of its own, while the session goes on over this one.
    ///
    /// A gateway that gets no answer closes the Gateway Channel 1 to 3 minutes later
    /// (`[MS-TSGU]` 3.1.2.2), and the session ends with its code
    /// ([`justrdp::DisconnectReason::GatewayClosed`]). It asks again each time its session timeout
    /// expires.
    ReauthenticationRequested {
        /// Which tunnel to authenticate again, for [`reauthenticate_gateway`].
        tunnel_context: u64,
    },
}

/// How the stream's read side ended.
#[derive(Debug)]
enum Ended {
    /// The gateway closed the channel cleanly, or the connection ended.
    Eof,
    /// The tunnel failed; every later read reports it.
    Error(io::ErrorKind, String),
    Closed(u32),
}

/// The byte stream to the target server through an RD Gateway: what is written goes out in
/// MS-TSGU data packets, and reads yield what the target sent. Flushing sends everything written.
///
/// Shutting down closes the Gateway Channel and the WebSocket, or both connections of
/// [`GatewayTransport::TwoConnections`] (`[MS-TSGU]` 3.7.5.4): it waits for the gateway's response
/// to the close and discards the data that arrives before it. The end of either of the two
/// connections ends the stream.
/// The `stage` timeout of [`GatewayOptions::timeouts`] bounds the shutdown, and that of a
/// [`SessionStream`](crate::SessionStream) over this stream. When it runs out, a gateway that did
/// not answer is no failure, and one that does not take the bytes is `TimedOut`.
///
/// The gateway's keep-alive packets and WebSocket pings are answered, and the client's own
/// keep-alives sent, while the stream is read, so an idle session must keep reading.
/// [`GatewayOptions::keep_alive_interval`] says which keep-alives those are.
///
/// A gateway may set an idle timeout ([`GatewayChannel::idle_timeout_minutes`]), which this client
/// carries out (`[MS-TSGU]` 3.5.2.1): once the host has given no input and made no request for that
/// long, the Gateway Channel is closed, and reads and writes fail with an error carrying a
/// [`GatewayIdleTimeout`]. The time runs from the channel's opening, the connect included, and
/// starts again with each [`SessionTransport::host_sends`], which the session runners call for
/// the host's input and requests, and not for a message on a channel, so a session that only plays
/// sound or copies a file ends too. A host that drives the session without them has to call it, or
/// the timeout ends a session in use. A write alone does not count, since the session also answers
/// the server by itself: an untouched desktop still has frames to acknowledge. The timeout is looked at
/// while the stream is read or written.
///
/// What the gateway tells the host itself, such as an administrator's message, arrives beside the
/// stream: [`GatewayStream::take_events`].
pub struct GatewayStream {
    io: Box<dyn GatewayIo>,
    framing: Framing,
    machine: GatewayStateMachine,
    rng: SystemRandom,
    channel: GatewayChannel,
    /// Bytes the target sent, not yet read; `readable[read_pos..]` is what remains.
    readable: Vec<u8>,
    read_pos: usize,
    /// WebSocket frames or HTTP chunks not yet written; `out[out_pos..]` is what remains.
    out: Zeroizing<Vec<u8>>,
    out_pos: usize,
    /// The read buffer, kept between reads.
    chunk: Vec<u8>,
    question: Option<Question>,
    /// The `statusCode` of the gateway's close packet.
    closed: Option<u32>,
    /// The gateway sent a WebSocket close frame, or its HTTP body or a connection ended.
    io_ended: bool,
    ended: Option<Ended>,
    close_sent: bool,
    /// Frames were written to `io` and not yet flushed.
    unflushed: bool,
    /// A writer waiting for `out` to drain.
    write_waker: Option<Waker>,
    /// A reader waiting for `out` to drain below the limit.
    read_waker: Option<Waker>,
    tls_key_exchange_group: Option<rustls::NamedGroup>,
    keep_alive: Option<Interval>,
    idle: Option<IdleTimer>,
    idled_out: Option<GatewayIdleTimeout>,
    close_timeout: Duration,
    close_deadline: Option<Pin<Box<Sleep>>>,
    awaits_close_response: bool,
    close_failure: Option<io::Error>,
    fill_waker: Option<Waker>,
    close_waker: Option<Waker>,
    events: mpsc::Sender<GatewayEvent>,
    untaken_events: Option<mpsc::Receiver<GatewayEvent>>,
    capture_file: Option<String>,
}

impl std::fmt::Debug for GatewayStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GatewayStream")
            .field("channel", &self.channel)
            .field("machine", &self.machine)
            .finish_non_exhaustive()
    }
}

/// The error inside a read or write error of a [`GatewayStream`] whose gateway closed the
/// Gateway Channel with a non-zero status. [`GatewayClosed::from_io_error`] recovers it, through
/// any stream that hands the error on unchanged, as the target's TLS stream does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GatewayClosed {
    /// The close packet's `statusCode`, an HRESULT, as the gateway sent it.
    pub status: u32,
}

impl GatewayClosed {
    /// The gateway's close that `error` carries, if it carries one.
    pub fn from_io_error(error: &io::Error) -> Option<Self> {
        error.get_ref()?.downcast_ref::<Self>().copied()
    }
}

impl std::fmt::Display for GatewayClosed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the RD Gateway closed the channel with status {:#010x}",
            self.status
        )
    }
}

impl std::error::Error for GatewayClosed {}

/// The error inside a read or write error of a [`GatewayStream`] that ended because the host gave no
/// input and made no request for the gateway's idle timeout ([`SessionTransport::host_sends`]).
/// [`GatewayIdleTimeout::from_io_error`] recovers it, through any stream that hands the error on
/// unchanged, as the target's TLS stream does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GatewayIdleTimeout {
    /// The timeout the gateway set, in minutes.
    pub minutes: u32,
}

impl GatewayIdleTimeout {
    /// The idle timeout that `error` carries, if it carries one.
    pub fn from_io_error(error: &io::Error) -> Option<Self> {
        error.get_ref()?.downcast_ref::<Self>().copied()
    }

    fn duration(self) -> Duration {
        Duration::from_secs(60 * u64::from(self.minutes))
    }
}

impl std::fmt::Display for GatewayIdleTimeout {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the host gave no input and made no request for the RD Gateway's idle timeout of {} min",
            self.minutes
        )
    }
}

impl std::error::Error for GatewayIdleTimeout {}

struct IdleTimer {
    timeout: GatewayIdleTimeout,
    expiry: Pin<Box<Sleep>>,
}

impl IdleTimer {
    fn start(minutes: Option<u32>) -> Option<Self> {
        let minutes = minutes.filter(|minutes| *minutes != 0)?;
        let timeout = GatewayIdleTimeout { minutes };
        let expiry = Box::pin(tokio::time::sleep(timeout.duration()));
        Some(Self { timeout, expiry })
    }

    fn restart(&mut self) {
        let expiry = Instant::now() + self.timeout.duration();
        self.expiry.as_mut().reset(expiry);
    }

    fn has_expired(&self) -> bool {
        Instant::now() >= self.expiry.deadline()
    }
}

impl GatewayStream {
    fn new(
        io: Box<dyn GatewayIo>,
        framing: Framing,
        machine: GatewayStateMachine,
        close_timeout: Duration,
    ) -> Self {
        let (events, untaken_events) = mpsc::channel(MAX_HELD_EVENTS);
        Self {
            io,
            framing,
            machine,
            rng: SystemRandom::new(),
            channel: GatewayChannel::default(),
            readable: Vec::new(),
            read_pos: 0,
            out: Zeroizing::default(),
            out_pos: 0,
            chunk: Vec::new(),
            question: None,
            closed: None,
            io_ended: false,
            ended: None,
            close_sent: false,
            unflushed: false,
            write_waker: None,
            read_waker: None,
            tls_key_exchange_group: None,
            keep_alive: None,
            idle: None,
            idled_out: None,
            close_timeout,
            close_deadline: None,
            awaits_close_response: false,
            close_failure: None,
            fill_waker: None,
            close_waker: None,
            events,
            untaken_events: Some(untaken_events),
            capture_file: next_capture_file(),
        }
    }

    /// What the gateway granted with the Gateway Channel: the tunnel and channel ids, the
    /// negotiated capabilities, the redirection flags of its policy, and the idle timeout.
    pub fn channel(&self) -> &GatewayChannel {
        &self.channel
    }

    /// The `statusCode` of the packet the gateway closed the Gateway Channel with, an HRESULT,
    /// once it has. A read and a write report a non-zero one as an error carrying a
    /// [`GatewayClosed`]; this is the code itself.
    pub fn close_status(&self) -> Option<u32> {
        self.closed
    }

    /// The HTTP transport the gateway's answer to the upgrade request chose.
    pub fn transport(&self) -> GatewayTransport {
        match self.framing {
            Framing::WebSocket(_) => GatewayTransport::WebSocket,
            Framing::Http(_) => GatewayTransport::TwoConnections,
        }
    }

    /// The key-exchange group the TLS handshake with the RD Gateway negotiated, such as
    /// `X25519MLKEM768` for a hybrid post-quantum exchange. It is never `None` on a stream
    /// [`open_gateway`] or [`open_gateway_over`] returned: that handshake ran in full, on a
    /// client configuration of its own, so it was not resumed. Under
    /// [`GatewayTransport::TwoConnections`] it is the first connection's; the second ran its own full
    /// handshake with the same [`GatewayOptions::crypto_provider`]. This hop only: the target's
    /// handshake inside the tunnel is
    /// [`ConnectOutcome::tls_key_exchange_group`](crate::ConnectOutcome::tls_key_exchange_group).
    pub fn tls_key_exchange_group(&self) -> Option<rustls::NamedGroup> {
        self.tls_key_exchange_group
    }

    /// The receiver of what the gateway tells the host, [`GatewayEvent`]s in the order they came,
    /// those from before the Gateway Channel opened included. `None` once it has been taken.
    ///
    /// Take it before [`connect_over_gateway`](crate::connect_over_gateway) takes the stream. The
    /// events arrive while the stream is read, during the connect and the session alike, and the
    /// receiver ends once the stream is dropped.
    ///
    /// The stream never waits for the receiver: 16 events are held, and one that arrives while they
    /// are is dropped. The last place is kept for a [`GatewayEvent::ReauthenticationRequested`], so
    /// unread messages do not push one out. A host that takes no receiver, or drops it, loses the
    /// events, and with a reauthentication request the session the gateway then ends.
    pub fn take_events(&mut self) -> Option<mpsc::Receiver<GatewayEvent>> {
        self.untaken_events.take()
    }

    fn pending_out(&self) -> usize {
        self.out.len() - self.out_pos
    }

    /// Whether frames wait to be written or flushed.
    fn has_unsent(&self) -> bool {
        self.pending_out() > 0 || self.unflushed
    }

    /// Whether the gateway closed the Gateway Channel, the WebSocket or the connection.
    fn gateway_ended(&self) -> bool {
        self.closed.is_some() || self.io_ended
    }

    fn queue_packets(&mut self, packets: &[u8]) -> Result<(), GatewayFailureKind> {
        match self.framing {
            Framing::WebSocket(_) => self.queue_frame(OPCODE_BINARY, packets)?,
            Framing::Http(_) => two_connections::encode_chunk(packets, &mut self.out),
        }
        Ok(())
    }

    /// Queue one masked frame.
    fn queue_frame(&mut self, opcode: u8, payload: &[u8]) -> Result<(), GatewayFailureKind> {
        let mut mask = [0u8; 4];
        self.rng.fill(&mut mask).map_err(|_| {
            GatewayFailureKind::Io(io::Error::other("OS RNG failed generating a frame mask"))
        })?;
        websocket::encode_frame(opcode, payload, mask, &mut self.out);
        Ok(())
    }

    /// Act on bytes read from the gateway: frames to packets, packets to the machine.
    fn ingest(&mut self, bytes: &[u8]) -> Result<(), GatewayFailureKind> {
        let opening = !self.machine.is_open();
        let mut data = Vec::with_capacity(bytes.len());
        let ingested = self.ingest_into(&mut data, bytes);
        if opening {
            data.zeroize();
        }
        ingested
    }

    fn ingest_into(&mut self, data: &mut Vec<u8>, bytes: &[u8]) -> Result<(), GatewayFailureKind> {
        let mut control = Vec::new();
        let fed = match &mut self.framing {
            Framing::WebSocket(frames) => frames
                .feed(bytes, data, &mut control)
                .map_err(GatewayFailureKind::WebSocket),
            Framing::Http(body) => body
                .feed(bytes, data)
                .map(|ended| self.io_ended |= ended)
                .map_err(GatewayFailureKind::Chunk),
        };
        if let Some(file) = &self.capture_file {
            crate::append_to(file, data);
        }
        for control in control {
            match control {
                Control::Ping(payload) => self.queue_frame(OPCODE_PONG, &payload)?,
                Control::Close => {
                    self.io_ended = true;
                    if !self.close_sent {
                        self.close_sent = true;
                        self.queue_frame(OPCODE_CLOSE, &CLOSE_NORMAL)?;
                    }
                }
            }
        }
        let actions = self.machine.receive(data);
        self.act(actions)?;
        fed
    }

    /// Carry out what the machine asked for.
    fn act(&mut self, actions: Vec<GatewayAction>) -> Result<(), GatewayFailureKind> {
        for action in actions {
            match action {
                GatewayAction::WriteBytes(packets) => self.queue_packets(&packets)?,
                GatewayAction::CookieRequested => self.question = Some(Question::Cookie),
                GatewayAction::ConsentRequested { message } => {
                    self.question = Some(Question::Consent(message));
                }
                GatewayAction::Data(bytes) => self.readable.extend_from_slice(&bytes),
                GatewayAction::ServiceMessage { message } => {
                    let len = message.len();
                    let event = GatewayEvent::ServiceMessage { message };
                    let has_room = self.events.capacity() > KEPT_FOR_REAUTHENTICATION;
                    let held = has_room && self.events.try_send(event).is_ok();
                    tracing::debug!(len, held, "the RD Gateway sent a service message");
                }
                GatewayAction::ReauthenticationRequested { tunnel_context } => {
                    let event = GatewayEvent::ReauthenticationRequested { tunnel_context };
                    let held = self.events.try_send(event).is_ok();
                    tracing::debug!(held, "the RD Gateway asked for a reauthentication");
                }
                GatewayAction::ChannelOpen(channel) => {
                    self.idle = IdleTimer::start(channel.idle_timeout_minutes);
                    self.channel = channel;
                }
                GatewayAction::Closed { status_code } => self.closed = Some(status_code),
                GatewayAction::FailWith(error) => {
                    return Err(GatewayFailureKind::Protocol(error.kind));
                }
            }
        }
        Ok(())
    }

    /// Write queued frames until none remain, and flush them.
    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let waiting = [&self.write_waker, &self.read_waker, &self.fill_waker].map(Option::clone);
        let all = waking_all(cx.waker(), waiting);
        let cx = &mut Context::from_waker(&all);
        while self.out_pos < self.out.len() {
            let n = ready!(Pin::new(&mut self.io).poll_write(cx, &self.out[self.out_pos..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.out_pos += n;
            self.unflushed = true;
        }
        self.out.clear();
        self.out_pos = 0;
        if self.unflushed {
            ready!(Pin::new(&mut self.io).poll_flush(cx))?;
            self.unflushed = false;
        }
        for waker in [self.write_waker.take(), self.read_waker.take()]
            .into_iter()
            .flatten()
        {
            waker.wake();
        }
        Poll::Ready(Ok(()))
    }

    /// Read once from the gateway and act on what arrived.
    fn poll_fill(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), GatewayFailureKind>> {
        let opening = !self.machine.is_open();
        let mut chunk = std::mem::take(&mut self.chunk);
        chunk.resize(READ_CHUNK, 0);
        let mut buf = ReadBuf::new(&mut chunk);
        let read = Pin::new(&mut self.io).poll_read(cx, &mut buf);
        let filled = buf.filled().len();
        let result = match read {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Err(GatewayFailureKind::Io(e))),
            Poll::Ready(Ok(())) if filled == 0 => {
                self.io_ended = true;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Ok(())) => Poll::Ready(self.ingest(&chunk[..filled])),
        };
        if opening {
            chunk.zeroize();
        }
        self.chunk = chunk;
        result
    }

    fn poll_drain_as_writer(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let drained = self.poll_drain(cx);
        if drained.is_pending() {
            self.write_waker = Some(cx.waker().clone());
        }
        drained
    }

    fn poll_receive(&mut self, cx: &mut Context<'_>, also_waiting: Option<Waker>) -> Poll<()> {
        let all = waking_all(cx.waker(), [also_waiting]);
        if let Err(kind) = ready!(self.poll_fill(&mut Context::from_waker(&all))) {
            self.fail(kind);
        }
        self.note_end();
        Poll::Ready(())
    }

    fn send_close(&mut self) -> Result<(), GatewayFailureKind> {
        self.idle = None;
        let close = self.machine.close();
        self.awaits_close_response |= !close.is_empty();
        self.act(close)
    }

    fn idle_out(&mut self) {
        let Some(IdleTimer { timeout, .. }) = self.idle.take() else {
            return;
        };
        tracing::debug!(
            minutes = timeout.minutes,
            "the RD Gateway's idle timeout ended the connection"
        );
        self.idled_out = Some(timeout);
        if let Err(kind) = self.send_close() {
            self.fail(kind);
        }
    }

    fn wake_readers(&mut self) {
        for reader in [self.fill_waker.take(), self.read_waker.take()]
            .into_iter()
            .flatten()
        {
            reader.wake();
        }
    }

    fn poll_close_deadline(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        let timeout = self.close_timeout;
        self.close_deadline
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(timeout)))
            .as_mut()
            .poll(cx)
    }

    fn poll_close(&mut self, cx: &mut Context<'_>, expired: bool) -> Poll<io::Result<()>> {
        if expired {
            if self.awaits_close_response {
                tracing::debug!("the RD Gateway did not answer the close");
            }
            self.ended.get_or_insert(Ended::Eof);
            self.wake_readers();
        } else if self.awaits_close_response {
            ready!(self.poll_close_response(cx))?;
        }
        self.awaits_close_response = false;
        if !self.close_sent {
            self.close_sent = true;
            if let Framing::WebSocket(_) = self.framing {
                self.queue_frame(OPCODE_CLOSE, &CLOSE_NORMAL)
                    .map_err(queue_error)?;
            }
        }
        self.poll_drain_as_writer(cx)
    }

    fn poll_close_response(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.ended.is_none() {
            if self.poll_drain_as_writer(cx)?.is_pending() && self.pending_out() > MAX_PENDING_OUT {
                return Poll::Pending;
            }
            self.close_waker = Some(cx.waker().clone());
            ready!(self.poll_receive(cx, self.fill_waker.clone()));
        }
        Poll::Ready(Ok(()))
    }

    /// Drive the sequence until it leaves `stage`, or until a question awaits the host with every
    /// request written and the gateway still there.
    fn poll_leave_stage(
        &mut self,
        cx: &mut Context<'_>,
        stage: &'static str,
    ) -> Poll<Result<(), GatewayFailureKind>> {
        loop {
            ready!(self.poll_drain(cx)).map_err(GatewayFailureKind::Io)?;
            self.out.zeroize();
            if self.machine.stage() != stage {
                return Poll::Ready(Ok(()));
            }
            if self.gateway_ended() {
                return Poll::Ready(Err(match self.closed {
                    None if !self.close_sent => GatewayFailureKind::Io(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "the gateway ended the connection",
                    )),
                    status_code => GatewayFailureKind::Closed { status_code },
                }));
            }
            if self.question.is_some() {
                return Poll::Ready(Ok(()));
            }
            ready!(self.poll_fill(cx))?;
        }
    }

    /// Record how the read side ended, once it has.
    fn note_end(&mut self) {
        if self.ended.is_some() {
            return;
        }
        self.ended = match self.closed {
            Some(0) => Some(Ended::Eof),
            Some(status) => Some(Ended::Closed(status)),
            None if self.io_ended => Some(Ended::Eof),
            None => None,
        };
    }

    fn fail(&mut self, kind: GatewayFailureKind) {
        self.ended = Some(match kind {
            GatewayFailureKind::Io(e) => Ended::Error(e.kind(), e.to_string()),
            other => Ended::Error(
                io::ErrorKind::InvalidData,
                format!("RD Gateway tunnel failed: {other}"),
            ),
        });
    }
}

impl SessionTransport for GatewayStream {
    fn host_sends(&mut self) {
        if let Some(idle) = &mut self.idle
            && !idle.has_expired()
        {
            idle.restart();
        }
    }
}

impl AsyncRead for GatewayStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            // Replies go out as the stream is read, ahead of the bytes read.
            let mut replies_over_limit = false;
            if this.has_unsent() {
                match this.poll_drain(cx) {
                    Poll::Ready(Ok(())) => {}
                    Poll::Ready(Err(e)) => {
                        this.out.clear();
                        this.out_pos = 0;
                        this.unflushed = false;
                        if this.ended.is_none() {
                            this.fail(GatewayFailureKind::Io(e));
                        }
                    }
                    Poll::Pending => replies_over_limit = this.pending_out() > MAX_PENDING_OUT,
                }
            }
            if this.read_pos < this.readable.len() {
                let n = buf.remaining().min(this.readable.len() - this.read_pos);
                buf.put_slice(&this.readable[this.read_pos..this.read_pos + n]);
                this.read_pos += n;
                if this.read_pos == this.readable.len() {
                    this.readable.clear();
                    this.read_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if let Some(timeout) = this.idled_out {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    timeout,
                )));
            }
            match &this.ended {
                Some(Ended::Eof) => return Poll::Ready(Ok(())),
                Some(Ended::Error(kind, message)) => {
                    return Poll::Ready(Err(io::Error::new(*kind, message.clone())));
                }
                Some(Ended::Closed(status)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        GatewayClosed { status: *status },
                    )));
                }
                None => {}
            }
            if let Some(idle) = &mut this.idle
                && idle.expiry.as_mut().poll(cx).is_ready()
            {
                this.idle_out();
                continue;
            }
            // Past the limit, reading waits for the replies to drain.
            if replies_over_limit {
                this.read_waker = Some(cx.waker().clone());
                return Poll::Pending;
            }
            if let Some(timer) = &mut this.keep_alive
                && timer.poll_tick(cx).is_ready()
            {
                timer.reset();
                let keep_alive = this.machine.keep_alive();
                if let Err(kind) = this.act(keep_alive) {
                    this.fail(kind);
                }
                continue;
            }
            this.fill_waker = Some(cx.waker().clone());
            ready!(this.poll_receive(cx, this.close_waker.clone()));
        }
    }
}

impl AsyncWrite for GatewayStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if let Some(idle) = &this.idle
            && this.ended.is_none()
            && idle.has_expired()
        {
            this.idle_out();
            this.wake_readers();
            let _ = this.poll_drain(cx);
        }
        if let Some(timeout) = this.idled_out {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, timeout)));
        }
        if let Some(Ended::Closed(status)) = this.ended {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                GatewayClosed { status },
            )));
        }
        if this.ended.is_some() || this.close_sent {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "the RD Gateway channel is closed",
            )));
        }
        ready!(this.poll_drain_as_writer(cx))?;
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let n = buf.len().min(MAX_DATA_LEN);
        let packet = this
            .machine
            .send(&buf[..n])
            .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()))?;
        this.queue_packets(&packet).map_err(queue_error)?;
        if let Poll::Ready(Err(e)) = this.poll_drain(cx) {
            return Poll::Ready(Err(e));
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_drain_as_writer(cx))?;
        Pin::new(&mut this.io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.close_sent {
            this.send_close().map_err(queue_error)?;
        }
        let expired = this.poll_close_deadline(cx).is_ready();
        let or_timed_out = |step: Poll<io::Result<()>>| match step {
            Poll::Pending if expired => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "the RD Gateway did not take the close",
            ))),
            step => step,
        };
        if this.close_failure.is_none() {
            this.close_failure = ready!(or_timed_out(this.poll_close(cx, expired))).err();
        }
        let shut = ready!(or_timed_out(Pin::new(&mut this.io).poll_shutdown(cx)));
        Poll::Ready(this.close_failure.take().map_or(shut, Err))
    }
}

pub(crate) fn poll_shutdown_through_tls(
    tls: &mut TlsStream<GatewayStream>,
    cx: &mut Context<'_>,
) -> Poll<io::Result<()>> {
    let gateway = tls.get_mut().0;
    gateway.idle = None;
    if gateway.ended.is_some()
        || gateway.idled_out.is_some()
        || gateway.poll_close_deadline(cx).is_ready()
    {
        return Pin::new(gateway).poll_shutdown(cx);
    }
    Pin::new(tls).poll_shutdown(cx)
}

fn queue_error(kind: GatewayFailureKind) -> io::Error {
    io::Error::other(kind.to_string())
}

pub(crate) fn waking_all(waker: &Waker, others: impl IntoIterator<Item = Option<Waker>>) -> Waker {
    others
        .into_iter()
        .flatten()
        .filter(|other| !waker.will_wake(other))
        .fold(waker.clone(), |all, other| {
            Waker::from(Arc::new(BothWakers(all, other)))
        })
}

struct BothWakers(Waker, Waker);

impl Wake for BothWakers {
    fn wake(self: Arc<Self>) {
        self.0.wake_by_ref();
        self.1.wake_by_ref();
    }
}

/// Open a tunnel to `config`'s target through the RD Gateway at `gateway`, signing in the way
/// `sign_in` says: TCP, TLS on `options.crypto_provider` under `options.trust`, the WebSocket
/// upgrade, then the MS-TSGU handshake, tunnel create, tunnel authorize and channel create.
///
/// A gateway that answers the upgrade with HTTP 200 is used over two connections instead, and
/// [`GatewayStream::transport`] tells the host so. The second one is dialled to the address the first
/// one reached, since the two have to end at one gateway. TLS runs on it as on the first, so
/// `options.trust` decides on its certificate again and a [`TrustPolicy::Decider`] is asked twice.
///
/// `on_stage` is called with each stage label as it is entered, ending with
/// [`justrdp::gateway::STAGE_CHANNEL_OPEN`]. A failure carries the stage it happened in.
///
/// `sign_in` holds the callback that is asked for the PAA cookie or for the account, and
/// [`GatewaySignIn`]'s variants say when. An attempt that fails before that never asks.
///
/// `on_consent` is called with the consent message of the gateway's tunnel response, when it
/// carries one: the text its administrator set, which may be empty. It is what the gateway sent,
/// unchecked, so it may hold control characters. Returning `true` accepts it
/// and the sequence carries on. Returning `false` declines it: the connection to the gateway is
/// closed and the failure is [`justrdp::gateway::GatewayErrorKind::ConsentDeclined`] in
/// [`justrdp::gateway::STAGE_TUNNEL_CREATE`].
///
/// No timeout bounds either answer, and nothing is read from or written to the gateway while one
/// is awaited.
///
/// Run the connection over the returned stream with [`crate::connect_over_gateway`].
pub async fn open_gateway(
    gateway: impl Into<ServerAddr>,
    config: GatewayConfig,
    on_stage: impl FnMut(&str),
    sign_in: GatewaySignIn<
        impl AsyncFnMut() -> Option<PaaCookie>,
        impl AsyncFnMut() -> Option<Credentials>,
    >,
    on_consent: impl AsyncFnMut(&str) -> bool,
    options: GatewayOptions,
) -> Result<GatewayStream, GatewayFailure> {
    let gateway = gateway.into();
    let machine = prepared(config, &sign_in, &options)?;
    dialled(&gateway, machine, on_stage, sign_in, on_consent, options).await
}

/// [`open_gateway`] over `transport`, a connection to the RD Gateway at `gateway` that the host
/// made itself: everything after the TCP dial, from the TLS handshake on. `gateway` gives the name
/// the certificate is checked for and the `Host` header.
///
/// `second_connection` is asked for another connection to the same gateway, in
/// [`STAGE_IN_CONNECTION`], when this one's WebSocket upgrade is answered with HTTP 200, and not
/// otherwise. It has to end at the gateway `transport` ends at, not at another one behind the same
/// name, so a host that checked where `transport` ended checks this one the same way. No timeout
/// bounds it, and an error it returns is a [`GatewayFailureKind::Io`] in that stage.
///
/// `options.timeouts.tcp_connect` is not used, and `on_stage` is called from
/// [`STAGE_TLS_HANDSHAKE`] on. A config or a correlation id that is refused fails under
/// [`STAGE_TCP_CONNECT`], as in [`open_gateway`], with nothing written to `transport`.
///
/// A host that hands over a TCP socket sets `TCP_NODELAY` on it first, as [`open_gateway`] does on
/// its own: without it the operating system may hold small writes, such as input, back.
#[expect(
    clippy::too_many_arguments,
    reason = "open_gateway's arguments and the two connections"
)]
pub async fn open_gateway_over<T>(
    transport: T,
    second_connection: impl AsyncFnOnce() -> io::Result<T>,
    gateway: impl Into<ServerAddr>,
    config: GatewayConfig,
    on_stage: impl FnMut(&str),
    sign_in: GatewaySignIn<
        impl AsyncFnMut() -> Option<PaaCookie>,
        impl AsyncFnMut() -> Option<Credentials>,
    >,
    on_consent: impl AsyncFnMut(&str) -> bool,
    options: GatewayOptions,
) -> Result<GatewayStream, GatewayFailure>
where
    T: AsyncRead + AsyncWrite + Unpin + Send + Sync + 'static,
{
    let gateway = gateway.into();
    let machine = prepared(config, &sign_in, &options)?;
    over_transport(
        transport,
        async || second_connection().await.map_err(in_failure),
        &gateway,
        machine,
        on_stage,
        sign_in,
        on_consent,
        options,
    )
    .await
}

/// Answer an RD Gateway that asked the client to authenticate again
/// ([`GatewayEvent::ReauthenticationRequested`]), so that the session it asked about goes on: open a
/// second connection to the gateway at `gateway`, sign in on it, name `tunnel_context` in its tunnel
/// create, ask for the Gateway Channel, and close it. The session stays on the first connection,
/// whose [`GatewayStream`] has to be read meanwhile, so run this beside the session.
///
/// `gateway` and `config` are the ones the session's tunnel was opened with, and `tunnel_context`
/// is the event's. `sign_in` is asked anew: this library keeps no cookie, account or password from
/// the first sign-in. The other arguments are [`open_gateway`]'s, and the stages are the same.
///
/// `Ok` means that the gateway took the sign-in and did not refuse the channel create that followed.
/// It does not mean that the gateway authorized the target again: Windows Server 2019 cuts the
/// second connection off at the channel create, unanswered, whether it did or not, so a connection
/// that ends there, or that hears nothing for the `stage` timeout, is `Ok` too. The session shows
/// which it was: it goes on, or it ends with the gateway's code
/// ([`justrdp::DisconnectReason::GatewayClosed`]).
///
/// A failure carries the stage and what went wrong there, the gateway's code where it gave one. It
/// does not touch the session, whose end is the gateway's to decide: `[MS-TSGU]` 3.1.2.2 has it
/// close the channel 1 to 3 minutes after its request, and a Windows gateway whose request came from
/// an authentication plug-in left the session open.
pub async fn reauthenticate_gateway(
    gateway: impl Into<ServerAddr>,
    config: GatewayConfig,
    tunnel_context: u64,
    on_stage: impl FnMut(&str),
    sign_in: GatewaySignIn<
        impl AsyncFnMut() -> Option<PaaCookie>,
        impl AsyncFnMut() -> Option<Credentials>,
    >,
    on_consent: impl AsyncFnMut(&str) -> bool,
    options: GatewayOptions,
) -> Result<(), GatewayFailure> {
    let gateway = gateway.into();
    let machine = prepared(config, &sign_in, &options)?.reauthenticating(tunnel_context);
    let second = dialled(&gateway, machine, on_stage, sign_in, on_consent, options).await;
    reauthenticated(second).await
}

/// [`reauthenticate_gateway`] over `transport`, a second connection to the RD Gateway that the host
/// made itself, as [`open_gateway_over`] is to [`open_gateway`]. `second_connection` is that
/// function's too: the one that goes with `transport` where the gateway answers its WebSocket upgrade
/// with HTTP 200.
#[expect(
    clippy::too_many_arguments,
    reason = "open_gateway_over's arguments and the tunnel context"
)]
pub async fn reauthenticate_gateway_over<T>(
    transport: T,
    second_connection: impl AsyncFnOnce() -> io::Result<T>,
    gateway: impl Into<ServerAddr>,
    config: GatewayConfig,
    tunnel_context: u64,
    on_stage: impl FnMut(&str),
    sign_in: GatewaySignIn<
        impl AsyncFnMut() -> Option<PaaCookie>,
        impl AsyncFnMut() -> Option<Credentials>,
    >,
    on_consent: impl AsyncFnMut(&str) -> bool,
    options: GatewayOptions,
) -> Result<(), GatewayFailure>
where
    T: AsyncRead + AsyncWrite + Unpin + Send + Sync + 'static,
{
    let gateway = gateway.into();
    let machine = prepared(config, &sign_in, &options)?.reauthenticating(tunnel_context);
    let second = over_transport(
        transport,
        async || second_connection().await.map_err(in_failure),
        &gateway,
        machine,
        on_stage,
        sign_in,
        on_consent,
        options,
    )
    .await;
    reauthenticated(second).await
}

async fn reauthenticated(
    second: Result<GatewayStream, GatewayFailure>,
) -> Result<(), GatewayFailure> {
    match second {
        Ok(mut second) => {
            let closed = second.shutdown().await;
            tracing::debug!(?closed, "the client authenticated again to the RD Gateway");
        }
        Err(GatewayFailure {
            stage: STAGE_CHANNEL_CREATE,
            kind:
                unanswered @ (GatewayFailureKind::Io(_)
                | GatewayFailureKind::Timeout
                | GatewayFailureKind::Closed { status_code: None }),
        }) => tracing::debug!(
            ?unanswered,
            "the RD Gateway did not answer the second channel create"
        ),
        Err(refused) => return Err(refused),
    }
    Ok(())
}

async fn dialled(
    gateway: &ServerAddr,
    machine: GatewayStateMachine,
    mut on_stage: impl FnMut(&str),
    sign_in: GatewaySignIn<
        impl AsyncFnMut() -> Option<PaaCookie>,
        impl AsyncFnMut() -> Option<Credentials>,
    >,
    on_consent: impl AsyncFnMut(&str) -> bool,
    options: GatewayOptions,
) -> Result<GatewayStream, GatewayFailure> {
    let timeout = options.timeouts.tcp_connect;
    let tcp = dial(gateway, &mut on_stage, timeout).await?;
    let reached = tcp.peer_addr();
    over_transport(
        tcp,
        async || dial_in(reached, timeout).await,
        gateway,
        machine,
        on_stage,
        sign_in,
        on_consent,
        options,
    )
    .await
}

async fn dial(
    gateway: &ServerAddr,
    on_stage: &mut impl FnMut(&str),
    timeout: Duration,
) -> Result<TcpStream, GatewayFailure> {
    on_stage(STAGE_TCP_CONNECT);
    tracing::debug!(host = %gateway.host, port = gateway.port, "dialing the RD Gateway");
    let address = (gateway.host.as_str(), gateway.port);
    in_stage(STAGE_TCP_CONNECT, timeout, connect_tcp(address)).await
}

async fn dial_in(
    reached: io::Result<SocketAddr>,
    timeout: Duration,
) -> Result<TcpStream, GatewayFailure> {
    in_stage(STAGE_IN_CONNECTION, timeout, async {
        connect_tcp(reached?).await
    })
    .await
}

async fn connect_tcp(address: impl tokio::net::ToSocketAddrs) -> io::Result<TcpStream> {
    let tcp = TcpStream::connect(address).await?;
    tcp.set_nodelay(true)?;
    Ok(tcp)
}

fn in_failure(error: io::Error) -> GatewayFailure {
    GatewayFailure {
        stage: STAGE_IN_CONNECTION,
        kind: GatewayFailureKind::Io(error),
    }
}

fn prepared<C, P>(
    config: GatewayConfig,
    sign_in: &GatewaySignIn<C, P>,
    options: &GatewayOptions,
) -> Result<GatewayStateMachine, GatewayFailure> {
    let machine = match sign_in {
        GatewaySignIn::Cookie(_) => GatewayStateMachine::new(config),
        GatewaySignIn::Password(_) => GatewayStateMachine::without_cookie(config),
    };
    let machine = machine.map_err(|e| GatewayFailure {
        stage: STAGE_TCP_CONNECT,
        kind: GatewayFailureKind::Config(e),
    })?;
    if let Some(id) = options.correlation_id {
        check_correlation_id(id).map_err(|_| GatewayFailure {
            stage: STAGE_TCP_CONNECT,
            kind: GatewayFailureKind::CorrelationId(id),
        })?;
    }
    Ok(machine)
}

#[expect(
    clippy::too_many_arguments,
    reason = "open_gateway_over's arguments, with the config made a state machine"
)]
async fn over_transport<T>(
    transport: T,
    second_connection: impl AsyncFnOnce() -> Result<T, GatewayFailure>,
    gateway: &ServerAddr,
    machine: GatewayStateMachine,
    mut on_stage: impl FnMut(&str),
    sign_in: GatewaySignIn<
        impl AsyncFnMut() -> Option<PaaCookie>,
        impl AsyncFnMut() -> Option<Credentials>,
    >,
    on_consent: impl AsyncFnMut(&str) -> bool,
    options: GatewayOptions,
) -> Result<GatewayStream, GatewayFailure>
where
    T: AsyncRead + AsyncWrite + Unpin + Send + Sync + 'static,
{
    let with_password = matches!(sign_in, GatewaySignIn::Password(_));
    on_stage(STAGE_TLS_HANDSHAKE);
    let out = connection_to(
        gateway,
        transport,
        with_password,
        &options,
        STAGE_TLS_HANDSHAKE,
    )
    .await?;
    let group = crate::tls_key_exchange_group(&out.io);
    let connect_in = async || {
        let transport = second_connection().await?;
        let stage = STAGE_IN_CONNECTION;
        connection_to(gateway, transport, with_password, &options, stage).await
    };
    let context = RequestContext {
        host: &host_header(gateway),
        options: &options,
    };
    let mut stream = open_over(
        out, connect_in, context, machine, on_stage, sign_in, on_consent,
    )
    .await?;
    stream.tls_key_exchange_group = group;
    stream.keep_alive = keep_alive_timer(options.keep_alive_interval);
    Ok(stream)
}

struct Connection<S> {
    io: S,
    channel_binding: Option<Vec<u8>>,
}

async fn connection_to<T>(
    gateway: &ServerAddr,
    transport: T,
    with_password: bool,
    options: &GatewayOptions,
    stage: &'static str,
) -> Result<Connection<TlsStream<T>>, GatewayFailure>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    let io = tls_handshake(
        ServerTrust {
            policy: &options.trust,
            provider: &options.crypto_provider,
            redirected_to: None,
        },
        gateway,
        transport,
        options.timeouts.stage,
    )
    .await
    .map_err(|failure| GatewayFailure {
        stage,
        kind: match failure {
            TlsFailure::Timeout => GatewayFailureKind::Timeout,
            failure => GatewayFailureKind::Tls {
                reason: failure.reason(),
                refused_by_host: matches!(failure, TlsFailure::RefusedByHost),
            },
        },
    })?;
    let channel_binding = with_password
        .then(|| gateway_auth::channel_binding(&io))
        .flatten();
    Ok(Connection {
        io,
        channel_binding,
    })
}

fn keep_alive_timer(interval: Option<Duration>) -> Option<Interval> {
    let interval = interval.filter(|interval| !interval.is_zero())?;
    let first = Instant::now().checked_add(interval)?;
    Some(tokio::time::interval_at(first, interval))
}

/// The `Host` header's value for `gateway`: an IPv6 literal in brackets, and the port unless it
/// is 443 (RFC 9110 section 7.2).
fn host_header(gateway: &ServerAddr) -> String {
    let host = if gateway.host.contains(':') {
        format!("[{}]", gateway.host)
    } else {
        gateway.host.clone()
    };
    if gateway.port == 443 {
        host
    } else {
        format!("{host}:{}", gateway.port)
    }
}

/// The stages of the MS-TSGU sequence, in the order they are entered.
const SEQUENCE: [&str; 5] = [
    STAGE_HANDSHAKE,
    STAGE_TUNNEL_CREATE,
    STAGE_TUNNEL_AUTH,
    STAGE_CHANNEL_CREATE,
    STAGE_CHANNEL_OPEN,
];

/// Announce every stage after `SEQUENCE[*announced]` up to `stage`.
fn announce_up_to(stage: &str, announced: &mut usize, on_stage: &mut impl FnMut(&str)) {
    let reached = SEQUENCE
        .iter()
        .position(|s| *s == stage)
        .unwrap_or(*announced);
    while *announced < reached {
        *announced += 1;
        on_stage(SEQUENCE[*announced]);
    }
}

/// Await `fut` under `stage`'s timeout, naming the stage in the failure.
pub(crate) async fn in_stage<T>(
    stage: &'static str,
    timeout: Duration,
    fut: impl Future<Output = io::Result<T>>,
) -> Result<T, GatewayFailure> {
    match tokio::time::timeout(timeout, fut).await {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(e)) => Err(GatewayFailure {
            stage,
            kind: GatewayFailureKind::Io(e),
        }),
        Err(_) => Err(GatewayFailure {
            stage,
            kind: GatewayFailureKind::Timeout,
        }),
    }
}

/// `bytes` as a GUID in its text form, without braces.
fn guid_text(bytes: [u8; 16]) -> String {
    let hex = |range: std::ops::Range<usize>| {
        bytes[range].iter().fold(String::new(), |mut s, b| {
            use std::fmt::Write as _;
            let _ = write!(s, "{b:02x}");
            s
        })
    };
    format!(
        "{}-{}-{}-{}-{}",
        hex(0..4),
        hex(4..6),
        hex(6..8),
        hex(8..10),
        hex(10..16)
    )
}

struct RequestContext<'a> {
    host: &'a str,
    options: &'a GatewayOptions,
}

struct Requests<'a> {
    host: &'a str,
    options: &'a GatewayOptions,
    connection_id: String,
    correlation_id: Option<String>,
}

impl Requests<'_> {
    fn build(&self, kind: RequestKind<'_>, auth: RequestAuth<'_>) -> Vec<u8> {
        gateway_http::gateway_request(
            kind,
            self.host,
            &self.connection_id,
            self.correlation_id.as_deref(),
            self.options.user_id.as_deref(),
            auth,
        )
    }
}

async fn open_over<S>(
    out: Connection<S>,
    connect_in: impl AsyncFnOnce() -> Result<Connection<S>, GatewayFailure>,
    context: RequestContext<'_>,
    machine: GatewayStateMachine,
    mut on_stage: impl FnMut(&str),
    mut sign_in: GatewaySignIn<
        impl AsyncFnMut() -> Option<PaaCookie>,
        impl AsyncFnMut() -> Option<Credentials>,
    >,
    on_consent: impl AsyncFnMut(&str) -> bool,
) -> Result<GatewayStream, GatewayFailure>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + Sync + 'static,
{
    let account = match &mut sign_in {
        GatewaySignIn::Cookie(_) => None,
        GatewaySignIn::Password(on_password) => Some(Account::new(on_password)),
    };
    let signed_in = signed_in(out, connect_in, &context, &mut on_stage, account).await?;
    run_sequence(
        signed_in,
        machine,
        on_stage,
        sign_in,
        on_consent,
        context.options.timeouts.stage,
    )
    .await
}

enum OutAnswer {
    WebSocket,
    Body(BodyDecoder),
}

fn out_answer(
    buf: &[u8],
    expected_accept: &str,
) -> Result<Option<(usize, OutAnswer)>, UpgradeError> {
    match websocket::parse_upgrade_response(buf, expected_accept) {
        Ok(header_len) => Ok(header_len.map(|len| (len, OutAnswer::WebSocket))),
        Err(refused) => two_connections::parse_out_response(buf)
            .map(|(len, body)| Some((len, OutAnswer::Body(body))))
            .ok_or(refused),
    }
}

async fn signed_in<S, P>(
    mut out: Connection<S>,
    connect_in: impl AsyncFnOnce() -> Result<Connection<S>, GatewayFailure>,
    context: &RequestContext<'_>,
    on_stage: &mut impl FnMut(&str),
    mut account: Option<Account<'_, P>>,
) -> Result<SignedIn, GatewayFailure>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + Sync + 'static,
    P: AsyncFnMut() -> Option<Credentials>,
{
    on_stage(STAGE_WEBSOCKET_UPGRADE);
    let options = context.options;
    let rng = SystemRandom::new();
    let mut nonce = [0u8; 16];
    let mut connection_id = [0u8; 16];
    rng.fill(&mut nonce)
        .and_then(|()| rng.fill(&mut connection_id))
        .map_err(|_| GatewayFailure {
            stage: STAGE_WEBSOCKET_UPGRADE,
            kind: GatewayFailureKind::Io(io::Error::other(
                "OS RNG failed generating the WebSocket key",
            )),
        })?;
    let requests = Requests {
        host: context.host,
        options,
        connection_id: guid_text(connection_id),
        correlation_id: options.correlation_id.map(guid_text),
    };

    let key = gateway_http::base64(&nonce);
    let expected_accept = websocket::accept_for(&key);
    let kind = RequestKind::Upgrade { key: &key };
    #[cfg(test)]
    let kind = if options.without_upgrade {
        RequestKind::Out
    } else {
        kind
    };
    let (answer, received) = Exchange {
        request: |auth: RequestAuth<'_>| requests.build(kind, auth),
        accepted: |buf: &[u8]| out_answer(buf, &expected_accept),
        stage: STAGE_WEBSOCKET_UPGRADE,
        timeout: options.timeouts.stage,
    }
    .sign_in(
        &mut out.io,
        out.channel_binding.as_deref(),
        account.as_mut(),
    )
    .await?;
    match answer {
        OutAnswer::WebSocket => {
            tracing::debug!("the RD Gateway upgraded the connection to WebSocket");
            Ok(SignedIn {
                io: Box::new(out.io),
                framing: Framing::WebSocket(FrameDecoder::new()),
                received: received.buf,
            })
        }
        OutAnswer::Body(body) => {
            over_two_connections(
                out.io, body, received, connect_in, &requests, on_stage, account,
            )
            .await
        }
    }
}

async fn over_two_connections<S, P>(
    out: S,
    mut body: BodyDecoder,
    received: Received,
    connect_in: impl AsyncFnOnce() -> Result<Connection<S>, GatewayFailure>,
    requests: &Requests<'_>,
    on_stage: &mut impl FnMut(&str),
    mut account: Option<Account<'_, P>>,
) -> Result<SignedIn, GatewayFailure>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + Sync + 'static,
    P: AsyncFnMut() -> Option<Credentials>,
{
    let timeout = requests.options.timeouts.stage;
    let cookies = &received.cookies;
    tracing::debug!(
        ?cookies,
        "the RD Gateway did not take the upgrade: opening the IN connection"
    );
    on_stage(STAGE_IN_CONNECTION);
    let mut input = connect_in().await?;
    Exchange {
        request: |auth: RequestAuth<'_>| requests.build(RequestKind::InSignIn { cookies }, auth),
        accepted: |buf: &[u8]| Ok(two_connections::parse_in_response(buf)?.map(|len| (len, ()))),
        stage: STAGE_IN_CONNECTION,
        timeout,
    }
    .sign_in(
        &mut input.io,
        input.channel_binding.as_deref(),
        account.as_mut(),
    )
    .await?;
    let auth = match account {
        None => RequestAuth::Paa,
        Some(_) => RequestAuth::Unauthenticated,
    };
    drop(account);

    let mut io = TwoConnections::new(out, input.io);
    in_stage(STAGE_IN_CONNECTION, timeout, async {
        io.write_all(&requests.build(RequestKind::InData { cookies }, auth))
            .await?;
        io.flush().await?;
        io.read_past_seed(&mut body, &received.buf).await
    })
    .await?
    .map_err(|e| GatewayFailure {
        stage: STAGE_IN_CONNECTION,
        kind: GatewayFailureKind::Chunk(e),
    })?;
    Ok(SignedIn {
        io: Box::new(io),
        framing: Framing::Http(body),
        received: Vec::new(),
    })
}

async fn run_sequence(
    signed_in: SignedIn,
    mut machine: GatewayStateMachine,
    mut on_stage: impl FnMut(&str),
    mut sign_in: GatewaySignIn<
        impl AsyncFnMut() -> Option<PaaCookie>,
        impl AsyncFnMut() -> Option<Credentials>,
    >,
    mut on_consent: impl AsyncFnMut(&str) -> bool,
    stage_timeout: Duration,
) -> Result<GatewayStream, GatewayFailure> {
    let SignedIn {
        io,
        framing,
        received,
    } = signed_in;
    let start = machine.start();
    let mut stream = GatewayStream::new(io, framing, machine, stage_timeout);
    on_stage(SEQUENCE[0]);
    let mut announced = 0;
    for action in start {
        if let GatewayAction::WriteBytes(packet) = action {
            stream
                .queue_packets(&packet)
                .map_err(|kind| GatewayFailure {
                    stage: SEQUENCE[0],
                    kind,
                })?;
        }
    }
    // One read can carry several responses, so the stage a step ends in is asked of the
    // machine afterwards, and the stages it passed through are announced before the outcome.
    let mut step = stream.ingest(&received);
    loop {
        let stage = stream.machine.stage();
        announce_up_to(stage, &mut announced, &mut on_stage);
        if let Err(kind) = step {
            return Err(GatewayFailure { stage, kind });
        }
        if stream.machine.is_open() {
            break;
        }
        let left = poll_fn(|cx| stream.poll_leave_stage(cx, stage));
        step = match tokio::time::timeout(stage_timeout, left).await {
            Ok(step) => step,
            Err(_) => Err(GatewayFailureKind::Timeout),
        };
        if step.is_err() || stream.machine.stage() != stage {
            continue;
        }
        let answer = match stream.question.take() {
            Some(Question::Cookie) => {
                tracing::debug!("asking the host for the PAA cookie");
                let cookie = match &mut sign_in {
                    GatewaySignIn::Cookie(on_cookie) => on_cookie().await,
                    GatewaySignIn::Password(_) => None,
                };
                match cookie {
                    Some(cookie) => stream.machine.supply_cookie(cookie),
                    None => stream.machine.decline_cookie(),
                }
            }
            Some(Question::Consent(message)) => {
                tracing::debug!(len = message.len(), "the RD Gateway sent a consent message");
                if on_consent(&message).await {
                    stream.machine.accept_consent()
                } else {
                    stream.machine.decline_consent()
                }
            }
            None => continue,
        };
        step = stream.act(answer);
        if step.is_err() {
            let _ = tokio::time::timeout(stage_timeout, stream.shutdown()).await;
        }
    }
    tracing::debug!(channel = ?stream.channel, "the RD Gateway channel is open");
    Ok(stream)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::SessionStream;
    use crate::freed_blocks::freed_holding;
    use crate::gateway_auth::NeverAsked;
    use justrdp_pdu::tsgu::{
        self, ChannelResponse, HandshakeResponse, Packet, TunnelAuthResponse, TunnelResponse,
    };
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, BufWriter, DuplexStream, duplex};
    use tokio_rustls::TlsAcceptor;
    use tokio_rustls::server::TlsStream as ServerTlsStream;
    use tracing_test::traced_test;

    /// The gateway's side of a connection, for a test to script.
    pub(crate) struct StandIn<S> {
        pub(crate) io: S,
    }

    impl<S: AsyncRead + AsyncWrite + Unpin> StandIn<S> {
        pub(crate) fn new(io: S) -> Self {
            Self { io }
        }

        /// Read the HTTP request up to the end of its header.
        pub(crate) async fn read_request(&mut self) -> String {
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                request.push(self.io.read_u8().await.unwrap());
            }
            String::from_utf8(request).unwrap()
        }

        /// Read the upgrade request and accept it. Returns the request.
        pub(crate) async fn upgrade(&mut self) -> String {
            let request = self.read_request().await;
            self.accept_upgrade(&request).await;
            request
        }

        pub(crate) async fn accept_upgrade(&mut self, request: &str) {
            let key = request
                .lines()
                .find_map(|line| line.strip_prefix("Sec-WebSocket-Key: "))
                .expect("the request carries a key");
            let response = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
                 Sec-WebSocket-Accept: {}\r\n\r\n",
                websocket::accept_for(key)
            );
            self.io.write_all(response.as_bytes()).await.unwrap();
        }

        /// Read one client frame: its opcode and unmasked payload. `None` at the end of the
        /// stream. A client frame is final and masked.
        pub(crate) async fn try_read_frame(&mut self) -> Option<(u8, Vec<u8>)> {
            let first = within(self.io.read_u8()).await.ok()?;
            let second = self.io.read_u8().await.unwrap();
            assert_eq!(
                first & 0xF0,
                0x80,
                "a client frame is final, reserved bits clear"
            );
            assert_eq!(second & 0x80, 0x80, "a client frame is masked");
            let len = match second & 0x7F {
                126 => u64::from(self.io.read_u16().await.unwrap()),
                127 => self.io.read_u64().await.unwrap(),
                len => u64::from(len),
            };
            let mut mask = [0u8; 4];
            self.io.read_exact(&mut mask).await.unwrap();
            let mut payload = vec![0u8; len as usize];
            self.io.read_exact(&mut payload).await.unwrap();
            for (byte, key) in payload.iter_mut().zip(mask.iter().cycle()) {
                *byte ^= key;
            }
            Some((first & 0x0F, payload))
        }

        pub(crate) async fn read_frame(&mut self) -> (u8, Vec<u8>) {
            self.try_read_frame().await.expect("a client frame")
        }

        /// Read one binary frame: the MS-TSGU packets in it.
        pub(crate) async fn read_packets(&mut self) -> Vec<u8> {
            let (opcode, payload) = self.read_frame().await;
            assert_eq!(opcode, OPCODE_BINARY);
            payload
        }

        async fn silent_for(&mut self, quiet: Duration) {
            let early = tokio::time::timeout(quiet, self.io.read_u8()).await;
            assert!(early.is_err(), "the client sent something: {early:?}");
        }

        /// Write one unmasked frame with this first byte (FIN and opcode).
        pub(crate) async fn write_frame(&mut self, first: u8, payload: &[u8]) {
            let mut frame = vec![first];
            match payload.len() {
                len @ 0..=125 => frame.push(len as u8),
                len @ 126..=0xFFFF => {
                    frame.push(126);
                    frame.extend((len as u16).to_be_bytes());
                }
                len => {
                    frame.push(127);
                    frame.extend((len as u64).to_be_bytes());
                }
            }
            frame.extend_from_slice(payload);
            self.io.write_all(&frame).await.unwrap();
        }

        /// Send MS-TSGU packets in one binary frame.
        pub(crate) async fn send(&mut self, packets: &[u8]) {
            self.write_frame(0x82, packets).await;
        }

        /// Answer the four requests of the sequence. Returns them in order. The upgrade has
        /// already happened.
        pub(crate) async fn open_channel(&mut self) -> [Vec<u8>; 4] {
            self.open_channel_answering([
                handshake_response(0),
                tunnel_response(),
                tunnel_auth_response(),
                channel_response(),
            ])
            .await
        }

        async fn open_channel_answering(&mut self, answers: [Vec<u8>; 4]) -> [Vec<u8>; 4] {
            self.answer_each(answers).await.try_into().unwrap()
        }

        async fn answer_each(
            &mut self,
            answers: impl IntoIterator<Item = Vec<u8>>,
        ) -> Vec<Vec<u8>> {
            let mut requests = Vec::new();
            for answer in answers {
                requests.push(self.read_packets().await);
                self.send(&answer).await;
            }
            requests
        }
    }

    pub(crate) fn handshake_response(error_code: u32) -> Vec<u8> {
        Packet::HandshakeResponse(HandshakeResponse {
            error_code,
            ver_major: 1,
            ver_minor: 0,
            server_version: 0,
            extended_auth: tsgu::HTTP_EXTENDED_AUTH_PAA,
        })
        .encode()
        .unwrap()
    }

    pub(crate) fn tunnel_response() -> Vec<u8> {
        tunnel_response_with_caps(tsgu::HTTP_CAPABILITY_IDLE_TIMEOUT)
    }

    fn tunnel_response_with_caps(caps: u32) -> Vec<u8> {
        Packet::TunnelResponse(TunnelResponse {
            server_version: 0,
            status_code: 0,
            tunnel_id: Some(7),
            caps_flags: Some(caps),
            soh_request: None,
            consent_msg: None,
        })
        .encode()
        .unwrap()
    }

    /// A tunnel response that carries `text` as its consent message.
    fn tunnel_response_with_consent(text: &str) -> Vec<u8> {
        Packet::TunnelResponse(TunnelResponse {
            server_version: 0,
            status_code: 0,
            tunnel_id: Some(7),
            caps_flags: Some(tsgu::HTTP_CAPABILITY_MESSAGING_CONSENT_SIGN),
            soh_request: None,
            consent_msg: Some(tsgu::UnicodeString::from_str_nul(text).unwrap()),
        })
        .encode()
        .unwrap()
    }

    /// The host's answer for a test whose gateway sends no consent message.
    pub(crate) async fn consent_never_asked(_: &str) -> bool {
        panic!("the gateway sent no consent message");
    }

    pub(crate) fn tunnel_auth_response() -> Vec<u8> {
        tunnel_auth_response_with_idle_timeout(Some(IDLE_MINUTES))
    }

    fn tunnel_auth_response_with_idle_timeout(idle_timeout: Option<u32>) -> Vec<u8> {
        Packet::TunnelAuthResponse(TunnelAuthResponse {
            error_code: 0,
            redir_flags: Some(tsgu::HTTP_TUNNEL_REDIR_DISABLE_DRIVE),
            idle_timeout,
            soh_response: None,
        })
        .encode()
        .unwrap()
    }

    pub(crate) fn channel_response() -> Vec<u8> {
        Packet::ChannelResponse(ChannelResponse {
            error_code: 0,
            channel_id: Some(9),
            udp_port: None,
            authn_cookie: None,
        })
        .encode()
        .unwrap()
    }

    pub(crate) fn data_packet(data: &[u8]) -> Vec<u8> {
        Packet::Data(data).encode().unwrap()
    }

    pub(crate) fn gives(
        token: &str,
    ) -> GatewaySignIn<impl AsyncFnMut() -> Option<PaaCookie> + use<>, NeverAsked<Credentials>>
    {
        let cookie = PaaCookie::from_token(token).unwrap();
        GatewaySignIn::with_cookie(async move || Some(cookie.clone()))
    }

    pub(crate) fn cookie_never_asked()
    -> GatewaySignIn<NeverAsked<PaaCookie>, NeverAsked<Credentials>> {
        GatewaySignIn::with_cookie(|| panic!("the host was asked for the cookie"))
    }

    async fn open_over<S>(
        io: S,
        mut options: GatewayOptions,
        machine: GatewayStateMachine,
        on_stage: impl FnMut(&str),
        sign_in: GatewaySignIn<
            impl AsyncFnMut() -> Option<PaaCookie>,
            impl AsyncFnMut() -> Option<Credentials>,
        >,
        on_consent: impl AsyncFnMut(&str) -> bool,
        stage_timeout: Duration,
    ) -> Result<GatewayStream, GatewayFailure>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + Sync + 'static,
    {
        options.timeouts.stage = stage_timeout;
        let context = RequestContext {
            host: "gw.example",
            options: &options,
        };
        let out = Connection {
            io,
            channel_binding: None,
        };
        let never = async || panic!("a second connection was asked for");
        super::open_over(out, never, context, machine, on_stage, sign_in, on_consent).await
    }

    fn upgraded(io: impl GatewayIo + 'static) -> SignedIn {
        SignedIn {
            io: Box::new(io),
            framing: Framing::WebSocket(FrameDecoder::new()),
            received: Vec::new(),
        }
    }

    pub(crate) async fn no_second_connection<T>() -> io::Result<T> {
        panic!("a second connection was asked for");
    }

    pub(crate) fn config() -> GatewayConfig {
        GatewayConfig {
            target_host: "srv".to_string(),
            target_port: 3389,
            client_name: "pc".to_string(),
            takes_reauthentication: false,
        }
    }

    fn machine() -> GatewayStateMachine {
        GatewayStateMachine::new(config()).unwrap()
    }

    const TIMEOUT: Duration = Duration::from_secs(5);

    fn server_frame(first_byte: u8, payload: &[u8]) -> Vec<u8> {
        let len = (payload.len() as u16).to_be_bytes();
        [&[first_byte, 126][..], &len, payload].concat()
    }

    struct Scripted {
        responses: std::vec::IntoIter<&'static [u8]>,
        accepts: usize,
    }

    impl Scripted {
        fn answering(
            framed: impl Fn(Vec<u8>) -> Vec<u8>,
            channel_response: Vec<u8>,
            accepts: usize,
        ) -> Self {
            let responses = [
                framed(handshake_response(0)),
                framed(tunnel_response()),
                framed(tunnel_auth_response()),
                channel_response,
            ]
            .map(|wire| &*wire.leak());
            Self {
                responses: Vec::from(responses).into_iter(),
                accepts,
            }
        }
    }

    impl AsyncRead for Scripted {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let Some(response) = self.responses.next() else {
                return Poll::Pending;
            };
            buf.put_slice(response);
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for Scripted {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            let taken = bytes.len().min(self.accepts);
            if taken == 0 {
                return Poll::Pending;
            }
            self.accepts -= taken;
            Poll::Ready(Ok(taken))
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[test]
    fn the_cookie_is_left_in_no_buffer_the_stream_frees_or_keeps() {
        const TOKEN: &str = "a-token-longer-than-one-growth-step-of-a-buffer";
        let wire: Vec<u8> = TOKEN.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let needles: [&[u8]; 2] = [&wire[..32], &wire[wire.len() - 32..]];
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let open = |(framing, framed): Framed, accepts, stage_timeout| {
            let signed_in = SignedIn {
                framing: framing(),
                ..upgraded(Scripted::answering(
                    framed,
                    framed(channel_response()),
                    accepts,
                ))
            };
            let mut opened = None;
            let freed = freed_holding(&needles, || {
                opened = Some(runtime.block_on(run_sequence(
                    signed_in,
                    machine(),
                    |_| {},
                    gives(TOKEN),
                    consent_never_asked,
                    stage_timeout,
                )));
            });
            (opened.unwrap(), freed)
        };

        for framed in FRAMED {
            let (opened, freed) = open(framed, usize::MAX, TIMEOUT);
            let mut stream = opened.unwrap();
            assert_eq!(freed, 0, "while the tunnel opened");
            let out: Vec<u8> = std::mem::take(&mut *stream.out);
            assert!(
                out.capacity() >= wire.len(),
                "the buffer the cookie went through"
            );
            let freed = freed_holding(&needles, || drop(out));
            assert_eq!(freed, 0, "the write buffer an open tunnel keeps");

            let (refused, freed) = open(framed, 40, Duration::from_millis(50));
            assert!(matches!(
                refused.err().unwrap().kind,
                GatewayFailureKind::Timeout
            ));
            assert_eq!(
                freed, 0,
                "a gateway that stopped reading before the cookie was sent"
            );
        }
    }

    type Framed = (fn() -> Framing, fn(Vec<u8>) -> Vec<u8>);

    const FRAMED: [Framed; 3] = [
        (
            || Framing::WebSocket(FrameDecoder::new()),
            |packet| server_frame(0x82, &packet),
        ),
        (|| http_framing(""), |packet| packet),
        (
            || http_framing("Transfer-Encoding: chunked\r\n"),
            |packet| http_chunk(&packet),
        ),
    ];

    pub(crate) fn http_chunk(payload: &[u8]) -> Vec<u8> {
        let mut chunk = Vec::new();
        two_connections::encode_chunk(payload, &mut chunk);
        chunk
    }

    fn http_framing(headers: &str) -> Framing {
        let response = format!("HTTP/1.1 200 OK\r\n{headers}\r\n");
        let (_, body) = two_connections::parse_out_response(response.as_bytes()).unwrap();
        Framing::Http(body)
    }

    #[test]
    fn the_cookie_a_channel_response_carries_is_left_in_no_buffer_the_stream_frees_or_keeps() {
        let authn_cookie: Vec<u8> = (0..1451u32).map(|i| (i * i) as u8 ^ 0x5B).collect();
        let response = Packet::ChannelResponse(ChannelResponse {
            error_code: 0,
            channel_id: Some(9),
            udp_port: None,
            authn_cookie: Some(authn_cookie.clone().into()),
        })
        .encode()
        .unwrap();
        let (first, rest) = response.split_at(1000);
        let fragmented = [server_frame(0x02, first), server_frame(0x80, rest)].concat();
        let needles: [&[u8]; 2] = [&authn_cookie[..32], &authn_cookie[1419..]];
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let endings = [
            fragmented,
            response.clone(),
            [FRAMED[2].1(first.to_vec()), FRAMED[2].1(rest.to_vec())].concat(),
        ];
        for ((framing, framed), ending) in FRAMED.into_iter().zip(endings) {
            let signed_in = SignedIn {
                framing: framing(),
                ..upgraded(Scripted::answering(framed, ending, usize::MAX))
            };
            let mut opened = None;
            let freed = freed_holding(&needles, || {
                opened = Some(runtime.block_on(run_sequence(
                    signed_in,
                    machine(),
                    |_| {},
                    gives("tok"),
                    consent_never_asked,
                    TIMEOUT,
                )));
            });
            assert_eq!(freed, 0, "while the tunnel opened");
            let stream = opened.unwrap().unwrap();
            let freed = freed_holding(&needles, || drop(stream));
            assert_eq!(freed, 0, "the buffers an open tunnel keeps");
        }
    }

    /// Await `fut`, failing the test when it takes longer than any step here does.
    pub(crate) async fn within<T>(fut: impl Future<Output = T>) -> T {
        tokio::time::timeout(Duration::from_secs(20), fut)
            .await
            .expect("the step finishes")
    }

    /// A client and the stand-in gateway it talks to, on an in-memory pipe. The client's end
    /// holds what is written until it is flushed, as a TLS stream can.
    fn pipe() -> (BufWriter<DuplexStream>, StandIn<DuplexStream>) {
        let (client, gateway) = duplex(64 * 1024);
        (BufWriter::new(client), StandIn::new(gateway))
    }

    /// Open a tunnel against a stand-in gateway that grants everything. Returns both ends.
    pub(crate) async fn opened() -> (GatewayStream, StandIn<DuplexStream>) {
        let (client, gateway) = pipe();
        opened_on(client, gateway).await
    }

    async fn opened_on<S>(
        client: S,
        mut gateway: StandIn<DuplexStream>,
    ) -> (GatewayStream, StandIn<DuplexStream>)
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + Sync + 'static,
    {
        let serve = tokio::spawn(async move {
            gateway.upgrade().await;
            gateway.open_channel().await;
            gateway
        });
        let stream = open_over(
            client,
            GatewayOptions::default(),
            machine(),
            |_| {},
            gives("tok"),
            consent_never_asked,
            TIMEOUT,
        )
        .await
        .unwrap();
        (stream, serve.await.unwrap())
    }

    async fn opened_on_a_narrow_pipe() -> (GatewayStream, StandIn<DuplexStream>) {
        let (client, gateway) = duplex(1024);
        opened_on(client, StandIn::new(gateway)).await
    }

    /// The handshake request with the `extendedAuth` mstsc sends for PAA (#613).
    pub(crate) const HANDSHAKE_REQUEST: [u8; 14] = [
        0x01, 0x00, 0x00, 0x00, 0x0E, 0x00, 0x00, 0x00, // header, packetLength 14
        0x01, 0x00, 0x00, 0x00, // version 1.0, clientVersion 0
        0x02, 0x00, // ExtendedAuth HTTP_EXTENDED_AUTH_PAA
    ];

    /// The tunnel create for the cookie "tok": what mstsc sends (#613) except `capsFlags`, which
    /// is [`justrdp::gateway::ADVERTISED_CAPS`] where mstsc sends 0x3f. `fieldsPresent` 0x1,
    /// the cookie as UTF-16LE with a NUL.
    pub(crate) const TUNNEL_CREATE: [u8; 26] = [
        0x04, 0x00, 0x00, 0x00, 0x1A, 0x00, 0x00, 0x00, // header, packetLength 26
        0x0E, 0x00, 0x00,
        0x00, // capsFlags IDLE_TIMEOUT | MESSAGING_CONSENT_SIGN | _SERVICE_MSG
        0x01, 0x00, 0x00, 0x00, // fieldsPresent PAA_COOKIE, reserved
        0x08, 0x00, b't', 0x00, b'o', 0x00, b'k', 0x00, 0x00, 0x00, // "tok\0"
    ];

    /// MS-TSGU 2.2.10.14 for the client name "pc".
    pub(crate) const TUNNEL_AUTH: [u8; 18] = [
        0x06, 0x00, 0x00, 0x00, 0x12, 0x00, 0x00, 0x00, // header, packetLength 18
        0x00, 0x00, // fieldsPresent
        0x06, 0x00, b'p', 0x00, b'c', 0x00, 0x00, 0x00, // "pc\0"
    ];

    /// MS-TSGU 2.2.10.2 for the target "srv" on port 3389.
    pub(crate) const CHANNEL_CREATE: [u8; 24] = [
        0x08, 0x00, 0x00, 0x00, 0x18, 0x00, 0x00, 0x00, // header, packetLength 24
        0x01, 0x00, // one resource, no alternates
        0x3D, 0x0D, 0x03, 0x00, // port 3389, protocol 3
        0x08, 0x00, b's', 0x00, b'r', 0x00, b'v', 0x00, 0x00, 0x00, // "srv\0"
    ];

    #[tokio::test]
    async fn the_tunnel_opens_with_the_observed_requests_and_carries_data_both_ways() {
        let (client, mut gateway) = pipe();
        let serve = tokio::spawn(async move {
            let request = gateway.upgrade().await;
            let requests = gateway.open_channel().await;
            (request, requests, gateway)
        });

        let mut stages = Vec::new();
        let mut stream = open_over(
            client,
            GatewayOptions::default(),
            machine(),
            |stage| stages.push(stage.to_string()),
            gives("tok"),
            consent_never_asked,
            TIMEOUT,
        )
        .await
        .unwrap();
        let (request, requests, mut gateway) = serve.await.unwrap();

        assert!(
            request.starts_with("RDG_OUT_DATA /remoteDesktopGateway/ HTTP/1.1\r\n"),
            "{request}"
        );
        for header in [
            "Host: gw.example\r\n",
            "Accept: */*\r\n",
            "Cache-Control: no-cache\r\n",
            "Pragma: no-cache\r\n",
            "Connection: Upgrade\r\n",
            "Upgrade: websocket\r\n",
            "Sec-WebSocket-Version: 13\r\n",
            "RDG-Auth-Scheme: PAA\r\n",
        ] {
            assert!(
                request.contains(header),
                "{header:?} missing from {request}"
            );
        }
        assert!(!request.to_ascii_lowercase().contains("authorization"));

        assert_eq!(requests[0], HANDSHAKE_REQUEST);
        assert_eq!(requests[1], TUNNEL_CREATE);
        assert_eq!(requests[2], TUNNEL_AUTH);
        assert_eq!(requests[3], CHANNEL_CREATE);

        assert_eq!(
            stages,
            [
                STAGE_WEBSOCKET_UPGRADE,
                STAGE_HANDSHAKE,
                STAGE_TUNNEL_CREATE,
                STAGE_TUNNEL_AUTH,
                STAGE_CHANNEL_CREATE,
                STAGE_CHANNEL_OPEN,
            ]
        );
        assert_eq!(
            stream.channel(),
            &GatewayChannel {
                tunnel_id: Some(7),
                channel_id: Some(9),
                negotiated_caps: Some(tsgu::HTTP_CAPABILITY_IDLE_TIMEOUT),
                redir_flags: Some(tsgu::HTTP_TUNNEL_REDIR_DISABLE_DRIVE),
                idle_timeout_minutes: Some(30),
            }
        );

        // To the target: one data packet in one binary frame.
        stream.write_all(b"to-target").await.unwrap();
        stream.flush().await.unwrap();
        assert_eq!(gateway.read_packets().await, data_packet(b"to-target"));

        // From the target: a packet split across two frames, a fragmented message, and two
        // packets in one frame. The frames are a byte stream, split by packetLength.
        let first = data_packet(b"from-");
        gateway.send(&first[..5]).await;
        gateway.send(&first[5..]).await;
        let second = data_packet(b"the-");
        gateway.write_frame(0x02, &second[..3]).await;
        gateway.write_frame(0x80, &second[3..]).await;
        let mut both = data_packet(b"tar");
        both.extend(data_packet(b"get"));
        gateway.send(&both).await;
        let mut received = [0u8; 15];
        stream.read_exact(&mut received).await.unwrap();
        assert_eq!(&received, b"from-the-target");
    }

    /// `[MS-DTYP]` 2.3.4.3's example GUID, `{f81d4fae-7dec-11d0-a765-00a0c91e6bf6}` (RFC 4122
    /// section 3), as the 16 bytes `[MS-RDPEUDP]` 2.2.2.8 sends for it: big-endian, in text order.
    pub(crate) const SPEC_GUID: [u8; 16] = [
        0xF8, 0x1D, 0x4F, 0xAE, 0x7D, 0xEC, 0x11, 0xD0, 0xA7, 0x65, 0x00, 0xA0, 0xC9, 0x1E, 0x6B,
        0xF6,
    ];

    /// #666: the header's GUID and the Connection Request's `correlationId` are the same 16
    /// bytes in the same order, so a host that gives both the same id sends one id.
    #[test]
    fn the_correlation_header_names_the_bytes_the_connection_request_carries() {
        assert_eq!(guid_text(SPEC_GUID), "f81d4fae-7dec-11d0-a765-00a0c91e6bf6");
        let request = justrdp_pdu::nego::NegRequest {
            correlation_id: Some(SPEC_GUID),
            ..justrdp_pdu::nego::NegRequest::new(justrdp_pdu::nego::SecurityProtocol::SSL)
        }
        .encode();
        // RDP_NEG_REQ (8 bytes), then type 0x06, flags 0, length 36, correlationId.
        assert_eq!(request[8..12], [0x06, 0x00, 0x24, 0x00]);
        assert_eq!(request[12..28], SPEC_GUID);
    }

    /// #666: a correlation id rides the upgrade request as `RDG-Correlation-Id`, once, and the
    /// tunnel opens as without it; without one the request carries no such header. The cookie
    /// reaches the tunnel create and no header.
    #[tokio::test]
    async fn a_correlation_id_rides_the_upgrade_request_and_the_cookie_does_not() {
        let cookie = "paa-cookie-666";
        for correlation_id in [Some(SPEC_GUID), None] {
            let (client, mut gateway) = pipe();
            let serve = tokio::spawn(async move {
                let request = gateway.upgrade().await;
                let requests = gateway.open_channel().await;
                (request, requests)
            });
            open_over(
                client,
                GatewayOptions {
                    correlation_id,
                    ..GatewayOptions::default()
                },
                machine(),
                |_| {},
                gives(cookie),
                consent_never_asked,
                TIMEOUT,
            )
            .await
            .unwrap();
            let (request, requests) = serve.await.unwrap();

            let header = "RDG-Correlation-Id: {f81d4fae-7dec-11d0-a765-00a0c91e6bf6}\r\n";
            let expected = usize::from(correlation_id.is_some());
            assert_eq!(request.matches(header).count(), expected, "{request}");
            assert_eq!(
                request.to_ascii_lowercase().matches("correlation").count(),
                expected,
                "{request}"
            );
            assert!(
                request.ends_with("RDG-Auth-Scheme: PAA\r\n\r\n"),
                "{request}"
            );
            assert!(!request.contains(cookie), "{request}");
            let utf16: Vec<u8> = cookie.encode_utf16().flat_map(u16::to_le_bytes).collect();
            assert!(requests[1].windows(utf16.len()).any(|w| w == utf16));
        }
    }

    /// #666: an id `[MS-RDPBCGR]` 2.2.1.1.2 rules out is refused as the Connection Request
    /// refuses it, before the gateway is dialed and before any stage is entered.
    #[tokio::test]
    async fn a_correlation_id_the_connection_request_refuses_is_refused_before_dialing() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut ruled_out = Vec::new();
        for first in [0x00, 0xF4] {
            let mut id = SPEC_GUID;
            id[0] = first;
            ruled_out.push(id);
        }
        for at in [0, 7, 15] {
            let mut id = SPEC_GUID;
            id[at] = 0x0D;
            ruled_out.push(id);
        }
        for id in ruled_out {
            let mut stages = Vec::new();
            let failure = open_gateway(
                ServerAddr::new(addr.ip().to_string(), addr.port()),
                config(),
                |stage| stages.push(stage.to_string()),
                cookie_never_asked(),
                consent_never_asked,
                GatewayOptions {
                    correlation_id: Some(id),
                    ..GatewayOptions::default()
                },
            )
            .await
            .unwrap_err();
            assert_eq!(failure.stage, STAGE_TCP_CONNECT, "{id:02x?}");
            assert!(
                matches!(
                    &failure.kind,
                    GatewayFailureKind::CorrelationId(refused) if *refused == id
                ),
                "{id:02x?}: {failure}"
            );
            assert!(stages.is_empty(), "{stages:?}");
        }
        let dialed = tokio::time::timeout(Duration::from_millis(200), listener.accept()).await;
        assert!(dialed.is_err(), "nothing was dialed");

        let failure = tokio::spawn(open_gateway(
            ServerAddr::new(addr.ip().to_string(), addr.port()),
            config(),
            |_| {},
            cookie_never_asked(),
            consent_never_asked,
            GatewayOptions {
                correlation_id: Some(SPEC_GUID),
                ..GatewayOptions::default()
            },
        ));
        drop(within(listener.accept()).await.unwrap());
        let failure = within(failure).await.unwrap().unwrap_err();
        assert_eq!(failure.stage, STAGE_TLS_HANDSHAKE, "{failure}");
    }

    /// Frames that arrive in the same read as the 101 response belong to the WebSocket stream.
    #[tokio::test]
    async fn a_packet_in_the_same_read_as_the_101_response_is_acted_on() {
        let (client, mut gateway) = pipe();
        let serve = tokio::spawn(async move {
            let request = gateway.read_request().await;
            let key = request
                .lines()
                .find_map(|line| line.strip_prefix("Sec-WebSocket-Key: "))
                .unwrap();
            let mut bytes = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
                 Sec-WebSocket-Accept: {}\r\n\r\n",
                websocket::accept_for(key)
            )
            .into_bytes();
            let response = handshake_response(0);
            bytes.extend([0x82, response.len() as u8]);
            bytes.extend(response);
            gateway.io.write_all(&bytes).await.unwrap();

            assert_eq!(gateway.read_packets().await, HANDSHAKE_REQUEST);
            gateway.read_packets().await;
            gateway.send(&tunnel_response()).await;
            gateway.read_packets().await;
            gateway.send(&tunnel_auth_response()).await;
            gateway.read_packets().await;
            gateway.send(&channel_response()).await;
            gateway
        });
        open_over(
            client,
            GatewayOptions::default(),
            machine(),
            |_| {},
            gives("tok"),
            consent_never_asked,
            TIMEOUT,
        )
        .await
        .unwrap();
        serve.await.unwrap();
    }

    #[tokio::test]
    async fn a_write_longer_than_one_data_packet_goes_out_in_several() {
        let (mut stream, mut gateway) = opened().await;
        let big: Vec<u8> = (0..MAX_DATA_LEN + 10).map(|i| i as u8).collect();
        let writer = tokio::spawn(async move {
            stream.write_all(&big).await.unwrap();
            stream.flush().await.unwrap();
            (stream, big)
        });
        let first = gateway.read_packets().await;
        let second = gateway.read_packets().await;
        let (_stream, big) = writer.await.unwrap();
        assert_eq!(first, data_packet(&big[..MAX_DATA_LEN]));
        assert_eq!(second, data_packet(&big[MAX_DATA_LEN..]));
    }

    /// The gateway's ping and keep-alive are answered while the stream is read.
    #[tokio::test]
    async fn a_ping_and_a_keep_alive_are_answered_while_reading() {
        let (mut stream, mut gateway) = opened().await;
        let keep_alive = Packet::KeepAlive.encode().unwrap();
        gateway.write_frame(0x89, b"p1").await;
        gateway.send(&keep_alive).await;
        gateway.send(&data_packet(b"x")).await;

        assert_eq!(within(stream.read_u8()).await.unwrap(), b'x');
        assert_eq!(gateway.read_frame().await, (OPCODE_PONG, b"p1".to_vec()));
        assert_eq!(gateway.read_packets().await, keep_alive);
    }

    fn service_message(text: &str) -> Vec<u8> {
        Packet::ServiceMessage(tsgu::UnicodeString::from_str_nul(text).unwrap())
            .encode()
            .unwrap()
    }

    fn told(message: impl Into<String>) -> GatewayEvent {
        GatewayEvent::ServiceMessage {
            message: message.into(),
        }
    }

    #[tokio::test]
    async fn a_service_message_reaches_the_host_while_the_stream_is_read() {
        let (mut stream, mut gateway) = opened().await;
        let mut events = stream.take_events().expect("nobody took the receiver");
        assert!(stream.take_events().is_none(), "it is handed out once");

        let mut packets = service_message("Maintenance at 18:00");
        packets.extend(data_packet(b"x"));
        gateway.send(&packets).await;
        assert_eq!(within(stream.read_u8()).await.unwrap(), b'x');
        assert_eq!(events.try_recv(), Ok(told("Maintenance at 18:00")));

        gateway.send(&service_message("Now")).await;
        let mut byte = [0];
        tokio::select! {
            read = stream.read(&mut byte) => panic!("the target sent nothing: {read:?}"),
            event = within(events.recv()) => assert_eq!(event, Some(told("Now"))),
        }

        gateway.send(&data_packet(b"y")).await;
        assert_eq!(within(stream.read_u8()).await.unwrap(), b'y');
        drop(stream);
        assert_eq!(within(events.recv()).await, None);
    }

    #[tokio::test]
    async fn a_service_message_sent_while_the_tunnel_opens_is_held_for_the_host() {
        let (client, mut gateway) = pipe();
        let serve = tokio::spawn(async move {
            gateway.upgrade().await;
            gateway
                .open_channel_answering([
                    handshake_response(0),
                    [tunnel_response(), service_message("early")].concat(),
                    tunnel_auth_response(),
                    [service_message("later"), channel_response()].concat(),
                ])
                .await;
            gateway
        });
        let mut stream = open_over(
            client,
            GatewayOptions::default(),
            machine(),
            |_| {},
            gives("tok"),
            consent_never_asked,
            TIMEOUT,
        )
        .await
        .unwrap();
        let _gateway = serve.await.unwrap();
        let mut events = stream.take_events().unwrap();
        assert_eq!(events.try_recv(), Ok(told("early")));
        assert_eq!(events.try_recv(), Ok(told("later")));
        assert_eq!(events.try_recv(), Err(mpsc::error::TryRecvError::Empty));
    }

    #[test]
    fn each_gateway_connection_is_captured_in_a_file_of_its_own() {
        let files = [1, 2, 3, 12].map(|connection| capture_file("cap.bin", connection));
        assert_eq!(
            files.each_ref().map(Option::as_deref),
            [
                Some("cap.bin"),
                Some("cap.bin.2"),
                Some("cap.bin.3"),
                Some("cap.bin.12")
            ]
        );
        assert_eq!(
            [1, 2].map(|connection| capture_file("", connection)),
            [None, None]
        );
    }

    #[tokio::test]
    async fn service_messages_nobody_receives_hold_up_nothing() {
        let sent = MAX_HELD_EVENTS + 5;
        let flood = || {
            let mut packets: Vec<u8> = (0..sent)
                .flat_map(|i| service_message(&i.to_string()))
                .collect();
            packets.extend(data_packet(b"x"));
            packets
        };

        let (mut stream, mut gateway) = opened().await;
        gateway.send(&flood()).await;
        assert_eq!(within(stream.read_u8()).await.unwrap(), b'x');
        let mut events = stream.take_events().unwrap();
        for i in 0..MAX_HELD_MESSAGES {
            assert_eq!(events.try_recv(), Ok(told(i.to_string())));
        }
        assert_eq!(events.try_recv(), Err(mpsc::error::TryRecvError::Empty));

        drop(events);
        gateway.send(&flood()).await;
        assert_eq!(within(stream.read_u8()).await.unwrap(), b'x');
    }

    const MAX_HELD_MESSAGES: usize = MAX_HELD_EVENTS - KEPT_FOR_REAUTHENTICATION;

    const CONTEXT: u64 = 0x0102_0304_0506_0708;

    fn reauth_message(reauth_tunnel_context: u64) -> Vec<u8> {
        Packet::ReauthMessage {
            reauth_tunnel_context,
        }
        .encode()
        .unwrap()
    }

    fn asked(tunnel_context: u64) -> GatewayEvent {
        GatewayEvent::ReauthenticationRequested { tunnel_context }
    }

    #[tokio::test]
    async fn a_reauthentication_request_is_held_past_messages_nobody_reads() {
        let (mut stream, mut gateway) = opened().await;
        let mut packets: Vec<u8> = (0..MAX_HELD_EVENTS + 5)
            .flat_map(|i| service_message(&i.to_string()))
            .collect();
        for context in [CONTEXT, 2] {
            packets.extend(reauth_message(context));
        }
        packets.extend(data_packet(b"x"));
        gateway.send(&packets).await;
        assert_eq!(within(stream.read_u8()).await.unwrap(), b'x');

        let mut events = stream.take_events().unwrap();
        for i in 0..MAX_HELD_MESSAGES {
            assert_eq!(events.try_recv(), Ok(told(i.to_string())));
        }
        assert_eq!(events.try_recv(), Ok(asked(CONTEXT)));
        assert_eq!(events.try_recv(), Err(mpsc::error::TryRecvError::Empty));

        gateway
            .send(&[reauth_message(3), data_packet(b"y")].concat())
            .await;
        assert_eq!(within(stream.read_u8()).await.unwrap(), b'y');
        assert_eq!(events.try_recv(), Ok(asked(3)), "a place is kept again");
    }

    async fn reauthenticated_by<T>(
        sign_in: GatewaySignIn<
            impl AsyncFnMut() -> Option<PaaCookie>,
            impl AsyncFnMut() -> Option<Credentials>,
        >,
        serve: impl AsyncFnOnce(GatewayEnd) -> T,
    ) -> (Result<(), GatewayFailure>, Vec<String>, T) {
        let mut stages = Vec::new();
        let answer = |client| {
            reauthenticate_gateway_over(
                client,
                no_second_connection,
                ServerAddr::new("localhost", 443),
                config(),
                CONTEXT,
                |stage| stages.push(stage.to_string()),
                sign_in,
                consent_never_asked,
                GatewayOptions {
                    trust: TrustPolicy::DangerAcceptAny,
                    ..GatewayOptions::default()
                },
            )
        };
        let (answered, served) = beside_a_gateway(P256, answer, |second, _| serve(second)).await;
        (answered, stages, served)
    }

    fn assert_names_the_context(request: &[u8], cookie: Option<&str>) {
        let Ok(Packet::TunnelCreate(create)) = Packet::decode(request) else {
            panic!("the second request is the tunnel create: {request:02x?}");
        };
        assert_eq!(create.reauth_tunnel_context, Some(CONTEXT));
        let cookie = cookie.map(|token| PaaCookie::from_token(token).unwrap());
        assert_eq!(create.paa_cookie, cookie);
    }

    #[tokio::test]
    async fn a_reauthentication_opens_a_second_channel_closes_it_and_leaves_the_session_alone() {
        let (mut session, mut first) = opened().await;
        let mut events = session.take_events().unwrap();
        let ask = [reauth_message(CONTEXT), data_packet(b"1")].concat();
        first.send(&ask).await;
        assert_eq!(within(session.read_u8()).await.unwrap(), b'1');
        assert_eq!(events.try_recv(), Ok(asked(CONTEXT)));

        let (answered, stages, ()) = reauthenticated_by(gives("new"), async |mut second| {
            second.upgrade().await;
            let requests = second.open_channel().await;
            assert_names_the_context(&requests[1], Some("new"));
            assert!(matches!(
                Packet::decode(&requests[3]),
                Ok(Packet::ChannelCreate(_))
            ));
            assert_eq!(
                second.read_packets().await,
                close_packet(),
                "and nothing before it"
            );
            second.send(&close_response()).await;
            assert_eq!(second.read_frame().await.0, OPCODE_CLOSE);
            assert_eq!(second.try_read_frame().await, None);
        })
        .await;
        answered.unwrap();
        assert_eq!(
            stages,
            [
                STAGE_TLS_HANDSHAKE,
                STAGE_WEBSOCKET_UPGRADE,
                STAGE_HANDSHAKE,
                STAGE_TUNNEL_CREATE,
                STAGE_TUNNEL_AUTH,
                STAGE_CHANNEL_CREATE,
                STAGE_CHANNEL_OPEN,
            ]
        );

        first.send(&data_packet(b"2")).await;
        assert_eq!(within(session.read_u8()).await.unwrap(), b'2');
        session.write_all(b"3").await.unwrap();
        session.flush().await.unwrap();
        assert_eq!(first.read_packets().await, data_packet(b"3"));
    }

    #[tokio::test]
    async fn a_reauthentication_succeeds_whatever_the_gateway_does_after_the_second_channel() {
        let (answered, _, ()) = reauthenticated_by(gives("tok"), async |mut second| {
            second.upgrade().await;
            second.open_channel().await;
        })
        .await;
        answered.unwrap();
    }

    /// What a Windows gateway does with the second channel create, and what it does behind its
    /// sample plug-ins (`docs/map/territory/rd-gateway.md`).
    #[tokio::test(start_paused = true)]
    async fn a_reauthentication_whose_channel_create_gets_no_answer_succeeds() {
        enum End {
            Connection,
            WebSocket,
            Nothing,
        }
        for end in [End::Connection, End::WebSocket, End::Nothing] {
            let (answered, stages, _second) =
                reauthenticated_by(gives("tok"), async |mut second| {
                    second.upgrade().await;
                    second
                        .answer_each([
                            handshake_response(0),
                            tunnel_response(),
                            tunnel_auth_response(),
                        ])
                        .await;
                    let request = second.read_packets().await;
                    assert!(matches!(
                        Packet::decode(&request),
                        Ok(Packet::ChannelCreate(_))
                    ));
                    match end {
                        End::Connection => None,
                        End::WebSocket => {
                            second.write_frame(0x88, &[0x03, 0xE8]).await;
                            Some(second)
                        }
                        End::Nothing => Some(second),
                    }
                })
                .await;
            answered.unwrap();
            assert_eq!(stages.last().unwrap(), STAGE_CHANNEL_CREATE);
        }
    }

    #[tokio::test]
    async fn a_reauthentication_cut_off_before_its_channel_create_fails() {
        let (answered, _, ()) = reauthenticated_by(gives("tok"), async |mut second| {
            second.upgrade().await;
            second
                .answer_each([handshake_response(0), tunnel_response()])
                .await;
            second.read_packets().await;
        })
        .await;
        let failure = answered.unwrap_err();
        assert_eq!(failure.stage, STAGE_TUNNEL_AUTH);
        assert!(
            matches!(failure.kind, GatewayFailureKind::Io(_)),
            "{failure}"
        );
    }

    /// MS-TSGU 3.3.6.2: the gateway tells a client that failed to authenticate from one it did not
    /// authorize, by the step that refused it.
    #[tokio::test]
    async fn a_refused_reauthentication_names_the_stage_and_the_code() {
        const CODE: u32 = 0x8007_59F8;
        let refused_tunnel = Packet::TunnelResponse(TunnelResponse {
            server_version: 0,
            status_code: CODE,
            tunnel_id: None,
            caps_flags: None,
            soh_request: None,
            consent_msg: None,
        });
        let refused_auth = Packet::TunnelAuthResponse(TunnelAuthResponse {
            error_code: CODE,
            redir_flags: None,
            idle_timeout: None,
            soh_response: None,
        });
        let refused_channel = Packet::ChannelResponse(ChannelResponse {
            error_code: CODE,
            channel_id: None,
            udp_port: None,
            authn_cookie: None,
        });
        for (refusal, stage, granted) in [
            (refused_tunnel, STAGE_TUNNEL_CREATE, 1),
            (refused_auth, STAGE_TUNNEL_AUTH, 2),
            (refused_channel, STAGE_CHANNEL_CREATE, 3),
        ] {
            let refusal = refusal.encode().unwrap();
            let (answered, _, ()) = reauthenticated_by(gives("tok"), async |mut second| {
                second.upgrade().await;
                let grants = [
                    handshake_response(0),
                    tunnel_response(),
                    tunnel_auth_response(),
                ];
                second
                    .answer_each(grants.into_iter().take(granted).chain([refusal]))
                    .await;
            })
            .await;
            let failure = answered.unwrap_err();
            assert_eq!(failure.stage, stage);
            assert!(
                matches!(
                    failure.kind,
                    GatewayFailureKind::Protocol(GatewayErrorKind::Refused { code: CODE })
                ),
                "{failure}"
            );
        }
    }

    #[tokio::test]
    async fn a_reauthentication_dials_the_gateway_itself() {
        let (acceptor, _) = tls_acceptor(P256);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut stages = Vec::new();
        let answer = reauthenticate_gateway(
            addr,
            config(),
            CONTEXT,
            |stage| stages.push(stage.to_string()),
            gives("tok"),
            consent_never_asked,
            GatewayOptions {
                trust: TrustPolicy::DangerAcceptAny,
                ..GatewayOptions::default()
            },
        );
        let gateway = async {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut second = StandIn::new(acceptor.accept(tcp).await.unwrap());
            second.upgrade().await;
            let requests = second.open_channel().await;
            assert_names_the_context(&requests[1], Some("tok"));
            assert_eq!(second.read_packets().await, close_packet());
        };
        let (answered, ()) = tokio::join!(answer, gateway);
        answered.unwrap();
        assert_eq!(stages[..2], [STAGE_TCP_CONNECT, STAGE_TLS_HANDSHAKE]);
    }

    /// MS-TSGU 3.7.5.4, server-initiated: the close is answered, a failure status is an error
    /// on the read side, and nothing more can be written.
    #[tokio::test]
    async fn a_close_with_a_failure_status_is_answered_and_fails_the_stream() {
        let (mut stream, mut gateway) = opened().await;
        let mut bytes = data_packet(b"last");
        bytes.extend(
            Packet::CloseChannel {
                status_code: 0x8007_59F8,
            }
            .encode()
            .unwrap(),
        );
        gateway.send(&bytes).await;

        let mut last = [0u8; 4];
        stream.read_exact(&mut last).await.unwrap();
        assert_eq!(
            &last, b"last",
            "what arrived before the close is still read"
        );
        let error = stream.read_u8().await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
        assert_eq!(
            error.to_string(),
            "the RD Gateway closed the channel with status 0x800759f8"
        );
        assert_eq!(
            GatewayClosed::from_io_error(&error),
            Some(GatewayClosed {
                status: 0x8007_59F8
            }),
            "the status is typed, not only in the text"
        );
        let write_error = stream.write(b"x").await.unwrap_err();
        assert_eq!(write_error.kind(), io::ErrorKind::BrokenPipe);
        assert_eq!(
            GatewayClosed::from_io_error(&write_error),
            Some(GatewayClosed {
                status: 0x8007_59F8
            }),
            "a write after the close carries the status too"
        );
        // The failure is sticky.
        let again = stream.read_u8().await.unwrap_err();
        assert_eq!(again.kind(), io::ErrorKind::ConnectionAborted);
        assert_eq!(
            GatewayClosed::from_io_error(&again),
            Some(GatewayClosed {
                status: 0x8007_59F8
            })
        );
        assert_eq!(stream.close_status(), Some(0x8007_59F8));
        // The response went out with the read that saw the close, with no flush from the host.
        assert_eq!(
            gateway.read_packets().await,
            Packet::CloseChannelResponse { status_code: 0 }
                .encode()
                .unwrap()
        );
    }

    #[tokio::test]
    async fn a_close_with_status_zero_ends_the_stream() {
        let (mut stream, mut gateway) = opened().await;
        gateway
            .send(&Packet::CloseChannel { status_code: 0 }.encode().unwrap())
            .await;
        let mut rest = Vec::new();
        assert_eq!(stream.read_to_end(&mut rest).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn a_websocket_close_frame_is_echoed_and_ends_the_stream() {
        let (mut stream, mut gateway) = opened().await;
        gateway.write_frame(0x88, &[0x03, 0xE9]).await;
        let mut rest = Vec::new();
        assert_eq!(stream.read_to_end(&mut rest).await.unwrap(), 0);
        assert_eq!(stream.close_status(), None);
        assert_eq!(gateway.read_frame().await, (OPCODE_CLOSE, vec![0x03, 0xE8]));
        // The Gateway Channel itself was never closed; the WebSocket under it was.
        assert_eq!(
            stream.write(b"x").await.unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
        // RFC 6455 section 5.5.1: no data frame follows a close frame.
        within(stream.shutdown()).await.unwrap();
        assert_eq!(gateway.try_read_frame().await, None);
    }

    #[tokio::test]
    async fn the_connection_ending_ends_the_stream() {
        let (mut stream, gateway) = opened().await;
        drop(gateway);
        let mut rest = Vec::new();
        assert_eq!(stream.read_to_end(&mut rest).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn a_frame_the_gateway_may_not_send_fails_the_stream() {
        let (mut stream, mut gateway) = opened().await;
        gateway
            .io
            .write_all(&[0x82, 0x81, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        let error = within(stream.read_u8()).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(
            error.to_string(),
            "RD Gateway tunnel failed: the server sent a masked WebSocket frame"
        );
    }

    pub(crate) fn close_packet() -> Vec<u8> {
        Packet::CloseChannel { status_code: 0 }.encode().unwrap()
    }

    pub(crate) fn close_response() -> Vec<u8> {
        Packet::CloseChannelResponse { status_code: 0 }
            .encode()
            .unwrap()
    }

    const TOLERANCE: Duration = Duration::from_millis(100);

    #[track_caller]
    fn assert_took_the_timeout(started: Instant) {
        let took = started.elapsed();
        assert!(took >= TIMEOUT && took < TIMEOUT + TOLERANCE, "{took:?}");
    }

    async fn assert_websocket_closed<S: AsyncRead + AsyncWrite + Unpin>(gateway: &mut StandIn<S>) {
        assert_eq!(gateway.read_frame().await, (OPCODE_CLOSE, vec![0x03, 0xE8]));
        assert_eq!(gateway.try_read_frame().await, None, "the pipe is shut");
    }

    pub(crate) type GatewayEnd = StandIn<ServerTlsStream<DuplexStream>>;

    pub(crate) const P256: &rcgen::SignatureAlgorithm = &rcgen::PKCS_ECDSA_P256_SHA256;

    pub(crate) fn tls_acceptor(
        algorithm: &'static rcgen::SignatureAlgorithm,
    ) -> (TlsAcceptor, Vec<u8>) {
        let key = rcgen::KeyPair::generate_for(algorithm).unwrap();
        let certificate = rcgen::CertificateParams::new(vec!["localhost".to_string()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let config = crate::tests::server_config(certificate.der().clone(), key.serialize_der());
        (
            TlsAcceptor::from(Arc::new(config)),
            certificate.der().to_vec(),
        )
    }

    pub(crate) async fn open_with<C, P, F, Fut, T>(
        algorithm: &'static rcgen::SignatureAlgorithm,
        sign_in: GatewaySignIn<C, P>,
        options: GatewayOptions,
        serve: F,
    ) -> (Result<GatewayStream, GatewayFailure>, T)
    where
        C: AsyncFnMut() -> Option<PaaCookie>,
        P: AsyncFnMut() -> Option<Credentials>,
        F: FnOnce(GatewayEnd, Vec<u8>) -> Fut,
        Fut: Future<Output = T>,
    {
        let options = GatewayOptions {
            trust: TrustPolicy::DangerAcceptAny,
            ..options
        };
        let open = |client| {
            open_gateway_over(
                client,
                no_second_connection,
                crate::ServerAddr::new("localhost", 443),
                config(),
                |_| {},
                sign_in,
                consent_never_asked,
                options,
            )
        };
        beside_a_gateway(algorithm, open, serve).await
    }

    async fn beside_a_gateway<O, Fut: Future>(
        algorithm: &'static rcgen::SignatureAlgorithm,
        client: impl AsyncFnOnce(DuplexStream) -> O,
        serve: impl FnOnce(GatewayEnd, Vec<u8>) -> Fut,
    ) -> (O, Fut::Output) {
        let (acceptor, certificate) = tls_acceptor(algorithm);
        let (near, far) = duplex(64 * 1024);
        let gateway = async {
            let tls = acceptor.accept(far).await.unwrap();
            serve(StandIn::new(tls), certificate).await
        };
        tokio::join!(client(near), gateway)
    }

    async fn opened_with(options: GatewayOptions) -> (GatewayStream, GatewayEnd) {
        opened_answering(options, tunnel_response(), Some(0)).await
    }

    async fn opened_answering(
        options: GatewayOptions,
        tunnel_response: Vec<u8>,
        idle_timeout: Option<u32>,
    ) -> (GatewayStream, GatewayEnd) {
        let answers = [
            handshake_response(0),
            tunnel_response,
            tunnel_auth_response_with_idle_timeout(idle_timeout),
            channel_response(),
        ];
        let (opened, gateway) = open_with(P256, gives("tok"), options, async |mut gateway, _| {
            gateway.upgrade().await;
            gateway.open_channel_answering(answers).await;
            gateway
        })
        .await;
        (opened.unwrap(), gateway)
    }

    pub(crate) const IDLE_MINUTES: u32 = 30;
    pub(crate) const IDLE: Duration = Duration::from_secs(60 * IDLE_MINUTES as u64);
    const IDLE_TIMEOUT: GatewayIdleTimeout = GatewayIdleTimeout {
        minutes: IDLE_MINUTES,
    };

    async fn opened_to_idle(keep_alive_interval: Option<Duration>) -> (GatewayStream, GatewayEnd) {
        let options = GatewayOptions {
            keep_alive_interval,
            ..GatewayOptions::default()
        };
        opened_answering(options, tunnel_response(), Some(IDLE_MINUTES)).await
    }

    async fn idle_end(stream: &mut (impl AsyncRead + Unpin)) -> io::Error {
        tokio::time::timeout(2 * IDLE, stream.read_u8())
            .await
            .expect("the idle timeout ends the read")
            .unwrap_err()
    }

    #[track_caller]
    fn assert_idle_timeout(error: &io::Error, kind: io::ErrorKind) {
        assert_eq!(error.kind(), kind, "{error}");
        assert_eq!(
            GatewayIdleTimeout::from_io_error(error),
            Some(IDLE_TIMEOUT),
            "{error}"
        );
        assert!(error.to_string().contains("idle timeout of 30 min"));
    }

    #[tokio::test(start_paused = true)]
    async fn an_idle_tunnel_ends_after_the_gateways_idle_timeout_and_says_so() {
        let (mut stream, mut gateway) = opened_to_idle(None).await;
        let opened = Instant::now();
        let error = idle_end(&mut stream).await;
        let took = opened.elapsed();
        assert!(took >= IDLE && took < IDLE + TOLERANCE, "{took:?}");
        assert_idle_timeout(&error, io::ErrorKind::ConnectionAborted);
        assert_eq!(gateway.read_packets().await, close_packet());

        let again = stream.read_u8().await.unwrap_err();
        assert_idle_timeout(&again, io::ErrorKind::ConnectionAborted);
        let write = stream.write_all(b"late").await.unwrap_err();
        assert_idle_timeout(&write, io::ErrorKind::BrokenPipe);
        gateway.silent_for(SECOND).await;
    }

    #[tokio::test(start_paused = true)]
    async fn what_the_host_sends_restarts_the_idle_timeout_and_nothing_else_does() {
        let keep_alive = Packet::KeepAlive.encode().unwrap();
        let (mut stream, mut gateway) = opened_to_idle(Some(IDLE / 2)).await;
        let mut byte = [0u8; 1];
        for _ in 0..3 {
            let unused = tokio::time::timeout(IDLE - SECOND, stream.read(&mut byte)).await;
            assert!(unused.is_err(), "a session in use goes on: {unused:?}");
            stream.host_sends();
        }
        let last = Instant::now();
        let mut read = Vec::new();
        for _ in 0..3 {
            tokio::time::sleep(IDLE / 4).await;
            gateway.send(&data_packet(b"!")).await;
            gateway.send(&keep_alive).await;
            gateway.io.flush().await.unwrap();
            read.push(stream.read_u8().await.unwrap());
            stream.write_all(b"an automatic reply").await.unwrap();
            stream.flush().await.unwrap();
        }
        let error = idle_end(&mut stream).await;
        let took = last.elapsed();
        assert!(took >= IDLE && took < IDLE + TOLERANCE, "{took:?}");
        assert_eq!(read, b"!!!");
        assert_idle_timeout(&error, io::ErrorKind::ConnectionAborted);
    }

    #[tokio::test(start_paused = true)]
    async fn what_the_host_sends_restarts_the_idle_timeout_under_a_reader_on_another_task() {
        let (stream, _gateway) = opened_to_idle(None).await;
        let stream = Arc::new(std::sync::Mutex::new(stream));
        let reads = stream.clone();
        let reader = tokio::spawn(async move {
            let mut byte = [0u8; 1];
            let error = poll_fn(|cx| {
                let mut stream = reads.lock().unwrap();
                Pin::new(&mut *stream).poll_read(cx, &mut ReadBuf::new(&mut byte))
            });
            (error.await.unwrap_err(), Instant::now())
        });
        tokio::time::sleep(IDLE - SECOND).await;
        stream.lock().unwrap().host_sends();
        let last = Instant::now();
        let (error, at) = tokio::time::timeout(2 * IDLE, reader)
            .await
            .expect("the idle timeout ends the read")
            .unwrap();
        assert_idle_timeout(&error, io::ErrorKind::ConnectionAborted);
        assert!(at - last >= IDLE && at - last < IDLE + TOLERANCE);
    }

    #[tokio::test(start_paused = true)]
    async fn what_the_host_sends_after_the_idle_timeout_does_not_undo_it() {
        let (mut stream, _gateway) = opened_to_idle(None).await;
        tokio::time::sleep(IDLE).await;
        stream.host_sends();
        let error = stream.write_all(b"late").await.unwrap_err();
        assert_idle_timeout(&error, io::ErrorKind::BrokenPipe);
    }

    async fn assert_host_sends_reaches_the_gateway(mut stream: SessionStream) {
        let mut byte = [0u8; 1];
        let unused = tokio::time::timeout(IDLE - SECOND, stream.read(&mut byte)).await;
        assert!(unused.is_err(), "{unused:?}");
        stream.host_sends();
        let last = Instant::now();
        let error = idle_end(&mut stream).await;
        assert_idle_timeout(&error, io::ErrorKind::ConnectionAborted);
        assert!(last.elapsed() >= IDLE, "{:?}", last.elapsed());
    }

    #[tokio::test(start_paused = true)]
    async fn what_the_host_sends_on_the_session_stream_restarts_the_gateways_idle_timeout() {
        let (tls, _gateway, _target) = targets_tls_on_a_narrow_pipe().await;
        assert_host_sends_reaches_the_gateway(tls).await;
        let (tunnel, _gateway) = opened_to_idle(None).await;
        assert_host_sends_reaches_the_gateway(SessionStream::Gateway(Box::new(tunnel))).await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_gateway_that_sets_no_idle_timeout_ends_no_idle_tunnel() {
        for (tunnel_response, idle_timeout) in [
            (tunnel_response(), Some(0)),
            (tunnel_response(), None),
            (tunnel_response(), Some(u32::MAX)),
            (tunnel_response_with_caps(0), Some(IDLE_MINUTES)),
        ] {
            let options = GatewayOptions {
                keep_alive_interval: None,
                ..GatewayOptions::default()
            };
            let (mut stream, mut gateway) =
                opened_answering(options, tunnel_response, idle_timeout).await;
            let idle = tokio::time::timeout(86_400 * SECOND, stream.read_u8()).await;
            assert!(idle.is_err(), "{idle:?}");
            stream.write_all(b"x").await.unwrap();
            stream.flush().await.unwrap();
            assert_eq!(gateway.read_packets().await, data_packet(b"x"));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_write_after_the_idle_timeout_is_refused_when_nothing_was_reading() {
        let (mut stream, mut gateway) = opened_to_idle(None).await;
        tokio::time::sleep(IDLE).await;
        let error = stream.write_all(b"late").await.unwrap_err();
        assert_idle_timeout(&error, io::ErrorKind::BrokenPipe);
        let read = idle_end(&mut stream).await;
        assert_idle_timeout(&read, io::ErrorKind::ConnectionAborted);
        assert_eq!(gateway.read_packets().await, close_packet());
    }

    #[tokio::test(start_paused = true)]
    async fn a_write_that_meets_the_idle_timeout_before_the_reader_closes_the_tunnel_and_wakes_it()
    {
        let (mut stream, mut gateway) = opened_to_idle(None).await;
        let reader = Arc::new(Woken::default());
        let was_woken = || reader.0.load(Ordering::SeqCst);
        let reader_waker = Waker::from(reader.clone());
        let mut byte = [0u8; 1];
        let read = Pin::new(&mut stream).poll_read(
            &mut Context::from_waker(&reader_waker),
            &mut ReadBuf::new(&mut byte),
        );
        assert!(read.is_pending());

        let mut advance = Box::pin(tokio::time::advance(IDLE));
        let mut writer = Context::from_waker(Waker::noop());
        assert!(advance.as_mut().poll(&mut writer).is_pending());
        assert!(!was_woken(), "the timer has not reached the reader yet");
        let Poll::Ready(Err(error)) = Pin::new(&mut stream).poll_write(&mut writer, b"late") else {
            panic!("the idle timeout refuses the write");
        };

        assert_idle_timeout(&error, io::ErrorKind::BrokenPipe);
        assert!(was_woken());
        let sent = tokio::time::timeout(SECOND, gateway.read_packets()).await;
        assert_eq!(sent.expect("the tunnel is closed"), close_packet());
        let read = idle_end(&mut stream).await;
        assert_idle_timeout(&read, io::ErrorKind::ConnectionAborted);
    }

    #[tokio::test(start_paused = true)]
    async fn an_unread_session_shut_down_after_the_idle_timeout_ends_the_targets_tls_first() {
        let (mut stream, mut gateway, _target) = targets_tls_on_a_narrow_pipe().await;
        tokio::time::sleep(IDLE + SECOND).await;
        let answers = async {
            let mut sent = Vec::new();
            while !sent.ends_with(&close_packet()) {
                sent.extend(gateway.read_packets().await);
            }
            gateway.send(&close_response()).await;
            assert_websocket_closed(&mut gateway).await;
            sent
        };
        let shut = async { stream.shutdown().await.expect("the shutdown succeeds") };
        let both = async { tokio::join!(shut, answers) };
        let ((), sent) = tokio::time::timeout(IDLE, both)
            .await
            .expect("the tunnel is closed");
        assert!(
            sent.len() > close_packet().len(),
            "close_notify: {sent:02X?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn what_the_target_sent_before_the_idle_timeout_is_read_first() {
        let (mut stream, mut gateway) = opened_to_idle(None).await;
        gateway.send(&data_packet(b"ab")).await;
        gateway.io.flush().await.unwrap();
        assert_eq!(stream.read_u8().await.unwrap(), b'a');
        tokio::time::sleep(IDLE).await;
        assert_eq!(stream.read_u8().await.unwrap(), b'b');
        let error = idle_end(&mut stream).await;
        assert_idle_timeout(&error, io::ErrorKind::ConnectionAborted);
    }

    #[tokio::test(start_paused = true)]
    async fn shutting_down_after_the_idle_timeout_waits_for_the_close_response() {
        let (mut stream, mut gateway) = opened_to_idle(None).await;
        let error = idle_end(&mut stream).await;
        assert_idle_timeout(&error, io::ErrorKind::ConnectionAborted);

        let answers = async {
            assert_eq!(gateway.read_packets().await, close_packet());
            gateway.silent_for(TIMEOUT / 2).await;
            let refused = Packet::CloseChannelResponse {
                status_code: 0x8007_59D8,
            };
            gateway.send(&refused.encode().unwrap()).await;
            gateway.io.flush().await.unwrap();
            assert_eq!(gateway.read_frame().await, (OPCODE_CLOSE, vec![0x03, 0xE8]));
        };
        let (shut, ()) = tokio::join!(stream.shutdown(), answers);
        shut.unwrap();
        let after = stream.read_u8().await.unwrap_err();
        assert_idle_timeout(&after, io::ErrorKind::ConnectionAborted);
    }

    #[tokio::test(start_paused = true)]
    async fn a_shutdown_the_idle_timeout_falls_in_is_not_an_idle_end() {
        let (stream, mut gateway) = opened_to_idle(None).await;
        let (mut from_target, mut to_target) = tokio::io::split(stream);
        let reader = tokio::spawn(async move { from_target.read_u8().await });
        let bound = ConnectTimeouts::default().stage;
        tokio::time::sleep(IDLE - bound / 2).await;
        let started = Instant::now();
        to_target.shutdown().await.unwrap();
        assert!(started.elapsed() >= bound, "{:?}", started.elapsed());
        assert_eq!(gateway.read_packets().await, close_packet());
        let ended = reader.await.unwrap().unwrap_err();
        assert_eq!(ended.kind(), io::ErrorKind::UnexpectedEof, "{ended}");
    }

    #[tokio::test(start_paused = true)]
    async fn the_gateways_close_stays_the_end_after_the_idle_timeout_passes() {
        let (mut stream, mut gateway) = opened_to_idle(None).await;
        let close = Packet::CloseChannel {
            status_code: 0x8007_59F8,
        };
        gateway.send(&close.encode().unwrap()).await;
        gateway.io.flush().await.unwrap();
        for _ in 0..2 {
            let closed = Some(GatewayClosed {
                status: 0x8007_59F8,
            });
            let read = stream.read_u8().await.unwrap_err();
            assert_eq!(GatewayClosed::from_io_error(&read), closed, "{read}");
            let write = stream.write_all(b"x").await.unwrap_err();
            assert_eq!(GatewayClosed::from_io_error(&write), closed, "{write}");
            tokio::time::sleep(IDLE).await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_idle_session_shut_down_through_the_targets_tls_closes_the_tunnel() {
        let (mut stream, mut gateway, _target) = targets_tls_on_a_narrow_pipe().await;
        let error = idle_end(&mut stream).await;
        assert_idle_timeout(&error, io::ErrorKind::ConnectionAborted);
        let started = Instant::now();
        let answers = async {
            assert_eq!(gateway.read_packets().await, close_packet());
            gateway.send(&close_response()).await;
            assert_websocket_closed(&mut gateway).await;
        };
        let (shut, ()) = tokio::join!(stream.shutdown(), answers);
        shut.unwrap();
        assert!(started.elapsed() < TOLERANCE, "{:?}", started.elapsed());
    }

    const SECOND: Duration = Duration::from_secs(1);

    #[tokio::test(start_paused = true)]
    async fn an_idle_tunnel_sends_a_keep_alive_every_interval() {
        let keep_alive = Packet::KeepAlive.encode().unwrap();
        let quarter_hour = Duration::from_secs(900);
        let every_minute = GatewayOptions {
            keep_alive_interval: Some(60 * SECOND),
            ..GatewayOptions::default()
        };
        for (options, interval) in [
            (GatewayOptions::default(), quarter_hour),
            (every_minute, 60 * SECOND),
        ] {
            let (mut stream, mut gateway) = opened_with(options).await;
            let reader = tokio::spawn(async move { stream.read_u8().await });
            for _ in 0..3 {
                gateway.silent_for(interval - SECOND).await;
                let waiting = tokio::time::Instant::now();
                assert_eq!(gateway.read_packets().await, keep_alive);
                assert!(waiting.elapsed() <= SECOND + SECOND / 10);
            }
            reader.abort();
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_host_turns_the_keep_alive_timer_off() {
        for interval in [None, Some(Duration::ZERO), Some(Duration::MAX)] {
            let (mut stream, mut gateway) = opened_with(GatewayOptions {
                keep_alive_interval: interval,
                ..GatewayOptions::default()
            })
            .await;
            let reader = tokio::spawn(async move { stream.read_u8().await });
            gateway.silent_for(86_400 * SECOND).await;

            let keep_alive = Packet::KeepAlive.encode().unwrap();
            gateway.send(&keep_alive).await;
            gateway.io.flush().await.unwrap();
            assert_eq!(gateway.read_packets().await, keep_alive);
            reader.abort();
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_gateways_answer_to_a_keep_alive_is_not_answered() {
        let keep_alive = Packet::KeepAlive.encode().unwrap();
        let (mut stream, mut gateway) = opened_with(GatewayOptions::default()).await;
        let reader = tokio::spawn(async move { stream.read_u8().await });
        for _ in 0..2 {
            tokio::time::sleep(899 * SECOND).await;
            assert_eq!(gateway.read_packets().await, keep_alive);
            gateway.send(&keep_alive).await;
            gateway.io.flush().await.unwrap();
            gateway.silent_for(SECOND / 2).await;
        }
        reader.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn a_host_that_read_nothing_for_hours_sends_one_keep_alive_when_it_reads_again() {
        let (mut stream, mut gateway) = opened_with(GatewayOptions::default()).await;
        gateway.silent_for(36_000 * SECOND).await;
        let reader = tokio::spawn(async move { stream.read_u8().await });
        assert_eq!(
            gateway.read_packets().await,
            Packet::KeepAlive.encode().unwrap()
        );
        gateway.silent_for(899 * SECOND).await;
        reader.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn shutting_down_waits_for_the_close_response_and_then_closes_the_websocket() {
        let (mut stream, mut gateway) = opened().await;
        let closing = tokio::spawn(async move { (stream.shutdown().await, stream) });
        assert_eq!(gateway.read_packets().await, close_packet());
        gateway.silent_for(TIMEOUT / 2).await;
        assert!(!closing.is_finished());

        gateway.write_frame(0x89, b"p1").await;
        gateway.send(&data_packet(b"late")).await;
        gateway.send(&close_response()).await;
        assert_eq!(gateway.read_frame().await, (OPCODE_PONG, b"p1".to_vec()));
        assert_websocket_closed(&mut gateway).await;

        let (closed, mut stream) = within(closing).await.unwrap();
        closed.unwrap();
        assert_eq!(stream.close_status(), Some(0));
        assert_eq!(
            stream.write(b"x").await.unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
        let mut rest = Vec::new();
        assert_eq!(within(stream.read_to_end(&mut rest)).await.unwrap(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_gateway_that_never_answers_the_close_holds_the_shutdown_for_the_stage_timeout() {
        let (mut stream, mut gateway) = opened().await;
        let started = Instant::now();
        within(stream.shutdown()).await.unwrap();
        assert_took_the_timeout(started);
        assert_eq!(gateway.read_packets().await, close_packet());
        assert_websocket_closed(&mut gateway).await;
        assert_eq!(stream.close_status(), None);
        let mut rest = Vec::new();
        assert_eq!(within(stream.read_to_end(&mut rest)).await.unwrap(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_gateway_that_ends_the_tunnel_ends_the_wait_for_its_close_response() {
        let crossing = Packet::CloseChannel {
            status_code: 0x8007_59D8,
        }
        .encode()
        .unwrap();
        for ending in [
            "the websocket",
            "the channel",
            "the connection",
            "a bad frame",
        ] {
            let (mut stream, mut gateway) = opened().await;
            let started = Instant::now();
            let closing = tokio::spawn(async move { stream.shutdown().await });
            assert_eq!(gateway.read_packets().await, close_packet());
            match ending {
                "the websocket" => {
                    gateway.write_frame(0x88, &[0x03, 0xE8]).await;
                    assert_websocket_closed(&mut gateway).await;
                }
                "the channel" => {
                    gateway.send(&crossing).await;
                    assert_eq!(gateway.read_packets().await, close_response());
                    assert_websocket_closed(&mut gateway).await;
                }
                "the connection" => gateway.io.shutdown().await.unwrap(),
                _ => {
                    gateway.write_frame(0x83, b"").await;
                    assert_websocket_closed(&mut gateway).await;
                }
            }
            within(closing).await.unwrap().unwrap();
            assert_eq!(started.elapsed(), Duration::ZERO, "{ending}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_gateway_that_reads_nothing_does_not_hold_the_shutdown() {
        let (mut stream, _gateway) = opened_on_a_narrow_pipe().await;
        stream.write_all(&[0xAB; 4096]).await.unwrap();

        let started = Instant::now();
        let error = within(stream.shutdown()).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_took_the_timeout(started);
    }

    #[tokio::test(start_paused = true)]
    async fn a_shutdown_ends_a_read_on_another_task() {
        for (reader_first, answered) in [(true, true), (false, true), (true, false), (false, false)]
        {
            let (stream, mut gateway) = opened().await;
            let (mut reads, mut writes) = tokio::io::split(stream);
            let read = async move { reads.read_u8().await.map_err(|e| e.kind()) };
            let shut = async move { writes.shutdown().await };
            let started = Instant::now();
            let moment = Duration::from_millis(1);
            let (reader, closer) = if reader_first {
                let reader = tokio::spawn(read);
                tokio::time::sleep(moment).await;
                (reader, tokio::spawn(shut))
            } else {
                let closer = tokio::spawn(shut);
                tokio::time::sleep(moment).await;
                (tokio::spawn(read), closer)
            };
            assert_eq!(gateway.read_packets().await, close_packet());
            tokio::time::sleep(moment).await;
            if answered {
                gateway.send(&close_response()).await;
            }
            within(closer).await.unwrap().unwrap();
            assert_eq!(
                within(reader).await.unwrap(),
                Err(io::ErrorKind::UnexpectedEof)
            );
            let took = started.elapsed();
            assert_eq!(took < TIMEOUT, answered, "{took:?}");
            assert!(took < TIMEOUT + TOLERANCE, "{took:?}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_cancelled_read_does_not_delay_a_shutdown() {
        let (stream, mut gateway) = opened().await;
        let (mut reads, mut writes) = tokio::io::split(stream);
        let moment = Duration::from_millis(1);
        let started = Instant::now();
        let closer = tokio::spawn(async move { writes.shutdown().await });
        tokio::time::sleep(moment).await;
        let reader = tokio::spawn(async move { reads.read_u8().await });
        tokio::time::sleep(moment).await;
        reader.abort();
        assert!(reader.await.unwrap_err().is_cancelled());

        assert_eq!(gateway.read_packets().await, close_packet());
        gateway.send(&close_response()).await;
        within(closer).await.unwrap().unwrap();
        assert!(started.elapsed() < TIMEOUT / 2, "{:?}", started.elapsed());
    }

    fn hand_to_target(target: &mut rustls::ServerConnection, packet: &[u8]) -> rustls::IoState {
        let Packet::Data(mut data) = Packet::decode(packet).unwrap() else {
            panic!("the client sends data only");
        };
        target.read_tls(&mut data).unwrap();
        target.process_new_packets().unwrap()
    }

    async fn targets_tls_on_a_narrow_pipe() -> (
        SessionStream,
        StandIn<DuplexStream>,
        rustls::ServerConnection,
    ) {
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let mut config = crate::tests::server_config(
            certified.cert.der().clone(),
            certified.signing_key.serialize_der(),
        );
        config.send_tls13_tickets = 0;
        let mut target = rustls::ServerConnection::new(Arc::new(config)).unwrap();
        let (stream, mut gateway) = opened_on_a_narrow_pipe().await;
        let serve = tokio::spawn(async move {
            while target.is_handshaking() {
                hand_to_target(&mut target, &gateway.read_packets().await);
                let mut answer = Vec::new();
                while target.wants_write() {
                    target.write_tls(&mut answer).unwrap();
                }
                if !answer.is_empty() {
                    gateway.send(&data_packet(&answer)).await;
                }
            }
            (gateway, target)
        });
        let tls = tls_handshake(
            ServerTrust {
                policy: &TrustPolicy::DangerAcceptAny,
                provider: &crate::trust::default_crypto_provider(),
                redirected_to: None,
            },
            &ServerAddr::new("localhost", 3389),
            stream,
            TIMEOUT,
        )
        .await
        .map_err(|_| "the target's TLS handshake failed")
        .unwrap();
        let (gateway, target) = within(serve).await.unwrap();
        (SessionStream::GatewayTls(Box::new(tls)), gateway, target)
    }

    #[tokio::test(start_paused = true)]
    async fn a_shutdown_through_the_targets_tls_closes_the_tls_and_then_the_tunnel() {
        let (mut stream, mut gateway, mut target) = targets_tls_on_a_narrow_pipe().await;
        let closing = tokio::spawn(async move { stream.shutdown().await });
        let state = hand_to_target(&mut target, &gateway.read_packets().await);
        assert!(state.peer_has_closed());
        assert_eq!(gateway.read_packets().await, close_packet());
        gateway.send(&close_response()).await;
        assert_websocket_closed(&mut gateway).await;
        within(closing).await.unwrap().unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn a_gateway_that_reads_nothing_does_not_hold_a_shutdown_through_the_targets_tls() {
        for written in [0, 4096] {
            let (mut stream, _gateway, _target) = targets_tls_on_a_narrow_pipe().await;
            stream.write_all(&vec![0xAB; written]).await.unwrap();
            let started = Instant::now();
            let closed = within(stream.shutdown()).await;
            if written == 0 {
                closed.unwrap();
            } else {
                assert_eq!(closed.unwrap_err().kind(), io::ErrorKind::TimedOut);
            }
            assert_took_the_timeout(started);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_session_shut_down_after_the_gateway_closed_closes_the_websocket() {
        for status_code in [0, 0x8007_59D8] {
            let (mut stream, mut gateway, _target) = targets_tls_on_a_narrow_pipe().await;
            gateway
                .send(&Packet::CloseChannel { status_code }.encode().unwrap())
                .await;
            within(stream.read_u8()).await.unwrap_err();
            assert_eq!(gateway.read_packets().await, close_response());

            let started = Instant::now();
            within(stream.shutdown()).await.unwrap();
            assert_eq!(started.elapsed(), Duration::ZERO, "{status_code:#x}");
            assert_websocket_closed(&mut gateway).await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_cancelled_write_does_not_hold_back_the_replies() {
        const COUNT: usize = 20;
        let payload = [0xAA; 100];
        let (stream, mut gateway) = opened_on_a_narrow_pipe().await;
        let (mut reads, mut writes) = tokio::io::split(stream);
        let reader = tokio::spawn(async move { reads.read_u8().await });
        for _ in 0..COUNT {
            gateway.write_frame(0x89, &payload).await;
        }
        let moment = Duration::from_millis(1);
        tokio::time::sleep(moment).await;
        let writer = tokio::spawn(async move { writes.write_all(b"x").await });
        tokio::time::sleep(moment).await;
        writer.abort();
        assert!(writer.await.unwrap_err().is_cancelled());

        for _ in 0..COUNT {
            let pong = within(gateway.read_frame()).await;
            assert_eq!(pong, (OPCODE_PONG, payload.to_vec()));
        }
        reader.abort();
    }

    /// 1 MiB of pings, which the client answers with as many bytes of pongs and more.
    const PINGS: usize = 1024 * 1024 / 127;

    type GatewayReads =
        StandIn<tokio::io::Join<tokio::io::ReadHalf<DuplexStream>, tokio::io::Sink>>;

    /// An open tunnel whose gateway sends [`PINGS`] pings and then the data "done", reading
    /// nothing, and a client that has read until its unsent replies held it back.
    async fn flooded() -> (
        GatewayStream,
        GatewayReads,
        tokio::task::JoinHandle<tokio::io::WriteHalf<DuplexStream>>,
    ) {
        let (mut stream, gateway) = opened_on_a_narrow_pipe().await;
        let (gateway_reads, mut gateway_writes) = tokio::io::split(gateway.io);

        let flood = tokio::spawn(async move {
            let mut ping = vec![0x89, 125];
            ping.extend([0xAA; 125]);
            for _ in 0..PINGS {
                gateway_writes.write_all(&ping).await.unwrap();
            }
            let done = data_packet(b"done");
            let mut frame = vec![0x82, done.len() as u8];
            frame.extend(done);
            gateway_writes.write_all(&frame).await.unwrap();
            gateway_writes
        });

        let mut byte = [0u8; 1];
        let stalled =
            tokio::time::timeout(Duration::from_millis(300), stream.read(&mut byte)).await;
        assert!(stalled.is_err(), "nothing but pings has arrived");
        let gateway = StandIn::new(tokio::io::join(gateway_reads, tokio::io::sink()));
        (stream, gateway, flood)
    }

    async fn answer_close(
        writes: tokio::io::WriteHalf<DuplexStream>,
    ) -> StandIn<impl AsyncRead + AsyncWrite + Unpin> {
        let mut gateway = StandIn::new(tokio::io::join(tokio::io::empty(), writes));
        gateway.send(&close_response()).await;
        gateway
    }

    /// A gateway that pings without reading does not make the client hold its replies without
    /// bound: past the limit the client stops reading until the replies drain.
    #[tokio::test]
    async fn replies_the_gateway_does_not_read_stop_the_reading() {
        let (mut stream, mut gateway, flood) = flooded().await;
        assert!(stream.pending_out() > 0);
        assert!(
            stream.pending_out() <= MAX_PENDING_OUT + 2 * READ_CHUNK,
            "{} reply bytes held",
            stream.pending_out()
        );
        assert!(!flood.is_finished(), "the gateway's writes are held back");

        // Once the gateway reads, everything flows again.
        let reader = tokio::spawn(async move {
            let mut done = [0u8; 4];
            stream.read_exact(&mut done).await.unwrap();
            stream.flush().await.unwrap();
            (done, stream)
        });
        for _ in 0..PINGS {
            assert_eq!(gateway.read_frame().await.0, OPCODE_PONG);
        }
        let (done, _stream) = reader.await.unwrap();
        assert_eq!(&done, b"done");
        flood.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn the_idle_timeout_ends_a_read_held_back_by_replies() {
        let (mut stream, _gateway, _flood) = flooded().await;
        let error = idle_end(&mut stream).await;
        assert_idle_timeout(&error, io::ErrorKind::ConnectionAborted);
    }

    #[tokio::test(start_paused = true)]
    async fn giving_up_on_a_shutdown_ends_a_read_held_back_by_replies() {
        let (stream, _gateway, _flood) = flooded().await;
        let (mut reads, mut writes) = tokio::io::split(stream);
        let reader = tokio::spawn(async move { reads.read_u8().await.map_err(|e| e.kind()) });
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert!(!reader.is_finished());
        let closed = within(writes.shutdown()).await;
        assert_eq!(closed.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert_eq!(
            within(reader).await.unwrap(),
            Err(io::ErrorKind::UnexpectedEof)
        );
    }

    /// A waker that records being woken.
    #[derive(Default)]
    struct Woken(AtomicBool);

    impl Wake for Woken {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    /// The two directions may run on different tasks. A reader held back by unsent replies and
    /// a writer waiting for the same replies both wait on the pipe's one write registration,
    /// which the later of them takes; the drain wakes both.
    #[tokio::test]
    async fn a_held_back_reader_is_woken_when_another_task_drains_the_replies() {
        let (mut stream, mut gateway, _flood) = flooded().await;

        let reader = Arc::new(Woken::default());
        let reader_waker = Waker::from(reader.clone());
        let mut byte = [0u8; 1];
        let mut buf = ReadBuf::new(&mut byte);
        let read =
            Pin::new(&mut stream).poll_read(&mut Context::from_waker(&reader_waker), &mut buf);
        assert!(read.is_pending(), "the reader is held back");

        let writer = Arc::new(Woken::default());
        let writer_waker = Waker::from(writer.clone());
        let mut writer_cx = Context::from_waker(&writer_waker);
        assert!(
            Pin::new(&mut stream)
                .poll_write(&mut writer_cx, b"x")
                .is_pending()
        );
        reader.0.store(false, Ordering::SeqCst);

        // The gateway reads; the writer, which holds the registration, drains what it frees.
        loop {
            gateway.read_frame().await;
            if Pin::new(&mut stream)
                .poll_write(&mut writer_cx, b"x")
                .is_ready()
            {
                break;
            }
        }
        assert!(
            reader.0.load(Ordering::SeqCst),
            "the reader is woken once the replies have drained"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn giving_up_after_the_close_response_ends_a_read_held_back_by_replies() {
        let (mut stream, mut gateway, flood) = flooded().await;
        let reader = Arc::new(Woken::default());
        let reader_waker = Waker::from(reader.clone());
        let mut reader_cx = Context::from_waker(&reader_waker);
        let mut byte = [0u8; 1];
        let mut buf = ReadBuf::new(&mut byte);
        let read = Pin::new(&mut stream).poll_read(&mut reader_cx, &mut buf);
        assert!(read.is_pending(), "the reader is held back");

        let closer_waker = Waker::from(Arc::new(Woken::default()));
        let mut closer_cx = Context::from_waker(&closer_waker);
        let mut taken = [0u8; 1024];
        while !flood.is_finished() {
            within(gateway.io.read(&mut taken)).await.unwrap();
            tokio::task::yield_now().await;
            assert!(
                Pin::new(&mut stream)
                    .poll_shutdown(&mut closer_cx)
                    .is_pending()
            );
        }
        let _flood = answer_close(flood.await.unwrap()).await;
        while stream.close_status().is_none() {
            within(gateway.io.read(&mut taken)).await.unwrap();
            assert!(
                Pin::new(&mut stream)
                    .poll_shutdown(&mut closer_cx)
                    .is_pending()
            );
        }

        reader.0.store(false, Ordering::SeqCst);
        tokio::time::sleep(TIMEOUT).await;
        assert!(!reader.0.load(Ordering::SeqCst));
        let Poll::Ready(Err(error)) = Pin::new(&mut stream).poll_shutdown(&mut closer_cx) else {
            panic!("the shutdown gives up");
        };
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(reader.0.load(Ordering::SeqCst));
        let read = Pin::new(&mut stream).poll_read(&mut reader_cx, &mut buf);
        assert!(matches!(read, Poll::Ready(Ok(()))));
        assert!(buf.filled().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn a_reader_that_stops_reading_does_not_hold_up_a_write_or_a_shutdown() {
        for (closing, cancelled) in [(false, false), (false, true), (true, false), (true, true)] {
            let (stream, mut gateway, flood) = flooded().await;
            let (mut reads, mut writes) = tokio::io::split(stream);
            let writer = tokio::spawn(async move {
                if closing {
                    writes.shutdown().await
                } else {
                    writes.write_all(b"x").await
                }
            });
            let moment = Duration::from_millis(1);
            tokio::time::sleep(moment).await;
            let reader = tokio::spawn(async move { reads.read_u8().await });
            tokio::time::sleep(moment).await;
            if cancelled {
                reader.abort();
            }

            let started = Instant::now();
            tokio::spawn(async move { while gateway.try_read_frame().await.is_some() {} });
            tokio::spawn(async move {
                let _flood = answer_close(flood.await.unwrap()).await;
                std::future::pending::<()>().await;
            });
            let done = within(writer).await.unwrap();
            assert!(done.is_ok(), "{closing} {cancelled}: {done:?}");
            assert!(started.elapsed() < TIMEOUT / 2, "{closing} {cancelled}");
        }
    }

    #[derive(Default)]
    struct TimesWoken(AtomicUsize);

    impl Wake for TimesWoken {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[tokio::test]
    async fn a_reader_polled_again_is_woken_once() {
        let (mut stream, mut gateway, _flood) = flooded().await;
        let reader = Arc::new(TimesWoken::default());
        let waker = Waker::from(reader.clone());
        let mut byte = [0u8; 1];
        for _ in 0..2 {
            let mut buf = ReadBuf::new(&mut byte);
            let read = Pin::new(&mut stream).poll_read(&mut Context::from_waker(&waker), &mut buf);
            assert!(read.is_pending());
        }
        assert_eq!(reader.0.load(Ordering::SeqCst), 0);
        within(gateway.io.read(&mut [0u8; 1024])).await.unwrap();
        assert_eq!(reader.0.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_waiting_writer_is_woken_when_another_task_drains_the_replies() {
        let (mut stream, mut gateway, _flood) = flooded().await;
        let writer = Arc::new(Woken::default());
        let writer_waker = Waker::from(writer.clone());
        assert!(
            Pin::new(&mut stream)
                .poll_write(&mut Context::from_waker(&writer_waker), b"x")
                .is_pending()
        );
        let reader_waker = Waker::from(Arc::new(Woken::default()));
        let mut byte = [0u8; 1];
        for _ in 0..PINGS {
            let _ = Pin::new(&mut stream).poll_read(
                &mut Context::from_waker(&reader_waker),
                &mut ReadBuf::new(&mut byte),
            );
            gateway.read_frame().await;
            if writer.0.load(Ordering::SeqCst) {
                return;
            }
        }
        panic!("the writer is never woken");
    }

    #[tokio::test]
    async fn replies_the_gateway_does_not_read_stop_a_shutdowns_reading() {
        let (mut stream, _gateway, flood) = flooded().await;
        let waiting = tokio::time::timeout(Duration::from_millis(300), stream.shutdown()).await;
        assert!(waiting.is_err(), "the close response is awaited");
        assert!(
            stream.pending_out() <= MAX_PENDING_OUT + 2 * READ_CHUNK,
            "{} reply bytes held",
            stream.pending_out()
        );
        assert!(!flood.is_finished(), "the gateway's writes are held back");
    }

    #[tokio::test]
    async fn a_shutdown_does_not_wake_the_task_it_runs_on() {
        let (mut stream, _gateway) = opened().await;
        let task = Arc::new(Woken::default());
        let waker = Waker::from(task.clone());
        let mut cx = Context::from_waker(&waker);
        let mut byte = [0u8; 1];
        let read = Pin::new(&mut stream).poll_read(&mut cx, &mut ReadBuf::new(&mut byte));
        assert!(read.is_pending());
        assert!(Pin::new(&mut stream).poll_shutdown(&mut cx).is_pending());
        assert!(!task.0.load(Ordering::SeqCst));
    }

    /// `[MS-TSGU]` responses that arrive in one read are each acted on: every stage they pass
    /// through is announced, in order.
    #[tokio::test]
    async fn responses_that_arrive_together_announce_every_stage() {
        let (client, mut gateway) = pipe();
        let serve = tokio::spawn(async move {
            gateway.upgrade().await;
            gateway.read_packets().await;
            gateway.send(&handshake_response(0)).await;
            gateway.read_packets().await;
            let mut all = tunnel_response();
            all.extend(tunnel_auth_response());
            all.extend(channel_response());
            gateway.send(&all).await;
            gateway
        });
        let mut stages = Vec::new();
        open_over(
            client,
            GatewayOptions::default(),
            machine(),
            |stage| stages.push(stage.to_string()),
            gives("tok"),
            consent_never_asked,
            TIMEOUT,
        )
        .await
        .unwrap();
        serve.await.unwrap();
        assert_eq!(
            stages,
            [
                STAGE_WEBSOCKET_UPGRADE,
                STAGE_HANDSHAKE,
                STAGE_TUNNEL_CREATE,
                STAGE_TUNNEL_AUTH,
                STAGE_CHANNEL_CREATE,
                STAGE_CHANNEL_OPEN,
            ]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn the_cookie_is_asked_for_after_the_handshake_response_and_waited_for() {
        const STAGE: Duration = Duration::from_secs(1);
        let (client, mut gateway) = pipe();
        let asked = Arc::new(AtomicBool::new(false));
        let asked_by_then = asked.clone();
        let (answer_tx, answer_rx) = tokio::sync::oneshot::channel::<()>();
        let serve = tokio::spawn(async move {
            gateway.upgrade().await;
            gateway.read_packets().await;
            tokio::time::sleep(Duration::from_millis(500)).await;
            assert!(!asked_by_then.load(Ordering::SeqCst), "asked too early");
            gateway.send(&handshake_response(0)).await;
            let early = tokio::time::timeout(3 * STAGE, gateway.io.read_u8()).await;
            assert!(
                early.is_err(),
                "a request went out before the host answered"
            );
            assert!(asked_by_then.load(Ordering::SeqCst), "the host was asked");
            answer_tx.send(()).unwrap();
            let tunnel_create = gateway.read_packets().await;
            gateway.send(&tunnel_response()).await;
            gateway.read_packets().await;
            gateway.send(&tunnel_auth_response()).await;
            gateway.read_packets().await;
            gateway.send(&channel_response()).await;
            tunnel_create
        });

        let events = std::cell::RefCell::new(Vec::new());
        let mut answer_rx = Some(answer_rx);
        open_over(
            client,
            GatewayOptions::default(),
            machine(),
            |stage| events.borrow_mut().push(stage.to_string()),
            GatewaySignIn::with_cookie(async || {
                events.borrow_mut().push("cookie".to_string());
                asked.store(true, Ordering::SeqCst);
                answer_rx.take().expect("asked once").await.unwrap();
                Some(PaaCookie::from_token("tok").unwrap())
            }),
            consent_never_asked,
            STAGE,
        )
        .await
        .unwrap();
        assert_eq!(serve.await.unwrap(), TUNNEL_CREATE);
        assert_eq!(
            events.into_inner(),
            [
                STAGE_WEBSOCKET_UPGRADE,
                STAGE_HANDSHAKE,
                STAGE_TUNNEL_CREATE,
                "cookie",
                STAGE_TUNNEL_AUTH,
                STAGE_CHANNEL_CREATE,
                STAGE_CHANNEL_OPEN,
            ]
        );
    }

    #[tokio::test]
    async fn no_cookie_or_an_unsendable_one_closes_the_connection_with_no_tunnel_create() {
        let declined = "RD Gateway failed during gateway-tunnel-create: the host gave no PAA \
                        cookie";
        let too_long = "RD Gateway failed during gateway-tunnel-create: the PAA cookie cannot be \
                        sent: PAACookie is 65536 long, and its field admits 65535";
        for (cookie, expected) in [
            (None, declined),
            (Some(PaaCookie::from_bytes(vec![0; 65_536])), too_long),
        ] {
            let (client, mut gateway) = pipe();
            let serve = tokio::spawn(async move {
                gateway.upgrade().await;
                gateway.read_packets().await;
                gateway.send(&handshake_response(0)).await;
                let first = gateway.try_read_frame().await;
                let second = gateway.try_read_frame().await;
                (first, second)
            });
            let mut asked = 0;
            let failure = open_over(
                client,
                GatewayOptions::default(),
                machine(),
                |_| {},
                GatewaySignIn::with_cookie(async || {
                    asked += 1;
                    cookie.clone()
                }),
                consent_never_asked,
                TIMEOUT,
            )
            .await
            .unwrap_err();
            let (first, second) = serve.await.unwrap();

            assert_eq!(asked, 1);
            assert_eq!(first, Some((OPCODE_CLOSE, CLOSE_NORMAL.to_vec())));
            assert_eq!(second, None, "nothing follows the close frame");
            assert_eq!(failure.stage, STAGE_TUNNEL_CREATE);
            assert_eq!(failure.to_string(), expected);
        }
    }

    #[tokio::test]
    async fn a_gateway_no_policy_trusts_reads_nothing_over_tls() {
        #[derive(Debug)]
        struct Refuser;
        impl crate::TrustDecider for Refuser {
            fn decide(&self, _: crate::PresentedCertificate) -> crate::DecisionFuture<'_> {
                Box::pin(std::future::ready(crate::TrustDecision::Refuse))
            }
        }
        let store = crate::MemoryPinStore::default();
        crate::PinStore::store(&store, "127.0.0.1", b"another key").unwrap();
        for (policy, by_host) in [
            (TrustPolicy::Chain, false),
            (TrustPolicy::Tofu(Arc::new(store)), false),
            (TrustPolicy::Decider(Arc::new(Refuser)), true),
        ] {
            let (acceptor, _) = tls_acceptor(P256);
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let read = tokio::spawn(async move {
                let (sock, _) = listener.accept().await.unwrap();
                match acceptor.accept(sock).await {
                    Ok(mut tls) => tls.read(&mut [0u8; 1]).await.unwrap_or(0),
                    Err(_) => 0,
                }
            });
            let failure = open_gateway(
                addr,
                config(),
                |_| {},
                cookie_never_asked(),
                consent_never_asked,
                GatewayOptions {
                    trust: policy.clone(),
                    ..GatewayOptions::default()
                },
            )
            .await
            .unwrap_err();
            assert_eq!(failure.stage, STAGE_TLS_HANDSHAKE, "{policy:?}");
            assert!(
                matches!(
                    failure.kind,
                    GatewayFailureKind::Tls { refused_by_host, .. } if refused_by_host == by_host
                ),
                "{policy:?}: {failure:?}"
            );
            assert_eq!(within(read).await.unwrap(), 0, "{policy:?}");
        }
    }

    #[tokio::test]
    async fn a_failed_tls_handshake_never_asks_for_the_cookie() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let serve = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut gateway, _) = listener.accept().await.unwrap();
                let mut client_hello = [0u8; 6];
                gateway.read_exact(&mut client_hello).await.unwrap();
                assert_eq!((client_hello[0], client_hello[5]), (0x16, 0x01));
                gateway
                    .write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n")
                    .await
                    .unwrap();
            }
        });
        let options = || GatewayOptions {
            trust: TrustPolicy::DangerAcceptAny,
            ..GatewayOptions::default()
        };
        let dialled = open_gateway(
            addr,
            config(),
            |_| {},
            cookie_never_asked(),
            consent_never_asked,
            options(),
        )
        .await
        .unwrap_err();
        let handed_over = open_gateway_over(
            TcpStream::connect(addr).await.unwrap(),
            no_second_connection,
            addr,
            config(),
            |_| {},
            cookie_never_asked(),
            consent_never_asked,
            options(),
        )
        .await
        .unwrap_err();
        serve.await.unwrap();
        for failure in [dialled, handed_over] {
            assert_eq!(failure.stage, STAGE_TLS_HANDSHAKE, "{failure}");
            assert!(
                matches!(failure.kind, GatewayFailureKind::Tls { .. }),
                "{failure:?}"
            );
        }
    }

    #[tokio::test]
    async fn open_gateway_over_refuses_a_ruled_out_correlation_id_with_nothing_written() {
        let (client, mut gateway) = duplex(64 * 1024);
        let mut id = SPEC_GUID;
        id[0] = 0x00;
        let mut stages = Vec::new();
        let failure = open_gateway_over(
            client,
            no_second_connection,
            ServerAddr::new("gw.example", 443),
            config(),
            |stage| stages.push(stage.to_string()),
            cookie_never_asked(),
            consent_never_asked,
            GatewayOptions {
                correlation_id: Some(id),
                ..GatewayOptions::default()
            },
        )
        .await
        .unwrap_err();

        assert!(
            matches!(&failure.kind, GatewayFailureKind::CorrelationId(refused) if *refused == id),
            "{failure}"
        );
        assert_eq!(failure.stage, STAGE_TCP_CONNECT, "{failure}");
        assert!(stages.is_empty(), "{stages:?}");
        let mut written = Vec::new();
        gateway.read_to_end(&mut written).await.unwrap();
        assert!(written.is_empty(), "{written:02x?}");
    }

    /// MS-TSGU 3.7.5.2 step 5: the consent message goes to the host, once, and nothing is sent
    /// until the host answers, however long that takes.
    #[tokio::test(start_paused = true)]
    async fn a_consent_message_waits_for_the_host_and_an_accepted_one_opens_the_tunnel() {
        let (client, mut gateway) = pipe();
        let (answer_tx, answer_rx) = tokio::sync::oneshot::channel::<bool>();
        let serve = tokio::spawn(async move {
            gateway.upgrade().await;
            gateway.read_packets().await;
            gateway.send(&handshake_response(0)).await;
            gateway.read_packets().await;
            gateway.send(&tunnel_response_with_consent("Agree?")).await;
            // Three times what a stage may take.
            let early = tokio::time::timeout(Duration::from_secs(3), gateway.io.read_u8()).await;
            assert!(
                early.is_err(),
                "a request went out before the host answered"
            );
            answer_tx.send(true).unwrap();
            let tunnel_auth = gateway.read_packets().await;
            gateway.send(&tunnel_auth_response()).await;
            let channel_create = gateway.read_packets().await;
            gateway.send(&channel_response()).await;
            (tunnel_auth, channel_create)
        });

        let mut stages = Vec::new();
        let mut asked = Vec::new();
        let mut answer_rx = Some(answer_rx);
        let stream = open_over(
            client,
            GatewayOptions::default(),
            machine(),
            |stage| stages.push(stage.to_string()),
            gives("tok"),
            async |message: &str| {
                asked.push(message.to_string());
                answer_rx.take().expect("asked once").await.unwrap()
            },
            Duration::from_secs(1),
        )
        .await
        .unwrap();
        let (tunnel_auth, channel_create) = serve.await.unwrap();

        assert_eq!(asked, ["Agree?"]);
        assert_eq!(tunnel_auth, TUNNEL_AUTH);
        assert_eq!(channel_create, CHANNEL_CREATE);
        assert_eq!(
            stages,
            [
                STAGE_WEBSOCKET_UPGRADE,
                STAGE_HANDSHAKE,
                STAGE_TUNNEL_CREATE,
                STAGE_TUNNEL_AUTH,
                STAGE_CHANNEL_CREATE,
                STAGE_CHANNEL_OPEN,
            ]
        );
        assert_eq!(
            stream.channel().negotiated_caps,
            Some(tsgu::HTTP_CAPABILITY_MESSAGING_CONSENT_SIGN)
        );
    }

    /// MS-TSGU 3.7.5.4: no channel exists yet, so a declined tunnel ends with the connection's
    /// close and no tunnel authorization.
    #[tokio::test]
    async fn a_declined_consent_message_closes_the_connection_and_fails_the_tunnel_create() {
        let (client, mut gateway) = pipe();
        let serve = tokio::spawn(async move {
            gateway.upgrade().await;
            gateway.read_packets().await;
            gateway.send(&handshake_response(0)).await;
            gateway.read_packets().await;
            gateway.send(&tunnel_response_with_consent("Agree?")).await;
            let first = gateway.try_read_frame().await;
            let second = gateway.try_read_frame().await;
            (first, second)
        });

        let mut stages = Vec::new();
        let mut asked = 0;
        let failure = open_over(
            client,
            GatewayOptions::default(),
            machine(),
            |stage| stages.push(stage.to_string()),
            gives("tok"),
            async |_: &str| {
                asked += 1;
                false
            },
            TIMEOUT,
        )
        .await
        .unwrap_err();
        let (first, second) = serve.await.unwrap();

        assert_eq!(asked, 1);
        assert_eq!(first, Some((OPCODE_CLOSE, CLOSE_NORMAL.to_vec())));
        assert_eq!(second, None, "nothing follows the close frame");
        assert_eq!(failure.stage, STAGE_TUNNEL_CREATE);
        assert!(
            matches!(
                failure.kind,
                GatewayFailureKind::Protocol(GatewayErrorKind::ConsentDeclined)
            ),
            "{failure:?}"
        );
        assert_eq!(
            failure.to_string(),
            "RD Gateway failed during gateway-tunnel-create: the gateway's consent message was \
             declined"
        );
        assert_eq!(
            stages,
            [
                STAGE_WEBSOCKET_UPGRADE,
                STAGE_HANDSHAKE,
                STAGE_TUNNEL_CREATE
            ]
        );
    }

    #[tokio::test]
    async fn a_tunnel_response_with_the_handshake_response_fails_and_the_host_is_not_asked() {
        for early in [tunnel_response(), tunnel_response_with_consent("Agree?")] {
            let failure = failure_given(
                cookie_never_asked(),
                |mut gateway| async move {
                    gateway.upgrade().await;
                    let mut both = handshake_response(0);
                    both.extend(early);
                    gateway.send(&both).await;
                    std::future::pending::<()>().await;
                },
                TIMEOUT,
            )
            .await;
            assert_eq!(failure.stage, STAGE_TUNNEL_CREATE);
            assert!(
                matches!(
                    failure.kind,
                    GatewayFailureKind::Protocol(GatewayErrorKind::UnexpectedPacket {
                        packet_type: tsgu::PKT_TYPE_TUNNEL_RESPONSE
                    })
                ),
                "{failure:?}"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_handshake_request_is_sent_before_the_host_is_asked_for_the_cookie() {
        let (client, mut gateway) = pipe();
        let (seen_tx, seen_rx) = tokio::sync::oneshot::channel::<()>();
        let serve = tokio::spawn(async move {
            let request = gateway.read_request().await;
            let key = request
                .lines()
                .find_map(|line| line.strip_prefix("Sec-WebSocket-Key: "))
                .unwrap();
            // The 101 response and the handshake response in one write, before any request is read.
            let mut bytes = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
                 Connection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n",
                websocket::accept_for(key)
            )
            .into_bytes();
            let response = handshake_response(0);
            bytes.extend([0x82, response.len() as u8]);
            bytes.extend(response);
            gateway.io.write_all(&bytes).await.unwrap();
            let handshake = gateway.read_packets().await;
            seen_tx.send(()).unwrap();
            let after = gateway.try_read_frame().await;
            (handshake, after)
        });
        let mut seen_rx = Some(seen_rx);
        let failure = open_over(
            client,
            GatewayOptions::default(),
            machine(),
            |_| {},
            GatewaySignIn::with_cookie(async || {
                let seen = seen_rx.take().expect("asked once");
                tokio::time::timeout(Duration::from_secs(5), seen)
                    .await
                    .expect("the request reaches the gateway before the host is asked")
                    .unwrap();
                None
            }),
            consent_never_asked,
            TIMEOUT,
        )
        .await
        .unwrap_err();
        let (handshake, after) = serve.await.unwrap();
        assert_eq!(handshake, HANDSHAKE_REQUEST);
        assert_eq!(after, Some((OPCODE_CLOSE, CLOSE_NORMAL.to_vec())));
        assert!(matches!(
            failure.kind,
            GatewayFailureKind::Protocol(GatewayErrorKind::CookieDeclined)
        ));
    }

    /// One binary frame holding `packets`, then a WebSocket close frame, in one write.
    async fn send_then_close(gateway: &mut StandIn<DuplexStream>, packets: &[u8]) {
        let mut bytes = vec![0x82, packets.len() as u8];
        bytes.extend_from_slice(packets);
        bytes.extend([0x88, 0x00]);
        gateway.io.write_all(&bytes).await.unwrap();
    }

    /// A gateway that closes in the read that carried its consent message has no tunnel to
    /// consent to: the host is not asked.
    #[tokio::test]
    async fn a_gateway_that_closes_with_its_consent_message_does_not_ask_the_host() {
        let failure = failure_against(
            |mut gateway| async move {
                gateway.upgrade().await;
                gateway.read_packets().await;
                gateway.send(&handshake_response(0)).await;
                gateway.read_packets().await;
                send_then_close(&mut gateway, &tunnel_response_with_consent("Agree?")).await;
                std::future::pending::<()>().await;
            },
            TIMEOUT,
        )
        .await;
        assert_eq!(failure.stage, STAGE_TUNNEL_CREATE);
        assert!(
            matches!(
                failure.kind,
                GatewayFailureKind::Closed { status_code: None }
            ),
            "{failure:?}"
        );
    }

    #[tokio::test]
    async fn a_gateway_that_closes_with_its_handshake_response_is_not_followed_by_a_question() {
        let failure = failure_given(
            cookie_never_asked(),
            |mut gateway| async move {
                gateway.upgrade().await;
                gateway.read_packets().await;
                send_then_close(&mut gateway, &handshake_response(0)).await;
                std::future::pending::<()>().await;
            },
            TIMEOUT,
        )
        .await;
        assert_eq!(failure.stage, STAGE_TUNNEL_CREATE);
        assert!(
            matches!(
                failure.kind,
                GatewayFailureKind::Closed { status_code: None }
            ),
            "{failure:?}"
        );
    }

    /// A packet the stage does not admit, in the read that carried the consent message, fails
    /// the tunnel create before the host is asked.
    #[tokio::test]
    async fn a_packet_out_of_order_after_the_consent_message_does_not_ask_the_host() {
        let failure = failure_against(
            |mut gateway| async move {
                gateway.upgrade().await;
                gateway.read_packets().await;
                gateway.send(&handshake_response(0)).await;
                gateway.read_packets().await;
                let mut both = tunnel_response_with_consent("Agree?");
                both.extend(channel_response());
                gateway.send(&both).await;
                std::future::pending::<()>().await;
            },
            TIMEOUT,
        )
        .await;
        assert_eq!(failure.stage, STAGE_TUNNEL_CREATE);
        assert!(
            matches!(
                failure.kind,
                GatewayFailureKind::Protocol(GatewayErrorKind::UnexpectedPacket { .. })
            ),
            "{failure:?}"
        );
    }

    /// A refusal names the stage it belongs to, not the stage the read began in.
    #[tokio::test]
    async fn a_refusal_in_the_same_read_as_the_response_before_it_names_its_own_stage() {
        let (client, mut gateway) = pipe();
        let server = tokio::spawn(async move {
            gateway.upgrade().await;
            gateway.read_packets().await;
            gateway.send(&handshake_response(0)).await;
            gateway.read_packets().await;
            let mut both = tunnel_response();
            both.extend(
                Packet::TunnelAuthResponse(TunnelAuthResponse {
                    error_code: 0x8007_59E9,
                    redir_flags: None,
                    idle_timeout: None,
                    soh_response: None,
                })
                .encode()
                .unwrap(),
            );
            gateway.send(&both).await;
            std::future::pending::<()>().await;
        });
        let mut stages = Vec::new();
        let failure = open_over(
            client,
            GatewayOptions::default(),
            machine(),
            |stage| stages.push(stage.to_string()),
            gives("tok"),
            consent_never_asked,
            TIMEOUT,
        )
        .await
        .unwrap_err();
        server.abort();
        assert_eq!(failure.stage, STAGE_TUNNEL_AUTH);
        assert!(matches!(
            failure.kind,
            GatewayFailureKind::Protocol(GatewayErrorKind::Refused { code: 0x8007_59E9 })
        ));
        assert_eq!(
            stages,
            [
                STAGE_WEBSOCKET_UPGRADE,
                STAGE_HANDSHAKE,
                STAGE_TUNNEL_CREATE,
                STAGE_TUNNEL_AUTH,
            ]
        );
    }

    /// A failure's text is the core's, for every kind of protocol failure.
    #[tokio::test]
    async fn a_response_out_of_order_is_reported_in_words() {
        let failure = failure_against(
            |mut gateway| async move {
                gateway.upgrade().await;
                gateway.send(&tunnel_response()).await;
                std::future::pending::<()>().await;
            },
            TIMEOUT,
        )
        .await;
        assert_eq!(
            failure.to_string(),
            "RD Gateway failed during gateway-handshake: unexpected packet type 0x5"
        );
    }

    #[test]
    fn the_host_header_brackets_an_ipv6_literal_and_omits_port_443() {
        let header = |host: &str, port| host_header(&ServerAddr::new(host, port));
        assert_eq!(header("gw.example", 443), "gw.example");
        assert_eq!(header("gw.example", 8443), "gw.example:8443");
        assert_eq!(header("192.0.2.7", 8443), "192.0.2.7:8443");
        assert_eq!(header("::1", 443), "[::1]");
        assert_eq!(header("2001:db8::7", 8443), "[2001:db8::7]:8443");
    }

    /// Run `open_over` against `serve` and return the failure it must end in.
    async fn failure_against<F, Fut>(serve: F, stage_timeout: Duration) -> GatewayFailure
    where
        F: FnOnce(StandIn<DuplexStream>) -> Fut,
        Fut: Future<Output = ()> + Send + 'static,
    {
        failure_given(gives("tok"), serve, stage_timeout).await
    }

    async fn failure_given<F, Fut>(
        sign_in: GatewaySignIn<
            impl AsyncFnMut() -> Option<PaaCookie>,
            impl AsyncFnMut() -> Option<Credentials>,
        >,
        serve: F,
        stage_timeout: Duration,
    ) -> GatewayFailure
    where
        F: FnOnce(StandIn<DuplexStream>) -> Fut,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let (client, gateway) = pipe();
        let server = tokio::spawn(serve(gateway));
        let mut asked = false;
        let GatewaySignIn::Cookie(mut on_cookie) = sign_in else {
            panic!("a cookie is given");
        };
        let failure = open_over(
            client,
            GatewayOptions::default(),
            machine(),
            |_| {},
            GatewaySignIn::with_cookie(async || {
                asked = true;
                on_cookie().await
            }),
            consent_never_asked,
            stage_timeout,
        )
        .await
        .expect_err("the tunnel must not open");
        server.abort();
        if [STAGE_WEBSOCKET_UPGRADE, STAGE_HANDSHAKE].contains(&failure.stage) {
            assert!(!asked, "asked for the cookie before {failure}");
        }
        assert!(
            failure
                .to_string()
                .starts_with(&format!("RD Gateway failed during {}: ", failure.stage)),
            "{failure}"
        );
        failure
    }

    #[tokio::test]
    async fn a_refused_upgrade_fails_the_upgrade_stage_with_the_status() {
        let failure = failure_against(
            |mut gateway| async move {
                gateway.read_request().await;
                gateway
                    .io
                    .write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n")
                    .await
                    .unwrap();
                std::future::pending::<()>().await;
            },
            TIMEOUT,
        )
        .await;
        assert_eq!(failure.stage, STAGE_WEBSOCKET_UPGRADE);
        assert!(matches!(
            failure.kind,
            GatewayFailureKind::Upgrade(UpgradeError::Status(401))
        ));
        assert_eq!(
            failure.to_string(),
            "RD Gateway failed during gateway-websocket-upgrade: the server answered HTTP 401"
        );
    }

    #[tokio::test]
    async fn an_accept_that_does_not_match_the_key_fails_the_upgrade_stage() {
        let failure = failure_against(
            |mut gateway| async move {
                gateway.read_request().await;
                gateway
                    .io
                    .write_all(
                        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
                          Connection: Upgrade\r\n\
                          Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n",
                    )
                    .await
                    .unwrap();
                std::future::pending::<()>().await;
            },
            TIMEOUT,
        )
        .await;
        assert_eq!(failure.stage, STAGE_WEBSOCKET_UPGRADE);
        assert!(matches!(
            failure.kind,
            GatewayFailureKind::Upgrade(UpgradeError::NotWebSocket(_))
        ));
    }

    #[tokio::test]
    async fn a_gateway_that_hangs_up_on_the_request_fails_the_upgrade_stage() {
        let failure = failure_against(
            |mut gateway| async move {
                gateway.read_request().await;
            },
            TIMEOUT,
        )
        .await;
        assert_eq!(failure.stage, STAGE_WEBSOCKET_UPGRADE);
        assert!(
            matches!(&failure.kind, GatewayFailureKind::Io(e) if e.kind() == io::ErrorKind::UnexpectedEof),
            "{failure:?}"
        );
    }

    #[tokio::test]
    async fn a_refused_handshake_fails_the_handshake_stage_with_the_code() {
        let failure = failure_against(
            |mut gateway| async move {
                gateway.upgrade().await;
                gateway.read_packets().await;
                gateway.send(&handshake_response(0x8007_59D8)).await;
                std::future::pending::<()>().await;
            },
            TIMEOUT,
        )
        .await;
        assert_eq!(failure.stage, STAGE_HANDSHAKE);
        assert!(matches!(
            failure.kind,
            GatewayFailureKind::Protocol(GatewayErrorKind::Refused { code: 0x8007_59D8 })
        ));
        assert_eq!(
            failure.to_string(),
            "RD Gateway failed during gateway-handshake: the gateway refused with code 0x800759d8"
        );
    }

    /// A gateway that does not offer PAA fails the handshake stage, and the tunnel create, which
    /// carries the cookie, never reaches it.
    #[tokio::test]
    async fn a_gateway_without_paa_fails_the_handshake_stage_and_never_gets_the_cookie() {
        let (client, mut gateway) = pipe();
        let serve = tokio::spawn(async move {
            gateway.upgrade().await;
            gateway.read_packets().await;
            let without_paa = Packet::HandshakeResponse(HandshakeResponse {
                error_code: 0,
                ver_major: 1,
                ver_minor: 0,
                server_version: 0,
                extended_auth: tsgu::HTTP_EXTENDED_AUTH_SSPI_NTLM,
            })
            .encode()
            .unwrap();
            gateway.send(&without_paa).await;
            gateway.try_read_frame().await
        });
        let failure = open_over(
            client,
            GatewayOptions::default(),
            machine(),
            |_| {},
            cookie_never_asked(),
            consent_never_asked,
            TIMEOUT,
        )
        .await
        .unwrap_err();
        let after = serve.await.unwrap();
        assert_eq!(after, None, "nothing follows the handshake request");
        assert_eq!(failure.stage, STAGE_HANDSHAKE);
        assert!(matches!(
            failure.kind,
            GatewayFailureKind::Protocol(GatewayErrorKind::PaaNotOffered {
                extended_auth: tsgu::HTTP_EXTENDED_AUTH_SSPI_NTLM
            })
        ));
        assert_eq!(
            failure.to_string(),
            "RD Gateway failed during gateway-handshake: the gateway's ExtendedAuth 0x0004 does \
             not offer PAA"
        );
    }

    #[tokio::test]
    async fn a_gateway_that_hangs_up_on_the_tunnel_create_fails_that_stage() {
        let failure = failure_against(
            |mut gateway| async move {
                gateway.upgrade().await;
                gateway.read_packets().await;
                gateway.send(&handshake_response(0)).await;
                gateway.read_packets().await;
            },
            TIMEOUT,
        )
        .await;
        assert_eq!(failure.stage, STAGE_TUNNEL_CREATE);
        assert!(
            matches!(&failure.kind, GatewayFailureKind::Io(e) if e.kind() == io::ErrorKind::UnexpectedEof),
            "{failure:?}"
        );
    }

    #[tokio::test]
    async fn a_websocket_close_during_the_tunnel_authorization_fails_that_stage() {
        let failure = failure_against(
            |mut gateway| async move {
                gateway.upgrade().await;
                gateway.read_packets().await;
                gateway.send(&handshake_response(0)).await;
                gateway.read_packets().await;
                gateway.send(&tunnel_response()).await;
                gateway.read_packets().await;
                gateway.write_frame(0x88, &[]).await;
                std::future::pending::<()>().await;
            },
            TIMEOUT,
        )
        .await;
        assert_eq!(failure.stage, STAGE_TUNNEL_AUTH);
        assert!(matches!(
            failure.kind,
            GatewayFailureKind::Closed { status_code: None }
        ));
    }

    #[tokio::test]
    async fn a_bad_frame_during_the_channel_create_fails_that_stage() {
        let failure = failure_against(
            |mut gateway| async move {
                gateway.upgrade().await;
                gateway.read_packets().await;
                gateway.send(&handshake_response(0)).await;
                gateway.read_packets().await;
                gateway.send(&tunnel_response()).await;
                gateway.read_packets().await;
                gateway.send(&tunnel_auth_response()).await;
                gateway.read_packets().await;
                gateway.io.write_all(&[0x92, 0x00]).await.unwrap();
                std::future::pending::<()>().await;
            },
            TIMEOUT,
        )
        .await;
        assert_eq!(failure.stage, STAGE_CHANNEL_CREATE);
        assert!(matches!(
            failure.kind,
            GatewayFailureKind::WebSocket(FrameError::ReservedBits)
        ));
    }

    /// Each stage is bounded on its own: a gateway that answers every stage but one, and that
    /// one later than the timeout, fails in that stage.
    #[tokio::test(start_paused = true)]
    async fn a_stage_that_stalls_times_out_with_its_name() {
        let started = tokio::time::Instant::now();
        let failure = failure_against(
            |mut gateway| async move {
                // Each answer takes most of a stage's time; three of them exceed it together.
                tokio::time::sleep(Duration::from_millis(800)).await;
                gateway.upgrade().await;
                gateway.read_packets().await;
                tokio::time::sleep(Duration::from_millis(800)).await;
                gateway.send(&handshake_response(0)).await;
                gateway.read_packets().await;
                tokio::time::sleep(Duration::from_millis(800)).await;
                gateway.send(&tunnel_response()).await;
                gateway.read_packets().await;
                std::future::pending::<()>().await;
            },
            Duration::from_secs(1),
        )
        .await;
        assert_eq!(failure.stage, STAGE_TUNNEL_AUTH);
        assert!(matches!(failure.kind, GatewayFailureKind::Timeout));
        assert_eq!(
            failure.to_string(),
            "RD Gateway failed during gateway-tunnel-auth: timed out"
        );
        // Three answers of 800 ms, then the one-second timeout of the stage that stalled.
        let elapsed = started.elapsed();
        assert!(
            (Duration::from_millis(3400)..Duration::from_millis(3500)).contains(&elapsed),
            "{elapsed:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn an_upgrade_that_stalls_times_out_in_the_upgrade_stage() {
        let failure = failure_against(
            |mut gateway| async move {
                gateway.read_request().await;
                std::future::pending::<()>().await;
            },
            Duration::from_secs(1),
        )
        .await;
        assert_eq!(failure.stage, STAGE_WEBSOCKET_UPGRADE);
        assert!(matches!(failure.kind, GatewayFailureKind::Timeout));
    }

    /// Every form the cookie could take in a log line or an error: its text, and its UTF-16LE
    /// bytes as `Debug` prints a byte slice and as hex.
    pub(crate) fn cookie_forms(cookie: &str) -> Vec<String> {
        let utf16: Vec<u8> = cookie.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let decimal = format!("{:?}", &utf16[..8]);
        let hex = |separator: &str| {
            utf16[..8]
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<Vec<_>>()
                .join(separator)
        };
        vec![
            cookie.to_string(),
            decimal.trim_matches(['[', ']']).to_string(),
            hex(""),
            hex(" "),
            hex(", "),
        ]
    }

    #[tokio::test]
    #[traced_test]
    async fn the_cookie_is_in_no_log_and_no_error() {
        const COOKIE: &str = "paa-cookie-613-secret";

        // A tunnel that opens, carries data and closes.
        let (client, mut gateway) = pipe();
        let serve = tokio::spawn(async move {
            gateway.upgrade().await;
            let requests = gateway.open_channel().await;
            (requests, gateway)
        });
        let mut stream = open_over(
            client,
            GatewayOptions::default(),
            machine(),
            |_| {},
            gives(COOKIE),
            consent_never_asked,
            TIMEOUT,
        )
        .await
        .unwrap();
        let (requests, mut gateway) = serve.await.unwrap();
        let cookie_utf16: Vec<u8> = COOKIE.encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert!(
            requests[1]
                .windows(cookie_utf16.len())
                .any(|w| w == cookie_utf16),
            "the cookie did go to the gateway"
        );
        stream.write_all(b"data").await.unwrap();
        gateway.send(&data_packet(b"data")).await;
        stream.read_u8().await.unwrap();
        let debugged = format!("{stream:?}");
        gateway.send(&close_response()).await;
        stream.shutdown().await.unwrap();

        // A tunnel the gateway refuses after it received the cookie.
        let failure = failure_given(
            gives(COOKIE),
            |mut gateway| async move {
                gateway.upgrade().await;
                gateway.read_packets().await;
                gateway.send(&handshake_response(0)).await;
                gateway.read_packets().await;
                let refused = Packet::TunnelResponse(TunnelResponse {
                    server_version: 0,
                    status_code: 0x8007_59E9,
                    tunnel_id: None,
                    caps_flags: None,
                    soh_request: None,
                    consent_msg: None,
                });
                gateway.send(&refused.encode().unwrap()).await;
                std::future::pending::<()>().await;
            },
            TIMEOUT,
        )
        .await;
        assert_eq!(failure.stage, STAGE_TUNNEL_CREATE);

        let refused = failure_given(
            gives(&COOKIE.repeat(4000)),
            |mut gateway| async move {
                gateway.upgrade().await;
                gateway.read_packets().await;
                gateway.send(&handshake_response(0)).await;
                std::future::pending::<()>().await;
            },
            TIMEOUT,
        )
        .await;
        assert!(
            matches!(
                refused.kind,
                GatewayFailureKind::Protocol(GatewayErrorKind::Cookie(_))
            ),
            "{refused}"
        );

        assert!(
            logs_contain("gateway-tunnel-create") && logs_contain("channel is open"),
            "the tunnel's logs must be captured"
        );
        let errors = format!("{failure} {failure:?} {refused} {refused:?} {debugged}");
        for form in cookie_forms(COOKIE) {
            assert!(
                !logs_contain(&form),
                "the logs carry the cookie as {form:?}"
            );
            assert!(!errors.contains(&form), "{errors}");
        }
    }
}
