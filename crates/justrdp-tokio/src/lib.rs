//! `justrdp-tokio` — the thin Tokio I/O adapter that makes the sans-IO [`justrdp`] core real
//! (ADR-0001). It owns the socket; the state machine owns the protocol. The adapter drains the
//! machine's [`Action`]s (open the socket, write bytes, start TLS), feeds it [`Event`]s (connected,
//! bytes received, TLS established), and applies a per-stage timeout — surfacing the stage name on
//! failure.
//!
//! The loop currently drives the connect sequence through `tcp-connect` → `x224-negotiate` →
//! `tls-handshake` → `nla-credssp` (not under TLS-only security) → the MCS/GCC half of
//! `capability-exchange` (Connect-Initial, channel join). The TLS handshake and the CredSSP
//! token exchange run here, not in the core: rustls and `sspi` are their own state machines, so
//! shuttling their records through the connect machine would add nothing (ADR-0002). After
//! [`Action::StartTls`] the machine's writes and reads transparently ride the TLS stream
//! (`Transport`).

#![doc(
    html_logo_url = "https://raw.githubusercontent.com/kihyun1998/justrdp/master/logo/icons/justrdp-icon-light-128.png",
    html_favicon_url = "https://raw.githubusercontent.com/kihyun1998/justrdp/master/logo/favicon/favicon-32.png"
)]

use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use justrdp::{
    Action, ActivationResult, ConnectConfig, ConnectError, ConnectStateMachine, CursorEvent,
    DisconnectReason, Event, FrameUpdate, Framebuffer, InputEvent, LicenseEntropy,
    McsConnectResult, ResizeRequest, SessionError, SessionOutput, SessionStateMachine,
};
use justrdp_security::standard::{ClientRandom, StandardSecurity};
use sspi::credssp::{ClientMode, ClientState, CredSspClient, CredSspMode, TsRequest};
use sspi::generator::GeneratorState;
use sspi::negotiate::NegotiateConfig;
use sspi::ntlm::NtlmConfig;
use sspi::{AuthIdentity, Credentials as SspiCredentials, Secret, Username};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
// Re-exported so hosts cancel sessions without naming tokio-util themselves.
pub use tokio_util::sync::CancellationToken;

mod gateway;
mod trust;
mod websocket;
pub use gateway::{
    GatewayClosed, GatewayFailure, GatewayFailureKind, GatewayOptions, GatewayStream,
    STAGE_TCP_CONNECT, STAGE_TLS_HANDSHAKE, STAGE_WEBSOCKET_UPGRADE, open_gateway,
};
pub use websocket::{FrameError, UpgradeError};

/// The `fuzz/` lane's door into the WebSocket client's parsers (#613), not host API. Compiled
/// only under the `fuzzing` feature, which only `fuzz/` and the lint and doc gates enable.
#[doc(hidden)]
#[cfg(feature = "fuzzing")]
pub mod fuzzing {
    pub use crate::websocket::{Control, FrameDecoder, FrameError, parse_upgrade_response};
}
pub use trust::{
    CertificateKind, ChainVerdict, DecisionFuture, FilePinStore, MemoryPinStore, PinStore,
    PresentedCertificate, TrustDecider, TrustDecision, TrustPolicy, pin_fingerprint,
};

/// Timeout for the TCP dial.
const TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Timeout for each post-TCP connect wait (an X.224 round trip, the TLS handshake, each NLA/MCS
/// read). These share one bound, applied to each wait rather than cumulatively.
const STAGE_TIMEOUT: Duration = Duration::from_secs(15);
/// Upper bound on a single CredSSP `TsRequest` we will buffer from the server. A real TSRequest is a
/// few KB at most (NTLM / SPNEGO tokens; Kerberos PACs are larger but still modest); this caps a
/// hostile or buggy server's BER length field so it cannot drive an unbounded allocation from the
/// `nla-credssp` read before the bytes are even validated.
const MAX_TS_REQUEST_LEN: usize = 64 * 1024;

/// A successful connect, all the way to **session-active**: the MCS channel topology, the
/// capability-exchange/activation results (negotiated desktop size, share ID, server
/// capabilities), and the live, authenticated TLS stream — ready for the session loop.
#[derive(Debug)]
pub struct ConnectOutcome {
    /// The MCS/GCC results: selected protocol, user/IO channel IDs, static channels,
    /// requested desktop size.
    pub mcs: McsConnectResult,
    /// The activation results: share ID, **negotiated** desktop size (allocate the framebuffer
    /// from this one), the server's capability sets, and any bytes that followed the Font Map
    /// in the same read (process them before reading the stream).
    pub activation: ActivationResult,
    /// The stream, positioned just past the Font Map PDU.
    pub stream: SessionStream,
    /// Standard RDP Security's state for
    /// [`SessionStateMachine::with_standard_security`]. `None` under TLS.
    pub standard_security: Option<StandardSecurity>,
    /// The key-exchange group the target's TLS handshake negotiated, such as `X25519MLKEM768`
    /// for a hybrid post-quantum exchange, as [`tls_key_exchange_group`] reads it from
    /// [`ConnectOutcome::stream`]. `None` when no TLS ran, under Standard RDP Security.
    ///
    /// Through an RD Gateway this is the target's handshake inside the tunnel; the gateway's own
    /// hop is [`GatewayStream::tls_key_exchange_group`].
    pub tls_key_exchange_group: Option<rustls::NamedGroup>,
}

/// What a session runs over: TLS, or the plain stream under Standard RDP Security (ADR-0020),
/// each either on the socket to the server or on a [`GatewayStream`].
#[derive(Debug)]
pub enum SessionStream {
    /// The TLS-upgraded stream.
    Tls(Box<TlsStream<TcpStream>>),
    /// The plain socket, whose PDUs the security layer protects.
    Tcp(TcpStream),
    /// The server's TLS stream inside an RD Gateway tunnel.
    GatewayTls(Box<TlsStream<GatewayStream>>),
    /// The RD Gateway tunnel itself, whose PDUs the security layer protects.
    Gateway(Box<GatewayStream>),
}

/// What [`connect_inner`] dials and runs the connect sequence over.
trait ConnectWire: AsyncRead + AsyncWrite + Unpin + Sized {
    /// The session stream of a connect that upgraded this wire to TLS.
    fn tls_session(stream: Box<TlsStream<Self>>) -> SessionStream;
    /// The session stream of a connect that stayed on this wire.
    fn plain_session(self) -> SessionStream;
}

impl ConnectWire for TcpStream {
    fn tls_session(stream: Box<TlsStream<Self>>) -> SessionStream {
        SessionStream::Tls(stream)
    }

    fn plain_session(self) -> SessionStream {
        SessionStream::Tcp(self)
    }
}

impl ConnectWire for GatewayStream {
    fn tls_session(stream: Box<TlsStream<Self>>) -> SessionStream {
        SessionStream::GatewayTls(stream)
    }

    fn plain_session(self) -> SessionStream {
        SessionStream::Gateway(Box::new(self))
    }
}

impl AsyncRead for SessionStream {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        match self.get_mut() {
            SessionStream::Tls(s) => std::pin::Pin::new(s).poll_read(cx, buf),
            SessionStream::Tcp(s) => std::pin::Pin::new(s).poll_read(cx, buf),
            SessionStream::GatewayTls(s) => std::pin::Pin::new(s).poll_read(cx, buf),
            SessionStream::Gateway(s) => std::pin::Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for SessionStream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        match self.get_mut() {
            SessionStream::Tls(s) => std::pin::Pin::new(s).poll_write(cx, buf),
            SessionStream::Tcp(s) => std::pin::Pin::new(s).poll_write(cx, buf),
            SessionStream::GatewayTls(s) => std::pin::Pin::new(s).poll_write(cx, buf),
            SessionStream::Gateway(s) => std::pin::Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        match self.get_mut() {
            SessionStream::Tls(s) => std::pin::Pin::new(s).poll_flush(cx),
            SessionStream::Tcp(s) => std::pin::Pin::new(s).poll_flush(cx),
            SessionStream::GatewayTls(s) => std::pin::Pin::new(s).poll_flush(cx),
            SessionStream::Gateway(s) => std::pin::Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        match self.get_mut() {
            SessionStream::Tls(s) => std::pin::Pin::new(s).poll_shutdown(cx),
            SessionStream::Tcp(s) => std::pin::Pin::new(s).poll_shutdown(cx),
            SessionStream::GatewayTls(s) => std::pin::Pin::new(s).poll_shutdown(cx),
            SessionStream::Gateway(s) => std::pin::Pin::new(s).poll_shutdown(cx),
        }
    }
}

/// Generate this connection's client random for [`justrdp::ConnectConfig::standard_security`],
/// from the same RNG as [`generate_license_entropy`].
pub fn generate_client_random() -> io::Result<ClientRandom> {
    let rng = rustls::crypto::aws_lc_rs::default_provider().secure_random;
    let mut bytes = [0u8; 32];
    rng.fill(&mut bytes).map_err(|e| {
        io::Error::other(format!("OS RNG failed generating a client random: {e:?}"))
    })?;
    Ok(ClientRandom::new(bytes))
}

/// Generate fresh per-connection licensing entropy ([`LicenseEntropy`]) from the process RNG. The
/// sans-IO core cannot produce randomness, so the adapter boundary owns this.
pub fn generate_license_entropy() -> io::Result<LicenseEntropy> {
    let rng = rustls::crypto::aws_lc_rs::default_provider().secure_random;
    let mut client_random = [0u8; 32];
    let mut premaster_secret = [0u8; 48];
    rng.fill(&mut client_random)
        .and_then(|()| rng.fill(&mut premaster_secret))
        .map_err(|e| {
            io::Error::other(format!("OS RNG failed generating license entropy: {e:?}"))
        })?;
    Ok(LicenseEntropy {
        client_random,
        premaster_secret,
    })
}

/// The connect-time transport: the plaintext wire until the X.224 negotiation completes, the TLS
/// stream after [`Action::StartTls`]. The machine's [`Action::WriteBytes`] and the read loop
/// always target whichever is current, so the MCS exchange transparently rides TLS.
enum Transport<W> {
    /// Between `Connect` and the TLS upgrade.
    Tcp(W),
    /// From the TLS upgrade onward.
    Tls(Box<TlsStream<W>>),
    /// Transient state while the TLS upgrade owns the socket, and after the terminal action
    /// consumed the stream.
    Absent,
}

/// Write `bytes` and flush, so no part of them waits in the TLS session for a later write.
async fn write_frame(stream: &mut (impl AsyncWrite + Unpin), bytes: &[u8]) -> io::Result<()> {
    stream.write_all(bytes).await?;
    stream.flush().await
}

impl<W: ConnectWire> Transport<W> {
    async fn write_all(&mut self, bytes: &[u8]) -> io::Result<()> {
        match self {
            Transport::Tcp(s) => write_frame(s, bytes).await,
            Transport::Tls(s) => write_frame(s, bytes).await,
            Transport::Absent => Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "write before the socket is connected",
            )),
        }
    }

    async fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Transport::Tcp(s) => s.read(buf).await,
            Transport::Tls(s) => s.read(buf).await,
            Transport::Absent => Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "read before the socket is connected",
            )),
        }
    }

    fn tls_mut(&mut self) -> Option<&mut TlsStream<W>> {
        match self {
            Transport::Tls(s) => Some(s),
            _ => None,
        }
    }
}

/// Credentials for NLA (CredSSP / NTLM). The adapter converts these into an `sspi` auth identity and
/// drives the CredSSP exchange with them; they never enter the sans-IO core (no secrets in the pure
/// machine — ADR-0002).
#[derive(Clone)]
pub struct Credentials {
    /// The account name without domain, e.g. `"rdptest"`.
    pub username: String,
    /// The account password, zeroed when this value drops. A copy the host made before handing
    /// it over, or a buffer the `String` left behind by reallocating, is not reached.
    pub password: zeroize::Zeroizing<String>,
    /// The account's domain (NetBIOS or DNS), or `None` for a local / workgroup account.
    pub domain: Option<String>,
}

impl Credentials {
    /// Build the `sspi` auth identity the `CredSspClient` consumes. The `username` field may be a
    /// bare account name (with the domain supplied separately) or already qualified
    /// (`DOMAIN\user` / `user@domain`); an unparseable name surfaces as an [`ConnectFailure::Nla`]
    /// rather than a panic.
    fn to_sspi(&self) -> Result<SspiCredentials, ConnectFailure> {
        let username = match self.domain.as_deref() {
            Some(domain) => Username::new(&self.username, Some(domain)),
            // No explicit domain: accept a qualified name, else treat it as a bare account.
            None => {
                Username::parse(&self.username).or_else(|_| Username::new(&self.username, None))
            }
        }
        .map_err(|e| nla_without_status(format!("invalid username: {e}")))?;
        Ok(SspiCredentials::AuthIdentity(AuthIdentity {
            username,
            password: Secret::new(String::clone(&self.password)),
        }))
    }
}

// Credentials carry a secret; never derive Debug. A redacted impl keeps it usable in diagnostics.
impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credentials")
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .field("domain", &self.domain)
            .finish()
    }
}

/// The server endpoint to dial, preserving the host **exactly as the caller wrote it** — a DNS
/// name or an IP literal. Resolution to socket addresses happens at dial time; the original form
/// is kept because three consumers depend on it and must agree on the same name:
///
/// 1. **TLS SNI** — the rustls `ServerName` in the ClientHello (a DNS name when dialed by name).
/// 2. **CredSSP SPN** — `TERMSRV/<host>`. NTLM ignores it, but Kerberos can only obtain a service
///    ticket for the hostname form (#45).
/// 3. **Certificate validation** — chain/SAN verification (#36) checks the certificate against
///    the name the user intended to reach, not whatever it resolved to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerAddr {
    /// Hostname or IP literal, as dialed.
    pub host: String,
    /// TCP port (RDP default 3389).
    pub port: u16,
}

impl ServerAddr {
    /// A server endpoint from a host (DNS name or IP literal) and port.
    pub fn new(host: impl Into<String>, port: u16) -> Self {
        Self {
            host: host.into(),
            port,
        }
    }
}

/// The CredSSP service principal name for `host`: `TERMSRV/<host>`, with the host in whatever form
/// the caller dialed (hostname-based SPNs are what Kerberos requires — #45).
fn credssp_spn(host: &str) -> String {
    format!("TERMSRV/{host}")
}

/// Dial by raw socket address: the host becomes the IP literal, so SNI and the SPN carry the IP —
/// the pre-[`ServerAddr`] behavior, kept for callers that genuinely only have an address.
impl From<SocketAddr> for ServerAddr {
    fn from(addr: SocketAddr) -> Self {
        Self {
            host: addr.ip().to_string(),
            port: addr.port(),
        }
    }
}

/// Why the adapter-driven connect failed.
#[derive(Debug)]
pub enum ConnectFailure {
    /// The server closed the connection right after the MCS Connect-Initial of a Standard RDP
    /// Security connect: it could select no encryption method for what the client offered
    /// (`[MS-RDPBCGR]` 5.3.2.1). A server at FIPS level does this, since FIPS is not offered
    /// (ADR-0020), and so does one whose key strength the offer does not fit.
    StandardSecurityRefusedByServer,
    /// Under Standard RDP Security, the trust policy refused the server's certificate. Nothing
    /// was sent after the MCS Connect-Response (ADR-0005, ADR-0020).
    ServerCertificateRefused {
        /// Why.
        reason: String,
    },
    /// The config advertises something the core cannot honour, or holds a value longer than the
    /// wire carries, so nothing was dialed ([`justrdp::advertise`], ADR-0016 Decision 3).
    Config(justrdp::ConnectConfigError),
    /// A socket-level error.
    Io(io::Error),
    /// The protocol state machine rejected the exchange (includes a malformed server certificate,
    /// surfaced as [`ConnectError::TlsHandshake`]).
    Protocol(ConnectError),
    /// The rustls TLS handshake itself failed (e.g. the peer did not speak TLS, or no certificate
    /// was presented), or the trust policy refused the server's certificate. Cert *parsing*
    /// failures arrive via [`ConnectFailure::Protocol`] instead.
    TlsHandshake {
        /// A human-readable description of the handshake failure.
        reason: String,
        /// `true` when the handshake completed and the host's [`TrustDecider`] refused the
        /// certificate ([`TrustPolicy::Decider`]); `false` for every other failure, a chain or
        /// pin refusal included.
        refused_by_host: bool,
    },
    /// A connect stage exceeded its timeout; carries the stage name.
    Timeout {
        /// The stage that timed out (e.g. `"tcp-connect"`, `"tls-handshake"`).
        stage: &'static str,
    },
    /// NLA (CredSSP / NTLM) authentication failed: bad credentials, a malformed TSRequest, or an
    /// unsupported mechanism (e.g. the server demanded Kerberos, which needs a KDC round-trip this
    /// slice does not drive). A *denied* HYBRID_EX early-auth result is a protocol error
    /// ([`ConnectError::EarlyUserAuthDenied`]) and arrives via [`ConnectFailure::Protocol`] instead.
    Nla {
        /// A human-readable description of the authentication failure.
        reason: String,
        /// The NTSTATUS the server put in a `TSRequest`'s `errorCode` to refuse the exchange, as
        /// sent (for a wrong password, typically `STATUS_LOGON_FAILURE`, `0xC000_006D`). A host
        /// tells a login the server refused from every other NLA failure by this field, not by
        /// `reason`. `None` when the server reported no status: a malformed or over-cap
        /// `TSRequest`, an unparseable user name, a required KDC round-trip, or a failure inside
        /// the client.
        status: Option<u32>,
    },
}

impl std::fmt::Display for ConnectFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ConnectFailure::StandardSecurityRefusedByServer => f.write_str(
                "the server closed the connection when offered Standard RDP Security: it may \
                 require FIPS, or a key strength that was not offered",
            ),
            ConnectFailure::ServerCertificateRefused { reason } => {
                write!(f, "server certificate refused: {reason}")
            }
            ConnectFailure::Config(e) => write!(f, "refused before connecting: {e}"),
            ConnectFailure::Io(e) => write!(f, "i/o error: {e}"),
            ConnectFailure::Protocol(e) => write!(f, "protocol error: {e:?}"),
            ConnectFailure::TlsHandshake { reason, .. } => {
                write!(f, "TLS handshake failed: {reason}")
            }
            ConnectFailure::Timeout { stage } => write!(f, "timed out during stage {stage}"),
            ConnectFailure::Nla { reason, .. } => write!(f, "NLA authentication failed: {reason}"),
        }
    }
}

impl std::error::Error for ConnectFailure {}

impl From<io::Error> for ConnectFailure {
    fn from(e: io::Error) -> Self {
        ConnectFailure::Io(e)
    }
}

/// Connect to `server` and drive the full connect sequence with `config`: X.224 security
/// negotiation, TLS upgrade, NLA (CredSSP) authentication with `credentials`, then the MCS/GCC
/// exchange and channel join. `on_stage` is called with each connect stage label as it is
/// entered, for progress UI / diagnostics.
///
/// `server` is anything convertible to a [`ServerAddr`]: pass a hostname-based `ServerAddr` to
/// carry the name through TLS SNI and the CredSSP SPN, or a plain `SocketAddr` for the
/// IP-literal behavior.
///
/// `config` carries the caller's GCC settings — including all twelve `earlyCapabilityFlags`,
/// which reach the wire verbatim (ADR-0016; nothing in justrdp hardcodes them).
///
/// Returns the MCS results (user channel, I/O channel, granted static channels) and the
/// authenticated TLS stream, ready for the Client Info PDU. `credentials` is `skip`ped from the
/// tracing span so the password is never recorded.
pub async fn connect(
    server: impl Into<ServerAddr>,
    config: ConnectConfig,
    credentials: Credentials,
    on_stage: impl FnMut(&str),
) -> Result<ConnectOutcome, ConnectFailure> {
    let server = server.into();
    let dial = dial_tcp(&server);
    connect_inner(
        server,
        dial,
        config,
        credentials,
        on_stage,
        ConnectOptions::default(),
    )
    .await
}

/// The per-stage timeout policy for [`connect`]: how long the TCP dial may take, and how long
/// each subsequent connect stage (an X.224 round trip, the TLS handshake, each NLA/MCS read)
/// may sit idle before the connect fails with [`ConnectFailure::Timeout`] carrying the stage
/// name. In `nla-credssp` the bound applies to each read that waits for a server `TsRequest`
/// (and to the HYBRID_EX Early User Authorization Result), not to the exchange as a whole, so
/// an exchange of several round trips may take longer than `stage` in total. Its writes, like
/// the MCS ones, are not bounded. [`connect`] uses [`ConnectTimeouts::default`] (10 s dial / 15 s per wait,
/// each wait bounded on its own, not cumulatively); hosts with tighter UX budgets inject their own
/// via [`connect_with_timeouts`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectTimeouts {
    /// Timeout for the TCP dial.
    pub tcp_connect: Duration,
    /// Timeout for each post-TCP connect wait (an X.224 round trip, the TLS handshake, each
    /// NLA/MCS read), applied to each on its own rather than cumulatively.
    pub stage: Duration,
}

impl Default for ConnectTimeouts {
    fn default() -> Self {
        Self {
            tcp_connect: TCP_CONNECT_TIMEOUT,
            stage: STAGE_TIMEOUT,
        }
    }
}

/// [`connect`] with the caller's [`ConnectTimeouts`] instead of the defaults. The trust policy
/// and the crypto provider stay the defaults ([`TrustPolicy::Chain`] and
/// [`ConnectOptions::crypto_provider`]'s); use [`connect_with_options`] to choose them.
pub async fn connect_with_timeouts(
    server: impl Into<ServerAddr>,
    config: ConnectConfig,
    credentials: Credentials,
    on_stage: impl FnMut(&str),
    timeouts: ConnectTimeouts,
) -> Result<ConnectOutcome, ConnectFailure> {
    let options = ConnectOptions {
        timeouts,
        ..ConnectOptions::default()
    };
    let server = server.into();
    let dial = dial_tcp(&server);
    connect_inner(server, dial, config, credentials, on_stage, options).await
}

/// The adapter-level knobs for [`connect`] that are not protocol configuration: the per-stage
/// [`ConnectTimeouts`], the server-certificate [`TrustPolicy`] and the TLS crypto provider.
/// Protocol settings (GCC blocks, requested security protocols, channels) stay in the sans-IO
/// core's `ConnectConfig`; these options exist only where the I/O actually happens.
///
/// `Default` is the safe configuration: default timeouts, **real certificate validation**
/// ([`TrustPolicy::Chain`]) and the post-quantum default provider.
#[derive(Debug, Clone)]
pub struct ConnectOptions {
    /// Per-stage timeout policy.
    pub timeouts: ConnectTimeouts,
    /// How to decide whether the server's TLS certificate is trusted.
    pub trust: TrustPolicy,
    /// The rustls crypto provider of the server's TLS handshake: its key-exchange groups, cipher
    /// suites, signature schemes and randomness. The adapter takes it verbatim: it builds the
    /// handshake on it, offers its signature schemes, and does not filter or reorder its groups.
    /// [`TrustPolicy::Tofu`], [`TrustPolicy::Decider`] and [`TrustPolicy::Chain`] verify the
    /// server's handshake signature with it; `Chain`'s certificate-chain validation is the
    /// platform verifier's, which on Windows, Apple platforms and Android is the operating
    /// system's own and not this provider's (ADR-0005); [`TrustPolicy::DangerAcceptAny`] verifies nothing. A provider that
    /// shares no group, cipher suite or signature scheme with the server, or that has none, fails
    /// the connect with [`ConnectFailure::TlsHandshake`] in the `tls-handshake` stage.
    ///
    /// The default is rustls's aws-lc-rs provider, which offers `X25519MLKEM768` first, then
    /// `X25519`, `secp256r1` and `secp384r1` (ADR-0022). A host that needs a FIPS module,
    /// other groups, or classical groups only for a server that mishandles a large ClientHello
    /// supplies its own. Through an RD Gateway this is the target's provider;
    /// [`GatewayOptions::crypto_provider`] is the gateway's.
    pub crypto_provider: Arc<rustls::crypto::CryptoProvider>,
}

impl Default for ConnectOptions {
    fn default() -> Self {
        Self {
            timeouts: ConnectTimeouts::default(),
            trust: TrustPolicy::default(),
            crypto_provider: trust::default_crypto_provider(),
        }
    }
}

/// [`connect`] with the caller's [`ConnectOptions`] (timeouts, trust policy and crypto provider)
/// instead of the defaults.
pub async fn connect_with_options(
    server: impl Into<ServerAddr>,
    config: ConnectConfig,
    credentials: Credentials,
    on_stage: impl FnMut(&str),
    options: ConnectOptions,
) -> Result<ConnectOutcome, ConnectFailure> {
    let server = server.into();
    let dial = dial_tcp(&server);
    connect_inner(server, dial, config, credentials, on_stage, options).await
}

/// Run the connect sequence to `server` over `tunnel`, a Gateway Channel [`open_gateway`] opened
/// to it: the X.224 negotiation, the server's TLS and NLA all travel inside the tunnel, end to
/// end with the server.
///
/// `server` names the target for TLS SNI, the CredSSP SPN and `options.trust`, as in
/// [`connect`]; its port is not dialed, since the gateway already reached the target named in
/// the tunnel's [`justrdp::gateway::GatewayConfig`]. `options.trust` and
/// `options.crypto_provider` are the target's: the gateway's own were applied by
/// [`open_gateway`]. The `tcp-connect` stage is still announced and
/// completes at once.
pub async fn connect_over_gateway(
    tunnel: GatewayStream,
    server: impl Into<ServerAddr>,
    config: ConnectConfig,
    credentials: Credentials,
    on_stage: impl FnMut(&str),
    options: ConnectOptions,
) -> Result<ConnectOutcome, ConnectFailure> {
    let dial = std::future::ready(Ok(tunnel));
    connect_inner(server.into(), dial, config, credentials, on_stage, options).await
}

/// The TCP dial to `server`, with the session socket options applied.
fn dial_tcp(server: &ServerAddr) -> impl Future<Output = io::Result<TcpStream>> + use<> {
    let (host, port) = (server.host.clone(), server.port);
    async move {
        // (host, port) resolves DNS names and parses IP literals alike.
        let s = TcpStream::connect((host.as_str(), port)).await?;
        // Disable Nagle before any frame rides this socket, so interactive input writes are
        // not held by Nagle + the server's delayed ACK (#82).
        configure_session_socket(&s)?;
        Ok(s)
    }
}

/// Apply the connect-time socket options to a freshly dialed session socket.
///
/// Disables Nagle (`TCP_NODELAY`): the session carries tiny interactive input PDUs (a fast-path
/// input PDU is ~10-20 bytes), each written and flushed on its own (`write_frame`). With Nagle
/// on, such a small write can be held until the server's delayed ACK arrives (~40-200 ms), landing
/// directly on perceived input latency. Interactive RDP clients (mstsc, FreeRDP) set
/// `TCP_NODELAY` as standard practice. One call covers the whole connection — the TLS stream
/// rides this same socket (#82).
fn configure_session_socket(s: &TcpStream) -> io::Result<()> {
    s.set_nodelay(true)
}

/// The monomorphic body of [`connect`], instrumented once the server identity is concrete.
#[tracing::instrument(
    name = "connect",
    skip(dial, config, credentials, on_stage, options),
    fields(host = %server.host, port = server.port),
    err,
)]
async fn connect_inner<W: ConnectWire>(
    server: ServerAddr,
    dial: impl Future<Output = io::Result<W>>,
    config: ConnectConfig,
    credentials: Credentials,
    mut on_stage: impl FnMut(&str),
    options: ConnectOptions,
) -> Result<ConnectOutcome, ConnectFailure> {
    let timeouts = options.timeouts;
    let mut sm = ConnectStateMachine::new(config).map_err(ConnectFailure::Config)?;
    let mut transport = Transport::Absent;
    let mut dial = Some(dial);
    let mut readbuf = [0u8; 8192];
    // Filled at the McsConnected milestone; consumed when SessionActive terminates the loop.
    let mut mcs: Option<McsConnectResult> = None;
    let mut queue: VecDeque<Action> = sm.start().into();
    let mut announced = sm.stage();
    on_stage(announced);
    tracing::debug!(stage = announced, "entering connect stage");

    loop {
        while let Some(action) = queue.pop_front() {
            match action {
                Action::Connect => {
                    let Some(dial) = dial.take() else {
                        return Err(ConnectFailure::Io(io::Error::new(
                            io::ErrorKind::AlreadyExists,
                            "the connect sequence asked for the socket twice",
                        )));
                    };
                    // The original host string stays in `server` for SNI / SPN / validation.
                    let s = with_stage_timeout("tcp-connect", timeouts.tcp_connect, dial).await?;
                    tracing::debug!("tcp socket connected");
                    transport = Transport::Tcp(s);
                    queue.extend(sm.process(Event::Connected));
                    announce_stage(&mut sm, &mut announced, &mut on_stage);
                }
                Action::ServerCertificate { certificate } => {
                    trust::evaluate_standard_security_certificate(
                        &options.trust,
                        &server,
                        &certificate,
                    )
                    .await
                    .map_err(|reason| ConnectFailure::ServerCertificateRefused { reason })?;
                }
                Action::WriteBytes(bytes) => {
                    // Writes target whichever transport is current: plaintext TCP during X.224,
                    // the TLS stream from the upgrade onward (MCS rides TLS).
                    transport.write_all(&bytes).await?;
                    tracing::debug!(bytes = bytes.len(), "wrote frame to socket");
                }
                Action::StartTls { selected } => {
                    // The handshake runs here, never in the core machine. We hand only the resulting
                    // peer certificate back to the machine, which extracts its subjectPublicKey for
                    // NLA, or under TLS-only security answers with the Connect-Initial.
                    let Transport::Tcp(stream) =
                        std::mem::replace(&mut transport, Transport::Absent)
                    else {
                        return Err(ConnectFailure::Io(io::Error::new(
                            io::ErrorKind::NotConnected,
                            "TLS upgrade requested without a connected plaintext socket",
                        )));
                    };
                    // The trust policy decides the verifier: Chain fails *here*, inside the
                    // handshake, when the cert is untrusted — nothing after it is reached.
                    tracing::debug!(?selected, "starting TLS handshake");
                    let established = trust::tls_handshake(
                        &options.trust,
                        &server,
                        &options.crypto_provider,
                        stream,
                        timeouts.stage,
                    )
                    .await
                    .map_err(|failure| match failure {
                        trust::TlsFailure::Timeout => ConnectFailure::Timeout {
                            stage: "tls-handshake",
                        },
                        failure => ConnectFailure::TlsHandshake {
                            reason: failure.reason(),
                            refused_by_host: matches!(failure, trust::TlsFailure::RefusedByHost),
                        },
                    })?;
                    let cert = peer_certificate(&established)?.clone();
                    tracing::debug!("tls handshake complete; extracting server public key");
                    queue.extend(sm.process(Event::TlsEstablished(cert.as_ref())));
                    transport = Transport::Tls(Box::new(established));
                    announce_stage(&mut sm, &mut announced, &mut on_stage);
                }
                Action::StartNla {
                    selected,
                    server_public_key,
                } => {
                    // CredSSP runs here, never in the core machine: `sspi` owns the token loop and
                    // we drive it over the TLS stream (ADR-0002). The core only sees the
                    // completion signal, plus — for HYBRID_EX — the early-auth result bytes.
                    let stream = transport.tls_mut().ok_or_else(|| {
                        ConnectFailure::Io(io::Error::new(
                            io::ErrorKind::NotConnected,
                            "NLA requested before the TLS upgrade",
                        ))
                    })?;
                    tracing::debug!(
                        ?selected,
                        key_len = server_public_key.len(),
                        "starting CredSSP / NLA token exchange"
                    );
                    drive_credssp(
                        stream,
                        server_public_key,
                        &credentials,
                        &server.host,
                        Some(timeouts.stage),
                    )
                    .await?;
                    tracing::debug!("CredSSP exchange complete");
                    queue.extend(sm.process(Event::NlaComplete));
                    announce_stage(&mut sm, &mut announced, &mut on_stage);
                }
                Action::AwaitEarlyUserAuth => {
                    // HYBRID_EX: the server sends a 4-byte Early User Authorization Result PDU right
                    // after CredSSP, before MCS. Read it (decrypted, off the TLS stream) and let the
                    // machine decode grant/deny.
                    let stream = transport.tls_mut().ok_or_else(|| {
                        ConnectFailure::Io(io::Error::new(
                            io::ErrorKind::NotConnected,
                            "early-user-auth read before the TLS upgrade",
                        ))
                    })?;
                    let mut pdu = [0u8; 4];
                    with_stage_timeout("nla-credssp", timeouts.stage, stream.read_exact(&mut pdu))
                        .await?;
                    tracing::debug!("read HYBRID_EX Early User Authorization Result PDU");
                    queue.extend(sm.process(Event::EarlyUserAuthResult(&pdu)));
                    announce_stage(&mut sm, &mut announced, &mut on_stage);
                }
                Action::McsConnected { result } => {
                    // A milestone, not the end: the machine continues through licensing,
                    // capability exchange, and activation on the same stream.
                    tracing::debug!(
                        user_channel = result.user_channel_id,
                        io_channel = result.io_channel_id,
                        static_channels = result.static_channels.len(),
                        join_skipped = result.channel_join_skipped,
                        "MCS connect complete; continuing to licensing"
                    );
                    mcs = Some(result);
                }
                Action::SessionActive { result } => {
                    tracing::debug!(
                        share_id = result.share_id,
                        width = result.desktop_size.0,
                        height = result.desktop_size.1,
                        server_capsets = result.server_capabilities.len(),
                        leftover = result.leftover.len(),
                        "session active"
                    );
                    let Some(mcs) = mcs else {
                        return Err(ConnectFailure::Io(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "session-active reached without an MCS result",
                        )));
                    };
                    let (stream, group) = match std::mem::replace(&mut transport, Transport::Absent)
                    {
                        Transport::Tls(stream) => {
                            let group = tls_key_exchange_group(&stream);
                            (W::tls_session(stream), group)
                        }
                        Transport::Tcp(stream) if mcs.selected.bits() == 0 => {
                            (stream.plain_session(), None)
                        }
                        Transport::Tcp(_) | Transport::Absent => {
                            return Err(ConnectFailure::Io(io::Error::new(
                                io::ErrorKind::NotConnected,
                                "session-active reached without a TLS stream",
                            )));
                        }
                    };
                    return Ok(ConnectOutcome {
                        mcs,
                        activation: result,
                        stream,
                        standard_security: sm.take_standard_security(),
                        tls_key_exchange_group: group,
                    });
                }
                Action::FailWith(e) => return Err(ConnectFailure::Protocol(e)),
            }
        }

        // The queue drained without a terminal action: the machine needs more bytes — from the
        // plaintext socket during X.224, from the TLS stream during the MCS exchange. The
        // machine reassembles TPKT frames itself, so raw chunks are fine.
        let read =
            with_stage_timeout(sm.stage(), timeouts.stage, transport.read(&mut readbuf)).await;
        let n = match read {
            Err(ConnectFailure::Io(e))
                if e.kind() == io::ErrorKind::ConnectionReset
                    && sm.awaiting_standard_security_selection() =>
            {
                return Err(ConnectFailure::StandardSecurityRefusedByServer);
            }
            other => other?,
        };
        if n == 0 && sm.awaiting_standard_security_selection() {
            return Err(ConnectFailure::StandardSecurityRefusedByServer);
        }
        if n == 0 {
            return Err(ConnectFailure::Io(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!("server closed the connection during {}", sm.stage()),
            )));
        }
        tracing::debug!(bytes = n, stage = sm.stage(), "read from socket");
        capture_connect_chunk(&readbuf[..n]);
        queue.extend(sm.process(Event::Received(&readbuf[..n])));
        announce_stage(&mut sm, &mut announced, &mut on_stage);
    }
}

/// The env var that arms [`capture_connect_chunk`]. An **empty** value counts as unset, for the
/// same reason the codec harness gives: `Path::new("")` resolves to the process CWD.
const CONNECT_CAPTURE_FILE: &str = "JUSTRDP_CONNECT_CAPTURE_FILE";

/// Append one server-to-client chunk read during the connect sequence to the capture file.
///
/// Sibling of `justrdp_codecs::capture`, and it exists for the reason that survived #203's
/// measurements: this repo has **no encoder for the server PDUs the connect sequence reads** —
/// `justrdp-pdu`'s server-direction encoders are the Connection Confirm, the Send Data Indication
/// framing and the session PDUs a host's test server sends (ADR-0021), none of them a
/// Connect-Response — so a server PDU of the connect sequence can only be obtained, never
/// synthesised. Everything downstream that wants real server bytes (the fuzz
/// seed, the acceptance test, the truncation and bit-corruption sweeps) comes through here.
///
///
/// **It lives in the adapter, not the core.** A file append inside `ConnectStateMachine` is
/// exactly the I/O that ADR-0001's boundary exists to keep out; the adapter already owns the
/// socket, so capturing what it reads costs the boundary nothing. That is a difference from the
/// codec harness, which had no such layer beneath it.
///
/// **Raw chunks, not reassembled frames.** Reassembly is the core's job and the adapter would
/// have to duplicate it to capture frames instead -- so the reader walks the TPKT framing itself
/// with `justrdp_pdu::tpkt`, which also makes the capture a test of the public framing API
/// rather than a private dump format.
///
/// **Server-to-client only**, because this is the read path: the Client Info PDU carrying the
/// password crosses the same socket in the other direction and never reaches here. A capture is
/// therefore safe to commit as a fixture.
///
/// Best-effort: every IO error is swallowed, so capture can never perturb a connect.
fn capture_connect_chunk(bytes: &[u8]) {
    append_capture(CONNECT_CAPTURE_FILE, bytes);
}

/// Append `bytes` to whatever file `var` names, or do nothing. Shared by the connect and session
/// captures so the two cannot drift on the rules that make a capture safe to commit.
fn append_capture(var: &str, bytes: &[u8]) {
    let Ok(path) = std::env::var(var) else {
        return;
    };
    append_to(&path, bytes);
}

/// The half of [`append_capture`] that does not read the environment, so it can be tested
/// without `set_var` — which is `unsafe` under edition 2024 and racy against every other test
/// thread reading a variable.
fn append_to(path: &str, bytes: &[u8]) {
    if path.is_empty() {
        return;
    }
    use std::io::Write as _;
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
    {
        let _ = f.write_all(bytes);
    }
}

/// The env var that arms [`capture_session_chunk`]. Deliberately **not** the one the connect
/// capture uses: `tests/fixtures/connect/` and `tests/fixtures/session/` are separate corpora and
/// the connect replay walks its file assuming it holds connect bytes only.
const SESSION_CAPTURE_FILE: &str = "JUSTRDP_SESSION_CAPTURE_FILE";

/// Append one server-to-client chunk read **after** session-active to the capture file.
///
/// The session-leg sibling of [`capture_connect_chunk`], and it exists because that one stops at
/// `Action::SessionActive` (issue #308). Until this, nothing the server sent after the Font Map
/// could become a committable fixture — `crates/justrdp-pdu/tests/fixtures/` held a `connect/`
/// directory and nothing else, and #304's Save Session Info capture had to be teed by a
/// throwaway drive loop written by hand.
///
/// **Where the stream starts.** The first bytes here are the first *socket read* after
/// session-active, not the first bytes the session machine sees:
/// [`ActivationResult::leftover`] was read by the connect loop, is captured in **that** file,
/// and is handed to [`SessionStateMachine::new`] rather than re-read. So a TPKT frame straddling
/// the Font Map has its head in the connect capture and its tail here. A replay walker notices —
/// `tpkt::frame_len` fails on the partial head — rather than decoding something wrong.
///
/// Server-to-client only, best-effort, and every IO error is swallowed, for the same three
/// reasons the connect capture gives.
fn capture_session_chunk(bytes: &[u8]) {
    append_capture(SESSION_CAPTURE_FILE, bytes);
}

/// Feed one socket read to the session machine, capturing it on the way past.
///
/// **The funnel is the point.** #308's definition of done names "a third read site added later
/// without the call" as the failure to design against, so the capture is not a line to remember
/// at each site — it is on the only path that reaches
/// [`SessionStateMachine::process_bytes`] from the socket. Forgetting it now requires bypassing
/// this function rather than omitting a statement.
fn feed_session(
    machine: &mut SessionStateMachine,
    bytes: &[u8],
) -> Result<Vec<SessionOutput>, SessionFailure> {
    capture_session_chunk(bytes);
    machine
        .process_bytes(bytes)
        .map_err(SessionFailure::Protocol)
}

/// How long a session runner lets a frame stay open before it releases what the frame holds
/// ([`SessionStateMachine::release_open_frames`]).
const OPEN_FRAME_RELEASE: Duration = Duration::from_secs(1);

/// When a session runner next releases the machine's open frames: [`OPEN_FRAME_RELEASE`] after
/// it first saw a frame open since the last release or frame end, or never while none is.
#[derive(Default)]
struct OpenFrameRelease {
    at: Option<tokio::time::Instant>,
    /// [`SessionStateMachine::frames_ended`] when it last looked.
    ended: u64,
}

impl OpenFrameRelease {
    fn track(&mut self, machine: &SessionStateMachine) {
        let ended = machine.frames_ended();
        if !machine.has_open_frame() {
            self.at = None;
        } else if self.at.is_none() || ended != self.ended {
            self.at = Some(tokio::time::Instant::now() + OPEN_FRAME_RELEASE);
        }
        self.ended = ended;
    }

    fn armed(&self) -> bool {
        self.at.is_some()
    }

    async fn due(&self) {
        match self.at {
            Some(at) => tokio::time::sleep_until(at).await,
            None => core::future::pending().await,
        }
    }

    fn release(&mut self, machine: &mut SessionStateMachine) -> Vec<SessionOutput> {
        self.at = None;
        machine.release_open_frames()
    }
}

/// Notify `on_stage` only when the machine's stage actually changed, so each connect stage is
/// announced exactly once.
fn announce_stage(
    sm: &mut ConnectStateMachine,
    announced: &mut &'static str,
    on_stage: &mut impl FnMut(&str),
) {
    if sm.stage() != *announced {
        *announced = sm.stage();
        on_stage(announced);
        tracing::debug!(stage = *announced, "entering connect stage");
    }
}

/// Why a running session ended.
#[derive(Debug)]
pub enum SessionFailure {
    /// Socket-level I/O failed.
    Io(io::Error),
    /// The server sent data the session machine rejects (malformed PDU / codec data).
    ///
    /// A dynamic channel's failure names the channel, in one of two carriers: what its
    /// processor returned is [`SessionError::DynamicChannel`], and an output size its
    /// processor asked for that the framebuffer then refused is
    /// [`SessionError::Framebuffer`] with `channel` set (ADR-0014 and its amendments).
    Protocol(SessionError),
}

impl core::fmt::Display for SessionFailure {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            SessionFailure::Io(e) => write!(f, "session I/O failed: {e}"),
            SessionFailure::Protocol(e) => write!(f, "session protocol failure: {e}"),
        }
    }
}

impl core::error::Error for SessionFailure {}

fn ended_by(machine: &SessionStateMachine, gateway: Option<GatewayClosed>) -> DisconnectReason {
    match (machine.disconnect_reason(), gateway) {
        (DisconnectReason::UnexpectedDisconnect, Some(GatewayClosed { status })) => {
            DisconnectReason::GatewayClosed { status }
        }
        (reason, _) => reason,
    }
}

fn settle_session_end(
    machine: &SessionStateMachine,
    ended: Result<DisconnectReason, SessionFailure>,
) -> Result<DisconnectReason, SessionFailure> {
    match ended {
        Err(SessionFailure::Io(e)) => match GatewayClosed::from_io_error(&e) {
            Some(closed) => Ok(ended_by(machine, Some(closed))),
            None => Err(SessionFailure::Io(e)),
        },
        ended => ended,
    }
}

/// Drive the sans-IO [`SessionStateMachine`] over the connected stream: read raw bytes, feed
/// them to the machine, deliver every decoded [`FrameUpdate`] to `on_frame` **synchronously**,
/// and write the machine's outbound frames (Deactivation–Reactivation traffic) back to the
/// socket.
///
/// Build the machine from the connect results:
/// [`SessionStateMachine::new`] with a `SessionConfig` assembled from
/// [`ConnectOutcome::mcs`] / [`ConnectOutcome::activation`] (including
/// `activation.leftover`, and `server` from [`justrdp::ServerAnnouncement::from_capabilities`]
/// over `activation.server_capabilities`), then pass [`ConnectOutcome::stream`].
///
/// Runs until the transport ends, at an orderly close or at a failed read (a reset, a missing
/// `close_notify`, a dead network), returning the typed [`DisconnectReason`] (issue #42). The
/// server's Set Error Info / MCS ultimatum / X.224 Disconnect Request attribution, when one
/// arrived before the end, is the reason. Without one, a read or a write that failed because an
/// RD Gateway closed the channel with a non-zero status (a [`GatewayClosed`] in the error, which
/// the target's TLS stream hands on) ends it as [`DisconnectReason::GatewayClosed`] (issue #622).
/// Any other failed read is [`DisconnectReason::UnexpectedDisconnect`], a gateway close with
/// status 0 included, and any other failed write is [`SessionFailure::Io`]. Protocol violations
/// still surface as `Err`. The future may also simply be dropped (the caller owns cancellation);
/// the machine is borrowed, so the caller keeps access to its framebuffer afterwards.
pub async fn run_session(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    machine: &mut SessionStateMachine,
    on_frame: impl FnMut(&FrameUpdate, &Framebuffer),
    on_cursor: impl FnMut(&CursorEvent),
) -> Result<DisconnectReason, SessionFailure> {
    // A pre-closed input channel: the input branch disables itself on the first (None) recv.
    let (_, mut input) = tokio::sync::mpsc::channel(1);
    run_session_with_input(stream, machine, on_frame, on_cursor, &mut input).await
}

/// [`run_session`] plus host input: batches of [`InputEvent`]s received on `input` are encoded
/// by the machine ([`SessionStateMachine::encode_input`] — fast-path when the server advertised
/// it, the slow-path Input Event PDU otherwise) and written to the socket, interleaved with the
/// inbound graphics processing.
///
/// The host side holds the `mpsc::Sender`: a UI thread queues scancodes
/// ([`justrdp::Scancode`]'s press/release events), mouse events, and toggle syncs (send one
/// [`InputEvent::Sync`] with the OS lock state — [`keyboard_toggle_flags`] on Windows — right
/// after the session starts, and again whenever a lock LED changes). Closing the channel
/// disables the input branch; the session keeps running output-only.
pub async fn run_session_with_input(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    machine: &mut SessionStateMachine,
    on_frame: impl FnMut(&FrameUpdate, &Framebuffer),
    on_cursor: impl FnMut(&CursorEvent),
    input: &mut tokio::sync::mpsc::Receiver<Vec<InputEvent>>,
) -> Result<DisconnectReason, SessionFailure> {
    let ended = drive_session_with_input(stream, machine, on_frame, on_cursor, input).await;
    settle_session_end(machine, ended)
}

async fn drive_session_with_input(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    machine: &mut SessionStateMachine,
    mut on_frame: impl FnMut(&FrameUpdate, &Framebuffer),
    mut on_cursor: impl FnMut(&CursorEvent),
    input: &mut tokio::sync::mpsc::Receiver<Vec<InputEvent>>,
) -> Result<DisconnectReason, SessionFailure> {
    let mut readbuf = [0u8; 16 * 1024];
    let mut input_open = true;
    let mut open_frames = OpenFrameRelease::default();
    // Drain bytes the connect sequence already buffered (ActivationResult::leftover, handed
    // to SessionStateMachine::new) before the first socket read.
    let mut pending = machine
        .process_bytes(&[])
        .map_err(SessionFailure::Protocol)?;
    loop {
        for output in pending.drain(..) {
            match output {
                SessionOutput::Frame(frame) => {
                    tracing::trace!(
                        x = frame.x,
                        y = frame.y,
                        width = frame.width,
                        height = frame.height,
                        "frame update"
                    );
                    on_frame(&frame, machine.framebuffer());
                }
                SessionOutput::Cursor(event) => {
                    tracing::trace!(?event, "cursor event");
                    on_cursor(&event);
                }
                SessionOutput::WriteBytes(bytes) => {
                    write_frame(stream, &bytes)
                        .await
                        .map_err(SessionFailure::Io)?;
                }
                SessionOutput::ShutdownDenied => {
                    // Same shape as the line below: this entry point has no event sink, so the
                    // refusal is logged. A host that wants to *act* on it uses
                    // run_session_with_commands, which is also the only way to send the request.
                    tracing::debug!(target: "rdp_shutdown_denied", "shutdown request denied");
                }
                SessionOutput::Deactivated | SessionOutput::Reactivated => {
                    // No event sink here. The machine drops the input this entry point sends
                    // during a Deactivation, and already emitted the `rdp_deactivate_all` /
                    // `rdp_font_map` records.
                }
                SessionOutput::DisplayControlReady => {
                    // This entry point predates resize commands; hosts that want resize use
                    // run_session_with_commands, which surfaces the event.
                    tracing::debug!(target: "rdp_displaycontrol_caps", "display control ready");
                }
                SessionOutput::SaveSessionInfo(_) => {
                    // Same shape as the two above: no event sink here, and the core already
                    // emitted the `rdp_save_session_info` record, so re-logging it would only
                    // say it twice. A host that wants the session ID or the reconnect cookie
                    // uses run_session_with_commands.
                }
                SessionOutput::KeyboardIndicators(_) => {
                    // As for Save Session Info: no event sink here, and the core already
                    // emitted the `rdp_keyboard_indicators` record.
                }
                SessionOutput::PlaySound(_) => {
                    // As above: the core already emitted the `rdp_play_sound` record.
                }
                SessionOutput::PersistentBitmap(_) => {
                    // No event sink here: a host that keeps persistent bitmaps receives them
                    // through run_session_with_commands.
                }
                SessionOutput::ChannelData { channel, data } => {
                    // No event sink here either: a host that uses static channels receives
                    // them through run_session_with_commands, which can also send on them.
                    tracing::debug!(target: "rdp_svc", channel, bytes = data.len(), "static channel message");
                }
                SessionOutput::ChannelMessageDropped { .. } => {
                    // The core already emitted the `rdp_svc` record for the skipped message.
                }
                SessionOutput::DynamicChannelOpened { .. }
                | SessionOutput::DynamicChannelClosed { .. } => {
                    // As for static channels: a host that registers dynamic channels receives
                    // them through run_session_with_commands, and the core already emitted the
                    // `rdp_drdynvc` record.
                }
                SessionOutput::DynamicChannelData { channel, data } => {
                    // No event sink here either; the core keeps no per-message record.
                    let channel_id = channel.channel_id();
                    tracing::debug!(target: "rdp_drdynvc", channel_id, bytes = data.len(), "host dynamic channel message");
                }
                SessionOutput::GraphicsFrameEnded { frame_id } => {
                    tracing::debug!(
                        target: "rdp_egfx",
                        frame_id,
                        "frame ended; only run_session_with_commands can acknowledge it"
                    );
                }
            }
        }
        open_frames.track(machine);
        let resume = machine.has_pending_input();
        tokio::select! {
            () = tokio::task::yield_now(), if resume => {
                pending = feed_session(machine, &[])?;
            }
            () = open_frames.due(), if open_frames.armed() => {
                pending = open_frames.release(machine);
            }
            received = stream.read(&mut readbuf), if !resume => {
                match received {
                    Ok(0) => return Ok(machine.disconnect_reason()),
                    Ok(n) => {
                        pending = feed_session(machine, &readbuf[..n])?;
                    }
                    Err(e) => {
                        tracing::debug!(error = %e, "session read failed; classifying the disconnect");
                        return Ok(ended_by(machine, GatewayClosed::from_io_error(&e)));
                    }
                }
            }
            events = input.recv(), if input_open => {
                match events {
                    Some(events) => {
                        for frame in machine.encode_input(&events) {
                            tracing::trace!(
                                events = events.len(),
                                bytes = frame.len(),
                                "input pdu"
                            );
                            write_frame(stream, &frame).await.map_err(SessionFailure::Io)?;
                        }
                    }
                    // Sender dropped: stop polling the channel, keep the session alive.
                    None => input_open = false,
                }
            }
        }
    }
}

/// A host→session instruction for [`run_session_with_commands`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionCommand {
    /// Encode and send a batch of input events (the [`run_session_with_input`] semantics).
    /// Dropped during a Deactivation ([`SessionEvent::Deactivated`] until
    /// [`SessionEvent::Reactivated`]); an event the server's announcement does not invite is
    /// dropped on its own ([`justrdp::SessionStateMachine::encode_input`]).
    Input(Vec<InputEvent>),
    /// Request a client-initiated desktop resize via the Display Control channel
    /// (MS-RDPEDISP): the size, scale factors and orientation in the [`ResizeRequest`]. Valid
    /// once [`SessionEvent::DisplayControlReady`] has fired; a request the machine refuses
    /// ([`justrdp::ResizeError`]) is logged and dropped — the session keeps running and the
    /// host may retry. The server answers with Deactivation–Reactivation; the new size shows up
    /// as a full-screen frame update.
    Resize(ResizeRequest),
    /// Ask the server to end the session — the Shutdown Request PDU (MS-RDPBCGR 2.2.2.1,
    /// issue #228). The server decides: a refusal arrives as
    /// [`SessionEvent::ShutdownDenied`] and leaves the session running, a grant arrives as
    /// the session ending with its usual attribution. Windows Server 2019 refuses
    /// unconditionally (measured — `docs/map/territory/session-loop-dispatch.md`), so this is a
    /// request, never a teardown: a host that needs the session *gone* still has to end it from
    /// inside. Dropped during a Deactivation, when neither answer follows.
    Shutdown,
    /// Ask the server to redraw these areas — the Refresh Rect PDU (MS-RDPBCGR 2.2.11.2,
    /// issue #438), as [`justrdp::SessionStateMachine::request_refresh_rect`]. The redrawn
    /// pixels arrive as ordinary frame updates. A request the machine refuses
    /// ([`justrdp::OutputControlError`]) is logged and dropped — the session keeps running.
    RefreshRect(Vec<justrdp::FrameUpdate>),
    /// Ask the server to stop sending display updates — the Suppress Output PDU (MS-RDPBCGR
    /// 2.2.11.3), as [`justrdp::SessionStateMachine::request_suppress_output`]. Refused the
    /// same way as [`Self::RefreshRect`].
    SuppressOutput,
    /// Ask the server to send display updates again, for the whole desktop, as
    /// [`justrdp::SessionStateMachine::request_resume_output`]. Refused the same way as
    /// [`Self::RefreshRect`].
    ResumeOutput,
    /// Send one message on a host static channel (issue #307), chunked by the machine. A
    /// channel the machine refuses ([`justrdp::ChannelSendError`]) is logged and dropped — the
    /// session keeps running.
    ChannelData {
        /// The MCS channel ID, as in [`justrdp::SessionConfig::static_channels`].
        channel: u16,
        /// The message.
        data: Vec<u8>,
    },
    /// Set the largest message a host static channel delivers (issue #323), as
    /// [`justrdp::SessionStateMachine::set_channel_message_cap`]. A channel the machine refuses
    /// is logged and keeps its cap.
    SetChannelMessageCap {
        /// The MCS channel ID.
        channel: u16,
        /// The new cap in bytes.
        cap: usize,
    },
    /// Send one message on an open host dynamic channel (ADR-0018), as
    /// [`justrdp::SessionStateMachine::send_dynamic_channel`]. A refused send
    /// ([`justrdp::DynamicChannelError`]) is logged and dropped — the session keeps running.
    DynamicChannelData {
        /// The channel, as in [`SessionEvent::DynamicChannelOpened`].
        channel: justrdp::DynamicChannelHandle,
        /// The message.
        data: Vec<u8>,
    },
    /// Close an open host dynamic channel, as
    /// [`justrdp::SessionStateMachine::close_dynamic_channel`]. A refused close is logged and
    /// dropped.
    CloseDynamicChannel {
        /// The channel, as in [`SessionEvent::DynamicChannelOpened`].
        channel: justrdp::DynamicChannelHandle,
    },
    /// Acknowledge a Graphics Pipeline frame the host has presented, as
    /// [`justrdp::SessionStateMachine::acknowledge_frame`]. A refused acknowledgement
    /// ([`justrdp::FrameAcknowledgeError`]) is logged and dropped.
    AcknowledgeFrame {
        /// The frame, as in [`SessionEvent::GraphicsFrameEnded`].
        frame_id: u32,
    },
}

/// A session milestone surfaced to the host by [`run_session_with_commands`].
///
/// Not `Copy` since #304: [`Self::SaveSessionInfo`] carries the logon's domain and user name,
/// which are owned `String`s.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionEvent {
    /// A Deactivation began ([`justrdp::SessionOutput::Deactivated`]): input sent until
    /// [`SessionEvent::Reactivated`] is dropped, and the share-bound commands are refused.
    Deactivated,
    /// The Deactivation ended ([`justrdp::SessionOutput::Reactivated`]), carrying the
    /// reactivation's [`justrdp::ServerAnnouncement`]: input it does not invite is dropped from
    /// here on. The host re-sends its keyboard Synchronize here if it wants the server's lock
    /// state to match its own.
    Reactivated(justrdp::ServerAnnouncement),
    /// The Display Control dynamic channel is open and the server's caps arrived:
    /// [`SessionCommand::Resize`] is valid from now on.
    DisplayControlReady,
    /// The server refused a [`SessionCommand::Shutdown`]. The session is unaffected.
    ShutdownDenied,
    /// The server said who logged on, into which session, and — in the extended variant — the
    /// cookie that would resume it (`[MS-RDPBCGR]` 2.2.10.1, issue #304).
    ///
    /// Storing the cookie is the host's, by definition: 3.2.5.10.1 says the client SHOULD save
    /// it, and where is policy (CLAUDE.md). It is a live credential — treat it the way the
    /// password is treated, and note that
    /// [`SaveSessionInfo`](justrdp_pdu::session_info::SaveSessionInfo)'s `Debug` redacts it.
    SaveSessionInfo(justrdp_pdu::session_info::SaveSessionInfo),
    /// The server's view of the keyboard locks (`[MS-RDPBCGR]` 2.2.8.2.1.1, issue #305). Driving
    /// LEDs from it, or not, is the host's.
    KeyboardIndicators(justrdp_pdu::input::KeyboardIndicators),
    /// The server asked for a beep (`[MS-RDPBCGR]` 2.2.9.1.1.5, issue #354). Whether and how it
    /// sounds is the host's.
    PlaySound(justrdp_pdu::sound::PlaySound),
    /// A bitmap the server cached with a persistent key (issue #570). Keeping it for a later
    /// session, and where, is the host's.
    PersistentBitmap(justrdp::PersistentBitmap),
    /// One whole message on a static channel the host requested (issue #307). What it means,
    /// and whether anything answers it, is the host's.
    ChannelData {
        /// The MCS channel ID it arrived on, as in [`justrdp::SessionConfig::static_channels`].
        channel: u16,
        /// The message.
        data: Vec<u8>,
    },
    /// A message on a host static channel was over that channel's cap
    /// ([`justrdp::SessionStateMachine::set_channel_message_cap`]) and was skipped (issue
    /// #323). The session goes on; a host waiting for that message stops waiting.
    ChannelMessageDropped {
        /// The MCS channel ID it arrived on.
        channel: u16,
        /// Its declared length.
        total_length: usize,
    },
    /// The server opened a dynamic channel the host registered in
    /// [`justrdp::SessionConfig::dynamic_channels`] (ADR-0018).
    DynamicChannelOpened {
        /// The name the host registered.
        name: String,
        /// The channel: its id, and which binding of the id it is.
        channel: justrdp::DynamicChannelHandle,
    },
    /// One whole message on a host dynamic channel. What it means, and whether anything
    /// answers it, is the host's.
    DynamicChannelData {
        /// The channel, as in [`Self::DynamicChannelOpened`].
        channel: justrdp::DynamicChannelHandle,
        /// The message.
        data: Vec<u8>,
    },
    /// The server closed a host dynamic channel, or reused its id for a new channel.
    DynamicChannelClosed {
        /// The channel.
        channel: justrdp::DynamicChannelHandle,
    },
    /// A Graphics Pipeline frame ended and the host acknowledges frames
    /// ([`justrdp::SessionOutput::GraphicsFrameEnded`]): its pixels reached `on_frame` before
    /// this. Send [`SessionCommand::AcknowledgeFrame`] once it is presented; until then the
    /// server counts it as unacknowledged.
    GraphicsFrameEnded {
        /// The frame's ID.
        frame_id: u32,
    },
}

/// [`run_session_with_input`] generalized to host *commands* (input + resize) and
/// **cancel-aware teardown**: when `cancel` fires, the loop returns
/// `Ok(DisconnectReason::LocalClosed)` promptly without waiting for server traffic, so a host
/// abandoning a resize mid-cycle (or shutting down) can never deadlock on the session (issue #8's
/// cancel-safety criterion). Dropping the returned
/// future remains equally safe — the machine is pure and the socket is caller-owned.
///
/// `on_event` receives session milestones ([`SessionEvent::Deactivated`],
/// [`SessionEvent::Reactivated`], [`SessionEvent::DisplayControlReady`],
/// [`SessionEvent::ShutdownDenied`], [`SessionEvent::SaveSessionInfo`],
/// [`SessionEvent::KeyboardIndicators`], [`SessionEvent::PlaySound`],
/// [`SessionEvent::ChannelData`], [`SessionEvent::ChannelMessageDropped`],
/// [`SessionEvent::DynamicChannelOpened`], [`SessionEvent::DynamicChannelData`],
/// [`SessionEvent::DynamicChannelClosed`], [`SessionEvent::GraphicsFrameEnded`]);
/// `on_frame` and `on_cursor` keep the synchronous sink contracts of [`run_session`], and
/// the end of the transport is attributed as there.
pub async fn run_session_with_commands(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    machine: &mut SessionStateMachine,
    on_frame: impl FnMut(&FrameUpdate, &Framebuffer),
    on_cursor: impl FnMut(&CursorEvent),
    on_event: impl FnMut(SessionEvent),
    commands: &mut tokio::sync::mpsc::Receiver<SessionCommand>,
    cancel: &CancellationToken,
) -> Result<DisconnectReason, SessionFailure> {
    let ended = drive_session_with_commands(
        stream, machine, on_frame, on_cursor, on_event, commands, cancel,
    )
    .await;
    settle_session_end(machine, ended)
}

async fn drive_session_with_commands(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    machine: &mut SessionStateMachine,
    mut on_frame: impl FnMut(&FrameUpdate, &Framebuffer),
    mut on_cursor: impl FnMut(&CursorEvent),
    mut on_event: impl FnMut(SessionEvent),
    commands: &mut tokio::sync::mpsc::Receiver<SessionCommand>,
    cancel: &CancellationToken,
) -> Result<DisconnectReason, SessionFailure> {
    let mut readbuf = [0u8; 16 * 1024];
    let mut commands_open = true;
    let mut open_frames = OpenFrameRelease::default();
    let mut pending = machine
        .process_bytes(&[])
        .map_err(SessionFailure::Protocol)?;
    loop {
        for output in pending.drain(..) {
            match output {
                SessionOutput::Frame(frame) => on_frame(&frame, machine.framebuffer()),
                SessionOutput::Cursor(event) => on_cursor(&event),
                SessionOutput::WriteBytes(bytes) => {
                    write_frame(stream, &bytes)
                        .await
                        .map_err(SessionFailure::Io)?;
                }
                SessionOutput::Deactivated => on_event(SessionEvent::Deactivated),
                SessionOutput::Reactivated => {
                    on_event(SessionEvent::Reactivated(machine.server_announcement()))
                }
                SessionOutput::DisplayControlReady => {
                    tracing::debug!(target: "rdp_displaycontrol_caps", "display control ready");
                    on_event(SessionEvent::DisplayControlReady);
                }
                SessionOutput::ShutdownDenied => {
                    tracing::debug!(target: "rdp_shutdown_denied", "shutdown request denied");
                    on_event(SessionEvent::ShutdownDenied);
                }
                SessionOutput::SaveSessionInfo(info) => {
                    on_event(SessionEvent::SaveSessionInfo(info));
                }
                SessionOutput::KeyboardIndicators(indicators) => {
                    on_event(SessionEvent::KeyboardIndicators(indicators));
                }
                SessionOutput::PlaySound(beep) => {
                    on_event(SessionEvent::PlaySound(beep));
                }
                SessionOutput::PersistentBitmap(bitmap) => {
                    on_event(SessionEvent::PersistentBitmap(bitmap));
                }
                SessionOutput::ChannelData { channel, data } => {
                    on_event(SessionEvent::ChannelData { channel, data });
                }
                SessionOutput::ChannelMessageDropped {
                    channel,
                    total_length,
                } => {
                    on_event(SessionEvent::ChannelMessageDropped {
                        channel,
                        total_length,
                    });
                }
                SessionOutput::DynamicChannelOpened { name, channel } => {
                    on_event(SessionEvent::DynamicChannelOpened { name, channel });
                }
                SessionOutput::DynamicChannelData { channel, data } => {
                    on_event(SessionEvent::DynamicChannelData { channel, data });
                }
                SessionOutput::DynamicChannelClosed { channel } => {
                    on_event(SessionEvent::DynamicChannelClosed { channel });
                }
                SessionOutput::GraphicsFrameEnded { frame_id } => {
                    on_event(SessionEvent::GraphicsFrameEnded { frame_id });
                }
            }
        }
        open_frames.track(machine);
        let resume = machine.has_pending_input();
        tokio::select! {
            _ = cancel.cancelled() => {
                tracing::debug!("session cancelled by the host");
                return Ok(DisconnectReason::LocalClosed);
            }
            () = tokio::task::yield_now(), if resume => {
                pending = feed_session(machine, &[])?;
            }
            () = open_frames.due(), if open_frames.armed() => {
                pending = open_frames.release(machine);
            }
            received = stream.read(&mut readbuf), if !resume => {
                match received {
                    Ok(0) => return Ok(machine.disconnect_reason()),
                    Ok(n) => {
                        pending = feed_session(machine, &readbuf[..n])?;
                    }
                    Err(e) => {
                        tracing::debug!(error = %e, "session read failed; classifying the disconnect");
                        return Ok(ended_by(machine, GatewayClosed::from_io_error(&e)));
                    }
                }
            }
            command = commands.recv(), if commands_open => {
                match command {
                    Some(SessionCommand::Input(events)) => {
                        for frame in machine.encode_input(&events) {
                            write_frame(stream, &frame).await.map_err(SessionFailure::Io)?;
                        }
                    }
                    Some(SessionCommand::Resize(request)) => {
                        let (width, height) = (request.width, request.height);
                        match machine.request_resize(request) {
                            Ok(frames) => {
                                tracing::info!(
                                    width,
                                    height,
                                    desktop_scale_factor = request.desktop_scale_factor,
                                    "resize requested"
                                );
                                for frame in frames {
                                    write_frame(stream, &frame).await.map_err(SessionFailure::Io)?;
                                }
                            }
                            // Not fatal: the session is unaffected, the host may retry
                            // (e.g. after DisplayControlReady fires).
                            Err(e) => tracing::warn!(width, height, error = %e, "resize refused"),
                        }
                    }
                    Some(SessionCommand::Shutdown) => {
                        tracing::info!("shutdown requested");
                        for frame in machine.request_shutdown() {
                            write_frame(stream, &frame).await.map_err(SessionFailure::Io)?;
                        }
                    }
                    Some(SessionCommand::RefreshRect(areas)) => {
                        let count = areas.len();
                        match machine.request_refresh_rect(&areas) {
                            Ok(frames) => {
                                tracing::info!(count, "refresh rect requested");
                                for frame in frames {
                                    write_frame(stream, &frame).await.map_err(SessionFailure::Io)?;
                                }
                            }
                            // Not fatal: the session is unaffected.
                            Err(e) => tracing::warn!(count, error = %e, "refresh rect refused"),
                        }
                    }
                    Some(
                        command @ (SessionCommand::SuppressOutput | SessionCommand::ResumeOutput),
                    ) => {
                        let suppress = command == SessionCommand::SuppressOutput;
                        let requested = if suppress {
                            machine.request_suppress_output()
                        } else {
                            machine.request_resume_output()
                        };
                        match requested {
                            Ok(frames) if frames.is_empty() => {
                                tracing::debug!("output already suppressed, nothing sent");
                            }
                            Ok(frames) => {
                                tracing::info!(suppress, "suppress output requested");
                                for frame in frames {
                                    write_frame(stream, &frame).await.map_err(SessionFailure::Io)?;
                                }
                            }
                            // Not fatal: the session is unaffected.
                            Err(e) => tracing::warn!(suppress, error = %e, "suppress output refused"),
                        }
                    }
                    Some(SessionCommand::ChannelData { channel, data }) => {
                        match machine.send_channel(channel, &data) {
                            Ok(frames) => {
                                for frame in frames {
                                    write_frame(stream, &frame).await.map_err(SessionFailure::Io)?;
                                }
                            }
                            // Not fatal: the session is unaffected.
                            Err(e) => tracing::warn!(channel, error = %e, "channel send refused"),
                        }
                    }
                    Some(SessionCommand::SetChannelMessageCap { channel, cap }) => {
                        if let Err(e) = machine.set_channel_message_cap(channel, cap) {
                            // Not fatal: the channel keeps its cap.
                            tracing::warn!(channel, error = %e, "channel message cap refused");
                        }
                    }
                    Some(SessionCommand::DynamicChannelData { channel, data }) => {
                        let channel_id = channel.channel_id();
                        match machine.send_dynamic_channel(channel, &data) {
                            Ok(frames) => {
                                for frame in frames {
                                    write_frame(stream, &frame).await.map_err(SessionFailure::Io)?;
                                }
                            }
                            // Not fatal: the session is unaffected.
                            Err(e) => tracing::warn!(channel_id, error = %e, "dynamic channel send refused"),
                        }
                    }
                    Some(SessionCommand::CloseDynamicChannel { channel }) => {
                        let channel_id = channel.channel_id();
                        match machine.close_dynamic_channel(channel) {
                            Ok(frames) => {
                                for frame in frames {
                                    write_frame(stream, &frame).await.map_err(SessionFailure::Io)?;
                                }
                            }
                            // Not fatal: the session is unaffected.
                            Err(e) => tracing::warn!(channel_id, error = %e, "dynamic channel close refused"),
                        }
                    }
                    Some(SessionCommand::AcknowledgeFrame { frame_id }) => {
                        match machine.acknowledge_frame(frame_id) {
                            Ok(frames) => {
                                for frame in frames {
                                    write_frame(stream, &frame).await.map_err(SessionFailure::Io)?;
                                }
                            }
                            Err(e) => tracing::warn!(frame_id, error = %e, "frame acknowledgement refused"),
                        }
                    }
                    // Sender dropped: stop polling, keep the session alive.
                    None => commands_open = false,
                }
            }
        }
    }
}

/// The current keyboard lock state as [`InputEvent::Sync`] toggle flags, read from the OS
/// (Windows: `GetKeyState`'s low-order toggle bit — no extra dependency, `user32` is always
/// present). Send a sync event carrying these right after the session starts, and again on
/// LED changes, so the server's modifier state matches the host's
/// (MS-RDPBCGR 2.2.8.1.2.2.5).
#[cfg(windows)]
pub fn keyboard_toggle_flags() -> u8 {
    #[link(name = "user32")]
    unsafe extern "system" {
        fn GetKeyState(nVirtKey: i32) -> i16;
    }
    const VK_CAPITAL: i32 = 0x14;
    const VK_NUMLOCK: i32 = 0x90;
    const VK_SCROLL: i32 = 0x91;
    let toggled = |vk| unsafe { GetKeyState(vk) } & 0x0001 != 0;
    let mut flags = 0;
    if toggled(VK_SCROLL) {
        flags |= justrdp_pdu::input::SYNC_SCROLL_LOCK;
    }
    if toggled(VK_NUMLOCK) {
        flags |= justrdp_pdu::input::SYNC_NUM_LOCK;
    }
    if toggled(VK_CAPITAL) {
        flags |= justrdp_pdu::input::SYNC_CAPS_LOCK;
    }
    flags
}

/// On platforms without a host LED query implemented, the lock state is unknown, so report no
/// toggles set. The session still tracks Caps/Num/Scroll as the user presses them; only the
/// initial host-matching sync is skipped. (A Linux X11/evdev reader can replace this stub.)
#[cfg(not(windows))]
pub fn keyboard_toggle_flags() -> u8 {
    0
}

/// Await `fut` under the stage's timeout, mapping the outcome into a [`ConnectFailure`]: an error
/// becomes its `ConnectFailure` (an I/O error is `Io`), and an elapsed timeout becomes
/// `Timeout { stage }`. Every connect stage wraps its I/O through this single seam so the
/// timeout/error policy lives in one place.
async fn with_stage_timeout<T, E: Into<ConnectFailure>>(
    stage: &'static str,
    dur: Duration,
    fut: impl Future<Output = Result<T, E>>,
) -> Result<T, ConnectFailure> {
    match tokio::time::timeout(dur, fut).await {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(e)) => Err(e.into()),
        Err(_) => Err(ConnectFailure::Timeout { stage }),
    }
}

/// The server's leaf certificate on an established TLS stream.
fn peer_certificate<IO>(
    stream: &TlsStream<IO>,
) -> Result<&rustls::pki_types::CertificateDer<'_>, ConnectFailure> {
    stream
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|certs| certs.first())
        .ok_or_else(|| ConnectFailure::TlsHandshake {
            reason: "server presented no certificate".to_string(),
            refused_by_host: false,
        })
}

/// The `subjectPublicKey` of the server's leaf certificate on an established TLS stream, in the
/// form [`run_credssp`] binds to: the inner BIT STRING contents, not the whole SPKI.
pub fn tls_server_public_key<IO>(stream: &TlsStream<IO>) -> Result<Vec<u8>, ConnectFailure> {
    justrdp::tls::extract_subject_public_key(peer_certificate(stream)?.as_ref())
        .map_err(|e| ConnectFailure::Protocol(ConnectError::TlsHandshake(e)))
}

/// The key-exchange group the handshake on an established TLS stream negotiated, such as
/// `X25519MLKEM768` for a hybrid post-quantum exchange: what
/// [`ConnectOutcome::tls_key_exchange_group`] reports, for a host that runs the handshake and
/// [`run_credssp`] itself.
///
/// `None` where rustls reports no group: while the handshake is under way, and after a resumed
/// TLS 1.2 handshake, which exchanges no key. [`connect`] builds a fresh client configuration
/// for each handshake, so its handshakes are never resumed.
pub fn tls_key_exchange_group<IO>(stream: &TlsStream<IO>) -> Option<rustls::NamedGroup> {
    stream
        .get_ref()
        .1
        .negotiated_key_exchange_group()
        .map(|group| group.name())
}

/// Drive the CredSSP / NLA token exchange to completion over the (already TLS-upgraded) `stream`,
/// binding `pubKeyAuth` to `server_public_key` and delegating `credentials` once the SPNEGO/NTLM
/// handshake finalizes. `sspi` owns the protocol; we only shuttle its `TsRequest`s over TLS
/// (ADR-0002; `docs/map/territory/nla-credssp.md`).
///
/// [`connect`] runs this same exchange. Calling it directly is for a host that performs the
/// X.224 exchange and TLS itself:
///
/// - `server_public_key` is the certificate's inner `subjectPublicKey`, not the whole SPKI:
///   [`tls_server_public_key`] for a [`TlsStream`], or
///   [`justrdp::tls::extract_subject_public_key`] for a leaf certificate from another TLS stack.
/// - `server_name` is the host as dialed; the SPN is `TERMSRV/<server_name>`.
/// - The caller decides whether to trust the peer on `stream`. The exchange sends the account
///   name and the NTLM response before `pubKeyAuth` is checked; only the delegated password waits
///   for that check.
/// - Nothing is read past the last server `TsRequest`, so what the server sends next stays on
///   `stream`.
/// - `Ok(())` means the client sent its final message, not that the user was admitted. Under
///   HYBRID_EX the caller reads the 4-byte Early User Authorization Result from `stream` before
///   anything else, and that result can still deny the user.
/// - No timeout applies; the caller bounds the returned future.
///
/// A logon the server refuses is a [`ConnectFailure::Nla`], whose `status` field says how a host
/// tells it from every other NLA failure. A failure of `stream`, including a server that ends it
/// instead of answering, is [`ConnectFailure::Io`].
///
/// This slice drives **NTLM only** — but wrapped in SPNEGO (`ClientMode::Negotiate` with a package
/// list pinned to `ntlm`), which is what Windows servers expect ("per spec we should always use the
/// Negotiate security package in CredSSP"); a bare-NTLM token makes the server abort the TLS session
/// with a fatal `internal_error` alert (proven on the real VM). The package list excludes Kerberos /
/// PKU2U so `sspi` never yields a KDC network request; if it ever does (AD / Kerberos,
/// epic #45), we surface it as an `Nla` failure rather than reach out.
pub async fn run_credssp<S>(
    stream: &mut S,
    server_public_key: Vec<u8>,
    credentials: &Credentials,
    server_name: &str,
) -> Result<(), ConnectFailure>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    drive_credssp(stream, server_public_key, credentials, server_name, None).await
}

/// The CredSSP exchange behind [`run_credssp`] and [`connect`]. With `read_timeout`, each read
/// that waits for a server `TsRequest` is bounded on its own, and one that elapses fails with
/// [`ConnectFailure::Timeout`] for the `nla-credssp` stage; writes are unbounded.
async fn drive_credssp<S>(
    stream: &mut S,
    server_public_key: Vec<u8>,
    credentials: &Credentials,
    server_name: &str,
    read_timeout: Option<Duration>,
) -> Result<(), ConnectFailure>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // The CredSSP SPN identifies the target service; RDP uses `TERMSRV/<host>`, with the host as
    // dialed (hostname when available — the form Kerberos will require, #45).
    let spn = credssp_spn(server_name);
    let client_computer_name =
        std::env::var("COMPUTERNAME").unwrap_or_else(|_| "justrdp".to_string());
    let negotiate = NegotiateConfig::new(
        Box::new(NtlmConfig::default()),
        // Pin to NTLM: enable ntlm, disable Kerberos and PKU2U so no KDC round-trip is attempted.
        Some("ntlm,!kerberos,!pku2u".to_string()),
        client_computer_name,
    );
    let mut client = CredSspClient::new(
        server_public_key,
        credentials.to_sspi()?,
        CredSspMode::WithCredentials,
        ClientMode::Negotiate(negotiate),
        spn,
    )
    .map_err(nla_failure)?;

    // The client speaks first: process an empty TsRequest to get the initial token, then ping-pong
    // (Negotiate → Challenge → Authenticate → pubKeyAuth) until `FinalMessage` (the TSCredentials
    // delegation) is sent.
    let mut ts_request = TsRequest::default();
    loop {
        let mut generator = client.process(ts_request);
        let client_state = match generator.start() {
            GeneratorState::Completed(result) => result.map_err(nla_failure)?,
            GeneratorState::Suspended(_network_request) => {
                return Err(nla_without_status(
                    "server requires a KDC round-trip (Kerberos); only NTLM is supported in this \
                     slice",
                ));
            }
        };
        match client_state {
            ClientState::ReplyNeeded(ts) => {
                write_ts_request(stream, &ts).await?;
                ts_request = match read_timeout {
                    None => read_ts_request(stream).await?,
                    Some(bound) => {
                        with_stage_timeout("nla-credssp", bound, read_ts_request(stream)).await?
                    }
                };
            }
            ClientState::FinalMessage(ts) => {
                write_ts_request(stream, &ts).await?;
                return Ok(());
            }
        }
    }
}

fn nla_failure(e: sspi::Error) -> ConnectFailure {
    ConnectFailure::Nla {
        status: e.nstatus.map(|code| code.0),
        reason: e.to_string(),
    }
}

fn nla_without_status(reason: impl std::fmt::Display) -> ConnectFailure {
    ConnectFailure::Nla {
        reason: reason.to_string(),
        status: None,
    }
}

/// Encode a `TsRequest` (BER) and write it to `stream`.
async fn write_ts_request(
    stream: &mut (impl AsyncWrite + Unpin),
    ts: &TsRequest,
) -> Result<(), ConnectFailure> {
    let mut buf = Vec::with_capacity(usize::from(ts.buffer_len().map_err(nla_without_status)?));
    ts.encode_ts_request(&mut buf).map_err(nla_without_status)?;
    write_frame(stream, &buf).await?;
    Ok(())
}

/// Read one BER-framed `TsRequest` from `reader`. A TSRequest is a DER `SEQUENCE` (`0x30`)
/// whose length prefix tells us exactly how many bytes to read, so we frame it precisely rather
/// than guessing a buffer size (TLS records may split a single TSRequest across reads). The
/// framing — the length cap, the over-wide rejection, mid-frame reassembly — is pinned by the
/// `connect`-level tests against a loopback TLS server replying with crafted TSRequest bytes.
async fn read_ts_request(
    reader: &mut (impl AsyncRead + Unpin),
) -> Result<TsRequest, ConnectFailure> {
    let mut frame = Vec::with_capacity(64);
    // Tag + first length byte.
    let mut head = [0u8; 2];
    reader.read_exact(&mut head).await?;
    frame.extend_from_slice(&head);
    let content_len = if head[1] < 0x80 {
        // Short form: the length is the byte itself.
        head[1] as usize
    } else {
        // Long form: the low 7 bits give the number of big-endian length bytes that follow. Reject a
        // width that would overflow `usize` (no real TSRequest length needs more than 8 bytes).
        let n = (head[1] & 0x7f) as usize;
        if n > std::mem::size_of::<usize>() {
            return Err(nla_without_status(format!(
                "TSRequest BER length field uses {n} bytes; refusing to parse"
            )));
        }
        let mut len_bytes = vec![0u8; n];
        reader.read_exact(&mut len_bytes).await?;
        frame.extend_from_slice(&len_bytes);
        len_bytes
            .iter()
            .fold(0usize, |acc, &b| (acc << 8) | b as usize)
    };
    // Cap before allocating: a server-controlled length must not drive an unbounded allocation.
    if content_len > MAX_TS_REQUEST_LEN {
        return Err(nla_without_status(format!(
            "TSRequest length {content_len} exceeds the {MAX_TS_REQUEST_LEN}-byte cap"
        )));
    }
    let mut content = vec![0u8; content_len];
    reader.read_exact(&mut content).await?;
    frame.extend_from_slice(&content);
    TsRequest::from_buffer(&frame).map_err(nla_without_status)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
    use tokio::net::TcpListener;
    use tokio_rustls::{TlsAcceptor, TlsConnector};
    use tracing_test::traced_test;
    use trust::client_config;

    use justrdp::ClientInfoConfig;
    use justrdp_pdu::nego::SecurityProtocol;
    use justrdp_pdu::{client_info, gcc};

    static LOG_CAPTURE_INSTALLED_BEFORE_MAIN: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);

    /// Installs tracing-test's log capture as the global subscriber before the test harness
    /// starts any test thread, so no callsite can be registered while it is half installed
    /// (#535). The core's unit tests hold the same installer. `JUSTRDP_NO_LOG_CAPTURE` skips it,
    /// for the end-to-end baseline (#556), which times the session with no subscriber listening.
    #[ctor::ctor(unsafe)]
    fn install_log_capture() {
        if std::env::var_os("JUSTRDP_NO_LOG_CAPTURE").is_some() {
            return;
        }
        tracing_test::internal::INITIALIZED.call_once(|| {
            let writer =
                tracing_test::internal::MockWriter::new(tracing_test::internal::global_buf());
            let subscriber = tracing_test::internal::get_subscriber(writer, "trace");
            if tracing::dispatcher::set_global_default(subscriber).is_ok() {
                LOG_CAPTURE_INSTALLED_BEFORE_MAIN.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        });
    }

    #[test]
    fn the_log_capture_is_installed_before_main() {
        assert!(LOG_CAPTURE_INSTALLED_BEFORE_MAIN.load(std::sync::atomic::Ordering::SeqCst));
    }

    /// Checks that `expected` occurs in `lines` in order: each entry matches a later line than
    /// the one before it, by its target and every one of its fields as written
    /// (`reply="control"`, never the bare word). Returns the miss as `Err`, for `logs_assert`.
    /// The core's unit tests hold the same helper.
    fn records_in_order(lines: &[&str], expected: &[(&str, &[&str])]) -> Result<(), String> {
        let mut from = 0;
        for (target, fields) in expected {
            let hit = lines[from..].iter().position(|line| {
                line.contains(&format!("{target}:")) && fields.iter().all(|f| line.contains(f))
            });
            match hit {
                Some(offset) => from += offset + 1,
                None => {
                    return Err(format!(
                        "no `{target}` record with {fields:?} after record {from}; recorded:\n{}",
                        lines.join("\n")
                    ));
                }
            }
        }
        Ok(())
    }

    /// A full connect config for the tests: SSL|HYBRID|HYBRID_EX advertised, a modest GCC core,
    /// two static channels, and explicitly chosen early-capability flags (caller policy — set
    /// here, in the host layer, exactly as the anti-hardcode rule demands).
    fn test_config() -> ConnectConfig {
        let core = gcc::ClientCoreData {
            version: gcc::RDP_VERSION_10_12,
            desktop_width: 1280,
            desktop_height: 800,
            keyboard_layout: 0x0409,
            client_build: 1,
            client_name: "justrdp".to_string(),
            keyboard_type: gcc::KEYBOARD_TYPE_IBM_ENHANCED,
            keyboard_subtype: 0,
            keyboard_functional_keys_count: 12,
            ime_file_name: String::new(),
            post_beta2_color_depth: gcc::COLOR_DEPTH_8BPP,
            client_product_id: 1,
            serial_number: 0,
            high_color_depth: gcc::HIGH_COLOR_DEPTH_24BPP,
            supported_color_depths: gcc::SUPPORTED_COLOR_DEPTH_24BPP
                | gcc::SUPPORTED_COLOR_DEPTH_16BPP
                | gcc::SUPPORTED_COLOR_DEPTH_32BPP,
            early_capability_flags: gcc::ClientEarlyCapabilityFlags::SUPPORT_ERR_INFO_PDU
                | gcc::ClientEarlyCapabilityFlags::SUPPORT_DYN_VC_GFX_PROTOCOL
                | gcc::ClientEarlyCapabilityFlags::SUPPORT_SKIP_CHANNELJOIN,
            dig_product_id: String::new(),
            connection_type: gcc::CONNECTION_TYPE_LAN,
            // Overwritten by the machine with the negotiated protocol.
            server_selected_protocol: SecurityProtocol::from_bits(0),
        };
        ConnectConfig {
            requested: SecurityProtocol::SSL
                | SecurityProtocol::HYBRID
                | SecurityProtocol::HYBRID_EX,
            correlation_id: None,
            capabilities: justrdp_pdu::capability::default_client_capabilities(&core),
            core,
            security: gcc::ClientSecurityData::default(),
            channels: vec![
                gcc::ChannelDef::new("cliprdr", gcc::CHANNEL_OPTION_INITIALIZED).unwrap(),
                gcc::ChannelDef::new("drdynvc", gcc::CHANNEL_OPTION_INITIALIZED).unwrap(),
            ],
            client_info: ClientInfoConfig {
                flags: client_info::ClientInfoFlags::MOUSE
                    | client_info::ClientInfoFlags::AUTOLOGON
                    | client_info::ClientInfoFlags::LOGON_NOTIFY
                    | client_info::ClientInfoFlags::LOGON_ERRORS
                    | client_info::ClientInfoFlags::MOUSE_HAS_WHEEL,
                domain: String::new(),
                username: "rdptest".to_string(),
                alternate_shell: String::new(),
                work_dir: String::new(),
                address_family: client_info::ADDRESS_FAMILY_INET,
                client_address: "192.168.136.1".to_string(),
                client_dir: String::new(),
                timezone: client_info::TimezoneInfo::utc(),
                session_id: 0,
                performance_flags: 0x7,
                reconnect_cookie: None,
            },
            license: justrdp::LicenseConfig {
                entropy: generate_license_entropy().expect("OS RNG"),
                platform_id: justrdp_pdu::license::PLATFORM_ID_NT_POST_52_MICROSOFT,
                hardware_id: [0x4A55_5354, 0x5244_5001, 0, 0], // "JUST","RDP\1" — arbitrary
            },
            persistent_bitmaps: Vec::new(),
            standard_security: None,
        }
    }

    /// A captured X.224 Connection Confirm carrying an 8-byte RDP negotiation structure.
    fn confirm_frame(nego: [u8; 8]) -> Vec<u8> {
        let mut cc = vec![0x0E, 0xD0, 0x00, 0x00, 0x00, 0x00, 0x00];
        cc.extend_from_slice(&nego);
        justrdp_pdu::tpkt::encode(&cc).unwrap()
    }

    fn server_config(cert: CertificateDer<'static>, key_pkcs8: Vec<u8>) -> rustls::ServerConfig {
        server_config_on(
            rustls::crypto::aws_lc_rs::default_provider(),
            rustls::DEFAULT_VERSIONS,
            cert,
            key_pkcs8,
        )
    }

    fn server_config_on(
        provider: rustls::crypto::CryptoProvider,
        versions: &[&'static rustls::SupportedProtocolVersion],
        cert: CertificateDer<'static>,
        key_pkcs8: Vec<u8>,
    ) -> rustls::ServerConfig {
        rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(versions)
            .expect("the provider supports the requested TLS protocol versions")
            .with_no_client_auth()
            .with_single_cert(
                vec![cert],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pkcs8)),
            )
            .expect("self-signed cert and matching key form a valid single-cert config")
    }

    /// Dummy credentials for the loopback mock tests. The mocks fail before or at the NLA boundary
    /// (they do not speak CredSSP), so the values never authenticate — they only satisfy the
    /// `connect` signature. The real-VM test supplies live credentials from the environment.
    fn test_credentials() -> Credentials {
        Credentials {
            username: "test".to_string(),
            password: "test".to_string().into(),
            domain: None,
        }
    }

    #[test]
    fn credentials_password_is_zeroized_on_drop() {
        fn zeroized_on_drop<T: zeroize::ZeroizeOnDrop>(_: &T) {}
        zeroized_on_drop(&test_credentials().password);
    }

    /// [`connect`] with the explicit accept-any opt-in the mock-server tests need: the mocks
    /// present a throwaway self-signed cert no trust store contains, so getting *past* the TLS
    /// stage means deliberately choosing [`TrustPolicy::DangerAcceptAny`] (issue #36 — the
    /// default policy would, correctly, refuse these servers; that refusal has its own test).
    async fn connect_danger(
        server: impl Into<ServerAddr>,
        config: ConnectConfig,
        credentials: Credentials,
        on_stage: impl FnMut(&str),
    ) -> Result<ConnectOutcome, ConnectFailure> {
        let options = ConnectOptions {
            trust: TrustPolicy::DangerAcceptAny,
            ..ConnectOptions::default()
        };
        connect_with_options(server, config, credentials, on_stage, options).await
    }

    /// Spawn a one-shot mock RDP server on loopback: it reads the client's plaintext Connection
    /// Request, replies with a Connection Confirm carrying `nego`, runs the TLS handshake with a
    /// throwaway self-signed cert, then reads one byte and drops the connection. It deliberately does
    /// **not** speak CredSSP, so the client reaches the `nla-credssp` stage and then fails there —
    /// which is exactly what lets these tests assert the TLS→NLA handoff without a real NTLM peer.
    async fn mock_tls_server(nego: [u8; 8]) -> SocketAddr {
        mock_tls_server_returning_cert(nego).await.0
    }

    /// [`mock_tls_server`], but also returns the DER of the self-signed cert the mock presents —
    /// the TOFU tests compute the expected `subjectPublicKey` pin from it.
    async fn mock_tls_server_returning_cert(nego: [u8; 8]) -> (SocketAddr, Vec<u8>) {
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert = ck.cert.der().clone();
        let cert_der = cert.as_ref().to_vec();
        let key = ck.signing_key.serialize_der();
        let (addr, _) = mock_tls_server_observing(server_config(cert, key), nego, |_| ()).await;
        (addr, cert_der)
    }

    async fn mock_tls_server_observing<T: Send + 'static>(
        config: rustls::ServerConfig,
        nego: [u8; 8],
        observe: impl FnOnce(&rustls::ServerConnection) -> T + Send + 'static,
    ) -> (SocketAddr, tokio::sync::oneshot::Receiver<T>) {
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let (observed_tx, observed_rx) = tokio::sync::oneshot::channel();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut scratch = [0u8; 64];
            let _ = sock.read(&mut scratch).await.unwrap(); // drain the plaintext Connection Request
            sock.write_all(&confirm_frame(nego)).await.unwrap(); // plaintext Connection Confirm
            let Ok(mut tls) = acceptor.accept(sock).await else {
                return; // the client (correctly) refused the cert — nothing more to serve
            };
            let _ = observed_tx.send(observe(tls.get_ref().1));
            let mut buf = [0u8; 1];
            let _ = tls.read(&mut buf).await; // read one byte of the first TSRequest, then drop → close
        });
        (addr, observed_rx)
    }

    /// Issue #357: a config the core cannot honour is refused before the TCP dial — the
    /// listener never sees a connection, so no byte was sent.
    #[tokio::test]
    async fn an_unhonourable_config_is_refused_before_dialing() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut config = test_config();
        config.core.early_capability_flags = gcc::ClientEarlyCapabilityFlags::SUPPORT_ERR_INFO_PDU
            | gcc::ClientEarlyCapabilityFlags::SUPPORT_HEART_BEAT_PDU;
        let mut stages = Vec::new();
        let err = connect(addr, config, test_credentials(), |s| {
            stages.push(s.to_string())
        })
        .await
        .expect_err("the config is refused");
        assert!(
            matches!(
                &err,
                ConnectFailure::Config(justrdp::ConnectConfigError::EarlyCapabilityFlags(bits))
                    if *bits == gcc::ClientEarlyCapabilityFlags::SUPPORT_HEART_BEAT_PDU
            ),
            "got {err:?}"
        );
        assert!(stages.is_empty(), "no stage was entered: {stages:?}");
        assert!(
            tokio::time::timeout(Duration::from_millis(300), listener.accept())
                .await
                .is_err(),
            "the listener must see no connection"
        );

        // The same address with the test config connects to the listener: the window above
        // can observe a dial.
        let dial = tokio::spawn(connect(addr, test_config(), test_credentials(), |_| {}));
        assert!(
            tokio::time::timeout(Duration::from_secs(5), listener.accept())
                .await
                .is_ok(),
            "an honourable config dials"
        );
        dial.abort();
    }

    #[tokio::test]
    async fn configure_session_socket_enables_tcp_nodelay() {
        // The session socket carries tiny interactive input PDUs (~10-20 bytes). Nagle + the
        // server's delayed ACK would hold such writes for ~40-200 ms, landing on input latency
        // (issue #82). `configure_session_socket` is the connect-level seam that disables Nagle;
        // assert the effect directly on a freshly dialed loopback socket.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let s = TcpStream::connect(addr).await.unwrap();

        // Precondition: tokio inherits the OS default, which is Nagle enabled (nodelay == false).
        assert!(
            !s.nodelay().unwrap(),
            "precondition: a freshly dialed socket should have Nagle enabled (the bug #82 fixes)"
        );

        configure_session_socket(&s).unwrap();

        assert!(
            s.nodelay().unwrap(),
            "configure_session_socket must set TCP_NODELAY on the session socket"
        );
    }

    #[tokio::test]
    async fn connect_progresses_through_tls_into_nla() {
        // The mock completes X.224 + TLS but does not speak CredSSP. What we assert is the handoff:
        // the adapter extracts the server key, advances into `nla-credssp`, and only *then* fails —
        // proving TLS completed and the machine entered NLA before the (unauthenticatable) mock
        // closed the connection.
        let addr = mock_tls_server([0x02, 0x00, 0x08, 0x00, 0x02, 0x00, 0x00, 0x00]).await;

        let mut stages = Vec::new();
        let err = connect_danger(addr, test_config(), test_credentials(), |s| {
            stages.push(s.to_string())
        })
        .await
        .unwrap_err();

        // TLS completed and the machine entered NLA before failing...
        assert_eq!(
            stages,
            vec![
                "tcp-connect",
                "x224-negotiate",
                "tls-handshake",
                "nla-credssp"
            ]
        );
        // ...and the failure is at the NLA boundary (the mock closed instead of returning a
        // TSRequest), not a TLS- or negotiation-level failure.
        assert!(
            matches!(err, ConnectFailure::Io(_) | ConnectFailure::Nla { .. }),
            "expected an NLA-stage failure, got {err:?}"
        );
    }

    #[tokio::test]
    #[traced_test]
    async fn connect_logs_stage_transitions_through_nla() {
        let addr = mock_tls_server([0x02, 0x00, 0x08, 0x00, 0x02, 0x00, 0x00, 0x00]).await;
        // Fails at the NLA boundary (no real NTLM peer); we only care about the logged transitions.
        let _ = connect_danger(addr, test_config(), test_credentials(), |_| {}).await;

        // Every connect stage through NLA is named in the debug logs (criterion 14: observable
        // transitions)...
        assert!(logs_contain("tcp-connect"), "tcp-connect stage not logged");
        assert!(
            logs_contain("x224-negotiate"),
            "x224-negotiate stage not logged"
        );
        assert!(
            logs_contain("tls-handshake"),
            "tls-handshake stage not logged"
        );
        assert!(logs_contain("nla-credssp"), "nla-credssp stage not logged");
        // ...and byte counts are logged for the plaintext bytes written and read.
        assert!(logs_contain("bytes="), "byte counts not logged");
    }

    /// A capture appends rather than truncates, because one session is many socket reads and a
    /// truncating writer would leave the last chunk alone — which still looks like a file. Both
    /// captures route through here, so both get the rule.
    ///
    /// **Two things this cannot see, measured rather than assumed.**
    ///
    /// The empty-path half holds with the `is_empty` guard *removed* — `OpenOptions::open("")`
    /// errors and the error is swallowed, so the two behaviours never differ at this call site.
    /// The assertion pins the behaviour callers depend on and says nothing about the guard,
    /// which is explicitness rather than mechanism. Deleting it would rest the rule on an OS
    /// error staying an error.
    ///
    /// And it does not reach [`feed_session`], so **nothing offline proves the session read path
    /// captures at all**: removing `capture_session_chunk` from that funnel leaves this green.
    /// The evidence is the real-VM run that produced
    /// `crates/justrdp-pdu/tests/fixtures/session/`, which is `#[ignore]`d — and the funnel
    /// itself, which exists so the call cannot be omitted by a new read site (#308).
    #[test]
    fn a_capture_appends_and_an_empty_path_writes_nothing() {
        let dir = std::env::temp_dir().join(format!("justrdp-capture-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("scratch dir");
        let path = dir.join("capture.bin");
        let _ = std::fs::remove_file(&path);
        let name = path.to_str().expect("utf-8 path");

        append_to(name, &[1, 2, 3]);
        append_to(name, &[4, 5]);
        assert_eq!(
            std::fs::read(&path).expect("the capture exists"),
            vec![1, 2, 3, 4, 5],
            "the second chunk must follow the first, not replace it"
        );

        let before = std::fs::read_dir(&dir).unwrap().count();
        append_to("", &[9, 9, 9]);
        let after = std::fs::read_dir(&dir).unwrap().count();
        assert_eq!(before, after, "an empty path must create nothing");
        assert_eq!(
            std::fs::read(&path).expect("the capture exists"),
            vec![1, 2, 3, 4, 5],
            "and must not touch an existing capture either"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_default_trust_policy_is_chain_validation() {
        // The "cannot silently ship" guard from #36: the default-constructed options must perform
        // real chain validation. If the default ever regresses to accept-any, this is the tripwire.
        assert!(matches!(TrustPolicy::default(), TrustPolicy::Chain));
        assert!(matches!(
            ConnectOptions::default().trust,
            TrustPolicy::Chain
        ));
    }

    #[test]
    fn the_default_handshake_offers_the_hybrid_group_first() {
        use rustls::NamedGroup;
        let policies = [
            TrustPolicy::Chain,
            TrustPolicy::Tofu(Arc::new(MemoryPinStore::default())),
            TrustPolicy::DangerAcceptAny,
        ];
        let defaults = [
            ("ConnectOptions", ConnectOptions::default().crypto_provider),
            ("GatewayOptions", GatewayOptions::default().crypto_provider),
        ];
        for (options, provider) in &defaults {
            for policy in &policies {
                let config = client_config(policy, "localhost", provider).unwrap();
                let offered: Vec<NamedGroup> = config
                    .crypto_provider()
                    .kx_groups
                    .iter()
                    .map(|g| g.name())
                    .collect();
                assert_eq!(
                    offered,
                    [
                        NamedGroup::X25519MLKEM768,
                        NamedGroup::X25519,
                        NamedGroup::secp256r1,
                        NamedGroup::secp384r1,
                    ],
                    "{options}, {policy:?}"
                );
            }
        }
    }

    #[tokio::test]
    async fn connect_rejects_an_untrusted_certificate_by_default() {
        // The mock presents a throwaway self-signed cert no trust store contains. The default
        // policy must fail the handshake itself — the connect never reaches NLA, so the
        // credentials are never exposed to an unauthenticated peer.
        let addr = mock_tls_server([0x02, 0x00, 0x08, 0x00, 0x02, 0x00, 0x00, 0x00]).await;

        let mut stages = Vec::new();
        let err = connect(addr, test_config(), test_credentials(), |s| {
            stages.push(s.to_string())
        })
        .await
        .unwrap_err();

        assert!(
            matches!(err, ConnectFailure::TlsHandshake { .. }),
            "expected a TLS trust failure, got {err:?}"
        );
        assert!(
            !stages.contains(&"nla-credssp".to_string()),
            "an untrusted certificate must never reach the NLA stage"
        );
    }

    #[tokio::test]
    async fn tofu_stores_the_pin_on_first_connect_and_proceeds() {
        // First contact: the store has no pin for this host, so TOFU trusts the presented key,
        // persists it, and lets the connect proceed (the mock then fails at NLA as always).
        let (addr, cert_der) =
            mock_tls_server_returning_cert([0x02, 0x00, 0x08, 0x00, 0x02, 0x00, 0x00, 0x00]).await;
        let store = Arc::new(MemoryPinStore::default());
        let options = ConnectOptions {
            trust: TrustPolicy::Tofu(store.clone()),
            ..ConnectOptions::default()
        };

        let mut stages = Vec::new();
        let _ = connect_with_options(
            addr,
            test_config(),
            test_credentials(),
            |s| stages.push(s.to_string()),
            options,
        )
        .await;

        assert!(
            stages.contains(&"nla-credssp".to_string()),
            "first-use TOFU must let the connect proceed past TLS, got {stages:?}"
        );
        // The stored pin is exactly the cert's inner subjectPublicKey — the same material
        // CredSSP binds to, extracted by the same function.
        let expected = justrdp::tls::extract_subject_public_key(&cert_der).unwrap();
        assert_eq!(store.lookup("127.0.0.1").unwrap(), Some(expected));
    }

    #[tokio::test]
    async fn tofu_accepts_an_unchanged_key_on_reconnect() {
        let (addr, cert_der) =
            mock_tls_server_returning_cert([0x02, 0x00, 0x08, 0x00, 0x02, 0x00, 0x00, 0x00]).await;
        let store = Arc::new(MemoryPinStore::default());
        let pin = justrdp::tls::extract_subject_public_key(&cert_der).unwrap();
        store.store("127.0.0.1", &pin).unwrap();
        let options = ConnectOptions {
            trust: TrustPolicy::Tofu(store),
            ..ConnectOptions::default()
        };

        let mut stages = Vec::new();
        let _ = connect_with_options(
            addr,
            test_config(),
            test_credentials(),
            |s| stages.push(s.to_string()),
            options,
        )
        .await;

        assert!(
            stages.contains(&"nla-credssp".to_string()),
            "an unchanged pinned key must connect, got {stages:?}"
        );
    }

    #[tokio::test]
    async fn tofu_rejects_a_changed_server_key() {
        // The store already pins a *different* key for this host — the situation TOFU exists to
        // catch (a MITM, or a silently reinstalled server). The handshake must fail with a typed
        // error that names the host and both key fingerprints, and never reach NLA.
        let (addr, cert_der) =
            mock_tls_server_returning_cert([0x02, 0x00, 0x08, 0x00, 0x02, 0x00, 0x00, 0x00]).await;
        let store = Arc::new(MemoryPinStore::default());
        let pinned: &[u8] = b"not-the-key-the-server-presents";
        store.store("127.0.0.1", pinned).unwrap();
        let options = ConnectOptions {
            trust: TrustPolicy::Tofu(store.clone()),
            ..ConnectOptions::default()
        };

        let mut stages = Vec::new();
        let err = connect_with_options(
            addr,
            test_config(),
            test_credentials(),
            |s| stages.push(s.to_string()),
            options,
        )
        .await
        .unwrap_err();

        let ConnectFailure::TlsHandshake { reason, .. } = &err else {
            panic!("expected a TLS trust failure, got {err:?}");
        };
        // The error names the host and both SHA-256 fingerprints, so a host application can
        // show the user exactly what changed.
        let presented = justrdp::tls::extract_subject_public_key(&cert_der).unwrap();
        assert!(reason.contains("127.0.0.1"), "no host in: {reason}");
        assert!(
            reason.contains(&pin_fingerprint(pinned)),
            "no pinned fingerprint in: {reason}"
        );
        assert!(
            reason.contains(&pin_fingerprint(&presented)),
            "no presented fingerprint in: {reason}"
        );
        assert!(
            !stages.contains(&"nla-credssp".to_string()),
            "a changed key must never reach the NLA stage"
        );
        // And the pin is NOT silently overwritten — the stored key stays the old one.
        assert_eq!(store.lookup("127.0.0.1").unwrap(), Some(pinned.to_vec()));
    }

    #[derive(Debug)]
    struct RecordingDecider {
        decision: TrustDecision,
        wait: Option<Duration>,
        seen: std::sync::Mutex<Vec<PresentedCertificate>>,
    }

    impl RecordingDecider {
        fn new(decision: TrustDecision) -> Arc<Self> {
            Arc::new(Self {
                decision,
                wait: None,
                seen: std::sync::Mutex::new(Vec::new()),
            })
        }

        fn seen(&self) -> Vec<PresentedCertificate> {
            self.seen.lock().unwrap().clone()
        }
    }

    impl TrustDecider for RecordingDecider {
        fn decide(&self, certificate: PresentedCertificate) -> DecisionFuture<'_> {
            Box::pin(async move {
                self.seen.lock().unwrap().push(certificate);
                if let Some(wait) = self.wait {
                    tokio::time::pause();
                    tokio::time::sleep(wait).await;
                    tokio::time::resume();
                }
                self.decision
            })
        }
    }

    fn decider_options(decider: Arc<RecordingDecider>) -> ConnectOptions {
        ConnectOptions {
            trust: TrustPolicy::Decider(decider),
            ..ConnectOptions::default()
        }
    }

    async fn mock_tls_server_first_read(
        config: rustls::ServerConfig,
        nego: [u8; 8],
    ) -> (SocketAddr, tokio::sync::oneshot::Receiver<usize>) {
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let (read_tx, read_rx) = tokio::sync::oneshot::channel();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut scratch = [0u8; 64];
            let _ = sock.read(&mut scratch).await.unwrap();
            sock.write_all(&confirm_frame(nego)).await.unwrap();
            let Ok(mut tls) = acceptor.accept(sock).await else {
                return;
            };
            let mut buf = [0u8; 1];
            let _ = read_tx.send(tls.read(&mut buf).await.unwrap_or(0));
        });
        (addr, read_rx)
    }

    const HYBRID_EX_CONFIRM: [u8; 8] = [0x02, 0x00, 0x08, 0x00, 0x08, 0x00, 0x00, 0x00];

    #[tokio::test]
    async fn a_host_that_accepts_a_self_signed_certificate_reaches_nla() {
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_der = ck.cert.der().as_ref().to_vec();
        let config = server_config(ck.cert.der().clone(), ck.signing_key.serialize_der());
        let (addr, first_read) = mock_tls_server_first_read(config, HYBRID_EX_CONFIRM).await;
        let decider = RecordingDecider::new(TrustDecision::Accept);

        let mut stages = Vec::new();
        let _ = connect_with_options(
            addr,
            test_config(),
            test_credentials(),
            |s| stages.push(s.to_string()),
            decider_options(decider.clone()),
        )
        .await;

        assert_eq!(
            stages,
            [
                "tcp-connect",
                "x224-negotiate",
                "tls-handshake",
                "nla-credssp"
            ]
        );
        assert!(first_read.await.unwrap() > 0, "CredSSP wrote to the server");
        let seen = decider.seen();
        assert_eq!(seen.len(), 1, "{seen:?}");
        assert_eq!(seen[0].host, "127.0.0.1");
        assert_eq!(seen[0].port, addr.port());
        let CertificateKind::Tls { chain, verdict } = &seen[0].kind else {
            panic!("a TLS certificate: {seen:?}");
        };
        assert_eq!(chain, &[cert_der]);
        assert!(
            matches!(verdict, ChainVerdict::Refused { reason } if !reason.is_empty()),
            "{verdict:?}"
        );
    }

    #[tokio::test]
    async fn a_host_that_refuses_ends_the_connect_in_tls_handshake() {
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let config = server_config(ck.cert.der().clone(), ck.signing_key.serialize_der());
        let (addr, first_read) = mock_tls_server_first_read(config, HYBRID_EX_CONFIRM).await;
        let decider = RecordingDecider::new(TrustDecision::Refuse);

        let mut stages = Vec::new();
        let err = connect_with_options(
            addr,
            test_config(),
            test_credentials(),
            |s| stages.push(s.to_string()),
            decider_options(decider.clone()),
        )
        .await
        .map(|_| ())
        .unwrap_err();

        let ConnectFailure::TlsHandshake {
            reason,
            refused_by_host: true,
        } = &err
        else {
            panic!("a refusal by the host: {err:?}");
        };
        assert!(reason.contains("host refused"), "{reason}");
        assert_eq!(stages.last().map(String::as_str), Some("tls-handshake"));
        assert_eq!(decider.seen().len(), 1);
        assert_eq!(first_read.await.unwrap(), 0, "nothing was written over TLS");

        let chain = connect(
            mock_tls_server(HYBRID_EX_CONFIRM).await,
            test_config(),
            test_credentials(),
            |_| {},
        )
        .await
        .map(|_| ())
        .unwrap_err();
        assert!(
            matches!(
                chain,
                ConnectFailure::TlsHandshake {
                    refused_by_host: false,
                    ..
                }
            ),
            "{chain:?}"
        );
    }

    #[tokio::test]
    async fn a_server_without_the_certificates_key_fails_before_the_host_is_asked() {
        let presented = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let other = rcgen::KeyPair::generate().unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let signing_key = provider
            .key_provider
            .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                other.serialize_der(),
            )))
            .unwrap();
        let certified =
            rustls::sign::CertifiedKey::new(vec![presented.cert.der().clone()], signing_key);
        assert!(certified.keys_match().is_err(), "the key is not the cert's");
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(Arc::new(
                certified,
            ))));
        let (addr, _) = mock_tls_server_first_read(config, HYBRID_EX_CONFIRM).await;
        let decider = RecordingDecider::new(TrustDecision::Accept);

        let err = connect_with_options(
            addr,
            test_config(),
            test_credentials(),
            |_| {},
            decider_options(decider.clone()),
        )
        .await
        .map(|_| ())
        .unwrap_err();

        assert!(
            matches!(
                &err,
                ConnectFailure::TlsHandshake {
                    refused_by_host: false,
                    ..
                }
            ),
            "{err:?}"
        );
        assert_eq!(decider.seen(), [], "the host was not asked");
    }

    #[tokio::test]
    async fn a_decider_slower_than_the_stage_timeout_does_not_time_the_stage_out() {
        let addr = mock_tls_server(HYBRID_EX_CONFIRM).await;
        let stage = ConnectTimeouts::default().stage;
        let decider = Arc::new(RecordingDecider {
            decision: TrustDecision::Accept,
            wait: Some(stage * 10),
            seen: std::sync::Mutex::new(Vec::new()),
        });

        let mut stages = Vec::new();
        let result = connect_with_options(
            addr,
            test_config(),
            test_credentials(),
            |s| stages.push(s.to_string()),
            decider_options(decider.clone()),
        )
        .await
        .map(|_| ());

        assert_eq!(decider.seen().len(), 1);
        assert!(
            !matches!(result, Err(ConnectFailure::Timeout { .. })),
            "{result:?}"
        );
        assert_eq!(stages.last().map(String::as_str), Some("nla-credssp"));
    }

    #[tokio::test]
    async fn a_host_that_accepts_after_the_server_dropped_fails_in_nla() {
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(server_config(
            ck.cert.der().clone(),
            ck.signing_key.serialize_der(),
        )));
        let dropped = Arc::new(tokio::sync::Notify::new());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let notify = dropped.clone();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut scratch = [0u8; 64];
            let _ = sock.read(&mut scratch).await.unwrap();
            sock.write_all(&confirm_frame(HYBRID_EX_CONFIRM))
                .await
                .unwrap();
            let tls = acceptor.accept(sock).await.unwrap();
            drop(tls);
            notify.notify_one();
        });

        #[derive(Debug)]
        struct AfterDrop(Arc<tokio::sync::Notify>);
        impl TrustDecider for AfterDrop {
            fn decide(&self, _: PresentedCertificate) -> DecisionFuture<'_> {
                Box::pin(async move {
                    self.0.notified().await;
                    TrustDecision::Accept
                })
            }
        }

        let mut stages = Vec::new();
        let err = connect_with_options(
            addr,
            test_config(),
            test_credentials(),
            |s| stages.push(s.to_string()),
            ConnectOptions {
                trust: TrustPolicy::Decider(Arc::new(AfterDrop(dropped))),
                ..ConnectOptions::default()
            },
        )
        .await
        .map(|_| ())
        .unwrap_err();

        assert_eq!(stages.last().map(String::as_str), Some("nla-credssp"));
        assert!(matches!(err, ConnectFailure::Io(_)), "{err:?}");
    }

    #[tokio::test]
    async fn a_host_decides_standard_rdp_securitys_certificate() {
        let (addr, _) = session_active_server(None).await;
        let accept = RecordingDecider::new(TrustDecision::Accept);
        let mut stages = Vec::new();
        connect_with_options(
            addr,
            session_active_config(true),
            test_credentials(),
            |s| stages.push(s.to_string()),
            decider_options(accept.clone()),
        )
        .await
        .unwrap();
        assert_eq!(stages.last().map(String::as_str), Some("session-active"));
        let seen = accept.seen();
        assert_eq!(seen.len(), 1, "{seen:?}");
        assert_eq!(
            (seen[0].host.as_str(), seen[0].port),
            ("127.0.0.1", addr.port())
        );
        assert_eq!(
            seen[0].kind,
            CertificateKind::StandardRdpSecurity {
                certificate: session_active_certificate(),
            }
        );

        let (addr, _) = session_active_server(None).await;
        let refuse = RecordingDecider::new(TrustDecision::Refuse);
        let err = connect_with_options(
            addr,
            session_active_config(true),
            test_credentials(),
            |_| {},
            decider_options(refuse.clone()),
        )
        .await
        .map(|_| ())
        .unwrap_err();
        let ConnectFailure::ServerCertificateRefused { reason } = &err else {
            panic!("the certificate refused: {err:?}");
        };
        assert!(reason.contains("host refused"), "{reason}");
        assert_eq!(refuse.seen().len(), 1);
    }

    #[tokio::test]
    async fn a_host_decides_the_gateways_certificate() {
        let (target, _) = mock_credssp_server("test", "test", Duration::ZERO).await;
        let gateway = relay_gateway().await;
        let accept = RecordingDecider::new(TrustDecision::Accept);
        let tunnel = open_gateway(
            gateway,
            gateway_config(target),
            |_| {},
            async |_: &str| false,
            GatewayOptions {
                trust: TrustPolicy::Decider(accept.clone()),
                ..GatewayOptions::default()
            },
        )
        .await;
        assert!(tunnel.is_ok(), "{:?}", tunnel.map(|_| ()));
        let seen = accept.seen();
        assert_eq!(seen.len(), 1, "{seen:?}");
        assert_eq!(
            (seen[0].host.as_str(), seen[0].port),
            ("127.0.0.1", gateway.port())
        );
        assert!(
            matches!(
                &seen[0].kind,
                CertificateKind::Tls {
                    verdict: ChainVerdict::Refused { .. },
                    chain,
                } if chain.len() == 1
            ),
            "{seen:?}"
        );

        let gateway = relay_gateway().await;
        let refuse = RecordingDecider::new(TrustDecision::Refuse);
        let failure = open_gateway(
            gateway,
            gateway_config(target),
            |_| {},
            async |_: &str| false,
            GatewayOptions {
                trust: TrustPolicy::Decider(refuse.clone()),
                ..GatewayOptions::default()
            },
        )
        .await
        .map(|_| ())
        .unwrap_err();
        assert_eq!(failure.stage, "gateway-tls-handshake");
        assert!(
            matches!(
                &failure.kind,
                GatewayFailureKind::Tls {
                    refused_by_host: true,
                    reason,
                } if reason.contains("host refused")
            ),
            "{failure:?}"
        );
        assert_eq!(refuse.seen().len(), 1);

        let chain = open_gateway(
            relay_gateway().await,
            gateway_config(target),
            |_| {},
            async |_: &str| false,
            GatewayOptions::default(),
        )
        .await
        .map(|_| ())
        .unwrap_err();
        assert!(
            matches!(
                chain.kind,
                GatewayFailureKind::Tls {
                    refused_by_host: false,
                    ..
                }
            ),
            "{chain:?}"
        );
    }

    #[tokio::test]
    #[ignore = "requires the live RDP test VM at 192.168.136.136:3389"]
    async fn the_vm_drops_a_connection_left_idle_after_tls() {
        vm::with_self_ending_vm_session(|vm| async move {
            let mut tcp = TcpStream::connect(vm.addr()).await.unwrap();
            let mut machine = ConnectStateMachine::new(test_config()).unwrap();
            let mut queue: VecDeque<Action> = machine.start().into();
            let mut buf = [0u8; 4096];
            'x224: loop {
                while let Some(action) = queue.pop_front() {
                    match action {
                        Action::Connect => queue.extend(machine.process(Event::Connected)),
                        Action::WriteBytes(bytes) => tcp.write_all(&bytes).await.unwrap(),
                        Action::StartTls { .. } => break 'x224,
                        other => panic!("before TLS: {other:?}"),
                    }
                }
                let n = tcp.read(&mut buf).await.unwrap();
                assert!(n > 0, "the VM closed during X.224");
                queue.extend(machine.process(Event::Received(&buf[..n])));
            }
            let host = vm.addr().ip().to_string();
            let connector = TlsConnector::from(Arc::new(
                client_config(
                    &TrustPolicy::DangerAcceptAny,
                    &host,
                    &trust::default_crypto_provider(),
                )
                .unwrap(),
            ));
            let mut tls = connector
                .connect(ServerName::try_from(host).unwrap(), tcp)
                .await
                .unwrap();
            let bound = Duration::from_secs(600);
            let started = tokio::time::Instant::now();
            let read = tokio::time::timeout(bound, tls.read(&mut buf)).await;
            let elapsed = started.elapsed();
            eprintln!("after TLS, before CredSSP: {read:?} after {elapsed:?}");
            let Ok(read) = read else {
                panic!("the VM kept the connection past {bound:?}");
            };
            assert!(matches!(read, Ok(0) | Err(_)), "{read:?}");
        })
        .await;
    }

    #[tokio::test]
    #[ignore = "requires the live RDP test VM at 192.168.136.136:3389 and JUSTRDP_TEST_* env vars"]
    async fn a_host_that_accepts_after_the_vm_dropped_the_connection_fails_in_nla() {
        #[derive(Debug)]
        struct Late(Duration);
        impl TrustDecider for Late {
            fn decide(&self, _: PresentedCertificate) -> DecisionFuture<'_> {
                Box::pin(async move {
                    tokio::time::sleep(self.0).await;
                    TrustDecision::Accept
                })
            }
        }
        let wait = std::env::var("JUSTRDP_TLS_IDLE_WAIT_SECS")
            .map(|secs| Duration::from_secs(secs.parse().expect("whole seconds")))
            .unwrap_or(VM_KEEPS_AN_IDLE_TLS_CONNECTION_FOR + Duration::from_secs(15));
        with_vm_session(|vm| async move {
            let mut stages = Vec::new();
            let err = vm
                .try_connect_with_options(
                    test_config(),
                    |s| stages.push(s.to_string()),
                    ConnectOptions {
                        trust: TrustPolicy::Decider(Arc::new(Late(wait))),
                        ..ConnectOptions::default()
                    },
                )
                .await
                .map(|_| ())
                .unwrap_err();
            eprintln!("stages: {stages:?}; failure: {err:?}");
            assert_eq!(stages.last().map(String::as_str), Some("nla-credssp"));
            assert!(matches!(err, ConnectFailure::Io(_)), "{err:?}");
        })
        .await;
    }

    const VM_KEEPS_AN_IDLE_TLS_CONNECTION_FOR: Duration = Duration::from_secs(90);

    #[test]
    fn server_addr_from_socket_addr_is_the_ip_literal() {
        // The SocketAddr conversion is the legacy identity: host = IP literal, so SNI and SPN
        // carry the IP — exactly the pre-ServerAddr behavior.
        let sa: SocketAddr = "192.0.2.7:3389".parse().unwrap();
        assert_eq!(ServerAddr::from(sa), ServerAddr::new("192.0.2.7", 3389));
        assert_eq!(credssp_spn(&ServerAddr::from(sa).host), "TERMSRV/192.0.2.7");
    }

    #[test]
    fn credssp_spn_uses_the_host_as_dialed() {
        // Hostname in, hostname out: the SPN form Kerberos requires (#45).
        let server = ServerAddr::new("vm.example.test", 3389);
        assert_eq!(credssp_spn(&server.host), "TERMSRV/vm.example.test");
    }

    /// Like `mock_tls_server`, but also reports the SNI the client's ClientHello carried (or
    /// `None` — rustls omits the SNI extension for IP-literal server names per RFC 6066).
    async fn mock_tls_server_reporting_sni(
        nego: [u8; 8],
    ) -> (SocketAddr, tokio::sync::oneshot::Receiver<Option<String>>) {
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let config = server_config(ck.cert.der().clone(), ck.signing_key.serialize_der());
        mock_tls_server_observing(config, nego, |conn| conn.server_name().map(str::to_owned)).await
    }

    #[tokio::test]
    async fn connect_by_hostname_sends_dns_sni() {
        // Dialing by name must put the *name* in the TLS ClientHello SNI — not the IP it resolved
        // to. The mock observes the SNI from its accepted ServerConnection.
        let (addr, sni_rx) =
            mock_tls_server_reporting_sni([0x02, 0x00, 0x08, 0x00, 0x02, 0x00, 0x00, 0x00]).await;
        let server = ServerAddr::new("localhost", addr.port());

        let mut stages = Vec::new();
        let _ = connect_danger(server, test_config(), test_credentials(), |s| {
            stages.push(s.to_string())
        })
        .await;

        // The handshake completed with a DNS-name SNI...
        assert_eq!(sni_rx.await.unwrap().as_deref(), Some("localhost"));
        // ...and the connect drove through TLS into NLA before the mock dropped the session,
        // proving hostname dialing (DNS resolution included) works end-to-end.
        assert!(
            stages.contains(&"nla-credssp".to_string()),
            "expected to reach nla-credssp, got {stages:?}"
        );
    }

    #[tokio::test]
    async fn connect_by_socket_addr_sends_no_dns_sni() {
        // The IP path is unchanged: an IP-literal ServerName yields no SNI extension (RFC 6066
        // forbids literal IPs there), which is what the server observes as `None`.
        let (addr, sni_rx) =
            mock_tls_server_reporting_sni([0x02, 0x00, 0x08, 0x00, 0x02, 0x00, 0x00, 0x00]).await;

        let _ = connect_danger(addr, test_config(), test_credentials(), |_| {}).await;

        assert_eq!(sni_rx.await.unwrap(), None);
    }

    fn nego_hybrid() -> [u8; 8] {
        [0x02, 0x00, 0x08, 0x00, 0x02, 0x00, 0x00, 0x00]
    }

    async fn negotiated_group_of_a_default_connect(
        provider: rustls::crypto::CryptoProvider,
        versions: &[&'static rustls::SupportedProtocolVersion],
    ) -> (Option<rustls::NamedGroup>, Vec<String>) {
        let (group, stages, _) = negotiated_group_of_a_connect(
            provider,
            versions,
            ConnectOptions {
                trust: TrustPolicy::DangerAcceptAny,
                ..ConnectOptions::default()
            },
        )
        .await;
        (group, stages)
    }

    async fn negotiated_group_of_a_connect(
        server_provider: rustls::crypto::CryptoProvider,
        versions: &[&'static rustls::SupportedProtocolVersion],
        options: ConnectOptions,
    ) -> (
        Option<rustls::NamedGroup>,
        Vec<String>,
        Result<ConnectOutcome, ConnectFailure>,
    ) {
        let config = self_signed_server_config(server_provider, versions);
        let (addr, group_rx) = mock_tls_server_observing(config, nego_hybrid(), |conn| {
            conn.negotiated_key_exchange_group().map(|g| g.name())
        })
        .await;
        let mut stages = Vec::new();
        let result = connect_with_options(
            addr,
            test_config(),
            test_credentials(),
            |s| stages.push(s.to_string()),
            options,
        )
        .await;
        (group_rx.await.ok().flatten(), stages, result)
    }

    fn provider_with_groups(
        groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>,
    ) -> rustls::crypto::CryptoProvider {
        rustls::crypto::CryptoProvider {
            kx_groups: groups,
            ..rustls::crypto::aws_lc_rs::default_provider()
        }
    }

    fn is_ecdsa(scheme: rustls::SignatureScheme) -> bool {
        format!("{scheme:?}").starts_with("ECDSA")
    }

    fn provider_without_ecdsa() -> rustls::crypto::CryptoProvider {
        let default = rustls::crypto::aws_lc_rs::default_provider();
        let mapping: Vec<_> = default
            .signature_verification_algorithms
            .mapping
            .iter()
            .filter(|(scheme, _)| !is_ecdsa(*scheme))
            .copied()
            .collect();
        rustls::crypto::CryptoProvider {
            signature_verification_algorithms: rustls::crypto::WebPkiSupportedAlgorithms {
                all: default.signature_verification_algorithms.all,
                mapping: Box::leak(mapping.into_boxed_slice()),
            },
            ..default
        }
    }

    #[tokio::test]
    async fn a_host_provider_restricted_to_x25519_negotiates_x25519_with_a_hybrid_server() {
        use rustls::crypto::aws_lc_rs::kx_group;
        let (group, stages, _) = negotiated_group_of_a_connect(
            rustls::crypto::aws_lc_rs::default_provider(),
            rustls::DEFAULT_VERSIONS,
            ConnectOptions {
                trust: TrustPolicy::DangerAcceptAny,
                crypto_provider: Arc::new(provider_with_groups(vec![kx_group::X25519])),
                ..ConnectOptions::default()
            },
        )
        .await;
        assert_eq!(group, Some(rustls::NamedGroup::X25519));
        assert!(
            stages.contains(&"nla-credssp".to_string()),
            "expected the handshake to complete, got {stages:?}"
        );
    }

    #[tokio::test]
    async fn a_host_provider_sharing_no_group_with_the_server_fails_the_tls_handshake() {
        use rustls::crypto::aws_lc_rs::kx_group;
        let (group, stages, result) = negotiated_group_of_a_connect(
            provider_with_groups(vec![kx_group::X25519]),
            rustls::DEFAULT_VERSIONS,
            ConnectOptions {
                trust: TrustPolicy::DangerAcceptAny,
                crypto_provider: Arc::new(provider_with_groups(vec![kx_group::SECP384R1])),
                ..ConnectOptions::default()
            },
        )
        .await;
        assert!(
            matches!(&result, Err(ConnectFailure::TlsHandshake { .. })),
            "{result:?}"
        );
        assert_eq!(stages.last().map(String::as_str), Some("tls-handshake"));
        assert_eq!(group, None, "no handshake completed");
    }

    #[tokio::test]
    async fn a_host_provider_with_no_group_fails_the_tls_handshake() {
        let (group, stages, result) = negotiated_group_of_a_connect(
            rustls::crypto::aws_lc_rs::default_provider(),
            rustls::DEFAULT_VERSIONS,
            ConnectOptions {
                trust: TrustPolicy::DangerAcceptAny,
                crypto_provider: Arc::new(provider_with_groups(Vec::new())),
                ..ConnectOptions::default()
            },
        )
        .await;
        assert!(
            matches!(&result, Err(ConnectFailure::TlsHandshake { reason, .. }) if reason.contains("no kx groups")),
            "{result:?}"
        );
        assert_eq!(stages.last().map(String::as_str), Some("tls-handshake"));
        assert_eq!(group, None, "no handshake completed");
    }

    #[derive(Debug)]
    struct RefusingVerification(&'static dyn rustls::pki_types::SignatureVerificationAlgorithm);

    impl rustls::pki_types::SignatureVerificationAlgorithm for RefusingVerification {
        fn verify_signature(
            &self,
            _public_key: &[u8],
            _message: &[u8],
            _signature: &[u8],
        ) -> Result<(), rustls::pki_types::InvalidSignature> {
            Err(rustls::pki_types::InvalidSignature)
        }

        fn public_key_alg_id(&self) -> rustls::pki_types::AlgorithmIdentifier {
            self.0.public_key_alg_id()
        }

        fn signature_alg_id(&self) -> rustls::pki_types::AlgorithmIdentifier {
            self.0.signature_alg_id()
        }
    }

    fn provider_refusing_ecdsa() -> rustls::crypto::CryptoProvider {
        type Algorithm = &'static dyn rustls::pki_types::SignatureVerificationAlgorithm;
        let default = rustls::crypto::aws_lc_rs::default_provider();
        let mapping: Vec<(rustls::SignatureScheme, &'static [Algorithm])> = default
            .signature_verification_algorithms
            .mapping
            .iter()
            .map(|&(scheme, algorithms)| {
                if !is_ecdsa(scheme) {
                    return (scheme, algorithms);
                }
                let refusing: Vec<Algorithm> = algorithms
                    .iter()
                    .map(|&algorithm| -> Algorithm {
                        Box::leak(Box::new(RefusingVerification(algorithm)))
                    })
                    .collect();
                (scheme, &*Box::leak(refusing.into_boxed_slice()))
            })
            .collect();
        rustls::crypto::CryptoProvider {
            signature_verification_algorithms: rustls::crypto::WebPkiSupportedAlgorithms {
                all: default.signature_verification_algorithms.all,
                mapping: Box::leak(mapping.into_boxed_slice()),
            },
            ..default
        }
    }

    #[tokio::test]
    async fn tofu_verifies_the_servers_signature_with_the_host_provider() {
        let versions: [&[&'static rustls::SupportedProtocolVersion]; 2] =
            [&[&rustls::version::TLS13], &[&rustls::version::TLS12]];
        for versions in versions {
            let (group, stages, result) = negotiated_group_of_a_connect(
                rustls::crypto::aws_lc_rs::default_provider(),
                versions,
                ConnectOptions {
                    trust: TrustPolicy::Tofu(Arc::new(MemoryPinStore::default())),
                    crypto_provider: Arc::new(provider_refusing_ecdsa()),
                    ..ConnectOptions::default()
                },
            )
            .await;
            let Err(ConnectFailure::TlsHandshake { reason, .. }) = &result else {
                panic!("{versions:?}: {result:?}");
            };
            assert!(reason.contains("BadSignature"), "{versions:?}: {reason}");
            assert_eq!(
                stages.last().map(String::as_str),
                Some("tls-handshake"),
                "{versions:?}"
            );
            assert_eq!(group, None, "{versions:?}: no handshake completed");
        }
    }

    #[tokio::test]
    async fn a_host_provider_without_the_certificates_signature_scheme_fails_under_every_policy() {
        let store = Arc::new(MemoryPinStore::default());
        let policies = [
            TrustPolicy::Chain,
            TrustPolicy::Tofu(store.clone()),
            TrustPolicy::DangerAcceptAny,
        ];
        for policy in policies {
            let (group, stages, result) = negotiated_group_of_a_connect(
                rustls::crypto::aws_lc_rs::default_provider(),
                rustls::DEFAULT_VERSIONS,
                ConnectOptions {
                    trust: policy.clone(),
                    crypto_provider: Arc::new(provider_without_ecdsa()),
                    ..ConnectOptions::default()
                },
            )
            .await;
            let Err(ConnectFailure::TlsHandshake { reason, .. }) = &result else {
                panic!("{policy:?}: {result:?}");
            };
            assert!(
                !reason.to_ascii_lowercase().contains("certificate"),
                "{policy:?}: the failure came before a certificate was judged: {reason}"
            );
            assert_eq!(
                stages.last().map(String::as_str),
                Some("tls-handshake"),
                "{policy:?}"
            );
            assert_eq!(group, None, "{policy:?}: no handshake completed");
        }
        assert_eq!(
            store.lookup("127.0.0.1").unwrap(),
            None,
            "nothing was pinned"
        );
    }

    #[tokio::test]
    async fn a_default_connect_negotiates_the_hybrid_group_with_a_server_offering_it() {
        let (group, stages) = negotiated_group_of_a_default_connect(
            rustls::crypto::aws_lc_rs::default_provider(),
            rustls::DEFAULT_VERSIONS,
        )
        .await;
        assert_eq!(group, Some(rustls::NamedGroup::X25519MLKEM768));
        assert!(
            stages.contains(&"nla-credssp".to_string()),
            "expected the handshake to complete, got {stages:?}"
        );
    }

    #[tokio::test]
    async fn a_default_connect_negotiates_x25519_with_a_classical_server() {
        use rustls::crypto::aws_lc_rs::kx_group;
        let provider = rustls::crypto::CryptoProvider {
            kx_groups: vec![kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1],
            ..rustls::crypto::aws_lc_rs::default_provider()
        };
        let (group, stages) =
            negotiated_group_of_a_default_connect(provider, rustls::DEFAULT_VERSIONS).await;
        assert_eq!(group, Some(rustls::NamedGroup::X25519));
        assert!(
            stages.contains(&"nla-credssp".to_string()),
            "expected the handshake to complete, got {stages:?}"
        );
    }

    #[tokio::test]
    async fn a_default_connect_completes_against_a_tls12_only_server() {
        let (group, stages) = negotiated_group_of_a_default_connect(
            rustls::crypto::aws_lc_rs::default_provider(),
            &[&rustls::version::TLS12],
        )
        .await;
        assert_eq!(group, Some(rustls::NamedGroup::X25519));
        assert!(
            stages.contains(&"nla-credssp".to_string()),
            "expected the handshake to complete, got {stages:?}"
        );
    }

    const SESSION_ACTIVE_RANDOM: [u8; 32] = [0x44; 32];
    const SESSION_ACTIVE_SERVER_RANDOM: [u8; 32] = [0x5A; 32];
    const SESSION_ACTIVE_SHARE_ID: u32 = 0x0001_03EA;

    fn session_active_config(standard: bool) -> ConnectConfig {
        let mut config = test_config();
        if standard {
            config.requested = SecurityProtocol::from_bits(0);
            config.security.encryption_methods = 0x02;
            config.standard_security = Some(ClientRandom::new(SESSION_ACTIVE_RANDOM));
        }
        config
    }

    fn session_active_certificate() -> Vec<u8> {
        let modulus = [0xC3u8; 64];
        let mut key = Vec::new();
        key.extend_from_slice(b"RSA1");
        key.extend_from_slice(&((modulus.len() + 8) as u32).to_le_bytes());
        key.extend_from_slice(&((modulus.len() * 8) as u32).to_le_bytes());
        key.extend_from_slice(&((modulus.len() - 1) as u32).to_le_bytes());
        key.extend_from_slice(&65537u32.to_le_bytes());
        key.extend(modulus.iter().rev());
        key.extend_from_slice(&[0u8; 8]);
        let mut cert = Vec::new();
        for field in [1u32, 1, 1] {
            cert.extend_from_slice(&field.to_le_bytes());
        }
        cert.extend_from_slice(&0x0006u16.to_le_bytes());
        cert.extend_from_slice(&(key.len() as u16).to_le_bytes());
        cert.extend_from_slice(&key);
        cert
    }

    fn session_active_connect_response(config: &ConnectConfig, security: &[u8]) -> Vec<u8> {
        use justrdp_pdu::{ber, per};
        let block = |kind: u16, body: &[u8], out: &mut Vec<u8>| {
            out.extend_from_slice(&kind.to_le_bytes());
            out.extend_from_slice(&((body.len() + 4) as u16).to_le_bytes());
            out.extend_from_slice(body);
        };
        let mut core = 0x0008_0004u32.to_le_bytes().to_vec();
        core.extend_from_slice(&config.requested.bits().to_le_bytes());
        let mut network = justrdp_pdu::mcs::IO_CHANNEL_ID.to_le_bytes().to_vec();
        network.extend_from_slice(&(config.channels.len() as u16).to_le_bytes());
        for id in (1004..).take(config.channels.len()) {
            network.extend_from_slice(&u16::to_le_bytes(id));
        }
        let mut blocks = Vec::new();
        block(0x0C01, &core, &mut blocks);
        block(0x0C02, security, &mut blocks);
        block(0x0C03, &network, &mut blocks);

        let mut gcc = Vec::new();
        per::write_choice(&mut gcc, 0);
        per::write_object_id(&mut gcc, [0, 0, 20, 124, 0, 1]);
        per::write_length(&mut gcc, "connectPDU", blocks.len() + 14).unwrap();
        per::write_choice(&mut gcc, 0x14);
        per::write_u16(&mut gcc, 1002, 1001, "nodeID").unwrap();
        per::write_u32(&mut gcc, 1);
        per::write_enum(&mut gcc, 0);
        gcc.push(1);
        per::write_choice(&mut gcc, 0xC0);
        per::write_octet_string(&mut gcc, b"McDn", 4).unwrap();
        per::write_length(&mut gcc, "userData", blocks.len()).unwrap();
        gcc.extend_from_slice(&blocks);

        let mut parameters = Vec::new();
        for value in [34, 3, 0, 1, 0, 1, 65528, 2] {
            ber::write_integer(&mut parameters, value);
        }
        let mut fields = Vec::new();
        ber::write_enumerated(&mut fields, 0);
        ber::write_integer(&mut fields, 0);
        ber::write_sequence_tag(&mut fields, parameters.len() as u16);
        fields.extend_from_slice(&parameters);
        ber::write_octet_string(&mut fields, &gcc).unwrap();
        let mut response = Vec::new();
        ber::write_application_tag(&mut response, 102, fields.len() as u16);
        response.extend_from_slice(&fields);
        response
    }

    fn session_active_script(
        config: &ConnectConfig,
        security: &[u8],
        mut protect: impl FnMut(u16, &[u8]) -> Vec<u8>,
    ) -> Vec<u8> {
        use justrdp_pdu::{capability, finalization, license, mcs, per, share, tpkt, x224};
        let frame = |mcs_pdu: &[u8]| tpkt::encode(&x224::encode_data(mcs_pdu)).unwrap();
        let user = 1007;
        let mut script = frame(&session_active_connect_response(config, security));

        let mut attach = Vec::new();
        per::write_choice(&mut attach, 11 << 2 | 2);
        per::write_enum(&mut attach, 0);
        per::write_u16(&mut attach, user, 1001, "initiator").unwrap();
        script.extend(frame(&attach));
        let channels = (1004..).take(config.channels.len());
        for id in [user, mcs::IO_CHANNEL_ID].into_iter().chain(channels) {
            let mut join = Vec::new();
            per::write_choice(&mut join, 15 << 2 | 2);
            per::write_enum(&mut join, 0);
            per::write_u16(&mut join, user, 1001, "initiator").unwrap();
            per::write_u16(&mut join, id, 0, "requested").unwrap();
            per::write_u16(&mut join, id, 0, "channelId").unwrap();
            script.extend(frame(&join));
        }

        let mut alert = vec![license::MSG_ERROR_ALERT, 0x03, 16, 0];
        alert.extend_from_slice(&license::STATUS_VALID_CLIENT.to_le_bytes());
        alert.extend_from_slice(&license::ST_NO_TRANSITION.to_le_bytes());
        alert.extend_from_slice(&[0x04, 0x00, 0x00, 0x00]);
        let sets = [
            capability::CapabilitySet::General(capability::GeneralCapabilitySet {
                os_major_type: 1,
                os_minor_type: 3,
                extra_flags: capability::GENERAL_FASTPATH_OUTPUT_SUPPORTED,
                refresh_rect_support: 1,
                suppress_output_support: 1,
            }),
            capability::CapabilitySet::Bitmap(capability::BitmapCapabilitySet {
                preferred_bits_per_pixel: 32,
                desktop_width: 1024,
                desktop_height: 768,
                desktop_resize_flag: 1,
                drawing_flags: 0,
            }),
            capability::CapabilitySet::Input(capability::InputCapabilitySet {
                input_flags: capability::INPUT_FLAG_SCANCODES,
                keyboard_layout: 0,
                keyboard_type: 4,
                keyboard_subtype: 0,
                keyboard_function_key: 12,
            }),
        ];
        let mut caps = Vec::new();
        for set in &sets {
            set.encode(&mut caps).unwrap();
        }
        let mut demand = 4u16.to_le_bytes().to_vec();
        demand.extend_from_slice(&((caps.len() + 4) as u16).to_le_bytes());
        demand.extend_from_slice(b"RDP\0");
        demand.extend_from_slice(&(sets.len() as u16).to_le_bytes());
        demand.extend_from_slice(&0u16.to_le_bytes());
        demand.extend_from_slice(&caps);
        demand.extend_from_slice(&0u32.to_le_bytes());
        let share_data = |pdu_type2, body: &[u8]| {
            share::encode_share_data(
                1002,
                SESSION_ACTIVE_SHARE_ID,
                share::STREAM_MED,
                pdu_type2,
                body,
            )
            .unwrap()
        };
        let granted = finalization::Control {
            action: finalization::CTRLACTION_GRANTED_CONTROL,
            grant_id: user,
            control_id: 1002,
        };
        let payloads = [
            (client_info::SEC_LICENSE_PKT, alert),
            (
                0,
                share::encode_share_control(
                    share::PDU_TYPE_DEMAND_ACTIVE,
                    1002,
                    SESSION_ACTIVE_SHARE_ID,
                    &demand,
                )
                .unwrap(),
            ),
            (
                0,
                share_data(
                    share::PDU_TYPE2_SYNCHRONIZE,
                    &finalization::Synchronize { target_user: user }.encode(),
                ),
            ),
            (
                0,
                share_data(
                    share::PDU_TYPE2_CONTROL,
                    &finalization::Control::new(finalization::CTRLACTION_COOPERATE).encode(),
                ),
            ),
            (0, share_data(share::PDU_TYPE2_CONTROL, &granted.encode())),
            (
                0,
                share_data(share::PDU_TYPE2_FONT_MAP, &[0, 0, 0, 0, 3, 0, 4, 0]),
            ),
        ];
        for (flags, payload) in payloads {
            let wire = protect(flags, &payload);
            script.extend(frame(
                &mcs::encode_send_data_indication(1002, mcs::IO_CHANNEL_ID, &wire).unwrap(),
            ));
        }
        script
    }

    async fn session_active_server(
        tls: Option<rustls::ServerConfig>,
    ) -> (
        SocketAddr,
        tokio::sync::oneshot::Receiver<Option<rustls::NamedGroup>>,
    ) {
        use justrdp_security::standard::{EncryptionLevel, EncryptionMethod};
        let standard = tls.is_none();
        let config = session_active_config(standard);
        let script = if standard {
            let mut peer = StandardSecurity::new(
                EncryptionMethod::Rc4Bit128,
                EncryptionLevel::ClientCompatible,
                &ClientRandom::new(SESSION_ACTIVE_RANDOM),
                &SESSION_ACTIVE_SERVER_RANDOM,
            )
            .unwrap()
            .into_server_peer();
            let certificate = session_active_certificate();
            let mut security = Vec::new();
            for field in [0x02, 2, 32, certificate.len() as u32] {
                security.extend_from_slice(&u32::to_le_bytes(field));
            }
            security.extend_from_slice(&SESSION_ACTIVE_SERVER_RANDOM);
            security.extend_from_slice(&certificate);
            session_active_script(&config, &security, |flags, payload| {
                peer.protect_slow_path(flags, payload)
            })
        } else {
            session_active_script(&config, &[0; 8], |flags, payload| {
                let mut wire = Vec::new();
                if flags != 0 {
                    client_info::encode_basic_security_header(&mut wire, flags);
                }
                wire.extend_from_slice(payload);
                wire
            })
        };
        let selected: u8 = if standard { 0 } else { 1 };
        let (group_tx, group_rx) = tokio::sync::oneshot::channel();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            async fn serve(mut stream: impl AsyncRead + AsyncWrite + Unpin, script: &[u8]) {
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf).await;
                stream.write_all(script).await.unwrap();
                while matches!(stream.read(&mut buf).await, Ok(n) if n > 0) {}
            }
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut scratch = [0u8; 64];
            let _ = sock.read(&mut scratch).await.unwrap();
            sock.write_all(&confirm_frame([0x02, 0x00, 0x08, 0x00, selected, 0, 0, 0]))
                .await
                .unwrap();
            match tls {
                Some(config) => {
                    let tls = TlsAcceptor::from(Arc::new(config))
                        .accept(sock)
                        .await
                        .unwrap();
                    let negotiated = tls.get_ref().1.negotiated_key_exchange_group();
                    let _ = group_tx.send(negotiated.map(|g| g.name()));
                    serve(tls, &script).await;
                }
                None => {
                    let _ = group_tx.send(None);
                    serve(sock, &script).await;
                }
            }
        });
        (addr, group_rx)
    }

    fn self_signed_server_config(
        provider: rustls::crypto::CryptoProvider,
        versions: &[&'static rustls::SupportedProtocolVersion],
    ) -> rustls::ServerConfig {
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        server_config_on(
            provider,
            versions,
            ck.cert.der().clone(),
            ck.signing_key.serialize_der(),
        )
    }

    #[tokio::test]
    async fn the_outcome_reports_the_group_the_targets_handshake_negotiated() {
        use rustls::NamedGroup::{X25519, X25519MLKEM768};
        use rustls::crypto::aws_lc_rs::kx_group;
        let hybrid = rustls::crypto::aws_lc_rs::default_provider;
        let classical = || {
            provider_with_groups(vec![
                kx_group::X25519,
                kx_group::SECP256R1,
                kx_group::SECP384R1,
            ])
        };
        let tls12: &[&'static rustls::SupportedProtocolVersion] = &[&rustls::version::TLS12];
        let cases = [
            (hybrid(), rustls::DEFAULT_VERSIONS, X25519MLKEM768),
            (classical(), rustls::DEFAULT_VERSIONS, X25519),
            (hybrid(), tls12, X25519),
        ];
        for (provider, versions, expected) in cases {
            let (addr, group_rx) =
                session_active_server(Some(self_signed_server_config(provider, versions))).await;
            let mut stages = Vec::new();
            let outcome = connect_danger(
                addr,
                session_active_config(false),
                test_credentials(),
                |s| stages.push(s.to_string()),
            )
            .await
            .unwrap();
            let negotiated = group_rx.await.unwrap();

            assert_eq!(stages.last().map(String::as_str), Some("session-active"));
            assert_eq!(negotiated, Some(expected), "{versions:?}");
            assert_eq!(outcome.tls_key_exchange_group, negotiated, "{versions:?}");
            let SessionStream::Tls(stream) = &outcome.stream else {
                panic!("a TLS session: {:?}", outcome.stream);
            };
            assert_eq!(
                tls_key_exchange_group(&**stream),
                negotiated,
                "{versions:?}"
            );
        }
    }

    #[tokio::test]
    async fn the_outcome_of_a_standard_security_connect_reports_no_group() {
        let (addr, group_rx) = session_active_server(None).await;
        let mut stages = Vec::new();
        let outcome = connect_danger(addr, session_active_config(true), test_credentials(), |s| {
            stages.push(s.to_string())
        })
        .await
        .unwrap();

        assert_eq!(group_rx.await.unwrap(), None, "the server ran no TLS");
        assert!(
            !stages.iter().any(|s| s == "tls-handshake"),
            "no TLS: {stages:?}"
        );
        assert!(
            matches!(outcome.stream, SessionStream::Tcp(_)),
            "{:?}",
            outcome.stream
        );
        assert!(
            outcome.standard_security.is_some(),
            "Standard RDP Security ran"
        );
        assert_eq!(outcome.tls_key_exchange_group, None);
    }

    /// Spawn a server that completes X.224 but then speaks garbage instead of TLS, so the handshake
    /// fails. Returns the address.
    async fn mock_non_tls_server(nego: [u8; 8]) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut scratch = [0u8; 64];
            let _ = sock.read(&mut scratch).await.unwrap();
            sock.write_all(&confirm_frame(nego)).await.unwrap();
            // Not a TLS ServerHello — the client's rustls handshake must reject this.
            sock.write_all(b"this is not a tls record").await.unwrap();
        });
        addr
    }

    #[tokio::test]
    async fn connect_surfaces_tls_handshake_failure() {
        let addr = mock_non_tls_server([0x02, 0x00, 0x08, 0x00, 0x02, 0x00, 0x00, 0x00]).await;
        let err = connect(addr, test_config(), test_credentials(), |_| {})
            .await
            .unwrap_err();
        assert!(
            matches!(err, ConnectFailure::TlsHandshake { .. }),
            "expected a TLS handshake failure, got {err:?}"
        );
    }

    #[tokio::test]
    async fn connect_surfaces_server_negotiation_failure() {
        // Server refuses with RDP_NEG_FAILURE / HYBRID_REQUIRED_BY_SERVER (0x05) before any TLS.
        let addr = mock_non_tls_server([0x03, 0x00, 0x08, 0x00, 0x05, 0x00, 0x00, 0x00]).await;

        let err = connect(addr, test_config(), test_credentials(), |_| {})
            .await
            .unwrap_err();
        assert!(
            matches!(
                err,
                ConnectFailure::Protocol(ConnectError::NegotiationFailed(_))
            ),
            "expected a protocol negotiation failure, got {err:?}"
        );
    }

    #[tokio::test]
    async fn connect_maps_a_refused_dial_to_io() {
        // Reserve a loopback port, then release it: nobody listens, so the dial is refused and
        // must surface as ConnectFailure::Io (not a timeout, not a panic).
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);

        let err = connect(addr, test_config(), test_credentials(), |_| {})
            .await
            .unwrap_err();
        assert!(
            matches!(err, ConnectFailure::Io(_)),
            "expected Io, got {err:?}"
        );
    }

    /// Like `mock_tls_server`, but a CredSSP peer under our control: after the TLS handshake it
    /// swallows the client's first TSRequest (the SPNEGO/NTLM NEGOTIATE) and answers with the
    /// given raw bytes — each chunk flushed as its own TLS record, so a multi-chunk reply
    /// reaches the client split mid-frame, exactly as real servers split large TSRequests.
    /// This lets the tests drive the adapter's `nla-credssp` read path over the wire, through
    /// public `connect`, with hostile, truncated, or fragmented framing. `hold_open` keeps the
    /// connection alive after the reply (a failure must then come from the bytes, not an EOF);
    /// `false` drops it immediately (an EOF mid-frame).
    async fn mock_tls_server_replying_to_nla(reply: Vec<Vec<u8>>, hold_open: bool) -> SocketAddr {
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert = ck.cert.der().clone();
        let key = ck.signing_key.serialize_der();
        let acceptor = TlsAcceptor::from(Arc::new(server_config(cert, key)));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut scratch = [0u8; 64];
            let _ = sock.read(&mut scratch).await.unwrap(); // plaintext Connection Request
            sock.write_all(&confirm_frame([
                0x02, 0x00, 0x08, 0x00, 0x02, 0x00, 0x00, 0x00,
            ]))
            .await
            .unwrap();
            let mut tls = acceptor.accept(sock).await.unwrap();
            let mut nego = [0u8; 4096];
            let _ = tls.read(&mut nego).await.unwrap(); // the client's first TSRequest
            for chunk in reply {
                tls.write_all(&chunk).await.unwrap();
                tls.flush().await.unwrap(); // one TLS record per chunk
            }
            if hold_open {
                let mut buf = [0u8; 1];
                let _ = tls.read(&mut buf).await;
            }
        });
        addr
    }

    #[tokio::test]
    async fn connect_rejects_an_oversized_ts_request_from_the_server() {
        // A hostile header claiming a 4-byte BER length of 0x00FF_FFFF (~16 MiB), far over the
        // cap. The connection stays open, so the only way connect can fail is the cap tripping
        // before the content is read or allocated.
        let addr =
            mock_tls_server_replying_to_nla(vec![vec![0x30, 0x84, 0x00, 0xFF, 0xFF, 0xFF]], true)
                .await;
        let err = connect_danger(addr, test_config(), test_credentials(), |_| {})
            .await
            .unwrap_err();
        match &err {
            ConnectFailure::Nla { reason, status } => {
                assert!(reason.contains("exceeds"), "unexpected reason: {reason}");
                assert_eq!(*status, None, "the server reported no status");
            }
            other => panic!("expected an over-cap Nla rejection, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn connect_rejects_an_overwide_ts_request_length() {
        // 0x80 | 0x10 = 16 BER length bytes — wider than usize; the adapter must refuse to
        // parse rather than overflow.
        let addr = mock_tls_server_replying_to_nla(vec![vec![0x30, 0x90]], true).await;
        let err = connect_danger(addr, test_config(), test_credentials(), |_| {})
            .await
            .unwrap_err();
        match &err {
            ConnectFailure::Nla { reason, status } => {
                assert!(
                    reason.contains("refusing to parse"),
                    "unexpected reason: {reason}"
                );
                assert_eq!(*status, None, "the server reported no status");
            }
            other => panic!("expected an over-wide length rejection, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn connect_surfaces_a_truncated_ts_request_as_io() {
        // A valid header promising 10 content bytes, but the server sends 3 and drops the
        // connection: the mid-frame EOF must surface as Io, not hang or panic.
        let addr =
            mock_tls_server_replying_to_nla(vec![vec![0x30, 0x0A, 0x01, 0x02, 0x03]], false).await;
        let err = connect_danger(addr, test_config(), test_credentials(), |_| {})
            .await
            .unwrap_err();
        assert!(
            matches!(err, ConnectFailure::Io(_)),
            "expected an Io EOF error, got {err:?}"
        );
    }

    /// The on-wire bytes of a TSRequest carrying an NSTATUS `errorCode` — what a real server
    /// sends when it rejects the authentication (e.g. STATUS_LOGON_FAILURE). The errorCode is
    /// the **last** field of the DER sequence, so the client can only surface it after framing
    /// and parsing the complete TSRequest.
    fn ts_request_with_error_code(nego_token_len: usize, code: u32) -> Vec<u8> {
        let ts = TsRequest {
            nego_tokens: (nego_token_len > 0).then(|| vec![0xAB; nego_token_len]),
            error_code: Some(sspi::credssp::NStatusCode(code)),
            ..TsRequest::default()
        };
        let mut buf = Vec::new();
        ts.encode_ts_request(&mut buf).unwrap();
        buf
    }

    const STATUS_LOGON_FAILURE: u32 = 0xC000_006D;

    #[tokio::test]
    async fn connect_surfaces_a_server_reported_credssp_error() {
        // A short-form (single length byte) TSRequest carrying STATUS_LOGON_FAILURE: the only
        // way the client can report the server's error status is by having framed and parsed
        // the TSRequest correctly — the positive proof of the short-form read path.
        let reply = ts_request_with_error_code(0, STATUS_LOGON_FAILURE);
        assert!(
            reply[1] < 0x80,
            "expected short-form BER, got {:#x}",
            reply[1]
        );
        let addr = mock_tls_server_replying_to_nla(vec![reply], true).await;

        let err = connect_danger(addr, test_config(), test_credentials(), |_| {})
            .await
            .unwrap_err();
        match &err {
            ConnectFailure::Nla { status, .. } => assert_eq!(
                *status,
                Some(STATUS_LOGON_FAILURE),
                "the server's status reaches the host typed"
            ),
            other => panic!("expected an Nla failure, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn connect_reassembles_a_split_long_form_ts_request() {
        // A 400-byte nego token forces long-form BER, and the reply arrives split across three
        // TLS records (servers really do split TSRequests — the reason the framing code reads
        // by declared length instead of guessing). The errorCode sits at the END of the frame:
        // surfacing it proves the client reassembled the whole long-form TSRequest.
        let reply = ts_request_with_error_code(400, STATUS_LOGON_FAILURE);
        assert!(
            reply[1] >= 0x80,
            "expected long-form BER, got {:#x}",
            reply[1]
        );
        let third = reply.len() / 3;
        let chunks = vec![
            reply[..third].to_vec(),
            reply[third..2 * third].to_vec(),
            reply[2 * third..].to_vec(),
        ];
        let addr = mock_tls_server_replying_to_nla(chunks, true).await;

        let err = connect_danger(addr, test_config(), test_credentials(), |_| {})
            .await
            .unwrap_err();
        match &err {
            ConnectFailure::Nla { status, .. } => assert_eq!(
                *status,
                Some(STATUS_LOGON_FAILURE),
                "the server's status reaches the host typed"
            ),
            other => panic!("expected an Nla failure, got {other:?}"),
        }
    }

    /// The password store backing the mock CredSSP server: one account whose password sspi's
    /// NTLM acceptor checks the client's AUTHENTICATE message against.
    struct SingleUser {
        username: String,
        password: String,
    }

    impl sspi::credssp::CredentialsProxy for SingleUser {
        type AuthenticationData = AuthIdentity;

        fn auth_data_by_user(&mut self, username: &Username) -> io::Result<AuthIdentity> {
            // Serve the account's password for whatever name the client claimed; a wrong
            // password still fails the NTLM MIC check, so this does not weaken the test.
            Ok(AuthIdentity {
                username: username.clone(),
                password: Secret::new(self.password.clone()),
            })
        }

        fn auth_data(&mut self) -> io::Result<Vec<AuthIdentity>> {
            let username = Username::parse(&self.username)
                .or_else(|_| Username::new(&self.username, None))
                .map_err(io::Error::other)?;
            Ok(vec![AuthIdentity {
                username,
                password: Secret::new(self.password.clone()),
            }])
        }
    }

    /// The server side of a CredSSP exchange over `stream`, driven by sspi's `CredSspServer`: the
    /// genuine peer of the `CredSspClient` the adapter runs. Returns the delegated account name,
    /// or `None` if the client went away or the exchange failed, in which case the client has
    /// been sent the `TsRequest` carrying the error. `after_last_reply` is written in the same
    /// write as the server's last `TsRequest`, the one carrying `pubKeyAuth`. Each reply is
    /// written `reply_delay` after the client's `TsRequest` it answers was read.
    async fn serve_credssp<S>(
        stream: &mut S,
        public_key: Vec<u8>,
        proxy: SingleUser,
        after_last_reply: &[u8],
        reply_delay: Duration,
    ) -> Result<String, Option<u32>>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        use sspi::credssp::{CredSspServer, ServerMode, ServerState};

        // Mirror the client's SPNEGO-wrapped-NTLM configuration on the acceptor side.
        let negotiate = NegotiateConfig::new(
            Box::new(NtlmConfig::default()),
            Some("ntlm,!kerberos,!pku2u".to_string()),
            "mockserver".to_string(),
        );
        let mut server =
            CredSspServer::new(public_key, proxy, ServerMode::Negotiate(negotiate)).unwrap();

        let encode = |ts: &TsRequest| {
            let mut out = Vec::with_capacity(usize::from(ts.buffer_len().unwrap()));
            ts.encode_ts_request(&mut out).unwrap();
            out
        };
        let mut inbox: Vec<u8> = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            // One TSRequest per client write, and the client awaits our reply before the
            // next — so accumulate until the buffer parses as a complete TSRequest.
            let ts_request = loop {
                if !inbox.is_empty()
                    && let Ok(ts) = TsRequest::from_buffer(&inbox)
                {
                    inbox.clear();
                    break ts;
                }
                let n = stream.read(&mut buf).await.unwrap();
                if n == 0 {
                    return Err(None);
                }
                inbox.extend_from_slice(&buf[..n]);
            };
            let state = match server.process(ts_request).start() {
                GeneratorState::Completed(result) => result,
                GeneratorState::Suspended(_) => panic!("NTLM never needs a KDC round trip"),
            };
            match state {
                Ok(ServerState::ReplyNeeded(reply)) => {
                    let mut out = encode(&reply);
                    if reply.pub_key_auth.is_some() {
                        out.extend_from_slice(after_last_reply);
                    }
                    tokio::time::sleep(reply_delay).await;
                    stream.write_all(&out).await.unwrap();
                }
                Ok(ServerState::Finished(identity)) => {
                    return Ok(identity.username.account_name().to_string());
                }
                Err(error) => {
                    let Some(ts) = error.ts_request else {
                        return Err(None);
                    };
                    stream.write_all(&encode(&ts)).await.unwrap();
                    return Err(ts.error_code.map(|code| code.0));
                }
            }
        }
    }

    /// A loopback RDP server that speaks the whole pre-MCS sequence for real: X.224 confirm
    /// (HYBRID selected), TLS with a throwaway cert, then a complete CredSSP exchange driven by
    /// sspi's `CredSspServer` — the genuine peer of the `CredSspClient` the adapter runs.
    /// The returned receiver yields the delegated account name once the server reaches
    /// `Finished`, after which it drops the connection (the client is in `capability-exchange`
    /// by then). Each CredSSP reply is sent `reply_delay` after the request it answers.
    async fn mock_credssp_server(
        username: &str,
        password: &str,
        reply_delay: Duration,
    ) -> (SocketAddr, tokio::sync::oneshot::Receiver<String>) {
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert = ck.cert.der().clone();
        // The exact bytes the client binds pubKeyAuth to: the cert's inner subjectPublicKey,
        // extracted by the same public helper the connect machine uses.
        let public_key = justrdp::tls::extract_subject_public_key(cert.as_ref()).unwrap();
        let key = ck.signing_key.serialize_der();
        let acceptor = TlsAcceptor::from(Arc::new(server_config(cert, key)));
        let (finished_tx, finished_rx) = tokio::sync::oneshot::channel();

        let proxy = SingleUser {
            username: username.to_string(),
            password: password.to_string(),
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut scratch = [0u8; 64];
            let _ = sock.read(&mut scratch).await.unwrap(); // plaintext Connection Request
            sock.write_all(&confirm_frame([
                0x02, 0x00, 0x08, 0x00, 0x02, 0x00, 0x00, 0x00,
            ]))
            .await
            .unwrap(); // select HYBRID: the client proceeds to TLS + NLA
            let mut tls = acceptor.accept(sock).await.unwrap();
            if let Ok(account) = serve_credssp(&mut tls, public_key, proxy, &[], reply_delay).await
            {
                // The delegated TSCredentials arrived: CredSSP is complete. Report the
                // authenticated account and drop the connection — the client is already
                // past NLA, so it fails (cleanly) in capability-exchange.
                let _ = finished_tx.send(account);
            }
        });
        (addr, finished_rx)
    }

    #[tokio::test]
    async fn connect_completes_credssp_against_a_loopback_server() {
        // The full NLA loop through public `connect`, in CI (previously real-VM-only):
        // NEGOTIATE → CHALLENGE → AUTHENTICATE+mechListMIC → accept-completed+mechListMIC →
        // pubKeyAuth → server pubKeyAuth → TSCredentials.
        let (addr, finished_rx) = mock_credssp_server("test", "test", Duration::ZERO).await;

        let mut stages = Vec::new();
        let err = connect_danger(addr, test_config(), test_credentials(), |s| {
            stages.push(s.to_string())
        })
        .await
        .unwrap_err();

        // NLA completed: the machine moved past nla-credssp into capability-exchange...
        assert!(
            stages.contains(&"capability-exchange".to_string()),
            "expected the connect to clear NLA into capability-exchange, got {stages:?}"
        );
        // ...the failure is only the mock dropping the socket there...
        assert!(
            matches!(err, ConnectFailure::Io(_)),
            "expected the post-NLA drop as Io, got {err:?}"
        );
        // ...and the server side really finished CredSSP with the delegated credentials.
        let delegated = finished_rx.await.expect("the mock server reached Finished");
        assert_eq!(delegated, "test");
    }

    #[tokio::test]
    async fn connect_times_out_in_nla_credssp_when_the_server_stops_answering() {
        // The server reads the client's first TSRequest and never answers, socket held open.
        let addr = mock_tls_server_replying_to_nla(Vec::new(), true).await;
        let options = ConnectOptions {
            timeouts: ConnectTimeouts {
                stage: Duration::from_millis(300),
                ..ConnectTimeouts::default()
            },
            trust: TrustPolicy::DangerAcceptAny,
            ..ConnectOptions::default()
        };

        let mut stages = Vec::new();
        let result = tokio::time::timeout(
            Duration::from_secs(10),
            connect_with_options(
                addr,
                test_config(),
                test_credentials(),
                |s| stages.push(s.to_string()),
                options,
            ),
        )
        .await;

        let err = result
            .expect("connect must fail within the stage bound, not hang")
            .unwrap_err();
        assert!(
            matches!(
                err,
                ConnectFailure::Timeout {
                    stage: "nla-credssp"
                }
            ),
            "expected an nla-credssp timeout, got {err:?}"
        );
        assert_eq!(stages.last().map(String::as_str), Some("nla-credssp"));
    }

    #[tokio::test]
    async fn connect_bounds_each_credssp_read_not_the_whole_exchange() {
        // Every server reply comes inside the stage bound, but the exchange as a whole outlasts it.
        let stage = Duration::from_millis(1000);
        let (addr, finished_rx) =
            mock_credssp_server("test", "test", Duration::from_millis(600)).await;
        let options = ConnectOptions {
            timeouts: ConnectTimeouts {
                stage,
                ..ConnectTimeouts::default()
            },
            trust: TrustPolicy::DangerAcceptAny,
            ..ConnectOptions::default()
        };

        let mut stages: Vec<(String, std::time::Instant)> = Vec::new();
        let err = connect_with_options(
            addr,
            test_config(),
            test_credentials(),
            |s| stages.push((s.to_string(), std::time::Instant::now())),
            options,
        )
        .await
        .unwrap_err();

        let entered = |name: &str| {
            stages
                .iter()
                .find(|(s, _)| s == name)
                .map(|(_, at)| *at)
                .unwrap_or_else(|| panic!("never entered {name}: {stages:?}"))
        };
        let credssp = entered("capability-exchange") - entered("nla-credssp");
        assert!(
            credssp > stage,
            "the exchange took {credssp:?}, inside the {stage:?} bound: nothing tells per-read from whole-exchange"
        );
        assert!(
            matches!(err, ConnectFailure::Io(_)),
            "expected the post-NLA drop as Io, got {err:?}"
        );
        assert_eq!(finished_rx.await.as_deref(), Ok("test"));
    }

    /// A stand-in RD Gateway on loopback, over TLS with a throwaway certificate. It grants the
    /// tunnel, dials the target the channel create names, and relays data packets both ways
    /// until either side ends.
    async fn relay_gateway() -> SocketAddr {
        relay_gateway_with(None).await.0
    }

    async fn relay_gateway_closing(close: Arc<tokio::sync::Notify>, status: u32) -> SocketAddr {
        relay_gateway_with(Some(GatewayClose {
            notify: close,
            status,
            with_next_data: false,
        }))
        .await
        .0
    }

    async fn relay_gateway_closing_with_next_data(
        close: Arc<tokio::sync::Notify>,
        status: u32,
    ) -> SocketAddr {
        relay_gateway_with(Some(GatewayClose {
            notify: close,
            status,
            with_next_data: true,
        }))
        .await
        .0
    }

    struct GatewayClose {
        notify: Arc<tokio::sync::Notify>,
        status: u32,
        with_next_data: bool,
    }

    async fn relay_gateway_with(
        close: Option<GatewayClose>,
    ) -> (
        SocketAddr,
        tokio::sync::oneshot::Receiver<Option<rustls::NamedGroup>>,
    ) {
        use crate::gateway::tests::StandIn;
        use justrdp_pdu::tsgu::{Packet, PacketHeader};

        let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(server_config(
            ck.cert.der().clone(),
            ck.signing_key.serialize_der(),
        )));
        let (group_tx, group_rx) = tokio::sync::oneshot::channel();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let Ok(tls) = acceptor.accept(sock).await else {
                return; // the client refused the certificate
            };
            let negotiated = tls.get_ref().1.negotiated_key_exchange_group();
            let _ = group_tx.send(negotiated.map(|g| g.name()));
            let mut gateway = StandIn::new(tls);
            gateway.upgrade().await;
            let requests = gateway.open_channel().await;
            let Ok(Packet::ChannelCreate(create)) = Packet::decode(&requests[3]) else {
                panic!("the fourth request is the channel create");
            };
            let host = create.resources[0].to_string_lossy();
            let target = TcpStream::connect((host.as_str(), create.port))
                .await
                .unwrap();
            let (mut from_target, mut to_target) = target.into_split();
            let (from_client, to_client) = tokio::io::split(gateway.io);

            let upstream = tokio::spawn(async move {
                let mut client = StandIn::new(tokio::io::join(from_client, tokio::io::sink()));
                while let Some((opcode, payload)) = client.try_read_frame().await {
                    if opcode != 0x2 {
                        break;
                    }
                    let mut rest = payload.as_slice();
                    while !rest.is_empty() {
                        let len = PacketHeader::decode(rest).unwrap().packet_length as usize;
                        match Packet::decode(rest).unwrap() {
                            Packet::Data(data) => to_target.write_all(data).await.unwrap(),
                            _ => return,
                        }
                        rest = &rest[len..];
                    }
                }
            });
            let mut client = StandIn::new(tokio::io::join(tokio::io::empty(), to_client));
            let mut buf = [0u8; 4096];
            let closing = async {
                match &close {
                    Some(close) => {
                        close.notify.notified().await;
                        (close.status, close.with_next_data)
                    }
                    None => std::future::pending().await,
                }
            };
            tokio::pin!(closing);
            loop {
                tokio::select! {
                    biased;
                    (status_code, with_next_data) = &mut closing => {
                        let mut frame = if with_next_data {
                            let n = from_target.read(&mut buf).await.unwrap();
                            Packet::Data(&buf[..n]).encode().unwrap()
                        } else {
                            Vec::new()
                        };
                        frame.extend(Packet::CloseChannel { status_code }.encode().unwrap());
                        client.send(&frame).await;
                        let _ = upstream.await;
                        return;
                    }
                    read = from_target.read(&mut buf) => match read {
                        Ok(n) if n > 0 => {
                            let packet = Packet::Data(&buf[..n]).encode().unwrap();
                            client.send(&packet).await;
                        }
                        _ => break,
                    },
                }
            }
            upstream.abort();
        });
        (addr, group_rx)
    }

    /// #666: the correlation id given to `open_gateway` reaches the upgrade request it sends
    /// over TLS, and none is sent without one. The cookie is in no header.
    #[tokio::test]
    async fn open_gateway_sends_the_hosts_correlation_id_in_the_upgrade_request() {
        use crate::gateway::tests::{SPEC_GUID, StandIn};

        for correlation_id in [Some(SPEC_GUID), None] {
            let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
            let acceptor = TlsAcceptor::from(Arc::new(server_config(
                ck.cert.der().clone(),
                ck.signing_key.serialize_der(),
            )));
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let gateway = tokio::spawn(async move {
                let (sock, _) = listener.accept().await.unwrap();
                let tls = acceptor.accept(sock).await.unwrap();
                StandIn::new(tls).read_request().await
            });
            let failure = open_gateway(
                addr,
                justrdp::gateway::GatewayConfig {
                    paa_cookie: justrdp::gateway::PaaCookie::from_token("paa-cookie-666").unwrap(),
                    ..gateway_config(addr)
                },
                |_| {},
                async |_: &str| false,
                GatewayOptions {
                    trust: TrustPolicy::DangerAcceptAny,
                    correlation_id,
                    ..GatewayOptions::default()
                },
            )
            .await
            .unwrap_err();
            assert_eq!(failure.stage, STAGE_WEBSOCKET_UPGRADE, "{failure}");
            let request = gateway.await.unwrap();

            let header = "RDG-Correlation-Id: {f81d4fae-7dec-11d0-a765-00a0c91e6bf6}\r\n";
            let expected = usize::from(correlation_id.is_some());
            assert_eq!(request.matches(header).count(), expected, "{request}");
            assert_eq!(
                request.to_ascii_lowercase().matches("correlation").count(),
                expected,
                "{request}"
            );
            assert!(!request.contains("paa-cookie-666"), "{request}");
        }
    }

    fn gateway_config(target: SocketAddr) -> justrdp::gateway::GatewayConfig {
        justrdp::gateway::GatewayConfig {
            paa_cookie: justrdp::gateway::PaaCookie::from_token("tok").unwrap(),
            target_host: target.ip().to_string(),
            target_port: target.port(),
            client_name: "pc".to_string(),
        }
    }

    /// #613: the whole pre-MCS sequence runs end to end with the target inside the tunnel. The
    /// gateway relays opaque data packets; the X.224 confirm, the target's TLS and the CredSSP
    /// exchange are the target's own.
    #[tokio::test]
    async fn connect_runs_x224_tls_and_credssp_through_a_gateway_tunnel() {
        let (target, finished_rx) = mock_credssp_server("test", "test", Duration::ZERO).await;
        let gateway = relay_gateway().await;

        let mut gateway_stages = Vec::new();
        let tunnel = open_gateway(
            gateway,
            gateway_config(target),
            |s| gateway_stages.push(s.to_string()),
            async |_: &str| false,
            GatewayOptions {
                trust: TrustPolicy::DangerAcceptAny,
                ..GatewayOptions::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(
            gateway_stages,
            [
                "gateway-tcp-connect",
                "gateway-tls-handshake",
                "gateway-websocket-upgrade",
                "gateway-handshake",
                "gateway-tunnel-create",
                "gateway-tunnel-auth",
                "gateway-channel-create",
                "gateway-channel-open",
            ]
        );

        let mut stages = Vec::new();
        let err = require_send(connect_over_gateway(
            tunnel,
            ServerAddr::new("localhost", 3389),
            test_config(),
            test_credentials(),
            |s| stages.push(s.to_string()),
            ConnectOptions {
                trust: TrustPolicy::DangerAcceptAny,
                ..ConnectOptions::default()
            },
        ))
        .await
        .unwrap_err();

        assert_eq!(
            stages,
            [
                "tcp-connect",
                "x224-negotiate",
                "tls-handshake",
                "nla-credssp",
                "capability-exchange",
            ]
        );
        // The failure is only the mock target dropping the connection after CredSSP...
        assert!(
            matches!(err, ConnectFailure::Io(_)),
            "expected the post-NLA drop as Io, got {err:?}"
        );
        // ...which it finished with the credentials delegated through the tunnel.
        let delegated = finished_rx.await.expect("the mock target reached Finished");
        assert_eq!(delegated, "test");
    }

    /// ADR-0005: the gateway's certificate is checked under the gateway's own policy, whose
    /// default refuses a certificate no trust store holds, before any request is sent.
    #[tokio::test]
    async fn the_default_gateway_trust_refuses_an_untrusted_certificate() {
        let gateway = relay_gateway().await;
        let target = SocketAddr::from(([127, 0, 0, 1], 3389));
        let failure = open_gateway(
            ServerAddr::new("localhost", gateway.port()),
            gateway_config(target),
            |_| {},
            async |_: &str| false,
            GatewayOptions::default(),
        )
        .await
        .unwrap_err();
        assert_eq!(failure.stage, "gateway-tls-handshake");
        assert!(
            matches!(failure.kind, GatewayFailureKind::Tls { .. }),
            "{failure:?}"
        );
    }

    #[tokio::test]
    async fn the_gateway_and_the_target_handshakes_each_take_their_own_provider() {
        use rustls::NamedGroup::{X25519, X25519MLKEM768};
        use rustls::crypto::aws_lc_rs::kx_group;
        let default = trust::default_crypto_provider;
        let x25519 = || Arc::new(provider_with_groups(vec![kx_group::X25519]));
        let cases = [
            (x25519(), default(), X25519, X25519MLKEM768),
            (default(), x25519(), X25519MLKEM768, X25519),
        ];
        for (gateway_provider, target_provider, gateway_group, target_group) in cases {
            let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
            let config = server_config(ck.cert.der().clone(), ck.signing_key.serialize_der());
            let (target, target_rx) = mock_tls_server_observing(config, nego_hybrid(), |conn| {
                conn.negotiated_key_exchange_group().map(|g| g.name())
            })
            .await;
            let (gateway, gateway_rx) = relay_gateway_with(None).await;

            let tunnel = open_gateway(
                gateway,
                gateway_config(target),
                |_| {},
                async |_: &str| false,
                GatewayOptions {
                    trust: TrustPolicy::DangerAcceptAny,
                    crypto_provider: gateway_provider,
                    ..GatewayOptions::default()
                },
            )
            .await
            .unwrap();
            let mut stages = Vec::new();
            let _ = connect_over_gateway(
                tunnel,
                ServerAddr::new("localhost", 3389),
                test_config(),
                test_credentials(),
                |s| stages.push(s.to_string()),
                ConnectOptions {
                    trust: TrustPolicy::DangerAcceptAny,
                    crypto_provider: target_provider,
                    ..ConnectOptions::default()
                },
            )
            .await;

            assert_eq!(gateway_rx.await.unwrap(), Some(gateway_group));
            assert_eq!(target_rx.await.unwrap(), Some(target_group));
            assert!(
                stages.contains(&"nla-credssp".to_string()),
                "expected the target's handshake to complete, got {stages:?}"
            );
        }
    }

    #[tokio::test]
    async fn through_a_gateway_each_hop_reports_its_own_group() {
        use rustls::NamedGroup::{X25519, X25519MLKEM768};
        use rustls::crypto::aws_lc_rs::kx_group;
        let (target, target_rx) = session_active_server(Some(self_signed_server_config(
            rustls::crypto::aws_lc_rs::default_provider(),
            rustls::DEFAULT_VERSIONS,
        )))
        .await;
        let (gateway, gateway_rx) = relay_gateway_with(None).await;

        let tunnel = open_gateway(
            gateway,
            gateway_config(target),
            |_| {},
            async |_: &str| false,
            GatewayOptions {
                trust: TrustPolicy::DangerAcceptAny,
                crypto_provider: Arc::new(provider_with_groups(vec![kx_group::X25519])),
                ..GatewayOptions::default()
            },
        )
        .await
        .unwrap();
        let gateway_group = gateway_rx.await.unwrap();
        assert_eq!(gateway_group, Some(X25519));
        assert_eq!(tunnel.tls_key_exchange_group(), gateway_group);

        let outcome = connect_over_gateway(
            tunnel,
            ServerAddr::new("localhost", 3389),
            session_active_config(false),
            test_credentials(),
            |_| {},
            ConnectOptions {
                trust: TrustPolicy::DangerAcceptAny,
                ..ConnectOptions::default()
            },
        )
        .await
        .unwrap();
        let target_group = target_rx.await.unwrap();
        assert_eq!(target_group, Some(X25519MLKEM768));
        assert_eq!(outcome.tls_key_exchange_group, target_group);
        let SessionStream::GatewayTls(stream) = &outcome.stream else {
            panic!("a TLS session through the gateway: {:?}", outcome.stream);
        };
        assert_eq!(tls_key_exchange_group(&**stream), target_group);
        assert_eq!(stream.get_ref().0.tls_key_exchange_group(), gateway_group);
    }

    #[tokio::test]
    async fn a_gateway_that_is_not_listening_fails_the_tcp_connect_stage() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        let failure = open_gateway(
            addr,
            gateway_config(addr),
            |_| {},
            async |_: &str| false,
            GatewayOptions::default(),
        )
        .await
        .unwrap_err();
        assert_eq!(failure.stage, "gateway-tcp-connect");
        assert!(
            matches!(failure.kind, GatewayFailureKind::Io(_)),
            "{failure:?}"
        );
    }

    /// The acceptance run of #613 against a real RD Gateway, which no CI lane has. It reads:
    ///
    /// - `JUSTRDP_TEST_GATEWAY`: the gateway, `host` or `host:port` (443 when omitted);
    /// - `JUSTRDP_TEST_GATEWAY_TARGET`: the target as the gateway resolves it, `host` or
    ///   `host:port` (3389 when omitted);
    /// - `JUSTRDP_TEST_GATEWAY_COOKIE`: the PAA cookie;
    /// - `JUSTRDP_TEST_USERNAME`, `JUSTRDP_TEST_PASSWORD`, `JUSTRDP_TEST_DOMAIN`: the target's
    ///   logon, as for the real-VM tests.
    ///
    /// Both certificates are accepted unchecked, as a lab's are self-signed. A consent message
    /// the gateway sends is printed and accepted.
    #[tokio::test]
    #[ignore = "requires a real RD Gateway and the JUSTRDP_TEST_GATEWAY* env vars"]
    async fn a_real_rd_gateway_reaches_the_target_server() {
        fn endpoint(var: &str, default_port: u16) -> ServerAddr {
            let value = std::env::var(var).unwrap_or_else(|_| panic!("set {var}"));
            match value.rsplit_once(':') {
                Some((host, port)) => ServerAddr::new(
                    host,
                    port.parse::<u16>()
                        .unwrap_or_else(|_| panic!("{var} has a port that is not a number")),
                ),
                None => ServerAddr::new(value, default_port),
            }
        }
        let gateway = endpoint("JUSTRDP_TEST_GATEWAY", 443);
        let target = endpoint("JUSTRDP_TEST_GATEWAY_TARGET", 3389);
        let cookie =
            std::env::var("JUSTRDP_TEST_GATEWAY_COOKIE").expect("set JUSTRDP_TEST_GATEWAY_COOKIE");
        let credentials = Credentials {
            username: std::env::var("JUSTRDP_TEST_USERNAME").expect("set JUSTRDP_TEST_USERNAME"),
            password: std::env::var("JUSTRDP_TEST_PASSWORD")
                .expect("set JUSTRDP_TEST_PASSWORD")
                .into(),
            domain: std::env::var("JUSTRDP_TEST_DOMAIN").ok(),
        };

        let tunnel = open_gateway(
            gateway,
            justrdp::gateway::GatewayConfig {
                paa_cookie: justrdp::gateway::PaaCookie::from_token(&cookie)
                    .expect("JUSTRDP_TEST_GATEWAY_COOKIE holds no U+0000"),
                target_host: target.host.clone(),
                target_port: target.port,
                client_name: "justrdp".to_string(),
            },
            |stage| eprintln!("gateway stage: {stage}"),
            async |message: &str| {
                eprintln!("gateway consent message, accepted: {message:?}");
                true
            },
            GatewayOptions {
                trust: TrustPolicy::DangerAcceptAny,
                ..GatewayOptions::default()
            },
        )
        .await
        .expect("the tunnel opens");
        eprintln!("gateway channel: {:?}", tunnel.channel());

        let outcome = connect_over_gateway(
            tunnel,
            target,
            test_config(),
            credentials,
            |stage| eprintln!("connect stage: {stage}"),
            ConnectOptions {
                trust: TrustPolicy::DangerAcceptAny,
                ..ConnectOptions::default()
            },
        )
        .await
        .expect("the connect reaches session-active through the gateway");
        assert!(matches!(outcome.stream, SessionStream::GatewayTls(_)));
        eprintln!(
            "session active through the gateway: desktop {:?}",
            outcome.activation.desktop_size
        );
    }

    /// A stand-in for the bound `subjectPublicKey`; both ends of an in-memory exchange use it.
    const TEST_SERVER_KEY: &[u8] = &[0x5A; 32];

    fn single_user(password: &str) -> SingleUser {
        SingleUser {
            username: "test".to_string(),
            password: password.to_string(),
        }
    }

    fn require_send<T: Send>(value: T) -> T {
        value
    }

    #[tokio::test]
    async fn run_credssp_completes_over_a_callers_stream_and_leaves_the_servers_next_bytes_on_it() {
        const NEXT_BYTES: [u8; 4] = [0x0B, 0xAD, 0xF0, 0x0D];
        let (mut client, mut server) = tokio::io::duplex(64 * 1024);
        let peer = tokio::spawn(async move {
            serve_credssp(
                &mut server,
                TEST_SERVER_KEY.to_vec(),
                single_user("test"),
                &NEXT_BYTES,
                Duration::ZERO,
            )
            .await
        });

        require_send(run_credssp(
            &mut client,
            TEST_SERVER_KEY.to_vec(),
            &test_credentials(),
            "vm.example.test",
        ))
        .await
        .unwrap();

        assert_eq!(peer.await.unwrap().as_deref(), Ok("test"));
        let mut rest = Vec::new();
        client.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, NEXT_BYTES);
    }

    #[tokio::test]
    #[traced_test]
    async fn run_credssp_reports_a_failed_logon_as_nla_and_exposes_no_password() {
        const PASSWORD: &str = "this-password-stays-out-of-logs";
        let (mut client, mut server) = tokio::io::duplex(64 * 1024);
        let peer = tokio::spawn(async move {
            serve_credssp(
                &mut server,
                TEST_SERVER_KEY.to_vec(),
                single_user("the-right-password"),
                &[],
                Duration::ZERO,
            )
            .await
        });
        let credentials = Credentials {
            username: "test".to_string(),
            password: PASSWORD.to_string().into(),
            domain: None,
        };

        let err = run_credssp(
            &mut client,
            TEST_SERVER_KEY.to_vec(),
            &credentials,
            "vm.example.test",
        )
        .await
        .unwrap_err();

        let sent = peer
            .await
            .unwrap()
            .expect_err("the server must refuse the logon")
            .expect("the server answers the refusal with an errorCode");
        match &err {
            ConnectFailure::Nla { status, .. } => assert_eq!(
                *status,
                Some(sent),
                "the status the server sent reaches the host typed"
            ),
            other => panic!("expected an Nla failure, got {other:?}"),
        }
        assert!(
            logs_contain("TERMSRV/vm.example.test"),
            "the exchange's logs must be captured"
        );
        assert!(!logs_contain(PASSWORD));
        assert!(!format!("{err} {err:?}").contains(PASSWORD));
    }

    #[tokio::test]
    async fn run_credssp_reports_a_closed_stream_as_io() {
        let (mut client, mut server) = tokio::io::duplex(64 * 1024);
        let peer = tokio::spawn(async move {
            let mut first_request = [0u8; 1];
            server.read_exact(&mut first_request).await.unwrap();
        });

        let err = run_credssp(
            &mut client,
            TEST_SERVER_KEY.to_vec(),
            &test_credentials(),
            "vm.example.test",
        )
        .await
        .unwrap_err();

        peer.await.unwrap();
        assert!(
            matches!(err, ConnectFailure::Io(_)),
            "expected an Io failure, got {err:?}"
        );
    }

    #[tokio::test]
    async fn run_credssp_refuses_an_oversized_ts_request() {
        let err = run_credssp_against_one_reply(vec![0x30, 0x84, 0x00, 0xFF, 0xFF, 0xFF]).await;
        match &err {
            ConnectFailure::Nla { reason, status } => {
                assert!(reason.contains("exceeds"), "unexpected reason: {reason}");
                assert_eq!(*status, None, "the server reported no status");
            }
            other => panic!("expected an over-cap Nla rejection, got {other:?}"),
        }
    }

    async fn run_credssp_against_one_reply(reply: Vec<u8>) -> ConnectFailure {
        let (mut client, mut server) = tokio::io::duplex(64 * 1024);
        let _peer = tokio::spawn(async move {
            let mut first_request = [0u8; 1];
            server.read_exact(&mut first_request).await.unwrap();
            server.write_all(&reply).await.unwrap();
            // Holds the stream open: only the reply can end the exchange.
            tokio::time::sleep(Duration::from_secs(60)).await;
            drop(server);
        });
        run_credssp(
            &mut client,
            TEST_SERVER_KEY.to_vec(),
            &test_credentials(),
            "vm.example.test",
        )
        .await
        .unwrap_err()
    }

    #[tokio::test]
    async fn run_credssp_surfaces_the_status_of_a_refused_logon() {
        let err =
            run_credssp_against_one_reply(ts_request_with_error_code(0, STATUS_LOGON_FAILURE))
                .await;
        match &err {
            ConnectFailure::Nla { status, .. } => assert_eq!(
                *status,
                Some(STATUS_LOGON_FAILURE),
                "the server's status reaches the host typed"
            ),
            other => panic!("expected an Nla failure, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn run_credssp_reports_no_status_for_a_ts_request_it_cannot_parse() {
        // A SEQUENCE whose content is not the `[0] version` field a TSRequest starts with.
        let err = run_credssp_against_one_reply(vec![0x30, 0x02, 0xFF, 0xFF]).await;
        match &err {
            ConnectFailure::Nla { status, .. } => {
                assert_eq!(*status, None, "the server reported no status")
            }
            other => panic!("expected an Nla failure, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn run_credssp_reports_no_status_for_a_token_sspi_refuses() {
        // A well-formed TSRequest with no errorCode whose token is not SPNEGO: sspi fails the
        // exchange itself, so its error carries no server status.
        let ts = TsRequest {
            nego_tokens: Some(vec![0xAB; 8]),
            ..TsRequest::default()
        };
        let mut reply = Vec::new();
        ts.encode_ts_request(&mut reply).unwrap();
        let err = run_credssp_against_one_reply(reply).await;
        match &err {
            ConnectFailure::Nla { status, .. } => {
                assert_eq!(*status, None, "the server reported no status")
            }
            other => panic!("expected an Nla failure, got {other:?}"),
        }
    }

    #[test]
    fn an_unparseable_username_is_nla_with_no_status() {
        let credentials = Credentials {
            username: "a\\b".to_string(),
            password: "pw".to_string().into(),
            domain: Some("DOM".to_string()),
        };
        match credentials.to_sspi() {
            Err(ConnectFailure::Nla { status, .. }) => assert_eq!(status, None),
            Err(other) => panic!("expected an Nla failure, got {other:?}"),
            Ok(_) => panic!("a name holding a backslash under a domain must be refused"),
        }
    }

    #[tokio::test]
    async fn tls_server_public_key_is_the_certificates_subject_public_key() {
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let expected = ck.signing_key.public_key_raw().to_vec();
        let acceptor = TlsAcceptor::from(Arc::new(server_config(
            ck.cert.der().clone(),
            ck.signing_key.serialize_der(),
        )));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let _peer = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(sock).await.unwrap();
            let mut scratch = [0u8; 1];
            let _ = tls.read(&mut scratch).await;
        });

        let connector = TlsConnector::from(Arc::new(
            client_config(
                &TrustPolicy::DangerAcceptAny,
                "localhost",
                &trust::default_crypto_provider(),
            )
            .unwrap(),
        ));
        let tls = connector
            .connect(
                ServerName::try_from("localhost").unwrap(),
                TcpStream::connect(addr).await.unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(tls_server_public_key(&tls).unwrap(), expected);
    }

    #[tokio::test]
    async fn connect_times_out_with_the_stage_name_when_the_server_stalls() {
        // A server that accepts the dial, swallows the Connection Request, and never replies:
        // the x224-negotiate stage must elapse and surface *its* name — observed through the
        // public connect API, with the stage timeout injected via ConnectTimeouts.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hold = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut scratch = [0u8; 64];
            let _ = sock.read(&mut scratch).await; // swallow the Connection Request…
            tokio::time::sleep(Duration::from_secs(60)).await; // …and stall, socket held open
        });

        let timeouts = ConnectTimeouts {
            stage: Duration::from_millis(200),
            ..ConnectTimeouts::default()
        };
        let err = connect_with_timeouts(addr, test_config(), test_credentials(), |_| {}, timeouts)
            .await
            .unwrap_err();
        assert!(
            matches!(
                err,
                ConnectFailure::Timeout {
                    stage: "x224-negotiate"
                }
            ),
            "expected an x224-negotiate timeout, got {err:?}"
        );
        hold.abort();
    }

    /// Real-VM acceptance test (ADR-0001 real-VM harness). Ignored by default — run with
    /// `cargo test -p justrdp-tokio -- --ignored` against the live RDP test VM, with the test
    /// account supplied via `JUSTRDP_TEST_USERNAME` / `JUSTRDP_TEST_PASSWORD` /
    /// `JUSTRDP_TEST_DOMAIN` (the latter optional) — so no credential is committed to the repo.
    /// Verifies the full connect sequence to **session-active**: X.224 → TLS → CredSSP (and the
    /// HYBRID_EX early-auth check) → MCS/GCC + channel join → Client Info → licensing (this VM
    /// short-circuits with `STATUS_VALID_CLIENT`) → Demand/Confirm Active → finalization →
    /// Font Map, then proves the session is live by receiving the server's first post-active
    /// PDU (slice-5 acceptance).
    #[tokio::test]
    #[traced_test]
    #[ignore = "requires the live RDP test VM at 192.168.136.136:3389 and JUSTRDP_TEST_* env vars"]
    async fn connect_reaches_session_active_against_real_vm() {
        with_vm_session(|vm| async move {
            let config = test_config();
            let requested = config.requested;
            let requested_size = (config.core.desktop_width, config.core.desktop_height);

            let mut stages = Vec::new();
            // The VM presents a self-signed cert: trusting it is an explicit, test-site decision
            // (issue #36) — the default chain policy is not weakened to make the suite pass.
            let result = vm.try_connect(config, |s| stages.push(s.to_string())).await;
            eprintln!("stages: {stages:?}");
            let outcome = result.expect("connect should reach session-active against the real VM");
            eprintln!("mcs result: {:?}", outcome.mcs);
            eprintln!(
                "activation: share_id={:#010x} desktop={:?} server_capsets={} leftover={}",
                outcome.activation.share_id,
                outcome.activation.desktop_size,
                outcome.activation.server_capabilities.len(),
                outcome.activation.leftover.len(),
            );

            // The server must select exactly one protocol from the set we advertised...
            assert!(outcome.mcs.selected.bits() != 0);
            assert!(requested.contains(outcome.mcs.selected));
            // ...the MCS exchange must yield a valid user channel (T.125 UserIds start at 1001)
            // and the I/O channel...
            assert!(outcome.mcs.user_channel_id >= 1001);
            assert!(outcome.mcs.io_channel_id >= 1001);
            // ...the requested static channels are answered (granted or refused, never dropped)...
            assert!(outcome.mcs.static_channels.len() <= 2);
            for ch in &outcome.mcs.static_channels {
                assert!(
                    ch.id >= 1001,
                    "granted channel {} has id {}",
                    ch.name,
                    ch.id
                );
            }
            // ...and the connect sequence walked every canonical stage, ending in session-active.
            assert_eq!(stages.first().map(String::as_str), Some("tcp-connect"));
            for expected in [
                "x224-negotiate",
                "tls-handshake",
                "nla-credssp",
                "capability-exchange",
                "activation",
            ] {
                assert!(
                    stages.contains(&expected.to_string()),
                    "expected to reach the {expected} stage, got {stages:?}"
                );
            }
            assert_eq!(stages.last().map(String::as_str), Some("session-active"));

            // Capability exchange settled the desktop size: the VM honors the requested size
            // (compare against the server's own Bitmap capability set as the source of truth).
            let server_bitmap = outcome
                .activation
                .server_capabilities
                .iter()
                .find_map(|set| match set {
                    justrdp_pdu::capability::CapabilitySet::Bitmap(bitmap) => Some(bitmap),
                    _ => None,
                })
                .expect("the server's Demand Active carries a Bitmap capability set");
            assert_eq!(
                outcome.activation.desktop_size,
                (server_bitmap.desktop_width, server_bitmap.desktop_height),
                "ConnectionResult must record the server-negotiated size"
            );
            assert_eq!(
                outcome.activation.desktop_size, requested_size,
                "this VM honors the requested desktop size"
            );
            assert!(outcome.activation.share_id != 0);

            // Session-active proof: the server starts streaming on its own (graphics / pointer /
            // logon notifications). At least one complete inbound PDU must arrive — either already
            // buffered in `leftover` or readable from the live stream.
            let mut stream = outcome.stream;
            let mut inbox = outcome.activation.leftover;
            let mut buf = [0u8; 8192];
            let frame_len = loop {
                match justrdp_pdu::tpkt::frame_len(&inbox) {
                    Ok(n) if inbox.len() >= n => break n,
                    Ok(_) | Err(justrdp_pdu::DecodeError::NotEnoughBytes { .. }) => {
                        let n =
                            tokio::time::timeout(Duration::from_secs(15), stream.read(&mut buf))
                                .await
                                .expect("server should send a first PDU after session-active")
                                .expect("read from the live stream");
                        assert!(n > 0, "server closed right after session-active");
                        inbox.extend_from_slice(&buf[..n]);
                    }
                    // Post-active traffic may be fast-path (no TPKT); any bytes at all prove the
                    // session is live.
                    Err(_) => break inbox.len(),
                }
            };
            eprintln!(
                "first post-active pdu: {} bytes (of {} buffered)",
                frame_len,
                inbox.len()
            );
            assert!(frame_len > 0);

            // The connect leg's PDU milestones (#252). `connect.rs` emitted **no** tracing at
            // all until then, which is why this test could prove it reached session-active and
            // say nothing about how — and why the resize test printed a "PDU sequence observed"
            // line that was a hardcoded string naming three of six PDUs.
            //
            // These assert the milestone *fired*, which is the half a green connect cannot
            // supply on its own: a session that reaches session-active proves the Font Map
            // arrived and proves nothing about the three replies before it. What the capture
            // in `justrdp-pdu/tests/fixtures/connect/finalization-replies.bin` pins as bytes,
            // this pins as observable events on a live server.
            for (target, what) in [
                ("rdp_demand_active", "Demand Active on the connect leg"),
                ("rdp_finalization", "the server's finalization replies"),
                ("rdp_session_active", "the session-active transition"),
            ] {
                assert!(logs_contain(target), "{what} was never logged ({target})");
            }
            // Not just "something finalization-shaped": all three replies, named. This is the
            // assertion #252 wanted and could not write.
            // `reply="..."`, not the bare word: `logs_contain("control")` is satisfied by the
            // `control_id=` field of a record that never fired, which is an assertion a bug can
            // make true.
            for reply in ["synchronize", "control", "font-map"] {
                assert!(
                    logs_contain(&format!("reply=\"{reply}\"")),
                    "no `rdp_finalization` record with reply=\"{reply}\""
                );
            }
            // #429: the whole sequence, in wire order, from the X.224 request. The licensing
            // record is matched by target only and its branch printed, because which branch a
            // server takes is its state, not ours (`docs/map/territory/licensing.md`).
            logs_assert(|lines: &[&str]| {
                // A server that sets skip-channel-join (Windows 11, #525) is answered with no
                // Channel Join at all, so its sequence has no join record and must not have one.
                let skips_join = lines
                    .iter()
                    .any(|l| l.contains("rdp_mcs:") && l.contains("skip_channel_join=true"));
                if skips_join && lines.iter().any(|l| l.contains("rdp_channel_join:")) {
                    return Err("the server skips Channel Join, yet a join was recorded".into());
                }
                let join: &[(&str, &[&str])] = if skips_join {
                    &[]
                } else {
                    &[("rdp_channel_join", &["remaining=0"])]
                };
                let expected: Vec<(&str, &[&str])> = [
                    ("rdp_x224", &["step=\"request\""][..]),
                    ("rdp_x224", &["step=\"selected\""]),
                    ("rdp_mcs", &["step=\"connect-response\""]),
                    ("rdp_mcs", &["step=\"attach-user\""]),
                ]
                .into_iter()
                .chain(join.iter().copied())
                .chain([
                    ("rdp_licensing", &[][..]),
                    ("rdp_demand_active", &[]),
                    ("rdp_finalization", &["leg=\"connect\"", "reply=\"synchronize\""]),
                    ("rdp_finalization", &["leg=\"connect\"", "reply=\"control\""]),
                    ("rdp_finalization", &["leg=\"connect\"", "reply=\"control\""]),
                    ("rdp_finalization", &["leg=\"connect\"", "reply=\"font-map\""]),
                    ("rdp_session_active", &[]),
                ])
                .collect();
                records_in_order(lines, &expected)?;
                for line in lines.iter().filter(|l| {
                    ["rdp_x224:", "rdp_mcs:", "rdp_channel_join:", "rdp_licensing:"]
                        .iter()
                        .any(|t| l.contains(t))
                }) {
                    eprintln!("{line}");
                }
                Ok(())
            });
            eprintln!(
                "milestones observed in order: rdp_x224(request, selected) → rdp_mcs(connect-response, \
                 attach-user) → rdp_channel_join → rdp_licensing → rdp_demand_active → \
                 rdp_finalization(synchronize, control, control, font-map) → rdp_session_active"
            );
        })
        .await
    }

    /// Real-VM acceptance for #680 (ADR-0022): with default options, the target's TLS handshake
    /// against the Windows 11 VM negotiates the hybrid post-quantum group the default provider
    /// offers first, `X25519MLKEM768`. Windows offers it only once `Enable-TlsEccCurve` has
    /// enabled it at position 0; the VM setup is in docs/map/territory/tls-transport-security.md.
    #[tokio::test]
    #[ignore = "requires the audio input VM at 192.168.136.163:3389 (Windows 11 evaluation, \
                expires around 2027-01) with the hybrid TLS group enabled, and JUSTRDP_TEST_* \
                env vars"]
    async fn connect_negotiates_the_hybrid_group_against_the_real_win11_vm() {
        with_vm_session_on(vm::Target::AudioInput, |vm| async move {
            let outcome = vm.connect(test_config()).await;
            assert_eq!(
                outcome.tls_key_exchange_group,
                Some(rustls::NamedGroup::X25519MLKEM768),
                "the Windows 11 VM must offer X25519MLKEM768: enable it with \
                 Enable-TlsEccCurve -Name \"X25519_MLKEM768\" -Position 0, as \
                 docs/map/territory/tls-transport-security.md records"
            );
        })
        .await
    }

    /// Real-VM acceptance for #385 (ADR-0018): dynamic channels the host registers are opened
    /// by the server and their messages reach the host. `ECHO` (`[MS-RDPEECO]`) proves the
    /// receive path, because this server sends Echo Requests on it unprompted. `AUDIO_PLAYBACK_DVC`
    /// is the channel audio output rides (#11): this server opens it but sends nothing on it
    /// until the session plays a sound, so here it is only shown to open. `rdpsnd` and `rdpdr`
    /// are requested because the server starts audio only with `rdpdr` advertised
    /// (`[MS-RDPEA]` product note 1); the run records whether anything arrived on the `rdpsnd`
    /// static channel.
    #[tokio::test]
    #[ignore = "requires the live RDP test VM at 192.168.136.136:3389 and JUSTRDP_TEST_* env vars"]
    async fn host_registered_dynamic_channels_reach_the_host_on_the_real_vm() {
        const ECHO: &str = "ECHO";
        const AUDIO_PLAYBACK_DVC: &str = "AUDIO_PLAYBACK_DVC";
        with_vm_session(|vm| async move {
            let mut config = legacy_graphics_config();
            config.channels = ["rdpsnd", "rdpdr", "drdynvc"]
                .iter()
                .map(|name| gcc::ChannelDef::new(name, gcc::CHANNEL_OPTION_INITIALIZED).unwrap())
                .collect();
            let session_capabilities = config.capabilities.clone();
            let outcome = vm.connect(config).await;
            let rdpsnd = outcome
                .mcs
                .static_channels
                .iter()
                .find(|c| c.name == "rdpsnd")
                .expect("the VM grants rdpsnd")
                .id;
            let mut session_config = session_config_from(&outcome, session_capabilities);
            session_config.dynamic_channels =
                vec![ECHO.to_string(), AUDIO_PLAYBACK_DVC.to_string()];
            let mut machine = SessionStateMachine::new(session_config, outcome.activation.leftover)
                .expect("the test desktop size is within MAX_DESKTOP_DIM");
            let mut stream = outcome.stream;

            use std::sync::Arc;
            use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
            let (_tx, mut commands) = tokio::sync::mpsc::channel(4);
            let cancel = CancellationToken::new();
            // The session ends once both channels opened and an echo arrived *and* the desktop
            // has painted and settled, as every other VM test does before it lets go.
            let frames = Arc::new(AtomicUsize::new(0));
            let seen = Arc::new(AtomicBool::new(false));
            let watcher = {
                let (frames, seen, done) = (frames.clone(), seen.clone(), cancel.clone());
                tokio::spawn(async move {
                    let settled = vm::await_desktop(&frames, vm::DESKTOP_DEADLINE).await;
                    while !seen.load(Ordering::SeqCst) {
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                    done.cancel();
                    settled
                })
            };
            let frames_in_sink = frames.clone();
            let started = std::time::Instant::now();
            let mut opened: Vec<(String, justrdp::DynamicChannelHandle, Duration)> = Vec::new();
            let mut messages: Vec<(justrdp::DynamicChannelHandle, Vec<u8>, Duration)> = Vec::new();
            let mut rdpsnd_messages = 0usize;
            let ended = tokio::time::timeout(
                Duration::from_secs(90),
                run_session_with_commands(
                    &mut stream,
                    &mut machine,
                    |_, _| {
                        frames_in_sink.fetch_add(1, Ordering::SeqCst);
                    },
                    |_| {},
                    |event| {
                        match event {
                            SessionEvent::DynamicChannelOpened { name, channel } => {
                                opened.push((name, channel, started.elapsed()));
                            }
                            SessionEvent::DynamicChannelData { channel, data } => {
                                messages.push((channel, data, started.elapsed()));
                            }
                            SessionEvent::ChannelData { channel, .. } if channel == rdpsnd => {
                                rdpsnd_messages += 1;
                            }
                            _ => {}
                        }
                        let echo = opened.iter().find(|(name, ..)| name == ECHO);
                        let echoed =
                            echo.is_some_and(|(_, id, _)| messages.iter().any(|(on, ..)| on == id));
                        let audio = opened.iter().any(|(name, ..)| name == AUDIO_PLAYBACK_DVC);
                        if echoed && audio {
                            seen.store(true, Ordering::SeqCst);
                        }
                    },
                    &mut commands,
                    &cancel,
                ),
            )
            .await;
            eprintln!("opened: {opened:?}");
            for (channel_id, data, at) in messages.iter().take(4) {
                eprintln!(
                    "message on {channel_id} after {at:?}: {} bytes {:02x?}",
                    data.len(),
                    &data[..data.len().min(16)]
                );
            }
            eprintln!(
                "messages: {}; rdpsnd static channel messages: {rdpsnd_messages}",
                messages.len()
            );
            ended
                .expect("both channels opened, an echo arrived and the desktop settled within 90 s")
                .expect("the session ran without a protocol failure");
            watcher
                .await
                .expect("the watcher task")
                .expect("the desktop painted and settled");

            let id_of = |wanted: &str| {
                opened
                    .iter()
                    .find(|(name, ..)| name == wanted)
                    .map(|(_, id, _)| *id)
                    .unwrap_or_else(|| panic!("the server opens {wanted}"))
            };
            let (echo, audio) = (id_of(ECHO), id_of(AUDIO_PLAYBACK_DVC));
            assert_ne!(echo, audio);
            let echoes: Vec<&Vec<u8>> = messages
                .iter()
                .filter(|(on, ..)| *on == echo)
                .map(|(_, data, _)| data)
                .collect();
            assert!(
                !echoes.is_empty(),
                "the server's Echo Requests reach the host"
            );
            assert!(echoes.iter().all(|data| !data.is_empty()));
            assert!(
                messages.iter().all(|(on, ..)| *on == echo || *on == audio),
                "every message arrives on a channel the host was told about"
            );
        })
        .await;
    }

    /// The transport an audio output VM test hears the session on.
    #[derive(Debug, Clone, Copy)]
    enum AudioTransport {
        /// `AUDIO_PLAYBACK_DVC`, registered for the host (ADR-0018).
        Dynamic,
        /// The static channel `rdpsnd`, requested with `options`, with `AUDIO_PLAYBACK_DVC` not
        /// registered, so the server's Create Request for it is refused. `drdynvc` is requested
        /// when `with_drdynvc`, which gives the server a dynamic channel to try first.
        Static { options: u32, with_drdynvc: bool },
    }

    /// Play a stock sound in the session and hear it through `AudioOutput` over `transport`.
    /// PowerShell plays the first `%windir%\Media\*.wav` with `System.Media.SoundPlayer`; the
    /// server is silent on the channel until then (#385), and silent altogether while the VM's
    /// Windows Audio service is stopped (#386). The run records the server's format list, the
    /// format it sent in, which PDUs carried the samples (WaveInfo + Wave or Wave2), when the
    /// format list came relative to the playback, and whether the decoded samples read far
    /// smoother than byte-swapped, which is what real audio decoded right does: a wrong byte order
    /// or a wrong decoder scatters it. 8-bit PCM is left out of that comparison, because its
    /// decoded low byte is always zero and so swaps into small values.
    async fn hear_a_sound_played_in_the_session(transport: AudioTransport, format_tags: &[u16]) {
        use justrdp::rdpsnd::{AudioOutput, AudioOutputConfig, AudioOutputEvent};
        use justrdp_pdu::rdpsnd::{AudioFormat, DVC_CHANNEL_NAME, SNDC_FORMATS, ServerPdu};
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::{Arc, Mutex};
        use std::time::Instant;

        const PLAY: &str = "(New-Object Media.SoundPlayer \
                            (Get-ChildItem $env:windir\\Media\\*.wav)[0].FullName).PlaySync()";

        /// How to send a message back on the channel one arrived on.
        type Reply = Box<dyn Fn(Vec<u8>) -> SessionCommand>;

        #[derive(Default)]
        struct Heard {
            dynamic_channel: Option<justrdp::DynamicChannelHandle>,
            msg_types: Vec<u8>,
            negotiated: Vec<(Instant, Vec<AudioFormat>)>,
            server_formats: Vec<(u16, Vec<AudioFormat>)>,
            blocks: Vec<(Instant, AudioFormat, Vec<i16>)>,
            static_blocks: usize,
            /// Each Wave2's `wFormatNo` and sample, as sent.
            wave2_samples: Vec<(u16, Vec<u8>)>,
            dynamic_blocks: usize,
            closed: usize,
            dropped: Vec<&'static str>,
        }

        with_vm_session(|vm| async move {
            let mut config = legacy_graphics_config();
            let (rdpsnd_options, with_drdynvc) = match transport {
                AudioTransport::Dynamic => (gcc::CHANNEL_OPTION_INITIALIZED, true),
                AudioTransport::Static {
                    options,
                    with_drdynvc,
                } => (options, with_drdynvc),
            };
            config.channels = vec![
                gcc::ChannelDef::new("rdpsnd", rdpsnd_options).unwrap(),
                gcc::ChannelDef::new("rdpdr", gcc::CHANNEL_OPTION_INITIALIZED).unwrap(),
            ];
            if with_drdynvc {
                config
                    .channels
                    .push(gcc::ChannelDef::new("drdynvc", gcc::CHANNEL_OPTION_INITIALIZED).unwrap());
            }
            let session_capabilities = config.capabilities.clone();
            let outcome = vm.connect(config).await;
            let rdpsnd = outcome
                .mcs
                .static_channels
                .iter()
                .find(|c| c.name == "rdpsnd")
                .expect("the VM grants rdpsnd")
                .id;
            let mut session_config = session_config_from(&outcome, session_capabilities);
            if let AudioTransport::Dynamic = transport {
                session_config.dynamic_channels = vec![DVC_CHANNEL_NAME.to_string()];
            }
            let desktop = session_config.desktop_size;
            let mut machine = SessionStateMachine::new(session_config, outcome.activation.leftover)
                .expect("the test desktop size is within MAX_DESKTOP_DIM");
            let mut stream = outcome.stream;

            let (commands_tx, mut commands) = tokio::sync::mpsc::channel(256);
            let cancel = CancellationToken::new();
            let frames = Arc::new(AtomicUsize::new(0));
            let heard = Arc::new(Mutex::new(Heard::default()));
            let blocks = Arc::new(AtomicUsize::new(0));
            let played = Arc::new(Mutex::new(None::<Instant>));
            let mut output = AudioOutput::new(AudioOutputConfig {
                format_tags: format_tags.to_vec(),
                ..AudioOutputConfig::default()
            })
            .expect("the formats are decodable");

            let (input_tx, mut input_rx) = tokio::sync::mpsc::channel::<Vec<InputEvent>>(64);
            {
                let commands_tx = commands_tx.clone();
                tokio::spawn(async move {
                    while let Some(events) = input_rx.recv().await {
                        if commands_tx
                            .send(SessionCommand::Input(events))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                });
            }

            let driver = {
                let (frames, cancel, blocks, played) =
                    (frames.clone(), cancel.clone(), blocks.clone(), played.clone());
                tokio::spawn(async move {
                    let result = async {
                        vm::await_desktop(&frames, vm::DESKTOP_DEADLINE).await?;
                        let enter = {
                            let key = justrdp::input::scancode_from_windows_vk(0x0D).unwrap();
                            vec![key.press(), key.release()]
                        };
                        let type_line = |line: &str| {
                            let (input_tx, enter, line) =
                                (input_tx.clone(), enter.clone(), line.to_string());
                            async move {
                                vm::type_ascii(&input_tx, &vm::console_line(&line)).await?;
                                input_tx
                                    .send(enter)
                                    .await
                                    .map_err(|_| "the session closed".to_string())
                            }
                        };

                        vm::start_menu_run(&input_tx, &frames, desktop, "powershell").await?;
                        vm::await_desktop(&frames, vm::MENU_DEADLINE).await?;
                        *played.lock().unwrap() = Some(Instant::now());
                        type_line(PLAY).await?;
                        // The sound has played once blocks stop arriving for three seconds.
                        let start = tokio::time::Instant::now();
                        let mut last = (0, tokio::time::Instant::now());
                        loop {
                            tokio::time::sleep(Duration::from_millis(250)).await;
                            let now = blocks.load(Ordering::SeqCst);
                            if now != last.0 {
                                last = (now, tokio::time::Instant::now());
                            } else if now > 0 && last.1.elapsed() > Duration::from_secs(3) {
                                break;
                            }
                            if start.elapsed() > Duration::from_secs(60) {
                                return Err(format!(
                                    "{now} audio blocks reached the host within 60 s of the playback"
                                ));
                            }
                        }
                        vm::await_desktop(&frames, vm::MENU_DEADLINE).await?;
                        Ok(())
                    }
                    .await;
                    cancel.cancel();
                    result
                })
            };

            let frames_in_sink = frames.clone();
            let heard_in_sink = heard.clone();
            let ended = tokio::time::timeout(
                Duration::from_secs(240),
                run_session_with_commands(
                    &mut stream,
                    &mut machine,
                    |_, _| {
                        frames_in_sink.fetch_add(1, Ordering::SeqCst);
                    },
                    |_| {},
                    |event| {
                        let mut heard = heard_in_sink.lock().unwrap();
                        // The audio message, how to send one back on the same channel, and
                        // whether that channel is the static one.
                        let (data, reply, on_static): (Vec<u8>, Reply, bool) =
                            match event {
                                SessionEvent::DynamicChannelOpened { name, channel }
                                    if name == DVC_CHANNEL_NAME =>
                                {
                                    heard.dynamic_channel = Some(channel);
                                    return;
                                }
                                SessionEvent::DynamicChannelData { channel, data }
                                    if Some(channel) == heard.dynamic_channel =>
                                {
                                    (
                                        data,
                                        Box::new(move |data| SessionCommand::DynamicChannelData {
                                            channel,
                                            data,
                                        }),
                                        false,
                                    )
                                }
                                SessionEvent::ChannelData { channel, data } if channel == rdpsnd => {
                                    (
                                        data,
                                        Box::new(move |data| SessionCommand::ChannelData {
                                            channel,
                                            data,
                                        }),
                                        true,
                                    )
                                }
                                _ => return,
                            };
                        heard.msg_types.push(data.first().copied().unwrap_or(0));
                        if data.first() == Some(&justrdp_pdu::rdpsnd::SNDC_WAVE2) && data.len() > 16 {
                            let format_no = u16::from_le_bytes([data[6], data[7]]);
                            heard.wave2_samples.push((format_no, data[16..].to_vec()));
                        }
                        if data.first() == Some(&SNDC_FORMATS)
                            && let Ok(ServerPdu::Formats { version, formats, .. }) =
                                ServerPdu::decode(&data)
                        {
                            heard.server_formats.push((version, formats));
                        }
                        let arrived = Instant::now();
                        let send = |data| {
                            commands_tx
                                .try_send(reply(data))
                                .expect("the command queue has room")
                        };
                        let events = output
                            .process(&data)
                            .expect("the VM's audio output message decodes");
                        for event in events {
                            match event {
                                AudioOutputEvent::Send(data) => send(data),
                                AudioOutputEvent::Negotiated(formats) => {
                                    heard.negotiated.push((arrived, formats));
                                }
                                AudioOutputEvent::Block(block) => {
                                    let elapsed = arrived.elapsed().as_millis() as u32;
                                    send(output.confirm(block.confirm, elapsed));
                                    heard.blocks.push((arrived, block.format, block.samples));
                                    if on_static {
                                        heard.static_blocks += 1;
                                    } else {
                                        heard.dynamic_blocks += 1;
                                    }
                                    blocks.fetch_add(1, Ordering::SeqCst);
                                }
                                AudioOutputEvent::Dropped { confirm, reason } => {
                                    send(output.confirm(confirm, 0));
                                    heard.dropped.push(reason);
                                }
                                AudioOutputEvent::Closed => heard.closed += 1,
                                AudioOutputEvent::Volume(_) => {}
                            }
                        }
                    },
                    &mut commands,
                    &cancel,
                ),
            )
            .await;
            let driven = driver.await.expect("the driver task");

            let heard = heard.lock().unwrap();
            // With JUSTRDP_AUDIO_CAPTURE_DIR set, the first three Wave2 samples that are not
            // silence are written there as `<wFormatTag>_<nChannels>ch_<nBlockAlign>_<n>.bin`,
            // with the format's `cbSize` extra beside each as `.extra`: the raw corpus behind
            // `justrdp-codecs/tests/fixtures/adpcm/` (#389).
            if let Ok(dir) = std::env::var("JUSTRDP_AUDIO_CAPTURE_DIR")
                && let Some((_, negotiated)) = heard.negotiated.last()
            {
                let loud = heard.wave2_samples.iter().filter(|(_, sample)| {
                    sample.iter().filter(|&&b| b != sample[0]).count() > sample.len() / 4
                });
                for (n, (format_no, sample)) in loud.take(3).enumerate() {
                    let format = &negotiated[usize::from(*format_no)];
                    let name = format!(
                        "{:04x}_{}ch_{}_{n}.bin",
                        format.format_tag, format.channels, format.block_align
                    );
                    let dir = std::path::Path::new(&dir);
                    std::fs::write(dir.join(&name), sample).expect("write the audio capture");
                    std::fs::write(dir.join(name.replace(".bin", ".extra")), &format.extra)
                        .expect("write the format's extra");
                }
            }
            let played = played.lock().unwrap().expect("the playback was typed");
            eprintln!(
                "{transport:?}: dynamic channel opened: {:?}",
                heard.dynamic_channel
            );
            let mut kinds = heard.msg_types.clone();
            kinds.sort_unstable();
            kinds.dedup();
            let count = |t: u8| heard.msg_types.iter().filter(|&&k| k == t).count();
            eprintln!(
                "msgTypes seen: {:?}",
                kinds.iter().map(|&t| (t, count(t))).collect::<Vec<_>>()
            );
            for (version, formats) in &heard.server_formats {
                eprintln!(
                    "server version {version}, {} formats: {:?}",
                    formats.len(),
                    formats
                        .iter()
                        .map(|f| (f.format_tag, f.samples_per_sec, f.channels, f.bits_per_sample))
                        .collect::<Vec<_>>()
                );
            }
            for (at, formats) in &heard.negotiated {
                let since = at.checked_duration_since(played).map(|d| d.as_millis() as i64);
                let before = played.checked_duration_since(*at).map(|d| -(d.as_millis() as i64));
                eprintln!(
                    "negotiated {} formats at {:?} ms relative to the playback: {:?}",
                    formats.len(),
                    since.or(before),
                    formats
                        .iter()
                        .map(|f| (f.samples_per_sec, f.channels, f.bits_per_sample))
                        .collect::<Vec<_>>()
                );
            }
            let total: usize = heard.blocks.iter().map(|(_, _, s)| s.len()).sum();
            eprintln!(
                "blocks: {}, samples: {total}, closed: {}, dropped: {:?}",
                heard.blocks.len(),
                heard.closed,
                heard.dropped
            );
            if let Some((_, format, _)) = heard.blocks.first() {
                eprintln!("first block's format: {format:?}");
            }
            // Mean absolute difference of consecutive samples on each channel, read as sent and
            // byte-swapped: real audio moves in small steps in its true byte order.
            let compared = |format: &AudioFormat| {
                !(format.format_tag == justrdp_pdu::rdpsnd::WAVE_FORMAT_PCM
                    && format.bits_per_sample == 8)
            };
            let roughness = |swap: bool| {
                let (mut sum, mut n) = (0f64, 0f64);
                for (_, format, samples) in heard.blocks.iter().filter(|(_, f, _)| compared(f)) {
                    let channels = usize::from(format.channels.max(1));
                    let read = |s: i16| if swap { s.swap_bytes() } else { s };
                    for pair in samples.windows(channels + 1) {
                        sum += (f64::from(read(pair[channels])) - f64::from(read(pair[0]))).abs();
                        n += 1.0;
                    }
                }
                sum / n.max(1.0)
            };
            let (as_sent, swapped) = (roughness(false), roughness(true));
            eprintln!("mean step: {as_sent:.1} as sent, {swapped:.1} byte-swapped");

            ended
                .expect("the session ended within 240 s")
                .expect("the session ran without a protocol failure");
            driven.expect("the sound was played and its blocks arrived");
            match transport {
                AudioTransport::Dynamic => {
                    assert!(
                        heard.dynamic_channel.is_some(),
                        "the server opens AUDIO_PLAYBACK_DVC"
                    );
                    assert_eq!(heard.static_blocks, 0, "no block comes on rdpsnd");
                }
                AudioTransport::Static { .. } => {
                    assert!(
                        heard.dynamic_channel.is_none(),
                        "no dynamic audio channel is open on the static path"
                    );
                    assert_eq!(heard.dynamic_blocks, 0, "no block comes on a dynamic channel");
                }
            }
            let (_, negotiated) = heard.negotiated.last().expect("the server sent its formats");
            assert!(!negotiated.is_empty(), "the server offers the host's formats");
            if let [only] = format_tags {
                assert!(
                    heard.blocks.iter().all(|(_, f, _)| f.format_tag == *only),
                    "every block is in the one format tag the host takes"
                );
            }
            assert!(total > 0, "PCM samples reach the host");
            assert!(heard.dropped.is_empty(), "no sample of the real server is dropped");
            assert!(
                heard.blocks.iter().all(|(_, f, _)| negotiated.contains(f)),
                "every block is in a negotiated format"
            );
            // Real audio decoded right moves in small steps; a wrong byte order or a wrong
            // decoder scatters it like the byte-swapped reading.
            if heard.blocks.iter().any(|(_, f, _)| compared(f)) {
                assert!(
                    as_sent * 10.0 < swapped,
                    "the decoded samples read far smoother than byte-swapped"
                );
            }
        })
        .await
    }

    /// Real-VM acceptance for #386: a sound played in the session reaches the host as PCM over
    /// `AUDIO_PLAYBACK_DVC`, through the audio output helper.
    #[tokio::test]
    #[ignore = "requires the live RDP test VM at 192.168.136.136:3389 and JUSTRDP_TEST_* env vars"]
    async fn a_sound_played_in_the_session_reaches_the_host_as_pcm_on_the_real_vm() {
        hear_a_sound_played_in_the_session(
            AudioTransport::Dynamic,
            &[justrdp_pdu::rdpsnd::WAVE_FORMAT_PCM],
        )
        .await;
    }

    /// Real-VM acceptance for #387: with `AUDIO_PLAYBACK_DVC` not registered, the server's Create
    /// Request for it is refused and audio falls back to the static channel `rdpsnd`, requested
    /// with no options beyond `INITIALIZED`. The same helper hears the same sound there.
    #[tokio::test]
    #[traced_test]
    #[ignore = "requires the live RDP test VM at 192.168.136.136:3389 and JUSTRDP_TEST_* env vars"]
    async fn a_sound_falls_back_to_the_static_channel_when_the_dynamic_one_is_refused_on_the_real_vm()
     {
        hear_a_sound_played_in_the_session(
            AudioTransport::Static {
                options: gcc::CHANNEL_OPTION_INITIALIZED,
                with_drdynvc: true,
            },
            &[justrdp_pdu::rdpsnd::WAVE_FORMAT_PCM],
        )
        .await;
        logs_assert(|lines: &[&str]| {
            lines
                .iter()
                .any(|line| {
                    line.contains("DYNVC create refused")
                        && line.contains("name=\"AUDIO_PLAYBACK_DVC\"")
                })
                .then_some(())
                .ok_or_else(|| "the server never asked for AUDIO_PLAYBACK_DVC first".to_string())
        });
    }

    /// Real-VM acceptance for #389: a host that lists only MS-ADPCM has the server send it, and
    /// the sound reaches the host decoded to i16.
    #[tokio::test]
    #[ignore = "requires the live RDP test VM at 192.168.136.136:3389 and JUSTRDP_TEST_* env vars"]
    async fn a_sound_reaches_the_host_in_ms_adpcm_when_the_host_takes_only_it_on_the_real_vm() {
        hear_a_sound_played_in_the_session(
            AudioTransport::Dynamic,
            &[justrdp_pdu::rdpsnd::WAVE_FORMAT_ADPCM],
        )
        .await;
    }

    /// Real-VM acceptance for #389: a host that lists only IMA-ADPCM has the server send it, and
    /// the sound reaches the host decoded to i16.
    #[tokio::test]
    #[ignore = "requires the live RDP test VM at 192.168.136.136:3389 and JUSTRDP_TEST_* env vars"]
    async fn a_sound_reaches_the_host_in_ima_adpcm_when_the_host_takes_only_it_on_the_real_vm() {
        hear_a_sound_played_in_the_session(
            AudioTransport::Dynamic,
            &[justrdp_pdu::rdpsnd::WAVE_FORMAT_DVI_ADPCM],
        )
        .await;
    }

    /// What [`record_a_signal_pushed_as_audio_input`] saw.
    #[derive(Debug, Default)]
    struct AudioInputRun {
        /// `AUDIO_INPUT`, if the server opened it.
        channel: Option<justrdp::DynamicChannelHandle>,
        /// Every server PDU on the channel, decoded, in order.
        server_pdus: Vec<justrdp_pdu::audin::ServerPdu>,
        /// What the helper answered the server's list with.
        negotiated: Vec<justrdp_pdu::audin::AudioFormat>,
        /// The format the server opened recording in.
        format: Option<justrdp_pdu::audin::AudioFormat>,
        /// The Data PDUs sent, by length.
        data_lengths: Vec<usize>,
        /// `open=…;record=…;save=…;close=…`, the MCI return codes the session's script wrote.
        mci_codes: Option<String>,
        /// The WAV the session recorded, as it wrote it to the host's drive.
        wav: Option<Vec<u8>>,
    }

    #[derive(Debug, Clone, Copy, Default, PartialEq)]
    struct PusherTick {
        due_since_recording_s: f64,
        inherited_ms: f64,
        asked_ms: f64,
        slept_ms: f64,
        woke_late_ms: f64,
        recording_wait_ms: f64,
        input_wait_ms: f64,
        encode_ms: f64,
        send_ms: f64,
    }

    fn pusher_report(ticks: &[PusherTick]) -> String {
        const LATE_MS: f64 = 15.0;
        let is_late = |t: &PusherTick| t.woke_late_ms > LATE_MS;
        let late: Vec<&PusherTick> = ticks.iter().filter(|t| is_late(t)).collect();
        let stretch_starts: Vec<usize> = (0..ticks.len())
            .filter(|&i| is_late(&ticks[i]) && (i == 0 || !is_late(&ticks[i - 1])))
            .collect();
        let mut out = format!(
            "pusher: {} ticks, {} woke more than {LATE_MS} ms late",
            ticks.len(),
            late.len()
        );
        let work = |t: &PusherTick| t.recording_wait_ms + t.input_wait_ms + t.encode_ms + t.send_ms;
        let span = |t: &PusherTick| t.slept_ms + work(t);
        let parts = |t: &[&PusherTick]| {
            let sum = |f: fn(&PusherTick) -> f64| t.iter().map(|t| f(t)).sum::<f64>();
            format!(
                "sleep past asked {:.1}, recording wait {:.1}, input wait {:.1}, encode {:.1}, \
                 send {:.1}",
                sum(|t| (t.slept_ms - t.asked_ms).max(0.0)),
                sum(|t| t.recording_wait_ms),
                sum(|t| t.input_wait_ms),
                sum(|t| t.encode_ms),
                sum(|t| t.send_ms)
            )
        };
        let s = |t: &PusherTick| (t.due_since_recording_s * 100.0).round() / 100.0;
        let tenth = |ms: f64| (ms * 10.0).round() / 10.0;
        if let Some(worst) = late
            .iter()
            .max_by(|a, b| a.woke_late_ms.total_cmp(&b.woke_late_ms))
        {
            out += &format!(
                ", worst {:.1} ms at {:.2} s",
                worst.woke_late_ms, worst.due_since_recording_s
            );
        }
        if let Some(slowest) = ticks.iter().max_by(|a, b| span(a).total_cmp(&span(b))) {
            out += &format!(
                "\npusher: slowest tick {:.1} ms at {:.2} s (asked {:.1}, inherited {:.1}): {}",
                span(slowest),
                slowest.due_since_recording_s,
                slowest.asked_ms,
                slowest.inherited_ms,
                parts(&[slowest])
            );
        }
        if !late.is_empty() {
            out += &format!(
                "\npusher: late ticks' time, ms: inherited at a late stretch's start {:.1}, {}\n\
                 pusher: late ticks (s since recording, ms late): {:?}",
                stretch_starts
                    .iter()
                    .map(|&i| ticks[i].inherited_ms)
                    .sum::<f64>(),
                parts(&late),
                late.iter()
                    .map(|t| (s(t), t.woke_late_ms.round()))
                    .collect::<Vec<_>>()
            );
        }
        let carried: Vec<_> = stretch_starts
            .iter()
            .filter(|&&i| i > 0 && ticks[i].inherited_ms > 0.0)
            .map(|&i| {
                let before = &ticks[i - 1];
                (s(before), tenth(ticks[i].inherited_ms), tenth(work(before)))
            })
            .collect();
        if !carried.is_empty() {
            out += &format!(
                "\npusher: the tick before each late stretch (s since recording, ms it carried \
                 into the stretch, ms of its waits, encode and send): {carried:?}"
            );
        }
        out
    }

    fn push_signal(
        commands_tx: tokio::sync::mpsc::Sender<SessionCommand>,
        cancel: CancellationToken,
        input: std::sync::Arc<std::sync::Mutex<justrdp::audin::AudioInput>>,
        recording: std::sync::Arc<
            std::sync::Mutex<Option<(justrdp::DynamicChannelHandle, u16, u32)>>,
        >,
    ) -> (Vec<PusherTick>, Vec<usize>) {
        use std::time::Instant;
        let ms = |d: Duration| d.as_secs_f64() * 1000.0;
        let start = Instant::now();
        let (mut frame, mut ticks, mut beat) = (0u64, 0u64, 0u32);
        let mut recording_since = None;
        let mut timing = Vec::with_capacity(1 << 15);
        let mut data_lengths = Vec::with_capacity(1 << 15);
        'pushing: while !cancel.is_cancelled() {
            beat += 1;
            let due = start + Duration::from_millis(10) * beat;
            let asleep = Instant::now();
            let asked = due.saturating_duration_since(asleep);
            std::thread::sleep(asked);
            let woke = Instant::now();
            let Some((channel, channels, rate)) = *recording.lock().unwrap() else {
                continue;
            };
            let locked = Instant::now();
            let since = *recording_since.get_or_insert(due);
            // A tick is a hundredth of a second, and 22,050 frames are not a whole
            // number of hundredths.
            ticks += 1;
            let until = ticks * u64::from(rate) / 100;
            let samples: Vec<i16> = (frame..until)
                .flat_map(|n| std::iter::repeat_n(pushed_sample(n), usize::from(channels)))
                .collect();
            frame = until;
            let built = Instant::now();
            let mut helper = input.lock().unwrap();
            let taken = Instant::now();
            let messages = helper.push(&samples);
            drop(helper);
            let encoded = Instant::now();
            for data in messages {
                if data.first() == Some(&justrdp_pdu::audin::MSG_SNDIN_DATA) {
                    data_lengths.push(data.len());
                }
                if commands_tx
                    .blocking_send(SessionCommand::DynamicChannelData { channel, data })
                    .is_err()
                {
                    break 'pushing;
                }
            }
            timing.push(PusherTick {
                due_since_recording_s: (due - since).as_secs_f64(),
                inherited_ms: ms(asleep.saturating_duration_since(due)),
                asked_ms: ms(asked),
                slept_ms: ms(woke - asleep),
                woke_late_ms: ms(woke.saturating_duration_since(due)),
                recording_wait_ms: ms(locked - woke),
                input_wait_ms: ms(taken - built),
                encode_ms: ms(built - locked) + ms(encoded - taken),
                send_ms: ms(encoded.elapsed()),
            });
        }
        (timing, data_lengths)
    }

    /// Connect to the audio input VM with `AUDIO_INPUT` registered and a host drive holding a
    /// script that records five seconds with winmm MCI, saves the WAV to that drive, and writes
    /// MCI's return codes beside it. While the server records, the host pushes
    /// [`pushed_sample`]'s signal through `AudioInput` in real time, ten milliseconds at a time,
    /// in the formats of `format_tags` the server offers.
    async fn record_a_signal_pushed_as_audio_input(
        audio_capture_flag: bool,
        format_tags: &[u16],
    ) -> AudioInputRun {
        use drive_host::{Host, HostDrive, at};
        use justrdp::audin::{AudioInput, AudioInputConfig, AudioInputEvent};
        use justrdp::rdpdr::{
            self, DeviceRedirection, DeviceRedirectionOutput, Drive, VolumeInformation,
        };
        use justrdp_pdu::audin::{CHANNEL_NAME, ServerPdu};
        use std::collections::HashMap;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::{Arc, Mutex};

        const SCRIPT: &str = "Add-Type -Name M -Namespace W -MemberDefinition \
            '[DllImport(\"winmm.dll\", CharSet=CharSet.Unicode)] public static extern int \
            mciSendString(string c, System.Text.StringBuilder r, int l, System.IntPtr h);'\r\n\
            function mci($c) { [W.M]::mciSendString($c, $null, 0, [IntPtr]::Zero) }\r\n\
            $wav = \"$env:TEMP\\justrdp-audin.wav\"\r\n\
            $codes = @('open=' + (mci 'open new type waveaudio alias cap'))\r\n\
            $codes += 'record=' + (mci 'record cap')\r\n\
            Start-Sleep -Seconds 5\r\n\
            $codes += 'save=' + (mci \"save cap $wav\")\r\n\
            $codes += 'close=' + (mci 'close cap')\r\n\
            if (Test-Path $wav) { Copy-Item $wav \\\\tsclient\\justrdp\\cap.wav }\r\n\
            [IO.File]::WriteAllText('\\\\tsclient\\justrdp\\codes.txt', ($codes -join ';'))\r\n";
        const RUN: &str =
            "powershell -WindowStyle Hidden -ep bypass -f \\\\tsclient\\justrdp\\rec.ps1";

        let format_tags = format_tags.to_vec();
        with_vm_session_on(vm::Target::AudioInput, |vm| async move {
            let mut config = legacy_graphics_config();
            config.channels = vec![
                rdpdr::channel_def(),
                gcc::ChannelDef::new("rdpsnd", gcc::CHANNEL_OPTION_INITIALIZED).unwrap(),
                gcc::ChannelDef::new("drdynvc", gcc::CHANNEL_OPTION_INITIALIZED).unwrap(),
            ];
            if audio_capture_flag {
                config.client_info.flags =
                    config.client_info.flags | client_info::ClientInfoFlags::AUDIO_CAPTURE;
            }
            let session_capabilities = config.capabilities.clone();
            let outcome = vm.connect(config).await;
            let drive_channel = outcome
                .mcs
                .static_channels
                .iter()
                .find(|c| c.name == "rdpdr")
                .expect("the VM grants rdpdr")
                .id;
            let mut session_config = session_config_from(&outcome, session_capabilities);
            session_config.dynamic_channels = vec![CHANNEL_NAME.to_string()];
            let desktop = session_config.desktop_size;
            let mut machine = SessionStateMachine::new(session_config, outcome.activation.leftover)
                .expect("the test desktop size is within MAX_DESKTOP_DIM");
            let mut stream = outcome.stream;

            let (commands_tx, mut commands) = tokio::sync::mpsc::channel(4096);
            let cancel = CancellationToken::new();
            let frames = Arc::new(AtomicUsize::new(0));
            let drive_ready = Arc::new(AtomicUsize::new(0));
            let run = Arc::new(Mutex::new(AudioInputRun::default()));
            let input = Arc::new(Mutex::new(
                AudioInput::new(AudioInputConfig { format_tags }).expect("the tags are encodable"),
            ));
            // The format and channel the pusher pushes in, once recording.
            let recording = Arc::new(Mutex::new(
                None::<(justrdp::DynamicChannelHandle, u16, u32)>,
            ));
            let host = Arc::new(Mutex::new(Host::default()));
            host.lock().unwrap().drives.insert(
                1,
                HostDrive {
                    read_only: false,
                    tree: HashMap::from([
                        (Vec::new(), at(0, true)),
                        (vec!["rec.ps1".to_string()], at(SCRIPT.len() as u64, false)),
                    ]),
                    contents: HashMap::from([(
                        vec!["rec.ps1".to_string()],
                        SCRIPT.as_bytes().to_vec(),
                    )]),
                },
            );

            let (input_tx, mut input_rx) = tokio::sync::mpsc::channel::<Vec<InputEvent>>(64);
            {
                let commands_tx = commands_tx.clone();
                tokio::spawn(async move {
                    while let Some(events) = input_rx.recv().await {
                        if commands_tx
                            .send(SessionCommand::Input(events))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                });
            }

            // The host's capture device: once recording, the pushed signal, ten milliseconds of
            // it every ten milliseconds, on a thread of its own that sleeps to each tick's
            // deadline.
            let pusher = {
                let (commands_tx, cancel, input, recording) = (
                    commands_tx.clone(),
                    cancel.clone(),
                    input.clone(),
                    recording.clone(),
                );
                std::thread::spawn(move || push_signal(commands_tx, cancel, input, recording))
            };

            let driver = {
                let (frames, cancel, drive_ready, host) = (
                    frames.clone(),
                    cancel.clone(),
                    drive_ready.clone(),
                    host.clone(),
                );
                tokio::spawn(async move {
                    let result = async {
                        vm::await_desktop(&frames, vm::DESKTOP_DEADLINE).await?;
                        let start = tokio::time::Instant::now();
                        while drive_ready.load(Ordering::SeqCst) == 0 {
                            if start.elapsed() > Duration::from_secs(30) {
                                return Err("the drive never became ready".to_string());
                            }
                            tokio::time::sleep(Duration::from_millis(100)).await;
                        }
                        // The Run dialog, and PowerShell hidden from it.
                        vm::start_menu_run(&input_tx, &frames, desktop, "run").await?;
                        vm::await_desktop(&frames, vm::MENU_DEADLINE).await?;
                        for unit in RUN.encode_utf16() {
                            input_tx
                                .send(vec![
                                    InputEvent::Unicode {
                                        code_unit: unit,
                                        release: false,
                                    },
                                    InputEvent::Unicode {
                                        code_unit: unit,
                                        release: true,
                                    },
                                ])
                                .await
                                .map_err(|_| "the session closed".to_string())?;
                            tokio::time::sleep(Duration::from_millis(15)).await;
                        }
                        let enter = {
                            let key = justrdp::input::scancode_from_windows_vk(0x0D).unwrap();
                            vec![key.press(), key.release()]
                        };
                        input_tx
                            .send(enter)
                            .await
                            .map_err(|_| "the session closed".to_string())?;
                        let codes = vec!["codes.txt".to_string()];
                        let start = tokio::time::Instant::now();
                        loop {
                            // The script creates the file before it writes it.
                            if host.lock().unwrap().drives[&1]
                                .contents
                                .get(&codes)
                                .is_some_and(|c| c.windows(6).any(|w| w == b"close="))
                            {
                                return Ok(());
                            }
                            if start.elapsed() > Duration::from_secs(90) {
                                return Err("the script wrote no codes.txt within 90 s".to_string());
                            }
                            tokio::time::sleep(Duration::from_millis(250)).await;
                        }
                    }
                    .await;
                    cancel.cancel();
                    result
                })
            };

            let frames_in_sink = frames.clone();
            let (run_in, input_in, recording_in, host_in, drive_ready_in) = (
                run.clone(),
                input.clone(),
                recording.clone(),
                host.clone(),
                drive_ready.clone(),
            );
            let mut redirection = DeviceRedirection::new(
                "justrdp-test",
                vec![Drive {
                    device_id: 1,
                    name: "justrdp".to_string(),
                }],
                0x5EED_A0D1,
            )
            .expect("the drive is valid");
            let volume = VolumeInformation {
                label: "justrdp".to_string(),
                serial_number: 0xA0D1_5EED,
                creation_time: 134_116_992_000_000_000,
                total_units: 1 << 20,
                available_units: 1 << 19,
                sectors_per_unit: 8,
                bytes_per_sector: 512,
                file_system: "NTFS".to_string(),
                file_system_attributes: 0x0000_0007,
                max_component_length: 255,
            };
            let ended = tokio::time::timeout(
                Duration::from_secs(300),
                run_session_with_commands(
                    &mut stream,
                    &mut machine,
                    |_, _| {
                        frames_in_sink.fetch_add(1, Ordering::SeqCst);
                    },
                    |_| {},
                    |event| match event {
                        SessionEvent::DynamicChannelOpened { name, channel }
                            if name == CHANNEL_NAME =>
                        {
                            eprintln!("AUDIO_INPUT opened as channel {channel}");
                            run_in.lock().unwrap().channel = Some(channel);
                        }
                        SessionEvent::DynamicChannelClosed { channel } => {
                            let mut recording = recording_in.lock().unwrap();
                            if recording.is_some_and(|(open, ..)| open == channel) {
                                eprintln!("AUDIO_INPUT channel {channel} closed");
                                *recording = None;
                            }
                        }
                        SessionEvent::DynamicChannelData { channel, data } => {
                            if let Ok(pdu) = ServerPdu::decode(&data) {
                                run_in.lock().unwrap().server_pdus.push(pdu);
                            }
                            let send = |data| {
                                commands_tx
                                    .try_send(SessionCommand::DynamicChannelData { channel, data })
                                    .expect("the command queue has room")
                            };
                            let events = input_in.lock().unwrap().process(&data);
                            for event in events {
                                match event {
                                    AudioInputEvent::Send(data) => send(data),
                                    AudioInputEvent::Negotiated(formats) => {
                                        run_in.lock().unwrap().negotiated = formats;
                                    }
                                    AudioInputEvent::Open { format, .. } => {
                                        run_in.lock().unwrap().format = Some(format.clone());
                                        let reply = input_in
                                            .lock()
                                            .unwrap()
                                            .open_reply(0)
                                            .expect("an Open waits for this answer");
                                        send(reply);
                                        *recording_in.lock().unwrap() = Some((
                                            channel,
                                            format.channels,
                                            format.samples_per_sec,
                                        ));
                                    }
                                    AudioInputEvent::FormatChanged(format) => {
                                        *recording_in.lock().unwrap() = Some((
                                            channel,
                                            format.channels,
                                            format.samples_per_sec,
                                        ));
                                    }
                                }
                            }
                        }
                        SessionEvent::ChannelData { channel, data } if channel == drive_channel => {
                            for output in redirection.process(&data) {
                                let answer = match output {
                                    DeviceRedirectionOutput::Send(data) => Some(data),
                                    DeviceRedirectionOutput::DriveAccepted { .. } => {
                                        drive_ready_in.fetch_add(1, Ordering::SeqCst);
                                        None
                                    }
                                    DeviceRedirectionOutput::DriveRequest {
                                        completion_id,
                                        device_id,
                                        request,
                                    } => Some(
                                        host_in
                                            .lock()
                                            .unwrap()
                                            .answer(
                                                &mut redirection,
                                                completion_id,
                                                device_id,
                                                request,
                                                &volume,
                                            )
                                            .expect("the request waits for this answer"),
                                    ),
                                    DeviceRedirectionOutput::FileClosed {
                                        file_id, delete, ..
                                    } => {
                                        host_in.lock().unwrap().closed(file_id, delete);
                                        None
                                    }
                                    _ => None,
                                };
                                if let Some(data) = answer {
                                    commands_tx
                                        .try_send(SessionCommand::ChannelData {
                                            channel: drive_channel,
                                            data,
                                        })
                                        .expect("the command queue has room");
                                }
                            }
                        }
                        _ => {}
                    },
                    &mut commands,
                    &cancel,
                ),
            )
            .await;
            let driven = driver.await.expect("the driver task");
            let (timing, data_lengths) = pusher.join().expect("the pusher thread");
            eprintln!("{}", pusher_report(&timing));
            ended
                .expect("the session ended within 300 s")
                .expect("the session ran without a protocol failure");
            let mut run = std::mem::take(&mut *run.lock().unwrap());
            run.data_lengths = data_lengths;
            let host = host.lock().unwrap();
            let file = |name: &str| {
                host.drives[&1]
                    .contents
                    .get(&vec![name.to_string()])
                    .cloned()
            };
            run.mci_codes = file("codes.txt").map(|c| String::from_utf8_lossy(&c).into_owned());
            run.wav = file("cap.wav");
            if let Err(why) = driven {
                eprintln!("the desktop was not driven to the end: {why}");
            }
            run
        })
        .await
    }

    /// A WAV file's PCM samples as `f64`, mono (the first channel), and its sample rate.
    fn wav_mono(wav: &[u8]) -> (Vec<f64>, u32) {
        let mut at = 12;
        let (mut channels, mut rate, mut bits, mut data) = (0usize, 0u32, 0u16, &[][..]);
        while at + 8 <= wav.len() {
            let id = &wav[at..at + 4];
            let len = u32::from_le_bytes(wav[at + 4..at + 8].try_into().unwrap()) as usize;
            let body = &wav[at + 8..(at + 8 + len).min(wav.len())];
            if id == b"fmt " {
                assert!(body.len() >= 16, "a WAV fmt chunk of {} bytes", body.len());
                channels = usize::from(u16::from_le_bytes([body[2], body[3]]));
                rate = u32::from_le_bytes(body[4..8].try_into().unwrap());
                bits = u16::from_le_bytes([body[14], body[15]]);
            } else if id == b"data" {
                data = body;
            }
            at += 8 + len + (len & 1);
        }
        let samples = match bits {
            8 => data
                .iter()
                .map(|&b| f64::from(b) - 128.0)
                .collect::<Vec<_>>(),
            16 => data
                .as_chunks::<2>()
                .0
                .iter()
                .map(|s| f64::from(i16::from_le_bytes(*s)))
                .collect(),
            other => panic!("a WAV of {other}-bit samples"),
        };
        (
            samples.iter().step_by(channels.max(1)).copied().collect(),
            rate,
        )
    }

    /// The signal the host pushes, frame `n` of it: a hash of the frame index averaged over four
    /// frames, the same on every channel. Every stretch of it is unlike every other, so where a
    /// stretch of the recording came from is a correlation away.
    fn pushed_sample(n: u64) -> i16 {
        fn hashed(m: u64) -> f64 {
            let mut z = m.wrapping_add(0x9E37_79B9_7F4A_7C15);
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^= z >> 31;
            f64::from((z >> 48) as u16 as i16) / 32768.0
        }
        let mean = (0..4).map(|k| hashed(n.wrapping_sub(k))).sum::<f64>() / 4.0;
        (16_000.0 * mean) as i16
    }

    /// The pushed signal at `rate` as a recording at `recorded_rate` would hold it, for
    /// `seconds`: each recorded sample the mean of the pushed frames it spans.
    fn pushed_signal(rate: u32, recorded_rate: u32, seconds: u32) -> Vec<f64> {
        let per = u64::from(rate / recorded_rate);
        (0..u64::from(recorded_rate * seconds))
            .map(|i| {
                (0..per)
                    .map(|k| f64::from(pushed_sample(i * per + k)))
                    .sum::<f64>()
                    / per as f64
            })
            .collect()
    }

    /// What [`holds_pushed_signal`] found: how much of the recording it mapped, and the weakest
    /// match of any window.
    #[derive(Debug)]
    struct SignalMatch {
        seconds: f64,
        worst_correlation: f64,
    }

    /// Whether `wav` is the signal pushed at `rate`, whole: every hundredth of a second of it
    /// matches the pushed signal at the same offset as the first, nothing dropped or repeated
    /// after the recording starts, for at least 4.5 of MCI's 5 seconds.
    fn holds_pushed_signal(wav: &[u8], rate: u32) -> Result<SignalMatch, String> {
        /// The weakest correlation a window of the pushed signal keeps through the server's
        /// resampling and MCI's 8 bits; the measured runs never fell below 0.7.
        const MATCH: f64 = 0.5;
        let (recorded, recorded_rate) = wav_mono(wav);
        if recorded_rate == 0 || !rate.is_multiple_of(recorded_rate) {
            return Err(format!(
                "a recording at {recorded_rate} Hz of a signal pushed at {rate} Hz"
            ));
        }
        let seconds = recorded.len() as f64 / f64::from(recorded_rate);
        if seconds < 4.5 {
            return Err(format!("{seconds:.2} s recorded"));
        }
        let window = (recorded_rate / 100) as usize;
        let pushed = pushed_signal(rate, recorded_rate, 20);
        let correlation = |at: usize, lag: usize| {
            let (a, b) = (&recorded[at..at + window], &pushed[lag..lag + window]);
            let mean = a.iter().sum::<f64>() / window as f64;
            let a: Vec<f64> = a.iter().map(|v| v - mean).collect();
            let dot: f64 = a.iter().zip(b).map(|(x, y)| x * y).sum();
            let norms = a.iter().map(|x| x * x).sum::<f64>() * b.iter().map(|y| y * y).sum::<f64>();
            if norms > 0.0 { dot / norms.sqrt() } else { 0.0 }
        };
        let best = |at: usize, from: usize, to: usize| {
            (from..=to.min(pushed.len() - window))
                .map(|lag| (lag, correlation(at, lag)))
                .fold((from, f64::MIN), |b, c| if c.1 > b.1 { c } else { b })
        };
        let (start, first) = best(0, 0, 8 * recorded_rate as usize);
        if first < MATCH {
            return Err(format!(
                "the recording's start matches the pushed signal at {first:.2} at best"
            ));
        }
        let mut worst_correlation = first;
        for w in 1..recorded.len() / window {
            let (at, expected) = (w * window, start + w * window);
            let found = correlation(at, expected);
            if found < MATCH {
                let reach = recorded_rate as usize / 10;
                let (lag, c) = best(at, expected.saturating_sub(reach), expected + reach);
                return Err(format!(
                    "at {:.3} s the recording matches the pushed signal at {found:.2}; its best \
                     match, {c:.2}, is {:+.2} ms from where it should be",
                    at as f64 / f64::from(recorded_rate),
                    (lag as f64 - expected as f64) * 1000.0 / f64::from(recorded_rate)
                ));
            }
            worst_correlation = worst_correlation.min(found);
        }
        Ok(SignalMatch {
            seconds,
            worst_correlation,
        })
    }

    fn assert_records_the_pushed_signal(run: &AudioInputRun) {
        let wav = run
            .wav
            .as_ref()
            .expect("the recording reached the host's drive");
        let rate = run
            .format
            .as_ref()
            .expect("the server opened recording")
            .samples_per_sec;
        let found = holds_pushed_signal(wav, rate).unwrap_or_else(|reason| {
            panic!(
                "the recording is the pushed signal, nothing dropped or repeated: {reason}; the \
                 pusher's timing is printed above"
            )
        });
        eprintln!(
            "the recording is {:.2} s of the pushed signal, each 10 ms matching it at {:.2} or \
             better",
            found.seconds, found.worst_correlation
        );
    }

    #[test]
    fn the_pusher_report_splits_late_ticks_by_where_their_time_went() {
        let on_time = |due_since_recording_s| PusherTick {
            due_since_recording_s,
            asked_ms: 9.5,
            slept_ms: 9.6,
            woke_late_ms: 0.1,
            encode_ms: 0.2,
            send_ms: 0.2,
            ..PusherTick::default()
        };
        let sender = PusherTick {
            due_since_recording_s: 0.03,
            asked_ms: 9.5,
            slept_ms: 9.6,
            woke_late_ms: 0.1,
            send_ms: 40.0,
            ..PusherTick::default()
        };
        let behind = |due_since_recording_s, inherited_ms| PusherTick {
            due_since_recording_s,
            inherited_ms,
            slept_ms: 0.1,
            woke_late_ms: inherited_ms + 0.1,
            send_ms: 0.2,
            ..PusherTick::default()
        };
        let starved = PusherTick {
            due_since_recording_s: 0.07,
            inherited_ms: 1.0,
            slept_ms: 24.0,
            woke_late_ms: 25.0,
            input_wait_ms: 1.0,
            encode_ms: 0.5,
            send_ms: 0.5,
            ..PusherTick::default()
        };
        let report = pusher_report(&[
            on_time(0.01),
            on_time(0.02),
            sender,
            behind(0.04, 30.1),
            behind(0.05, 20.4),
            behind(0.06, 10.7),
            starved,
        ]);
        assert_eq!(
            report,
            "pusher: 7 ticks, 3 woke more than 15 ms late, worst 30.2 ms at 0.04 s\n\
             pusher: slowest tick 49.6 ms at 0.03 s (asked 9.5, inherited 0.0): sleep past asked \
             0.1, recording wait 0.0, input wait 0.0, encode 0.0, send 40.0\n\
             pusher: late ticks' time, ms: inherited at a late stretch's start 31.1, sleep past \
             asked 24.2, recording wait 0.0, input wait 1.0, encode 0.5, send 0.9\n\
             pusher: late ticks (s since recording, ms late): [(0.04, 30.0), (0.05, 21.0), (0.07, \
             25.0)]\n\
             pusher: the tick before each late stretch (s since recording, ms it carried into the \
             stretch, ms of its waits, encode and send): [(0.03, 30.1, 40.0), (0.06, 1.0, 0.2)]"
        );
        let slept_through = PusherTick {
            due_since_recording_s: 0.02,
            asked_ms: 9.5,
            slept_ms: 34.5,
            woke_late_ms: 25.0,
            ..PusherTick::default()
        };
        assert_eq!(
            pusher_report(&[on_time(0.01), slept_through]),
            "pusher: 2 ticks, 1 woke more than 15 ms late, worst 25.0 ms at 0.02 s\n\
             pusher: slowest tick 34.5 ms at 0.02 s (asked 9.5, inherited 0.0): sleep past asked \
             25.0, recording wait 0.0, input wait 0.0, encode 0.0, send 0.0\n\
             pusher: late ticks' time, ms: inherited at a late stretch's start 0.0, sleep past \
             asked 25.0, recording wait 0.0, input wait 0.0, encode 0.0, send 0.0\n\
             pusher: late ticks (s since recording, ms late): [(0.02, 25.0)]"
        );
        assert_eq!(
            pusher_report(&[on_time(0.01)]),
            "pusher: 1 ticks, 0 woke more than 15 ms late\npusher: slowest tick 10.0 ms at 0.01 \
             s (asked 9.5, inherited 0.0): sleep past asked 0.1, recording wait 0.0, input wait \
             0.0, encode 0.2, send 0.2"
        );
        assert_eq!(
            pusher_report(&[]),
            "pusher: 0 ticks, 0 woke more than 15 ms late"
        );
    }

    /// Real-VM acceptance for #404: without `INFO_AUDIOCAPTURE` the server opens no
    /// `AUDIO_INPUT` channel, and the session has no capture device for MCI to record from.
    #[tokio::test]
    #[ignore = "requires the audio input VM at 192.168.136.163:3389 (Windows 11 evaluation, \
                expires around 2027-01) and JUSTRDP_TEST_* env vars"]
    async fn without_the_capture_flag_the_session_has_no_microphone_on_the_real_vm() {
        let run =
            record_a_signal_pushed_as_audio_input(false, &[justrdp_pdu::rdpsnd::WAVE_FORMAT_PCM])
                .await;
        assert_eq!(run.channel, None, "the server opened no AUDIO_INPUT");
        let codes = run.mci_codes.expect("the script wrote MCI's return codes");
        assert!(
            codes.contains("record=328"),
            "MCI found no capture device (328, MCIERR_WAVE_INPUTSUNSUITABLE): {codes}"
        );
    }

    /// The signal check the audio input VM tests make, on WAVs built here as MCI saves them,
    /// 11,025 Hz 8-bit mono, from a signal pushed at 22,050 Hz: the signal from a late start
    /// passes, and a dropped hundredth of a second, a drop of five whole 440 Hz periods (which a
    /// tone's power cannot see), a repeated stretch, a short recording and silence do not.
    #[test]
    fn the_signal_check_finds_the_pushed_signal_whole_and_nothing_else() {
        fn wav(samples: &[f64]) -> Vec<u8> {
            let data: Vec<u8> = samples
                .iter()
                .map(|&v| (128.0 + v / 256.0).round().clamp(0.0, 255.0) as u8)
                .collect();
            let mut out = b"RIFF".to_vec();
            out.extend_from_slice(&(36 + data.len() as u32).to_le_bytes());
            out.extend_from_slice(b"WAVEfmt ");
            out.extend_from_slice(&16u32.to_le_bytes());
            for v in [1u16, 1] {
                out.extend_from_slice(&v.to_le_bytes());
            }
            for v in [11_025u32, 11_025] {
                out.extend_from_slice(&v.to_le_bytes());
            }
            for v in [1u16, 8] {
                out.extend_from_slice(&v.to_le_bytes());
            }
            out.extend_from_slice(b"data");
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&data);
            out
        }
        let pushed = pushed_signal(22_050, 11_025, 8);
        // MCI starts recording a little after the host starts pushing.
        let recorded = &pushed[37..37 + 5 * 11_025];
        let found = holds_pushed_signal(&wav(recorded), 22_050).unwrap();
        assert_eq!(found.seconds, 5.0);
        assert!(found.worst_correlation > 0.9, "{found:?}");

        let dropped = [&recorded[..20_000], &recorded[20_110..]].concat();
        assert!(holds_pushed_signal(&wav(&dropped), 22_050).is_err());
        // Five periods of 440 Hz are 125.3 samples at 11,025 Hz.
        let periods = [&recorded[..20_000], &recorded[20_125..]].concat();
        assert!(holds_pushed_signal(&wav(&periods), 22_050).is_err());
        let repeated = [&recorded[..20_000], &recorded[19_890..]].concat();
        assert!(holds_pushed_signal(&wav(&repeated), 22_050).is_err());
        assert!(holds_pushed_signal(&wav(&recorded[..4 * 11_025]), 22_050).is_err());
        assert!(holds_pushed_signal(&wav(&vec![0.0; 5 * 11_025]), 22_050).is_err());
    }

    /// Real-VM acceptance for #404: the server opens `AUDIO_INPUT` when the session records,
    /// the helper negotiates PCM and answers its Open, and the signal the host pushes is what the
    /// session's recording holds, whole, read back over drive redirection.
    #[tokio::test]
    #[ignore = "requires the audio input VM at 192.168.136.163:3389 (Windows 11 evaluation, \
                expires around 2027-01) and JUSTRDP_TEST_* env vars; fails often, mostly when \
                this host runs the pusher late, see docs/map/territory/audio-input.md (#606, \
                #416)"]
    async fn a_signal_pushed_as_audio_input_is_what_the_session_records_on_the_real_vm() {
        let run =
            record_a_signal_pushed_as_audio_input(true, &[justrdp_pdu::rdpsnd::WAVE_FORMAT_PCM])
                .await;
        assert!(run.channel.is_some(), "the server opened AUDIO_INPUT");
        let codes = run
            .mci_codes
            .as_deref()
            .expect("the script wrote MCI's return codes");
        assert!(
            !codes.contains("record=328"),
            "MCI found no capture device (328, MCIERR_WAVE_INPUTSUNSUITABLE): the VM has no \
             audio input redirection; see verification-harness.md"
        );
        assert!(
            !codes.contains("record=322"),
            "MCI could not open the capture device (322, MCIERR_WAVE_INPUTSINUSE): the server \
             made a device but never connected it; see verification-harness.md"
        );
        assert_eq!(codes, "open=0;record=0;save=0;close=0");
        use justrdp_pdu::audin::ServerPdu;
        assert!(
            run.server_pdus.contains(&ServerPdu::Version(2)),
            "the server speaks version 2: {:?}",
            run.server_pdus.first()
        );
        assert!(
            run.server_pdus
                .iter()
                .any(|p| matches!(p, ServerPdu::Formats(f) if f.contains(&run.negotiated[0]))),
            "the PCM format the helper answered with is in the server's list"
        );
        assert!(
            run.server_pdus
                .iter()
                .any(|p| matches!(p, ServerPdu::Open(o) if o.frames_per_packet > 0)),
            "the server asked to record"
        );
        assert!(
            run.data_lengths
                .iter()
                .all(|&len| len > justrdp_pdu::dvc::MAX_DATA_CHUNK),
            "every Data PDU spans more than one drdynvc fragment: {:?}",
            run.data_lengths.first()
        );
        assert_records_the_pushed_signal(&run);
    }

    /// Real-VM acceptance for #402: a host that lists only A-law answers with the server's one
    /// A-law format, 22.05 kHz stereo 8-bit, and the signal it pushes in A-law is what the
    /// session's recording holds, whole.
    #[tokio::test]
    #[ignore = "requires the audio input VM at 192.168.136.163:3389 (Windows 11 evaluation, \
                expires around 2027-01) and JUSTRDP_TEST_* env vars; fails often, mostly when \
                this host runs the pusher late, see docs/map/territory/audio-input.md (#606)"]
    async fn a_signal_pushed_in_alaw_is_what_the_session_records_on_the_real_vm() {
        use justrdp_pdu::audin::ServerPdu;
        use justrdp_pdu::rdpsnd::WAVE_FORMAT_ALAW;
        let run = record_a_signal_pushed_as_audio_input(true, &[WAVE_FORMAT_ALAW]).await;
        assert!(run.channel.is_some(), "the server opened AUDIO_INPUT");
        let codes = run
            .mci_codes
            .as_deref()
            .expect("the script wrote MCI's return codes");
        assert_eq!(codes, "open=0;record=0;save=0;close=0");
        let [alaw] = run.negotiated.as_slice() else {
            panic!("one A-law format answered: {:?}", run.negotiated);
        };
        eprintln!("negotiated {alaw:?}");
        assert_eq!(
            (
                alaw.format_tag,
                alaw.channels,
                alaw.samples_per_sec,
                alaw.bits_per_sample
            ),
            (WAVE_FORMAT_ALAW, 2, 22_050, 8)
        );
        let Some(ServerPdu::Open(open)) = run
            .server_pdus
            .iter()
            .find(|p| matches!(p, ServerPdu::Open(_)))
        else {
            panic!("the server asked to record");
        };
        eprintln!(
            "Open: FramesPerPacket {}, initialFormat {}, capture format {:?}",
            open.frames_per_packet, open.initial_format, open.capture_format
        );
        let frames = u64::from(open.frames_per_packet) * 22_050
            / u64::from(open.capture_format.samples_per_sec);
        let packet = 1 + frames as usize * 2;
        assert!(
            !run.data_lengths.is_empty() && run.data_lengths.iter().all(|&len| len == packet),
            "every Data PDU holds as many stereo frames as last FramesPerPacket frames of the \
             capture format, one byte a sample: {:?}",
            run.data_lengths.first()
        );
        assert_records_the_pushed_signal(&run);
    }

    /// Real-VM acceptance for #388: a host that lists only A-law has the server send A-law, and
    /// the sound reaches the host decoded to i16.
    #[tokio::test]
    #[ignore = "requires the live RDP test VM at 192.168.136.136:3389 and JUSTRDP_TEST_* env vars"]
    async fn a_sound_reaches_the_host_in_alaw_when_the_host_takes_only_alaw_on_the_real_vm() {
        hear_a_sound_played_in_the_session(
            AudioTransport::Dynamic,
            &[justrdp_pdu::rdpsnd::WAVE_FORMAT_ALAW],
        )
        .await;
    }

    /// Real-VM measurement for #387: with no `drdynvc` requested, so the server has no dynamic
    /// channel to try, audio comes on `rdpsnd` the same way.
    #[tokio::test]
    #[ignore = "requires the live RDP test VM at 192.168.136.136:3389 and JUSTRDP_TEST_* env vars"]
    async fn a_sound_reaches_the_host_over_the_static_channel_without_drdynvc_on_the_real_vm() {
        hear_a_sound_played_in_the_session(
            AudioTransport::Static {
                options: gcc::CHANNEL_OPTION_INITIALIZED,
                with_drdynvc: false,
            },
            &[justrdp_pdu::rdpsnd::WAVE_FORMAT_PCM],
        )
        .await;
    }

    /// Real-VM acceptance for #307: static channels carry messages both ways. The server's
    /// first `cliprdr` and `rdpdr` messages reach the host byte-exact, and an `rdpdr` Client
    /// Announce Reply sent through [`SessionCommand::ChannelData`] is answered with a Server
    /// Client ID Confirm carrying the ID the reply echoed. The RDPDR bytes are built here from
    /// `[MS-RDPEFS]` 4.4; the library knows none of it.
    #[tokio::test]
    #[ignore = "requires the live RDP test VM at 192.168.136.136:3389 and JUSTRDP_TEST_* env vars"]
    async fn static_channels_carry_messages_both_ways_on_the_real_vm() {
        with_vm_session(|vm| async move {
            let mut config = legacy_graphics_config();
            // rdpsnd is requested only because this server announces rdpdr only alongside it.
            config.channels = ["cliprdr", "rdpsnd", "rdpdr"]
                .iter()
                .map(|name| gcc::ChannelDef::new(name, gcc::CHANNEL_OPTION_INITIALIZED).unwrap())
                .collect();
            let session_capabilities = config.capabilities.clone();
            let outcome = vm.connect(config).await;
            let granted = |name: &str| {
                outcome
                    .mcs
                    .static_channels
                    .iter()
                    .find(|c| c.name == name)
                    .unwrap_or_else(|| panic!("the VM grants {name}"))
                    .id
            };
            let (cliprdr, rdpdr) = (granted("cliprdr"), granted("rdpdr"));
            let session_config = session_config_from(&outcome, session_capabilities);
            let mut machine = SessionStateMachine::new(session_config, outcome.activation.leftover)
                .expect("the test desktop size is within MAX_DESKTOP_DIM");
            let mut stream = outcome.stream;

            use std::sync::Arc;
            use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
            let (tx, mut commands) = tokio::sync::mpsc::channel(4);
            let cancel = CancellationToken::new();
            // The session ends once the exchange is done *and* the desktop has painted and
            // settled, as every other VM test does before it lets go of the session.
            let frames = Arc::new(AtomicUsize::new(0));
            let exchanged = Arc::new(AtomicBool::new(false));
            let watcher = {
                let (frames, exchanged, done) = (frames.clone(), exchanged.clone(), cancel.clone());
                tokio::spawn(async move {
                    let settled = vm::await_desktop(&frames, vm::DESKTOP_DEADLINE).await;
                    while !exchanged.load(Ordering::SeqCst) {
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                    done.cancel();
                    settled
                })
            };
            let frames_in_sink = frames.clone();
            let mut received: Vec<(u16, Vec<u8>)> = Vec::new();
            let ended = tokio::time::timeout(
                Duration::from_secs(90),
                run_session_with_commands(
                    &mut stream,
                    &mut machine,
                    |_, _| {
                        frames_in_sink.fetch_add(1, Ordering::SeqCst);
                    },
                    |_| {},
                    |event| {
                        let SessionEvent::ChannelData { channel, data } = event else {
                            return;
                        };
                        if channel == rdpdr && data.starts_with(b"rDnI") {
                            // Client Announce Reply: version 1.12 and the server's ClientId.
                            let mut reply = b"rDCC".to_vec();
                            reply.extend_from_slice(&[0x01, 0x00, 0x0C, 0x00]);
                            reply.extend_from_slice(&data[8..12]);
                            tx.try_send(SessionCommand::ChannelData {
                                channel: rdpdr,
                                data: reply,
                            })
                            .expect("the command queue has room");
                        }
                        received.push((channel, data));
                        // The exchange is done once both have happened: the ID confirmed on rdpdr,
                        // and cliprdr's Monitor Ready, which may come before or after it.
                        let seen = |ch: u16, prefix: &[u8]| {
                            received
                                .iter()
                                .any(|(c, d)| *c == ch && d.starts_with(prefix))
                        };
                        if seen(rdpdr, b"rDCC") && seen(cliprdr, &[0x01, 0x00]) {
                            exchanged.store(true, Ordering::SeqCst);
                        }
                    },
                    &mut commands,
                    &cancel,
                ),
            )
            .await;
            for (channel, data) in &received {
                eprintln!(
                    "channel {channel}: {} bytes {:02x?}",
                    data.len(),
                    &data[..data.len().min(16)]
                );
            }
            ended
                .expect("the exchange completed and the desktop settled within 90 s")
                .expect("the session ran without a protocol failure");
            watcher
                .await
                .expect("the watcher task")
                .expect("the desktop painted and settled");

            let on = |channel: u16| received.iter().filter(move |(c, _)| *c == channel);
            // cliprdr: the server's Clipboard Capabilities, whose dataLen matches what arrived.
            let server_caps = on(cliprdr).next().expect("the VM opens cliprdr");
            assert_eq!(&server_caps.1[..2], &[0x07, 0x00]);
            let data_len = u32::from_le_bytes(server_caps.1[4..8].try_into().unwrap());
            assert_eq!(server_caps.1.len(), 8 + data_len as usize);
            // rdpdr: the Server Announce Request (`rDnI`, version, ClientId), then the Server
            // Client ID Confirm answering our reply with the same ClientId.
            let announce = on(rdpdr).next().expect("the VM announces rdpdr");
            assert_eq!(announce.1.len(), 12);
            assert_eq!(&announce.1[..4], b"rDnI");
            let confirm = on(rdpdr)
                .find(|(_, d)| d.starts_with(b"rDCC"))
                .expect("the VM confirms the client ID");
            assert_eq!(confirm.1.len(), 12);
            assert_eq!(&confirm.1[8..12], &announce.1[8..12]);
        })
        .await
    }

    /// Real-VM acceptance for #321: the clipboard initialization sequence completes. The
    /// server's Capabilities and Monitor Ready reach [`justrdp::cliprdr::Clipboard`], its
    /// Capabilities and Format List go back through [`SessionCommand::ChannelData`], and the
    /// server answers with a Format List Response that accepts them.
    #[tokio::test]
    #[ignore = "requires the live RDP test VM at 192.168.136.136:3389 and JUSTRDP_TEST_* env vars"]
    async fn the_clipboard_handshake_is_answered_on_the_real_vm() {
        use justrdp::cliprdr::{self, Clipboard, ClipboardOutput};

        with_vm_session(|vm| async move {
            let mut config = legacy_graphics_config();
            config.channels = vec![cliprdr::channel_def()];
            let session_capabilities = config.capabilities.clone();
            let outcome = vm.connect(config).await;
            let channel = outcome
                .mcs
                .static_channels
                .iter()
                .find(|c| c.name == "cliprdr")
                .expect("the VM grants cliprdr")
                .id;
            let session_config = session_config_from(&outcome, session_capabilities);
            let mut machine = SessionStateMachine::new(session_config, outcome.activation.leftover)
                .expect("the test desktop size is within MAX_DESKTOP_DIM");
            let mut stream = outcome.stream;

            use std::sync::Arc;
            use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
            let (tx, mut commands) = tokio::sync::mpsc::channel(4);
            let cancel = CancellationToken::new();
            // The session ends once the server has answered *and* the desktop has painted and
            // settled, as every other VM test does before it lets go of the session.
            let frames = Arc::new(AtomicUsize::new(0));
            let answered = Arc::new(AtomicBool::new(false));
            let watcher = {
                let (frames, answered, done) = (frames.clone(), answered.clone(), cancel.clone());
                tokio::spawn(async move {
                    let settled = vm::await_desktop(&frames, vm::DESKTOP_DEADLINE).await;
                    while !answered.load(Ordering::SeqCst) {
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                    done.cancel();
                    settled
                })
            };
            let frames_in_sink = frames.clone();
            let mut clipboard = Clipboard::new();
            let mut responses = Vec::new();
            let ended = tokio::time::timeout(
                Duration::from_secs(90),
                run_session_with_commands(
                    &mut stream,
                    &mut machine,
                    |_, _| {
                        frames_in_sink.fetch_add(1, Ordering::SeqCst);
                    },
                    |_| {},
                    |event| {
                        let SessionEvent::ChannelData { channel: on, data } = event else {
                            return;
                        };
                        assert_eq!(on, channel, "only cliprdr was requested");
                        for output in clipboard
                            .process(&data)
                            .expect("the VM's clipboard message decodes")
                        {
                            match output {
                                ClipboardOutput::Send(data) => tx
                                    .try_send(SessionCommand::ChannelData { channel, data })
                                    .expect("the command queue has room"),
                                ClipboardOutput::FormatListResponse { ok } => {
                                    responses.push(ok);
                                    answered.store(true, Ordering::SeqCst);
                                }
                                ClipboardOutput::RemoteFormatList(_) => {}
                                ClipboardOutput::FormatListRejected(error) => {
                                    panic!("the VM's Format List decodes: {error}")
                                }
                                other => panic!("nothing was requested or announced: {other:?}"),
                            }
                        }
                    },
                    &mut commands,
                    &cancel,
                ),
            )
            .await;
            ended
                .expect("the server answered the Format List and the desktop settled within 90 s")
                .expect("the session ran without a protocol failure");
            watcher
                .await
                .expect("the watcher task")
                .expect("the desktop painted and settled");
            assert_eq!(responses, vec![true], "one Format List, accepted");
            // The VM advertises 0x3E, and this side implements every one of those flags.
            assert_eq!(clipboard.general_flags(), 0x3e);
        })
        .await
    }

    /// Real-VM acceptance for #322: plain text crosses the clipboard both ways. Text typed into
    /// Notepad as Unicode input and copied there reaches the host through a Format Data
    /// Request. Text the host offers is pasted into Notepad, copied again, and comes back
    /// intact. Both strings carry non-ASCII text and a surrogate pair.
    #[tokio::test]
    #[ignore = "requires the live RDP test VM at 192.168.136.136:3389 and JUSTRDP_TEST_* env vars"]
    async fn text_crosses_the_clipboard_both_ways_on_the_real_vm() {
        use justrdp::cliprdr::{self, Clipboard, ClipboardOutput};
        use justrdp_pdu::cliprdr::{
            CF_UNICODETEXT, Format, decode_unicode_text, encode_unicode_text,
        };
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::sync::{Arc, Mutex};

        const TYPED_ON_SERVER: &str = "server → host: Hé 한글 😀";
        const OFFERED_BY_HOST: &str = "host → server: Grüße 日本語 🎉";

        with_vm_session(|vm| async move {
            let mut config = legacy_graphics_config();
            config.channels = vec![cliprdr::channel_def()];
            let session_capabilities = config.capabilities.clone();
            let outcome = vm.connect(config).await;
            let channel = outcome
                .mcs
                .static_channels
                .iter()
                .find(|c| c.name == "cliprdr")
                .expect("the VM grants cliprdr")
                .id;
            let session_config = session_config_from(&outcome, session_capabilities);
            assert!(
                session_config.server.input_flags & justrdp_pdu::capability::INPUT_FLAG_UNICODE
                    != 0,
                "this VM accepts Unicode input; flags={:#06x}",
                session_config.server.input_flags
            );
            let desktop = session_config.desktop_size;
            let mut machine = SessionStateMachine::new(session_config, outcome.activation.leftover)
                .expect("the test desktop size is within MAX_DESKTOP_DIM");
            let mut stream = outcome.stream;

            let (commands_tx, mut commands) = tokio::sync::mpsc::channel(64);
            let cancel = CancellationToken::new();
            let frames = Arc::new(AtomicUsize::new(0));
            let clipboard = Arc::new(Mutex::new(Clipboard::new()));
            let handshake_done = Arc::new(AtomicBool::new(false));
            let (texts_tx, mut texts) = tokio::sync::mpsc::unbounded_channel::<Option<String>>();
            let (host_list_tx, mut host_list_answered) =
                tokio::sync::mpsc::unbounded_channel::<bool>();
            let host_text_requested = Arc::new(AtomicUsize::new(0));

            // Input from the desktop helpers reaches the session as `SessionCommand::Input`.
            let (input_tx, mut input_rx) = tokio::sync::mpsc::channel::<Vec<InputEvent>>(64);
            {
                let commands_tx = commands_tx.clone();
                tokio::spawn(async move {
                    while let Some(events) = input_rx.recv().await {
                        if commands_tx
                            .send(SessionCommand::Input(events))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                });
            }

            let driver = {
                let (frames, cancel, clipboard, handshake_done) = (
                    frames.clone(),
                    cancel.clone(),
                    clipboard.clone(),
                    handshake_done.clone(),
                );
                let commands_tx = commands_tx.clone();
                tokio::spawn(async move {
                    let result = async {
                        vm::await_desktop(&frames, vm::DESKTOP_DEADLINE).await?;
                        let start = tokio::time::Instant::now();
                        while !handshake_done.load(Ordering::SeqCst) {
                            if start.elapsed() > Duration::from_secs(30) {
                                return Err("the clipboard handshake never completed".to_string());
                            }
                            tokio::time::sleep(Duration::from_millis(100)).await;
                        }
                        vm::start_menu_run(&input_tx, &frames, desktop, "notepad").await?;
                        vm::await_desktop(&frames, vm::MENU_DEADLINE).await?;

                        let key = |vk: u16| {
                            justrdp::input::scancode_from_windows_vk(vk)
                                .unwrap_or_else(|| panic!("VK {vk:#04x} maps to a scancode"))
                        };
                        let chord = |vk: u16| {
                            let (ctrl, k) = (key(0x11), key(vk));
                            vec![ctrl.press(), k.press(), k.release(), ctrl.release()]
                        };
                        let send = |events: Vec<InputEvent>| {
                            let input_tx = input_tx.clone();
                            async move {
                                input_tx
                                    .send(events)
                                    .await
                                    .map_err(|_| "the session closed".to_string())
                            }
                        };
                        async fn next_text(
                            texts: &mut tokio::sync::mpsc::UnboundedReceiver<Option<String>>,
                        ) -> Result<String, String> {
                            tokio::time::timeout(Duration::from_secs(20), texts.recv())
                                .await
                                .map_err(|_| "no text reached the host within 20 s".to_string())?
                                .ok_or_else(|| "the session closed".to_string())?
                                .ok_or_else(|| {
                                    "the server failed the Format Data Request".to_string()
                                })
                        }

                        // Server to host: type, select all, copy.
                        for unit in TYPED_ON_SERVER.encode_utf16() {
                            send(vec![
                                InputEvent::Unicode {
                                    code_unit: unit,
                                    release: false,
                                },
                                InputEvent::Unicode {
                                    code_unit: unit,
                                    release: true,
                                },
                            ])
                            .await?;
                            tokio::time::sleep(Duration::from_millis(30)).await;
                        }
                        vm::await_desktop(&frames, vm::MENU_DEADLINE).await?;
                        send(chord(0x41)).await?;
                        send(chord(0x43)).await?;
                        let copied = next_text(&mut texts).await?;

                        // Host to server: offer text, paste it over the selection, copy it back.
                        let list = clipboard
                            .lock()
                            .unwrap()
                            .announce(vec![Format {
                                id: CF_UNICODETEXT,
                                name: String::new(),
                            }])
                            .expect("a standard format has no name");
                        commands_tx
                            .send(SessionCommand::ChannelData {
                                channel,
                                data: list
                                    .message
                                    .expect("the handshake is done, so the list is sent now"),
                            })
                            .await
                            .map_err(|_| "the session closed".to_string())?;
                        let accepted = tokio::time::timeout(
                            Duration::from_secs(20),
                            host_list_answered.recv(),
                        )
                        .await
                        .map_err(|_| {
                            "the server never answered the host's Format List".to_string()
                        })?;
                        if accepted != Some(true) {
                            return Err(format!(
                                "the server answered the host's Format List with {accepted:?}"
                            ));
                        }
                        send(chord(0x41)).await?;
                        send(chord(0x56)).await?;
                        vm::await_desktop(&frames, vm::MENU_DEADLINE).await?;
                        send(chord(0x41)).await?;
                        send(chord(0x43)).await?;
                        let round_trip = next_text(&mut texts).await?;
                        Ok((copied, round_trip))
                    }
                    .await;
                    cancel.cancel();
                    result
                })
            };

            let frames_in_sink = frames.clone();
            let ended = tokio::time::timeout(
                Duration::from_secs(240),
                run_session_with_commands(
                    &mut stream,
                    &mut machine,
                    |_, _| {
                        frames_in_sink.fetch_add(1, Ordering::SeqCst);
                    },
                    |_| {},
                    |event| {
                        let SessionEvent::ChannelData { channel: on, data } = event else {
                            return;
                        };
                        assert_eq!(on, channel, "only cliprdr was requested");
                        let mut clipboard = clipboard.lock().unwrap();
                        let outputs = clipboard
                            .process(&data)
                            .expect("the VM's clipboard message decodes");
                        let send = |data: Vec<u8>| {
                            commands_tx
                                .try_send(SessionCommand::ChannelData { channel, data })
                                .expect("the command queue has room")
                        };
                        for output in outputs {
                            match output {
                                ClipboardOutput::Send(data) => send(data),
                                ClipboardOutput::FormatListResponse { ok } => {
                                    if handshake_done.swap(true, Ordering::SeqCst) {
                                        let _ = host_list_tx.send(ok);
                                    } else {
                                        assert!(ok, "the server accepts the initial Format List");
                                    }
                                }
                                ClipboardOutput::RemoteFormatList(formats) => {
                                    eprintln!("server formats: {formats:?}");
                                    if formats.iter().any(|f| f.id == CF_UNICODETEXT) {
                                        send(
                                            clipboard
                                                .request(CF_UNICODETEXT)
                                                .expect("the server listed CF_UNICODETEXT"),
                                        );
                                    }
                                }
                                ClipboardOutput::FormatData { data, .. } => {
                                    let _ = texts_tx.send(data.map(|d| decode_unicode_text(&d)));
                                }
                                ClipboardOutput::DataRequested { format_id } => {
                                    assert_eq!(format_id, CF_UNICODETEXT);
                                    host_text_requested.fetch_add(1, Ordering::SeqCst);
                                    let text = encode_unicode_text(OFFERED_BY_HOST);
                                    for data in clipboard.respond(Some(&text)).unwrap() {
                                        send(data);
                                    }
                                }
                                ClipboardOutput::FormatListRejected(error) => {
                                    panic!("the VM's Format List decodes: {error}")
                                }
                                other => panic!("nothing else was asked for: {other:?}"),
                            }
                        }
                    },
                    &mut commands,
                    &cancel,
                ),
            )
            .await;
            let driven = driver.await.expect("the driver task");
            ended
                .expect("the session ended within 240 s")
                .expect("the session ran without a protocol failure");
            let (copied, round_trip) = driven.expect("the desktop was driven");
            assert_eq!(
                copied, TYPED_ON_SERVER,
                "text copied on the server reaches the host"
            );
            assert!(
                host_text_requested.load(Ordering::SeqCst) >= 1,
                "pasting on the server asked the host for its text"
            );
            assert_eq!(
                round_trip, OFFERED_BY_HOST,
                "the host's text was pasted on the server intact"
            );
        })
        .await
    }

    /// The pixels of `CF_DIB` data as top-down RGB rows: `(width, height, rgb)`. Reads the
    /// `BITMAPINFOHEADER` forms a clipboard carries: 16, 24 or 32 bits per pixel, `BI_RGB` or
    /// `BI_BITFIELDS`, bottom-up or top-down. A channel narrower than 8 bits is widened by
    /// repeating its top bits.
    fn dib_rgb(dib: &[u8]) -> Result<(usize, usize, Vec<[u8; 3]>), String> {
        let u32_at = |at: usize| -> Result<u32, String> {
            dib.get(at..at + 4)
                .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
                .ok_or_else(|| format!("the DIB ends before byte {at}"))
        };
        let header_size = u32_at(0)? as usize;
        let width = u32_at(4)? as i32;
        let height = u32_at(8)? as i32;
        let bpp = u16::from_le_bytes([dib[14], dib[15]]);
        let compression = u32_at(16)?;
        let colors_used = u32_at(32)? as usize;
        if width <= 0 || height == 0 || !matches!(bpp, 16 | 24 | 32) {
            return Err(format!("unsupported DIB: {width}x{height} at {bpp} bpp"));
        }
        // Red, green and blue masks over a little-endian pixel.
        let (mut masks, mut pixels_at) = match bpp {
            16 => ([0x7C00u32, 0x03E0, 0x001F], header_size),
            _ => ([0x00FF_0000u32, 0x0000_FF00, 0x0000_00FF], header_size),
        };
        match compression {
            0 => {}
            3 => {
                // A V1 header is followed by the three masks; later headers hold them.
                let masks_at = 40;
                if header_size == 40 {
                    pixels_at += 12;
                }
                masks = [
                    u32_at(masks_at)?,
                    u32_at(masks_at + 4)?,
                    u32_at(masks_at + 8)?,
                ];
                if let Some(mask) = masks
                    .iter()
                    .find(|m| **m == 0 || (*m >> m.trailing_zeros()).count_ones() > 8)
                {
                    return Err(format!("DIB mask {mask:#010x} is not 1 to 8 bits"));
                }
            }
            other => return Err(format!("DIB compression {other} is not read here")),
        }
        let channel = |pixel: u32, mask: u32| -> u8 {
            let (bits, value) = (mask.count_ones(), (pixel & mask) >> mask.trailing_zeros());
            let (mut wide, mut filled) = (0u32, 0);
            while filled < 8 {
                wide = wide << bits | value;
                filled += bits;
            }
            (wide >> (filled - 8)) as u8
        };
        pixels_at += colors_used * 4;
        let (width, rows) = (width as usize, height.unsigned_abs() as usize);
        let bytes = usize::from(bpp) / 8;
        let stride = (width * bytes).div_ceil(4) * 4;
        let pixels = dib
            .get(pixels_at..pixels_at + stride * rows)
            .ok_or_else(|| format!("the DIB holds {} bytes, short of its pixels", dib.len()))?;
        let mut rgb = Vec::with_capacity(width * rows);
        for row in 0..rows {
            let stored = if height > 0 { rows - 1 - row } else { row };
            let line = &pixels[stored * stride..];
            for x in 0..width {
                let mut le = [0u8; 4];
                le[..bytes].copy_from_slice(&line[x * bytes..x * bytes + bytes]);
                let pixel = u32::from_le_bytes(le);
                rgb.push(masks.map(|mask| channel(pixel, mask)));
            }
        }
        Ok((width, rows, rgb))
    }

    #[test]
    fn dib_rgb_reads_the_forms_a_clipboard_carries() {
        // 2x2, 24 bpp, bottom-up, rows padded to 8 bytes: bottom row blue, green; top red, white.
        let mut dib = vec![0u8; 40];
        dib[0] = 40;
        dib[4] = 2;
        dib[8] = 2;
        dib[12] = 1;
        dib[14] = 24;
        dib.extend_from_slice(&[255, 0, 0, 0, 255, 0, 0, 0]);
        dib.extend_from_slice(&[0, 0, 255, 255, 255, 255, 0, 0]);
        let (w, h, rgb) = dib_rgb(&dib).unwrap();
        assert_eq!((w, h), (2, 2));
        assert_eq!(
            rgb,
            vec![[255, 0, 0], [255, 255, 255], [0, 0, 255], [0, 255, 0]]
        );

        // 1x1, 32 bpp, BI_BITFIELDS with red in the low byte, top-down.
        let mut dib = vec![0u8; 40];
        dib[0] = 40;
        dib[4] = 1;
        dib[8..12].copy_from_slice(&(-1i32).to_le_bytes());
        dib[12] = 1;
        dib[14] = 32;
        dib[16] = 3;
        for mask in [0x0000_00FFu32, 0x0000_FF00, 0x00FF_0000] {
            dib.extend_from_slice(&mask.to_le_bytes());
        }
        dib.extend_from_slice(&[10, 20, 30, 0]);
        assert_eq!(dib_rgb(&dib).unwrap(), (1, 1, vec![[10, 20, 30]]));

        // 3x1, 16 bpp, BI_BITFIELDS RGB565 (WS2008 R2's screenshot), top-down, a row padded to
        // 8 bytes: red, green, and r=16 g=32 b=1, each widened by repeating its top bits.
        let mut dib = vec![0u8; 40];
        dib[0] = 40;
        dib[4] = 3;
        dib[8..12].copy_from_slice(&(-1i32).to_le_bytes());
        dib[12] = 1;
        dib[14] = 16;
        dib[16] = 3;
        for mask in [0xF800u32, 0x07E0, 0x001F] {
            dib.extend_from_slice(&mask.to_le_bytes());
        }
        for pixel in [0xF800u16, 0x07E0, 0x8401, 0] {
            dib.extend_from_slice(&pixel.to_le_bytes());
        }
        assert_eq!(
            dib_rgb(&dib).unwrap(),
            (3, 1, vec![[255, 0, 0], [0, 255, 0], [132, 130, 8]])
        );

        // 1x1, 16 bpp, BI_RGB: 5-5-5 with the top bit unused.
        let mut dib = vec![0u8; 40];
        dib[0] = 40;
        dib[4] = 1;
        dib[8] = 1;
        dib[12] = 1;
        dib[14] = 16;
        dib.extend_from_slice(&[0x00, 0x7C, 0, 0]);
        assert_eq!(dib_rgb(&dib).unwrap(), (1, 1, vec![[255, 0, 0]]));
    }

    /// A 24 bpp `BI_RGB` bottom-up `CF_DIB` of a `size`-square gradient, and its top-down RGB.
    fn gradient_dib(size: usize) -> (Vec<u8>, Vec<[u8; 3]>) {
        let pixel = |x: usize, y: usize| {
            [
                (x * 255 / size) as u8,
                (y * 255 / size) as u8,
                ((x + y) % 256) as u8,
            ]
        };
        let mut dib = vec![0u8; 40];
        dib[0] = 40;
        dib[4..8].copy_from_slice(&(size as i32).to_le_bytes());
        dib[8..12].copy_from_slice(&(size as i32).to_le_bytes());
        dib[12] = 1;
        dib[14] = 24;
        let stride = (size * 3).div_ceil(4) * 4;
        dib[20..24].copy_from_slice(&((stride * size) as u32).to_le_bytes());
        for stored in 0..size {
            let y = size - 1 - stored;
            let mut line = Vec::with_capacity(stride);
            for x in 0..size {
                let [r, g, b] = pixel(x, y);
                line.extend_from_slice(&[b, g, r]);
            }
            line.resize(stride, 0);
            dib.extend_from_slice(&line);
        }
        let rgb = (0..size)
            .flat_map(|y| (0..size).map(move |x| pixel(x, y)))
            .collect();
        (dib, rgb)
    }

    /// Real-VM acceptance for #323: images cross the clipboard both ways, as messages of many
    /// channel chunks. Print Screen puts the desktop on the server's clipboard; its `CF_DIB`
    /// reaches the host and matches the framebuffer the session decoded. A gradient the host
    /// offers is pasted into Paint, copied back, and comes back pixel for pixel.
    #[tokio::test]
    #[ignore = "requires the live RDP test VM at 192.168.136.136:3389 and JUSTRDP_TEST_* env vars"]
    async fn images_cross_the_clipboard_both_ways_on_the_real_vm() {
        use justrdp::cliprdr::{self, Clipboard, ClipboardOutput};
        use justrdp_pdu::cliprdr::{CF_DIB, Format};
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::sync::{Arc, Mutex};

        const GRADIENT: usize = 256;

        with_vm_session(|vm| async move {
            let mut config = legacy_graphics_config();
            config.channels = vec![cliprdr::channel_def()];
            // NSCodec is lossy, so the framebuffer it paints cannot match a screenshot pixel for
            // pixel; without these two sets the server paints in lossless bitmap updates.
            config.capabilities.retain(|set| {
                !matches!(
                    set,
                    justrdp_pdu::capability::CapabilitySet::SurfaceCommands(_)
                        | justrdp_pdu::capability::CapabilitySet::BitmapCodecs(_)
                )
            });
            let session_capabilities = config.capabilities.clone();
            let outcome = vm.connect(config).await;
            let session_bpp = outcome
                .activation
                .server_capabilities
                .iter()
                .find_map(|set| match set {
                    justrdp_pdu::capability::CapabilitySet::Bitmap(b) => {
                        Some(b.preferred_bits_per_pixel)
                    }
                    _ => None,
                })
                .expect("the Demand Active carries a Bitmap set");
            let channel = outcome
                .mcs
                .static_channels
                .iter()
                .find(|c| c.name == "cliprdr")
                .expect("the VM grants cliprdr")
                .id;
            let session_config = session_config_from(&outcome, session_capabilities);
            let desktop = session_config.desktop_size;
            let mut machine = SessionStateMachine::new(session_config, outcome.activation.leftover)
                .expect("the test desktop size is within MAX_DESKTOP_DIM");
            let mut stream = outcome.stream;

            let (commands_tx, mut commands) = tokio::sync::mpsc::channel(64);
            let cancel = CancellationToken::new();
            let frames = Arc::new(AtomicUsize::new(0));
            let latest_frame = Arc::new(Mutex::new(Vec::<u8>::new()));
            let clipboard = Arc::new(Mutex::new(Clipboard::new()));
            let handshake_done = Arc::new(AtomicBool::new(false));
            // Each image the host receives, with the framebuffer as it stood on arrival.
            let (images_tx, mut images) =
                tokio::sync::mpsc::unbounded_channel::<(Option<Vec<u8>>, Vec<u8>)>();
            let (host_list_tx, mut host_list_answered) =
                tokio::sync::mpsc::unbounded_channel::<bool>();
            let (dib, gradient) = gradient_dib(GRADIENT);
            let dib_requested = Arc::new(AtomicUsize::new(0));
            let (dropped_tx, mut dropped) = tokio::sync::mpsc::unbounded_channel::<usize>();
            // The padding after `dataLen` of the Format Data Response that was delivered: WS2008
            // R2 pads every message by four bytes (#522), WS2019 does not.
            let delivered_padding = Arc::new(AtomicUsize::new(0));

            let (input_tx, mut input_rx) = tokio::sync::mpsc::channel::<Vec<InputEvent>>(64);
            {
                let commands_tx = commands_tx.clone();
                tokio::spawn(async move {
                    while let Some(events) = input_rx.recv().await {
                        if commands_tx
                            .send(SessionCommand::Input(events))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                });
            }

            let driver = {
                let (frames, cancel, clipboard, handshake_done, dib_requested) = (
                    frames.clone(),
                    cancel.clone(),
                    clipboard.clone(),
                    handshake_done.clone(),
                    dib_requested.clone(),
                );
                let commands_tx = commands_tx.clone();
                tokio::spawn(async move {
                    let result = async {
                        vm::await_desktop(&frames, vm::DESKTOP_DEADLINE).await?;
                        let start = tokio::time::Instant::now();
                        while !handshake_done.load(Ordering::SeqCst) {
                            if start.elapsed() > Duration::from_secs(30) {
                                return Err("the clipboard handshake never completed".to_string());
                            }
                            tokio::time::sleep(Duration::from_millis(100)).await;
                        }
                        let key = |vk: u16| {
                            justrdp::input::scancode_from_windows_vk(vk)
                                .unwrap_or_else(|| panic!("VK {vk:#04x} maps to a scancode"))
                        };
                        let chord = |vk: u16| {
                            let (ctrl, k) = (key(0x11), key(vk));
                            vec![ctrl.press(), k.press(), k.release(), ctrl.release()]
                        };
                        let send = |events: Vec<InputEvent>| {
                            let input_tx = input_tx.clone();
                            async move {
                                input_tx
                                    .send(events)
                                    .await
                                    .map_err(|_| "the session closed".to_string())
                            }
                        };
                        async fn next_image(
                            images: &mut tokio::sync::mpsc::UnboundedReceiver<(
                                Option<Vec<u8>>,
                                Vec<u8>,
                            )>,
                        ) -> Result<(Vec<u8>, Vec<u8>), String> {
                            let (data, frame) =
                                tokio::time::timeout(Duration::from_secs(30), images.recv())
                                    .await
                                    .map_err(|_| {
                                        "no image reached the host within 30 s".to_string()
                                    })?
                                    .ok_or_else(|| "the session closed".to_string())?;
                            Ok((
                                data.ok_or_else(|| {
                                    "the server failed the Format Data Request".to_string()
                                })?,
                                frame,
                            ))
                        }

                        let set_cap = |cap: usize| {
                            let commands_tx = commands_tx.clone();
                            async move {
                                commands_tx
                                    .send(SessionCommand::SetChannelMessageCap { channel, cap })
                                    .await
                                    .map_err(|_| "the session closed".to_string())
                            }
                        };
                        let print_screen = key(0x2C);

                        // Paint is in the foreground before Print Screen: Windows 11 copies
                        // nothing while the desktop itself has the focus.
                        vm::start_menu_run(&input_tx, &frames, desktop, "mspaint").await?;
                        vm::await_desktop(&frames, vm::MENU_DEADLINE).await?;

                        // Under a 1 MiB cap the screenshot is dropped, and the session goes on.
                        set_cap(1 << 20).await?;
                        send(vec![print_screen.press(), print_screen.release()]).await?;
                        let dropped_length =
                            tokio::time::timeout(Duration::from_secs(30), dropped.recv())
                                .await
                                .map_err(|_| "no message was dropped within 30 s".to_string())?
                                .ok_or_else(|| "the session closed".to_string())?;

                        // Server to host: with the default cap back, Print Screen copies the
                        // desktop.
                        set_cap(64 << 20).await?;
                        send(vec![print_screen.press(), print_screen.release()]).await?;
                        let screenshot = next_image(&mut images).await?;

                        // Host to server: offer the gradient, paste it into Paint, copy it back.
                        let list = clipboard.lock().unwrap().announce(vec![Format {
                            id: CF_DIB,
                            name: String::new(),
                        }])
                            .expect("a standard format has no name");
                        commands_tx
                            .send(SessionCommand::ChannelData {
                                channel,
                                data: list
                                    .message
                                    .expect("the handshake is done, so the list is sent now"),
                            })
                            .await
                            .map_err(|_| "the session closed".to_string())?;
                        let accepted = tokio::time::timeout(
                            Duration::from_secs(20),
                            host_list_answered.recv(),
                        )
                        .await
                        .map_err(|_| {
                            "the server never answered the host's Format List".to_string()
                        })?;
                        if accepted != Some(true) {
                            return Err(format!(
                                "the server answered the host's Format List with {accepted:?}"
                            ));
                        }
                        // The paste is done once Paint has fetched the gradient. Windows 11 Paint
                        // repaints without pause while a pasted selection floats, so the desktop
                        // does not settle until Esc sets the selection down.
                        send(chord(0x56)).await?;
                        let start = tokio::time::Instant::now();
                        while dib_requested.load(Ordering::SeqCst) == 0 {
                            if start.elapsed() > vm::MENU_DEADLINE {
                                return Err("pasting in Paint never asked for the CF_DIB".into());
                            }
                            tokio::time::sleep(Duration::from_millis(100)).await;
                        }
                        send(chord(0x43)).await?;
                        let (round_trip, _) = next_image(&mut images).await?;
                        let esc = key(0x1B);
                        send(vec![esc.press(), esc.release()]).await?;
                        vm::await_desktop(&frames, vm::MENU_DEADLINE).await?;
                        Ok((dropped_length, screenshot, round_trip))
                    }
                    .await;
                    cancel.cancel();
                    result
                })
            };

            let (frames_in_sink, latest_in_sink) = (frames.clone(), latest_frame.clone());
            let ended = tokio::time::timeout(
                Duration::from_secs(300),
                run_session_with_commands(
                    &mut stream,
                    &mut machine,
                    |_, fb| {
                        frames_in_sink.fetch_add(1, Ordering::SeqCst);
                        let mut latest = latest_in_sink.lock().unwrap();
                        latest.clear();
                        latest.extend_from_slice(fb.pixels());
                    },
                    |_| {},
                    |event| {
                        if let SessionEvent::ChannelMessageDropped {
                            channel: on,
                            total_length,
                        } = event
                        {
                            assert_eq!(on, channel, "only cliprdr was requested");
                            // The dropped message was the answer to our request.
                            assert_eq!(clipboard.lock().unwrap().cancel_request(), Some(CF_DIB));
                            let _ = dropped_tx.send(total_length);
                            return;
                        }
                        let SessionEvent::ChannelData { channel: on, data } = event else {
                            return;
                        };
                        assert_eq!(on, channel, "only cliprdr was requested");
                        eprintln!("cliprdr message: {} bytes", data.len());
                        let padding = justrdp_pdu::cliprdr::padding(&data);
                        let mut clipboard = clipboard.lock().unwrap();
                        let outputs = clipboard
                            .process(&data)
                            .expect("the VM's clipboard message decodes");
                        let send = |data: Vec<u8>| {
                            eprintln!("host sends {} bytes", data.len());
                            commands_tx
                                .try_send(SessionCommand::ChannelData { channel, data })
                                .expect("the command queue has room")
                        };
                        for output in outputs {
                            match output {
                                ClipboardOutput::Send(data) => send(data),
                                ClipboardOutput::FormatListResponse { ok } => {
                                    if handshake_done.swap(true, Ordering::SeqCst) {
                                        let _ = host_list_tx.send(ok);
                                    } else {
                                        assert!(ok, "the server accepts the initial Format List");
                                    }
                                }
                                ClipboardOutput::RemoteFormatList(formats) => {
                                    eprintln!("server formats: {formats:?}");
                                    if formats.iter().any(|f| f.id == CF_DIB) {
                                        send(
                                            clipboard
                                                .request(CF_DIB)
                                                .expect("the server listed CF_DIB"),
                                        );
                                    }
                                }
                                ClipboardOutput::FormatData { data, .. } => {
                                    delivered_padding.store(padding, Ordering::SeqCst);
                                    let frame = latest_frame.lock().unwrap().clone();
                                    let _ = images_tx.send((data, frame));
                                }
                                ClipboardOutput::DataRequested { format_id } => {
                                    assert_eq!(format_id, CF_DIB);
                                    dib_requested.fetch_add(1, Ordering::SeqCst);
                                    for data in clipboard.respond(Some(&dib)).unwrap() {
                                        send(data);
                                    }
                                }
                                ClipboardOutput::FormatListRejected(error) => {
                                    panic!("the VM's Format List decodes: {error}")
                                }
                                other => panic!("nothing else was asked for: {other:?}"),
                            }
                        }
                    },
                    &mut commands,
                    &cancel,
                ),
            )
            .await;
            let driven = driver.await.expect("the driver task");
            ended
                .expect("the session ended within 300 s")
                .expect("the session ran without a protocol failure");
            let (dropped_length, (screenshot, frame), round_trip) =
                driven.expect("the desktop was driven");

            // The dropped message was the screenshot's Format Data Response: its header, the
            // DIB the second Print Screen delivered, and the padding the delivered one carried.
            assert_eq!(
                dropped_length,
                8 + screenshot.len() + delivered_padding.load(Ordering::SeqCst)
            );

            // Server to host: the screenshot is the decoded desktop.
            eprintln!(
                "screenshot CF_DIB: {} bytes, header {:02x?}",
                screenshot.len(),
                &screenshot[..screenshot.len().min(56)]
            );
            let (w, h, shot) = dib_rgb(&screenshot).expect("the screenshot is a readable DIB");
            assert_eq!((w, h), (usize::from(desktop.0), usize::from(desktop.1)));
            // The session runs at 16 bpp, so each channel reached the host as its top 5 or 6
            // bits, widened again by repeating the top bits.
            // At 16 bpp the framebuffer holds the screenshot's colours reduced to RGB565.
            let at_session_depth = |[r, g, b]: [u8; 3]| match session_bpp {
                16 => {
                    let five = |c: u8| (c >> 3) << 3 | c >> 5;
                    let six = |c: u8| (c >> 2) << 2 | c >> 6;
                    [five(r), six(g), five(b)]
                }
                _ => [r, g, b],
            };
            let differing = shot
                .iter()
                .zip(frame.as_chunks::<4>().0)
                .filter(|(s, f)| at_session_depth(**s)[..] != f[..3])
                .count();
            assert_eq!(
                differing, 0,
                "the screenshot, at the session's {session_bpp} bpp, matches the framebuffer pixel for pixel"
            );

            // Host to server: Paint gave the gradient back.
            assert!(
                dib_requested.load(Ordering::SeqCst) >= 1,
                "pasting in Paint asked the host for its CF_DIB"
            );
            eprintln!("round-trip CF_DIB: {} bytes", round_trip.len());
            let (w, h, back) = dib_rgb(&round_trip).expect("Paint's copy is a readable DIB");
            assert_eq!((w, h), (GRADIENT, GRADIENT));
            let differing = back.iter().zip(&gradient).filter(|(a, b)| a != b).count();
            assert_eq!(
                differing, 0,
                "the host's image was pasted on the server intact"
            );
        })
        .await
    }

    /// Real-VM acceptance for #355: a clipboard built without file transfer advertises no file
    /// flags, so the server offers no `FileGroupDescriptorW` for files it copies, and text still
    /// crosses both ways. PowerShell copies a file, then text; the host then offers text, which
    /// PowerShell reads and copies back with a suffix.
    #[tokio::test]
    #[ignore = "requires the live RDP test VM at 192.168.136.136:3389 and JUSTRDP_TEST_* env vars"]
    async fn a_clipboard_without_file_transfer_is_offered_no_files_on_the_real_vm() {
        use justrdp::cliprdr::{self, Clipboard, ClipboardOutput};
        use justrdp_pdu::cliprdr::{
            CB_USE_LONG_FORMAT_NAMES, CF_UNICODETEXT, FILE_GROUP_DESCRIPTOR_W, Format,
            decode_unicode_text, encode_unicode_text,
        };
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::sync::{Arc, Mutex};

        const COPY_FILE: &str = "$d=\"$env:TEMP\\cliptest355\";ni $d -it d -f|out-null;\
            sc \"$d\\a.txt\" 'x';Set-Clipboard -Path \"$d\\a.txt\"";
        const FROM_SERVER: &str = "server 355 한글";
        const FROM_HOST: &str = "host 355 日本語";
        const COPY_BACK: &str = "Set-Clipboard -Value ((Get-Clipboard) + '-back')";

        /// What the session tells the driver.
        #[derive(Debug)]
        enum Seen {
            Formats(Vec<Format>),
            Text(Option<String>),
            HostListAnswered(bool),
        }

        with_vm_session(|vm| async move {
            let mut config = legacy_graphics_config();
            config.channels = vec![cliprdr::channel_def()];
            let session_capabilities = config.capabilities.clone();
            let outcome = vm.connect(config).await;
            let channel = outcome
                .mcs
                .static_channels
                .iter()
                .find(|c| c.name == "cliprdr")
                .expect("the VM grants cliprdr")
                .id;
            let session_config = session_config_from(&outcome, session_capabilities);
            let desktop = session_config.desktop_size;
            let mut machine = SessionStateMachine::new(session_config, outcome.activation.leftover)
                .expect("the test desktop size is within MAX_DESKTOP_DIM");
            let mut stream = outcome.stream;

            let (commands_tx, mut commands) = tokio::sync::mpsc::channel(64);
            let cancel = CancellationToken::new();
            let frames = Arc::new(AtomicUsize::new(0));
            let clipboard = Arc::new(Mutex::new(Clipboard::without_file_transfer()));
            let handshake_done = Arc::new(AtomicBool::new(false));
            let (seen_tx, mut seen) = tokio::sync::mpsc::unbounded_channel::<Seen>();

            let (input_tx, mut input_rx) = tokio::sync::mpsc::channel::<Vec<InputEvent>>(64);
            {
                let commands_tx = commands_tx.clone();
                tokio::spawn(async move {
                    while let Some(events) = input_rx.recv().await {
                        if commands_tx
                            .send(SessionCommand::Input(events))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                });
            }

            let driver = {
                let (frames, cancel, clipboard, handshake_done) = (
                    frames.clone(),
                    cancel.clone(),
                    clipboard.clone(),
                    handshake_done.clone(),
                );
                let commands_tx = commands_tx.clone();
                tokio::spawn(async move {
                    let result = async {
                        vm::await_desktop(&frames, vm::DESKTOP_DEADLINE).await?;
                        let start = tokio::time::Instant::now();
                        while !handshake_done.load(Ordering::SeqCst) {
                            if start.elapsed() > Duration::from_secs(30) {
                                return Err("the clipboard handshake never completed".to_string());
                            }
                            tokio::time::sleep(Duration::from_millis(100)).await;
                        }
                        let flags = clipboard.lock().unwrap().general_flags();
                        if flags != CB_USE_LONG_FORMAT_NAMES {
                            return Err(format!("negotiated {flags:#x}, not long names alone"));
                        }
                        let enter = {
                            let key = justrdp::input::scancode_from_windows_vk(0x0D).unwrap();
                            vec![key.press(), key.release()]
                        };
                        let type_line = |line: &str| {
                            let (input_tx, enter, line) =
                                (input_tx.clone(), enter.clone(), line.to_string());
                            async move {
                                vm::type_ascii(&input_tx, &vm::console_line(&line)).await?;
                                input_tx
                                    .send(enter)
                                    .await
                                    .map_err(|_| "the session closed".to_string())
                            }
                        };
                        async fn next(
                            seen: &mut tokio::sync::mpsc::UnboundedReceiver<Seen>,
                            what: &str,
                        ) -> Result<Seen, String> {
                            tokio::time::timeout(Duration::from_secs(60), seen.recv())
                                .await
                                .map_err(|_| format!("no {what} within 60 s"))?
                                .ok_or_else(|| "the session closed".to_string())
                        }
                        async fn next_text(
                            seen: &mut tokio::sync::mpsc::UnboundedReceiver<Seen>,
                        ) -> Result<String, String> {
                            loop {
                                match next(seen, "text").await? {
                                    Seen::Text(Some(text)) => return Ok(text),
                                    Seen::Text(None) => {
                                        return Err("the server failed the request".into());
                                    }
                                    _ => continue,
                                }
                            }
                        }

                        vm::start_menu_run(&input_tx, &frames, desktop, "powershell").await?;
                        vm::await_desktop(&frames, vm::MENU_DEADLINE).await?;

                        // A copied file: every Format List the server sends for it. What arrived
                        // before the copy is not about it.
                        vm::await_desktop(&frames, vm::MENU_DEADLINE).await?;
                        while seen.try_recv().is_ok() {}
                        type_line(COPY_FILE).await?;
                        let mut file_formats = Vec::new();
                        let window = tokio::time::Instant::now() + Duration::from_secs(5);
                        while let Ok(Some(event)) =
                            tokio::time::timeout_at(window, seen.recv()).await
                        {
                            if let Seen::Formats(formats) = event {
                                file_formats.push(formats);
                            }
                        }

                        // Server to host.
                        type_line(&format!("Set-Clipboard -Value '{FROM_SERVER}'")).await?;
                        let from_server = next_text(&mut seen).await?;

                        // Host to server, and back.
                        let list = clipboard
                            .lock()
                            .unwrap()
                            .announce(vec![Format {
                                id: CF_UNICODETEXT,
                                name: String::new(),
                            }])
                            .expect("a standard format has no name");
                        commands_tx
                            .send(SessionCommand::ChannelData {
                                channel,
                                data: list.message.expect("the handshake is done"),
                            })
                            .await
                            .map_err(|_| "the session closed".to_string())?;
                        loop {
                            match next(&mut seen, "answer to the host's Format List").await? {
                                Seen::HostListAnswered(true) => break,
                                Seen::HostListAnswered(false) => {
                                    return Err("the server refused the host's list".into());
                                }
                                _ => continue,
                            }
                        }
                        type_line(COPY_BACK).await?;
                        let back = next_text(&mut seen).await?;
                        vm::await_desktop(&frames, vm::MENU_DEADLINE).await?;
                        Ok((file_formats, from_server, back))
                    }
                    .await;
                    cancel.cancel();
                    result
                })
            };

            let frames_in_sink = frames.clone();
            let ended = tokio::time::timeout(
                Duration::from_secs(240),
                run_session_with_commands(
                    &mut stream,
                    &mut machine,
                    |_, _| {
                        frames_in_sink.fetch_add(1, Ordering::SeqCst);
                    },
                    |_| {},
                    |event| {
                        let SessionEvent::ChannelData { channel: on, data } = event else {
                            return;
                        };
                        assert_eq!(on, channel, "only cliprdr was requested");
                        let mut clipboard = clipboard.lock().unwrap();
                        let outputs = clipboard
                            .process(&data)
                            .expect("the VM's clipboard message decodes");
                        let send = |data: Vec<u8>| {
                            commands_tx
                                .try_send(SessionCommand::ChannelData { channel, data })
                                .expect("the command queue has room")
                        };
                        for output in outputs {
                            match output {
                                ClipboardOutput::Send(data) => send(data),
                                ClipboardOutput::FormatListResponse { ok } => {
                                    if handshake_done.swap(true, Ordering::SeqCst) {
                                        let _ = seen_tx.send(Seen::HostListAnswered(ok));
                                    }
                                }
                                ClipboardOutput::RemoteFormatList(formats) => {
                                    eprintln!("server formats: {formats:?}");
                                    if formats.iter().any(|f| f.id == CF_UNICODETEXT)
                                        && !formats
                                            .iter()
                                            .any(|f| f.name == FILE_GROUP_DESCRIPTOR_W)
                                        && let Ok(request) = clipboard.request(CF_UNICODETEXT)
                                    {
                                        send(request);
                                    }
                                    let _ = seen_tx.send(Seen::Formats(formats));
                                }
                                ClipboardOutput::FormatData { data, .. } => {
                                    let text = data.map(|d| decode_unicode_text(&d));
                                    let _ = seen_tx.send(Seen::Text(text));
                                }
                                ClipboardOutput::DataRequested { format_id } => {
                                    assert_eq!(format_id, CF_UNICODETEXT);
                                    let text = encode_unicode_text(FROM_HOST);
                                    for data in clipboard.respond(Some(&text)).unwrap() {
                                        send(data);
                                    }
                                }
                                other => panic!("nothing else was asked for: {other:?}"),
                            }
                        }
                    },
                    &mut commands,
                    &cancel,
                ),
            )
            .await;
            let driven = driver.await.expect("the driver task");
            ended
                .expect("the session ended within 240 s")
                .expect("the session ran without a protocol failure");
            let (file_formats, from_server, back) = driven.expect("the desktop was driven");
            eprintln!("#355: Format Lists for the copied file: {file_formats:?}");
            assert!(
                !file_formats.is_empty(),
                "the server announces the copied file"
            );
            assert!(
                !file_formats
                    .iter()
                    .flatten()
                    .any(|f| f.name == FILE_GROUP_DESCRIPTOR_W),
                "a copied file is offered without FileGroupDescriptorW: {file_formats:?}"
            );
            assert_eq!(from_server, FROM_SERVER, "text crosses server to host");
            assert_eq!(
                back,
                format!("{FROM_HOST}-back"),
                "text crosses host to server"
            );
        })
        .await
    }

    /// Real-VM acceptance for #324: files copied on the server reach the host byte-exact under
    /// a clipboard lock. PowerShell writes two files and puts them on the clipboard. The host
    /// takes the file list, fetches `small.txt` and the first range of `big.bin`, then the
    /// server copies something else, and the rest of `big.bin` still arrives under the lock.
    #[tokio::test]
    #[ignore = "requires the live RDP test VM at 192.168.136.136:3389 and JUSTRDP_TEST_* env vars"]
    async fn files_copied_on_the_server_reach_the_host_on_the_real_vm() {
        use justrdp::cliprdr::{self, Clipboard, ClipboardOutput};
        use justrdp_pdu::cliprdr::{FILE_GROUP_DESCRIPTOR_W, FileContentsOp, FileDescriptor};
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::sync::{Arc, Mutex};

        const BIG: usize = 300_000;
        const RANGE: u32 = 65_536;
        const SMALL_TEXT: &str = "hello 파일";
        const SCRIPT: &str = "$d=\"$env:TEMP\\cliptest\";ni $d -it d -f|out-null;\
            $b=[byte[]]::new(300000);for($i=0;$i -lt 300000;$i++){$b[$i]=($i*7+3)%251};\
            [IO.File]::WriteAllBytes(\"$d\\big.bin\",$b);\
            [IO.File]::WriteAllText(\"$d\\small.txt\",\"hello 파일\");\
            Set-Clipboard -Path \"$d\\big.bin\",\"$d\\small.txt\"";
        let big: Vec<u8> = (0..BIG).map(|i| ((i * 7 + 3) % 251) as u8).collect();

        /// What the session tells the driver.
        #[derive(Debug)]
        enum Seen {
            ServerCopied { file_list: Option<u32> },
            Files(Option<u32>, Vec<FileDescriptor>),
            Range(u32, Option<Vec<u8>>),
            ListFailed(String),
        }

        with_vm_session(|vm| async move {
            let mut config = legacy_graphics_config();
            config.channels = vec![cliprdr::channel_def()];
            let session_capabilities = config.capabilities.clone();
            let outcome = vm.connect(config).await;
            let channel = outcome
                .mcs
                .static_channels
                .iter()
                .find(|c| c.name == "cliprdr")
                .expect("the VM grants cliprdr")
                .id;
            let session_config = session_config_from(&outcome, session_capabilities);
            let desktop = session_config.desktop_size;
            let mut machine = SessionStateMachine::new(session_config, outcome.activation.leftover)
                .expect("the test desktop size is within MAX_DESKTOP_DIM");
            let mut stream = outcome.stream;

            let (commands_tx, mut commands) = tokio::sync::mpsc::channel(64);
            let cancel = CancellationToken::new();
            let frames = Arc::new(AtomicUsize::new(0));
            let clipboard = Arc::new(Mutex::new(Clipboard::new()));
            let handshake_done = Arc::new(AtomicBool::new(false));
            let (seen_tx, mut seen) = tokio::sync::mpsc::unbounded_channel::<Seen>();

            let (input_tx, mut input_rx) = tokio::sync::mpsc::channel::<Vec<InputEvent>>(64);
            {
                let commands_tx = commands_tx.clone();
                tokio::spawn(async move {
                    while let Some(events) = input_rx.recv().await {
                        if commands_tx
                            .send(SessionCommand::Input(events))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                });
            }

            let driver = {
                let (frames, cancel, clipboard, handshake_done) = (
                    frames.clone(),
                    cancel.clone(),
                    clipboard.clone(),
                    handshake_done.clone(),
                );
                let commands_tx = commands_tx.clone();
                tokio::spawn(async move {
                    let result = async {
                        vm::await_desktop(&frames, vm::DESKTOP_DEADLINE).await?;
                        let start = tokio::time::Instant::now();
                        while !handshake_done.load(Ordering::SeqCst) {
                            if start.elapsed() > Duration::from_secs(30) {
                                return Err("the clipboard handshake never completed".to_string());
                            }
                            tokio::time::sleep(Duration::from_millis(100)).await;
                        }
                        let enter = {
                            let key = justrdp::input::scancode_from_windows_vk(0x0D).unwrap();
                            vec![key.press(), key.release()]
                        };
                        let type_line = |line: &str| {
                            let (input_tx, enter, line) =
                                (input_tx.clone(), enter.clone(), line.to_string());
                            async move {
                                vm::type_ascii(&input_tx, &vm::console_line(&line)).await?;
                                input_tx
                                    .send(enter)
                                    .await
                                    .map_err(|_| "the session closed".to_string())
                            }
                        };
                        async fn next(
                            seen: &mut tokio::sync::mpsc::UnboundedReceiver<Seen>,
                            what: &str,
                        ) -> Result<Seen, String> {
                            tokio::time::timeout(Duration::from_secs(60), seen.recv())
                                .await
                                .map_err(|_| format!("no {what} within 60 s"))?
                                .ok_or_else(|| "the session closed".to_string())
                        }
                        let send = |data: Vec<u8>| {
                            let commands_tx = commands_tx.clone();
                            async move {
                                commands_tx
                                    .send(SessionCommand::ChannelData { channel, data })
                                    .await
                                    .map_err(|_| "the session closed".to_string())
                            }
                        };

                        vm::start_menu_run(&input_tx, &frames, desktop, "powershell").await?;
                        vm::await_desktop(&frames, vm::MENU_DEADLINE).await?;
                        type_line(SCRIPT).await?;

                        // The server announces the files, twice; ask on the first.
                        loop {
                            match next(&mut seen, "server Format List with files").await? {
                                Seen::ServerCopied { file_list: Some(_) } => break,
                                _ => continue,
                            }
                        }
                        let request = clipboard
                            .lock()
                            .unwrap()
                            .request_file_list()
                            .map_err(|e| format!("{e:?}"))?;
                        for message in request.messages {
                            send(message).await?;
                        }
                        let (clip_data_id, files) = loop {
                            match next(&mut seen, "file list").await? {
                                Seen::Files(id, files) => break (id, files),
                                Seen::ServerCopied { .. } => continue,
                                Seen::ListFailed(why) => {
                                    return Err(format!("the file list failed: {why}"));
                                }
                                other => {
                                    return Err(format!("expected the file list, got {other:?}"));
                                }
                            }
                        };
                        if clip_data_id != request.clip_data_id {
                            return Err(format!(
                                "the list came under {clip_data_id:?}, requested under {:?}",
                                request.clip_data_id
                            ));
                        }

                        let fetch =
                            async |seen: &mut tokio::sync::mpsc::UnboundedReceiver<Seen>,
                                   index: u32,
                                   position: u64,
                                   len: u32,
                                   lock: Option<u32>| {
                                let (stream_id, request) = clipboard
                                    .lock()
                                    .unwrap()
                                    .request_file_contents(
                                        index,
                                        FileContentsOp::Range { position, len },
                                        lock,
                                    )
                                    .map_err(|e| format!("{e:?}"))?;
                                send(request).await?;
                                // Server copies may be announced meanwhile; they do not answer this.
                                loop {
                                    match next(seen, "file range").await? {
                                        Seen::Range(id, data) if id == stream_id => {
                                            break data.ok_or_else(|| {
                                            format!(
                                                "the server failed range {position} of file {index}"
                                            )
                                        });
                                        }
                                        Seen::ServerCopied { .. } => continue,
                                        other => {
                                            break Err(format!(
                                                "expected range {stream_id}, got {other:?}"
                                            ));
                                        }
                                    }
                                }
                            };

                        let small_at = files
                            .iter()
                            .position(|f| f.name == "small.txt")
                            .ok_or("no small.txt")? as u32;
                        let big_at = files
                            .iter()
                            .position(|f| f.name == "big.bin")
                            .ok_or("no big.bin")? as u32;
                        let small = fetch(&mut seen, small_at, 0, RANGE, clip_data_id).await?;
                        let mut received = fetch(&mut seen, big_at, 0, RANGE, clip_data_id).await?;

                        // The server's clipboard changes mid-transfer.
                        type_line("Set-Clipboard -Value later").await?;
                        loop {
                            match next(&mut seen, "the later server copy").await? {
                                Seen::ServerCopied { file_list: None } => break,
                                _ => continue,
                            }
                        }
                        while let Ok(Some(_)) =
                            tokio::time::timeout(Duration::from_millis(1500), seen.recv()).await
                        {
                        }
                        while received.len() < BIG {
                            let part = fetch(
                                &mut seen,
                                big_at,
                                received.len() as u64,
                                RANGE,
                                clip_data_id,
                            )
                            .await?;
                            if part.is_empty() {
                                return Err(format!("an empty range at {}", received.len()));
                            }
                            received.extend_from_slice(&part);
                        }
                        if let Some(id) = clip_data_id {
                            let unlock = clipboard
                                .lock()
                                .unwrap()
                                .release(id)
                                .ok_or("the lock is held")?;
                            send(unlock).await?;
                        }
                        Ok((clip_data_id, files, small, received))
                    }
                    .await;
                    cancel.cancel();
                    result
                })
            };

            let frames_in_sink = frames.clone();
            let ended = tokio::time::timeout(
                Duration::from_secs(300),
                run_session_with_commands(
                    &mut stream,
                    &mut machine,
                    |_, _| {
                        frames_in_sink.fetch_add(1, Ordering::SeqCst);
                    },
                    |_| {},
                    |event| {
                        let SessionEvent::ChannelData { channel: on, data } = event else {
                            return;
                        };
                        assert_eq!(on, channel, "only cliprdr was requested");
                        let mut clipboard = clipboard.lock().unwrap();
                        let outputs = clipboard
                            .process(&data)
                            .expect("the VM's clipboard message decodes");
                        for output in outputs {
                            match output {
                                ClipboardOutput::Send(data) => commands_tx
                                    .try_send(SessionCommand::ChannelData { channel, data })
                                    .expect("the command queue has room"),
                                ClipboardOutput::FormatListResponse { ok } => {
                                    assert!(ok, "the server accepts the initial Format List");
                                    handshake_done.store(true, Ordering::SeqCst);
                                }
                                ClipboardOutput::RemoteFormatList(formats) => {
                                    eprintln!("server formats: {formats:?}");
                                    let file_list = formats
                                        .iter()
                                        .find(|f| f.name == FILE_GROUP_DESCRIPTOR_W)
                                        .map(|f| f.id);
                                    let _ = seen_tx.send(Seen::ServerCopied { file_list });
                                }
                                ClipboardOutput::FileList {
                                    clip_data_id,
                                    files,
                                } => {
                                    eprintln!("file list under {clip_data_id:?}: {files:?}");
                                    let _ = seen_tx.send(Seen::Files(clip_data_id, files));
                                }
                                ClipboardOutput::FileRange { stream_id, data } => {
                                    let _ = seen_tx.send(Seen::Range(stream_id, data));
                                }
                                ClipboardOutput::FileListFailed { error } => {
                                    let _ = seen_tx.send(Seen::ListFailed(format!("{error:?}")));
                                }
                                other => panic!("nothing else was asked for: {other:?}"),
                            }
                        }
                    },
                    &mut commands,
                    &cancel,
                ),
            )
            .await;
            let driven = driver.await.expect("the driver task");
            ended
                .expect("the session ended within 300 s")
                .expect("the session ran without a protocol failure");
            let (clip_data_id, files, small, received) = driven.expect("the desktop was driven");

            assert!(
                clip_data_id.is_some(),
                "the VM can lock, so the list is locked"
            );
            let sizes: Vec<_> = files.iter().map(|f| (f.name.as_str(), f.size)).collect();
            assert!(sizes.contains(&("big.bin", Some(BIG as u64))), "{sizes:?}");
            assert!(
                sizes.contains(&("small.txt", Some(SMALL_TEXT.len() as u64))),
                "{sizes:?}"
            );
            assert_eq!(small, SMALL_TEXT.as_bytes(), "small.txt arrives byte-exact");
            assert_eq!(received.len(), BIG);
            assert!(
                received == big,
                "big.bin arrives byte-exact across the later copy"
            );
        })
        .await
    }

    /// Real-VM acceptance for #325: files copied on the host are pasted on the server
    /// byte-exact. The host announces `small.txt` and a 300,000-byte `big.bin`, larger than one
    /// of the server's ranges; PowerShell pastes them into a folder through the shell, checks
    /// the bytes against the pattern it generates itself, and copies the verdict as text. Every
    /// request names the server's lock and is served from the list it locked: right after
    /// serving the first range of `big.bin` the host copies other files, so the rest arrives
    /// only under that lock.
    #[tokio::test]
    #[ignore = "requires the live RDP test VM at 192.168.136.136:3389 and JUSTRDP_TEST_* env vars"]
    async fn files_copied_on_the_host_paste_on_the_server_on_the_real_vm() {
        use justrdp::cliprdr::{self, Clipboard, ClipboardOutput};
        use justrdp_pdu::cliprdr::{
            CF_UNICODETEXT, ClipboardPdu, FD_ATTRIBUTES, FD_FILESIZE, FileContentsOp,
            FileDescriptor, decode_unicode_text,
        };
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::sync::{Arc, Mutex};

        const BIG: usize = 300_000;
        const SMALL_TEXT: &str = "hello 파일";
        const SCRIPT: &str = "Add-Type -A System.Windows.Forms;$d=\"$env:TEMP\\pasted\";\
            ri $d -r -fo -ea 0;ni $d -it d|out-null;\
            $f=[Windows.Forms.Clipboard]::GetDataObject().GetFormats() -join '|';\
            (New-Object -ComObject Shell.Application).Namespace($d).Self.InvokeVerb('Paste');\
            $t=0;while($t -lt 600 -and -not ((Test-Path \"$d\\big.bin\") -and \
            (gi \"$d\\big.bin\").Length -eq 300000 -and (Test-Path \"$d\\small.txt\"))){sleep -m 100;$t++};\
            sleep 1;$b=[IO.File]::ReadAllBytes(\"$d\\big.bin\");$ok=$b.Length -eq 300000;\
            for($i=0;$ok -and $i -lt 300000;$i++){if($b[$i] -ne ($i*7+3)%251){$ok=$false}};\
            $s=[IO.File]::ReadAllText(\"$d\\small.txt\") -ceq 'hello 파일';\
            Set-Clipboard -Value \"pasted big=$ok small=$s n=$((gci $d).Count) f=$f\"";
        let big: Arc<Vec<u8>> = Arc::new((0..BIG).map(|i| ((i * 7 + 3) % 251) as u8).collect());
        let file = |name: &str, size: usize| FileDescriptor {
            flags: FD_ATTRIBUTES | FD_FILESIZE,
            attributes: 0x20,
            last_write_time: 0,
            size: Some(size as u64),
            name: name.to_string(),
        };
        let first_list = vec![file("small.txt", SMALL_TEXT.len()), file("big.bin", BIG)];
        let other_list = vec![file("other.txt", 5)];

        /// A server File Contents Request as it arrived, and which host list it resolved to.
        #[derive(Debug, Clone)]
        struct Asked {
            index: u32,
            op: FileContentsOp,
            clip_data_id: Option<u32>,
            list_id: Option<u32>,
        }

        with_vm_session(|vm| async move {
            let mut config = legacy_graphics_config();
            config.channels = vec![cliprdr::channel_def()];
            let session_capabilities = config.capabilities.clone();
            let outcome = vm.connect(config).await;
            let channel = outcome
                .mcs
                .static_channels
                .iter()
                .find(|c| c.name == "cliprdr")
                .expect("the VM grants cliprdr")
                .id;
            let session_config = session_config_from(&outcome, session_capabilities);
            let desktop = session_config.desktop_size;
            let mut machine = SessionStateMachine::new(session_config, outcome.activation.leftover)
                .expect("the test desktop size is within MAX_DESKTOP_DIM");
            let mut stream = outcome.stream;

            let (commands_tx, mut commands) = tokio::sync::mpsc::channel(4096);
            let cancel = CancellationToken::new();
            let frames = Arc::new(AtomicUsize::new(0));
            let clipboard = Arc::new(Mutex::new(Clipboard::new()));
            let handshake_done = Arc::new(AtomicBool::new(false));
            let first_list_id = Arc::new(Mutex::new(None::<u32>));
            let switched = Arc::new(AtomicBool::new(false));
            let asked = Arc::new(Mutex::new(Vec::<Asked>::new()));
            let released = Arc::new(Mutex::new(Vec::<u32>::new()));
            let (verdict_tx, mut verdict) = tokio::sync::mpsc::unbounded_channel::<String>();
            let (released_tx, mut released_rx) = tokio::sync::mpsc::unbounded_channel::<u32>();

            let (input_tx, mut input_rx) = tokio::sync::mpsc::channel::<Vec<InputEvent>>(64);
            {
                let commands_tx = commands_tx.clone();
                tokio::spawn(async move {
                    while let Some(events) = input_rx.recv().await {
                        if commands_tx
                            .send(SessionCommand::Input(events))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                });
            }

            let driver = {
                let (frames, cancel, clipboard, handshake_done, first_list_id) = (
                    frames.clone(),
                    cancel.clone(),
                    clipboard.clone(),
                    handshake_done.clone(),
                    first_list_id.clone(),
                );
                let first_list = first_list.clone();
                let commands_tx = commands_tx.clone();
                tokio::spawn(async move {
                    let result = async {
                        vm::await_desktop(&frames, vm::DESKTOP_DEADLINE).await?;
                        let start = tokio::time::Instant::now();
                        while !handshake_done.load(Ordering::SeqCst) {
                            if start.elapsed() > Duration::from_secs(30) {
                                return Err("the clipboard handshake never completed".to_string());
                            }
                            tokio::time::sleep(Duration::from_millis(100)).await;
                        }
                        let offer = clipboard
                            .lock()
                            .unwrap()
                            .announce_files(first_list, Vec::new())
                            .map_err(|e| format!("{e:?}"))?;
                        *first_list_id.lock().unwrap() = offer.list_id;
                        commands_tx
                            .send(SessionCommand::ChannelData {
                                channel,
                                data: offer.message.ok_or("the handshake is done")?,
                            })
                            .await
                            .map_err(|_| "the session closed".to_string())?;

                        let enter = {
                            let key = justrdp::input::scancode_from_windows_vk(0x0D).unwrap();
                            vec![key.press(), key.release()]
                        };
                        vm::start_menu_run(&input_tx, &frames, desktop, "powershell").await?;
                        vm::await_desktop(&frames, vm::MENU_DEADLINE).await?;
                        vm::type_ascii(&input_tx, &vm::console_line(SCRIPT)).await?;
                        input_tx
                            .send(enter)
                            .await
                            .map_err(|_| "the session closed".to_string())?;

                        let text = tokio::time::timeout(Duration::from_secs(150), verdict.recv())
                            .await
                            .map_err(|_| "no verdict from the server within 150 s".to_string())?
                            .ok_or_else(|| "the session closed".to_string())?;

                        // The verdict and the unlock that ends the paste arrive in either order.
                        let first = first_list_id
                            .lock()
                            .unwrap()
                            .ok_or("files were announced")?;
                        let waited = tokio::time::Instant::now();
                        tokio::time::timeout(Duration::from_secs(30), async {
                            while let Some(list_id) = released_rx.recv().await {
                                if list_id == first {
                                    return Ok(());
                                }
                            }
                            Err("the session closed".to_string())
                        })
                        .await
                        .map_err(|_| {
                            "no Unlock releasing the pasted list within 30 s of the verdict"
                                .to_string()
                        })??;
                        eprintln!(
                            "first list released {:?} after the verdict",
                            waited.elapsed()
                        );
                        Ok(text)
                    }
                    .await;
                    cancel.cancel();
                    result
                })
            };

            let frames_in_sink = frames.clone();
            let (asked_in, released_in, switched_in) =
                (asked.clone(), released.clone(), switched.clone());
            let ended = tokio::time::timeout(
                Duration::from_secs(300),
                run_session_with_commands(
                    &mut stream,
                    &mut machine,
                    |_, _| {
                        frames_in_sink.fetch_add(1, Ordering::SeqCst);
                    },
                    |_| {},
                    |event| {
                        let SessionEvent::ChannelData { channel: on, data } = event else {
                            return;
                        };
                        assert_eq!(on, channel, "only cliprdr was requested");
                        let mut clipboard = clipboard.lock().unwrap();
                        let raw = ClipboardPdu::decode(&data, true);
                        match &raw {
                            Ok(ClipboardPdu::FileContentsRequest(_)) => {}
                            other => eprintln!("server: {other:?}"),
                        }
                        let outputs = clipboard
                            .process(&data)
                            .expect("the VM's clipboard message decodes");
                        let send = |data: Vec<u8>| {
                            commands_tx
                                .try_send(SessionCommand::ChannelData { channel, data })
                                .expect("the command queue has room")
                        };
                        for output in outputs {
                            match output {
                                ClipboardOutput::Send(data) => send(data),
                                ClipboardOutput::FormatListResponse { ok } => {
                                    assert!(ok, "the server accepts the host's Format List");
                                    handshake_done.store(true, Ordering::SeqCst);
                                }
                                ClipboardOutput::RemoteFormatList(formats) => {
                                    // The server announces a copy twice; one request is enough.
                                    if formats.iter().any(|f| f.id == CF_UNICODETEXT)
                                        && let Ok(request) = clipboard.request(CF_UNICODETEXT)
                                    {
                                        send(request);
                                    }
                                }
                                ClipboardOutput::FormatData { data, .. } => {
                                    let text = decode_unicode_text(&data.unwrap_or_default());
                                    eprintln!("server text: {text:?}");
                                    if text.starts_with("pasted") {
                                        let _ = verdict_tx.send(text);
                                    }
                                }
                                ClipboardOutput::FileContentsRequested {
                                    stream_id,
                                    list_id,
                                    index,
                                    op,
                                } => {
                                    let clip_data_id = match &raw {
                                        Ok(ClipboardPdu::FileContentsRequest(r)) => r.clip_data_id,
                                        _ => None,
                                    };
                                    asked_in.lock().unwrap().push(Asked {
                                        index,
                                        op,
                                        clip_data_id,
                                        list_id: Some(list_id),
                                    });
                                    let first = Some(list_id) == *first_list_id.lock().unwrap();
                                    let bytes: &[u8] = match (first, index) {
                                        (true, 0) => SMALL_TEXT.as_bytes(),
                                        (true, _) => &big,
                                        (false, _) => b"other",
                                    };
                                    let answer = match op {
                                        FileContentsOp::Size => clipboard
                                            .respond_file_size(stream_id, Some(bytes.len() as u64)),
                                        FileContentsOp::Range { position, len } => {
                                            let from = (position as usize).min(bytes.len());
                                            let to = (from + len as usize).min(bytes.len());
                                            clipboard.respond_file_range(
                                                stream_id,
                                                Some(&bytes[from..to]),
                                            )
                                        }
                                    };
                                    send(answer.expect("the request waits for this answer"));
                                    let big_range = first
                                        && index == 1
                                        && matches!(op, FileContentsOp::Range { .. });
                                    if big_range && !switched_in.swap(true, Ordering::SeqCst) {
                                        let offer = clipboard
                                            .announce_files(other_list.clone(), Vec::new())
                                            .expect("streaming is negotiated");
                                        send(offer.message.expect("the handshake is done"));
                                    }
                                }
                                ClipboardOutput::FilesReleased { list_id } => {
                                    released_in.lock().unwrap().push(list_id);
                                    let _ = released_tx.send(list_id);
                                }
                                other => panic!("nothing else was asked for: {other:?}"),
                            }
                        }
                        // What the server asked for that the helper refused never reached here.
                        if let Ok(ClipboardPdu::FileContentsRequest(r)) = &raw {
                            let reached = asked_in.lock().unwrap().iter().any(|a| {
                                a.index == r.index
                                    && a.op == r.op
                                    && a.clip_data_id == r.clip_data_id
                            });
                            if !reached {
                                eprintln!("refused: {r:?}");
                                asked_in.lock().unwrap().push(Asked {
                                    index: r.index,
                                    op: r.op,
                                    clip_data_id: r.clip_data_id,
                                    list_id: None,
                                });
                            }
                        }
                    },
                    &mut commands,
                    &cancel,
                ),
            )
            .await;
            let driven = driver.await.expect("the driver task");
            ended
                .expect("the session ended within 300 s")
                .expect("the session ran without a protocol failure");
            let asked = asked.lock().unwrap().clone();
            for a in &asked {
                eprintln!("asked: {a:?}");
            }
            let verdict = driven.expect("the desktop was driven");

            assert!(
                verdict.starts_with("pasted big=True small=True n=2 f=FileGroupDescriptorW"),
                "{verdict}"
            );
            let first = first_list_id
                .lock()
                .unwrap()
                .expect("the host announced files");
            assert!(
                asked.iter().all(|a| a.list_id == Some(first)),
                "every request was served from the first list"
            );
            let big_ranges: Vec<_> = asked
                .iter()
                .filter(|a| a.index == 1 && matches!(a.op, FileContentsOp::Range { .. }))
                .collect();
            assert!(
                big_ranges.len() >= 2,
                "big.bin took more than one range, so part of it came after the host's copy"
            );
            assert!(switched.load(Ordering::SeqCst));
            assert!(
                asked.iter().all(|a| a.clip_data_id.is_some()),
                "the server locks what it pastes"
            );
            assert_eq!(
                *released.lock().unwrap(),
                vec![first],
                "the server's unlock after the paste releases the list it pinned"
            );
        })
        .await
    }

    /// Real-VM measurement for #332: the host announcing its own files while it holds a lock on
    /// the server's files leaves the server's lock state working. PowerShell copies two files;
    /// the host locks them with its file list request and fetches `small.txt`, then announces
    /// files of its own with the lock still held. The shell pastes the host's files byte-exact,
    /// the server's verdict copy arrives, and `big.bin` is still fetched under the old lock
    /// before the host releases it.
    #[tokio::test]
    #[ignore = "requires the live RDP test VM at 192.168.136.136:3389 and JUSTRDP_TEST_* env vars"]
    async fn announcing_while_holding_a_server_lock_keeps_the_server_working_on_the_real_vm() {
        use justrdp::cliprdr::{self, Clipboard, ClipboardOutput};
        use justrdp_pdu::cliprdr::{
            CF_UNICODETEXT, ClipboardPdu, FD_ATTRIBUTES, FD_FILESIZE, FILE_GROUP_DESCRIPTOR_W,
            FileContentsOp, FileDescriptor, Format, decode_unicode_text,
        };
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::sync::{Arc, Mutex};

        const BIG: usize = 300_000;
        const RANGE: u32 = 65_536;
        const SMALL_TEXT: &str = "hello 파일";
        const SERVER_COPIES: &str = "$d=\"$env:TEMP\\cliptest\";ni $d -it d -f|out-null;\
            $b=[byte[]]::new(300000);for($i=0;$i -lt 300000;$i++){$b[$i]=($i*7+3)%251};\
            [IO.File]::WriteAllBytes(\"$d\\big.bin\",$b);\
            [IO.File]::WriteAllText(\"$d\\small.txt\",\"hello 파일\");\
            Set-Clipboard -Path \"$d\\big.bin\",\"$d\\small.txt\"";
        const SERVER_PASTES: &str = "Add-Type -A System.Windows.Forms;$d=\"$env:TEMP\\pasted\";\
            ri $d -r -fo -ea 0;ni $d -it d|out-null;\
            $f=[Windows.Forms.Clipboard]::GetDataObject().GetFormats() -join '|';\
            (New-Object -ComObject Shell.Application).Namespace($d).Self.InvokeVerb('Paste');\
            $t=0;while($t -lt 600 -and -not ((Test-Path \"$d\\big.bin\") -and \
            (gi \"$d\\big.bin\").Length -eq 300000 -and (Test-Path \"$d\\small.txt\"))){sleep -m 100;$t++};\
            sleep 1;$b=[IO.File]::ReadAllBytes(\"$d\\big.bin\");$ok=$b.Length -eq 300000;\
            for($i=0;$ok -and $i -lt 300000;$i++){if($b[$i] -ne ($i*7+3)%251){$ok=$false}};\
            $s=[IO.File]::ReadAllText(\"$d\\small.txt\") -ceq 'hello 파일';\
            Set-Clipboard -Value \"pasted big=$ok small=$s n=$((gci $d).Count) f=$f\"";
        let big: Arc<Vec<u8>> = Arc::new((0..BIG).map(|i| ((i * 7 + 3) % 251) as u8).collect());
        let file = |name: &str, size: usize| FileDescriptor {
            flags: FD_ATTRIBUTES | FD_FILESIZE,
            attributes: 0x20,
            last_write_time: 0,
            size: Some(size as u64),
            name: name.to_string(),
        };
        let host_list = vec![file("small.txt", SMALL_TEXT.len()), file("big.bin", BIG)];

        /// What the session tells the driver.
        #[derive(Debug)]
        enum Seen {
            ServerCopied { file_list: Option<u32> },
            Files(Option<u32>, Vec<FileDescriptor>),
            Range(u32, Option<Vec<u8>>),
            ListFailed(String),
            Verdict(String),
            Released(u32),
        }

        with_vm_session(|vm| async move {
            let mut config = legacy_graphics_config();
            config.channels = vec![cliprdr::channel_def()];
            let session_capabilities = config.capabilities.clone();
            let outcome = vm.connect(config).await;
            let channel = outcome
                .mcs
                .static_channels
                .iter()
                .find(|c| c.name == "cliprdr")
                .expect("the VM grants cliprdr")
                .id;
            let session_config = session_config_from(&outcome, session_capabilities);
            let desktop = session_config.desktop_size;
            let mut machine = SessionStateMachine::new(session_config, outcome.activation.leftover)
                .expect("the test desktop size is within MAX_DESKTOP_DIM");
            let mut stream = outcome.stream;

            let (commands_tx, mut commands) = tokio::sync::mpsc::channel(4096);
            let cancel = CancellationToken::new();
            let frames = Arc::new(AtomicUsize::new(0));
            let clipboard = Arc::new(Mutex::new(Clipboard::new()));
            let handshake_done = Arc::new(AtomicBool::new(false));
            let host_list_id = Arc::new(Mutex::new(None::<u32>));
            let served = Arc::new(Mutex::new(Vec::<(Option<u32>, Option<u32>)>::new()));
            let server_locks = Arc::new(Mutex::new(Vec::<String>::new()));
            let (seen_tx, mut seen) = tokio::sync::mpsc::unbounded_channel::<Seen>();

            let (input_tx, mut input_rx) = tokio::sync::mpsc::channel::<Vec<InputEvent>>(64);
            {
                let commands_tx = commands_tx.clone();
                tokio::spawn(async move {
                    while let Some(events) = input_rx.recv().await {
                        if commands_tx
                            .send(SessionCommand::Input(events))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                });
            }

            let driver = {
                let (frames, cancel, clipboard, handshake_done, host_list_id) = (
                    frames.clone(),
                    cancel.clone(),
                    clipboard.clone(),
                    handshake_done.clone(),
                    host_list_id.clone(),
                );
                let host_list = host_list.clone();
                let commands_tx = commands_tx.clone();
                tokio::spawn(async move {
                    let result = async {
                        vm::await_desktop(&frames, vm::DESKTOP_DEADLINE).await?;
                        let start = tokio::time::Instant::now();
                        while !handshake_done.load(Ordering::SeqCst) {
                            if start.elapsed() > Duration::from_secs(30) {
                                return Err("the clipboard handshake never completed".to_string());
                            }
                            tokio::time::sleep(Duration::from_millis(100)).await;
                        }
                        let enter = {
                            let key = justrdp::input::scancode_from_windows_vk(0x0D).unwrap();
                            vec![key.press(), key.release()]
                        };
                        let type_line = |line: &str| {
                            let (input_tx, enter, line) =
                                (input_tx.clone(), enter.clone(), line.to_string());
                            async move {
                                vm::type_ascii(&input_tx, &vm::console_line(&line)).await?;
                                input_tx
                                    .send(enter)
                                    .await
                                    .map_err(|_| "the session closed".to_string())
                            }
                        };
                        async fn next(
                            seen: &mut tokio::sync::mpsc::UnboundedReceiver<Seen>,
                            what: &str,
                            within: Duration,
                        ) -> Result<Seen, String> {
                            tokio::time::timeout(within, seen.recv())
                                .await
                                .map_err(|_| format!("no {what} within {within:?}"))?
                                .ok_or_else(|| "the session closed".to_string())
                        }
                        let send = |data: Vec<u8>| {
                            let commands_tx = commands_tx.clone();
                            async move {
                                commands_tx
                                    .send(SessionCommand::ChannelData { channel, data })
                                    .await
                                    .map_err(|_| "the session closed".to_string())
                            }
                        };
                        let fetch =
                            async |seen: &mut tokio::sync::mpsc::UnboundedReceiver<Seen>,
                                   index: u32,
                                   position: u64,
                                   lock: Option<u32>| {
                                let (stream_id, request) = clipboard
                                    .lock()
                                    .unwrap()
                                    .request_file_contents(
                                        index,
                                        FileContentsOp::Range {
                                            position,
                                            len: RANGE,
                                        },
                                        lock,
                                    )
                                    .map_err(|e| format!("{e:?}"))?;
                                send(request).await?;
                                loop {
                                    match next(seen, "file range", Duration::from_secs(60)).await? {
                                        Seen::Range(id, data) if id == stream_id => {
                                            break data.ok_or_else(|| {
                                            format!(
                                                "the server failed range {position} of file {index}"
                                            )
                                        });
                                        }
                                        Seen::ServerCopied { .. } | Seen::Verdict(_) => continue,
                                        other => {
                                            break Err(format!(
                                                "expected range {stream_id}, got {other:?}"
                                            ));
                                        }
                                    }
                                }
                            };

                        vm::start_menu_run(&input_tx, &frames, desktop, "powershell").await?;
                        vm::await_desktop(&frames, vm::MENU_DEADLINE).await?;
                        type_line(SERVER_COPIES).await?;

                        // The server announces the files, twice; lock and ask on the first.
                        loop {
                            match next(&mut seen, "server files", Duration::from_secs(60)).await? {
                                Seen::ServerCopied { file_list: Some(_) } => break,
                                _ => continue,
                            }
                        }
                        let request = clipboard
                            .lock()
                            .unwrap()
                            .request_file_list()
                            .map_err(|e| format!("{e:?}"))?;
                        for message in request.messages {
                            send(message).await?;
                        }
                        let (lock, files) = loop {
                            match next(&mut seen, "file list", Duration::from_secs(60)).await? {
                                Seen::Files(id, files) => break (id, files),
                                Seen::ServerCopied { .. } => continue,
                                Seen::ListFailed(why) => {
                                    return Err(format!("the file list failed: {why}"));
                                }
                                other => {
                                    return Err(format!("expected the file list, got {other:?}"));
                                }
                            }
                        };
                        let lock = lock.ok_or("the VM can lock, so the list is locked")?;
                        let at = |name: &str| {
                            files
                                .iter()
                                .position(|f| f.name == name)
                                .map(|i| i as u32)
                                .ok_or(format!("no {name}"))
                        };
                        let (small_at, big_at) = (at("small.txt")?, at("big.bin")?);
                        let small = fetch(&mut seen, small_at, 0, Some(lock)).await?;
                        while let Ok(Some(_)) =
                            tokio::time::timeout(Duration::from_millis(1500), seen.recv()).await
                        {
                        }

                        // The host copies its own files with the server's still locked.
                        let offer = clipboard
                            .lock()
                            .unwrap()
                            .announce_files(host_list, Vec::new())
                            .map_err(|e| format!("{e:?}"))?;
                        *host_list_id.lock().unwrap() = offer.list_id;
                        send(offer.message.ok_or("the handshake is done")?).await?;
                        type_line(SERVER_PASTES).await?;
                        let verdict = loop {
                            match next(&mut seen, "paste verdict", Duration::from_secs(150)).await?
                            {
                                Seen::Verdict(text) => break text,
                                _ => continue,
                            }
                        };

                        // The server's files are still fetched under the lock held throughout.
                        let late = fetch(&mut seen, big_at, 0, Some(lock)).await;
                        let unlock = clipboard
                            .lock()
                            .unwrap()
                            .release(lock)
                            .ok_or("the lock is held")?;
                        send(unlock).await?;

                        // The server's own lock cycle still turns: a later host copy unlocks the
                        // host's files.
                        let text = clipboard
                            .lock()
                            .unwrap()
                            .announce(vec![Format {
                                id: CF_UNICODETEXT,
                                name: String::new(),
                            }])
                            .expect("a standard format has no name");
                        send(text.message.ok_or("the handshake is done")?).await?;
                        let released = loop {
                            match next(
                                &mut seen,
                                "the host's files released",
                                Duration::from_secs(30),
                            )
                            .await?
                            {
                                Seen::Released(list_id) => break list_id,
                                _ => continue,
                            }
                        };
                        Ok((small, verdict, late, released))
                    }
                    .await;
                    cancel.cancel();
                    result
                })
            };

            let frames_in_sink = frames.clone();
            let (served_in, server_locks_in) = (served.clone(), server_locks.clone());
            let ended = tokio::time::timeout(
                Duration::from_secs(360),
                run_session_with_commands(
                    &mut stream,
                    &mut machine,
                    |_, _| {
                        frames_in_sink.fetch_add(1, Ordering::SeqCst);
                    },
                    |_| {},
                    |event| {
                        let SessionEvent::ChannelData { channel: on, data } = event else {
                            return;
                        };
                        assert_eq!(on, channel, "only cliprdr was requested");
                        let mut clipboard = clipboard.lock().unwrap();
                        let raw = ClipboardPdu::decode(&data, true);
                        match &raw {
                            Ok(ClipboardPdu::FileContentsRequest(_))
                            | Ok(ClipboardPdu::FileContentsResponse { .. }) => {}
                            Ok(
                                pdu @ (ClipboardPdu::LockClipData { .. }
                                | ClipboardPdu::UnlockClipData { .. }),
                            ) => server_locks_in.lock().unwrap().push(format!("{pdu:?}")),
                            other => eprintln!("server: {other:?}"),
                        }
                        let served_before = served_in.lock().unwrap().len();
                        let outputs = clipboard
                            .process(&data)
                            .expect("the VM's clipboard message decodes");
                        let send = |data: Vec<u8>| {
                            commands_tx
                                .try_send(SessionCommand::ChannelData { channel, data })
                                .expect("the command queue has room")
                        };
                        for output in outputs {
                            match output {
                                ClipboardOutput::Send(data) => send(data),
                                ClipboardOutput::FormatListResponse { ok } => {
                                    assert!(ok, "the server accepts the host's Format List");
                                    handshake_done.store(true, Ordering::SeqCst);
                                }
                                ClipboardOutput::RemoteFormatList(formats) => {
                                    eprintln!("server formats: {formats:?}");
                                    let file_list = formats
                                        .iter()
                                        .find(|f| f.name == FILE_GROUP_DESCRIPTOR_W)
                                        .map(|f| f.id);
                                    // The server announces a copy twice; one request is enough.
                                    if formats.iter().any(|f| f.id == CF_UNICODETEXT)
                                        && let Ok(request) = clipboard.request(CF_UNICODETEXT)
                                    {
                                        send(request);
                                    }
                                    let _ = seen_tx.send(Seen::ServerCopied { file_list });
                                }
                                ClipboardOutput::FormatData { data, .. } => {
                                    let text = decode_unicode_text(&data.unwrap_or_default());
                                    eprintln!("server text: {text:?}");
                                    if text.starts_with("pasted") {
                                        let _ = seen_tx.send(Seen::Verdict(text));
                                    }
                                }
                                ClipboardOutput::FileList {
                                    clip_data_id,
                                    files,
                                } => {
                                    eprintln!("file list under {clip_data_id:?}: {files:?}");
                                    let _ = seen_tx.send(Seen::Files(clip_data_id, files));
                                }
                                ClipboardOutput::FileListFailed { error } => {
                                    let _ = seen_tx.send(Seen::ListFailed(format!("{error:?}")));
                                }
                                ClipboardOutput::FileRange { stream_id, data } => {
                                    let _ = seen_tx.send(Seen::Range(stream_id, data));
                                }
                                ClipboardOutput::FileContentsRequested {
                                    stream_id,
                                    list_id,
                                    index,
                                    op,
                                } => {
                                    let clip_data_id = match &raw {
                                        Ok(ClipboardPdu::FileContentsRequest(r)) => r.clip_data_id,
                                        _ => None,
                                    };
                                    served_in
                                        .lock()
                                        .unwrap()
                                        .push((clip_data_id, Some(list_id)));
                                    let bytes: &[u8] = if index == 0 {
                                        SMALL_TEXT.as_bytes()
                                    } else {
                                        &big
                                    };
                                    let answer = match op {
                                        FileContentsOp::Size => clipboard
                                            .respond_file_size(stream_id, Some(bytes.len() as u64)),
                                        FileContentsOp::Range { position, len } => {
                                            let from = (position as usize).min(bytes.len());
                                            let to = (from + len as usize).min(bytes.len());
                                            clipboard.respond_file_range(
                                                stream_id,
                                                Some(&bytes[from..to]),
                                            )
                                        }
                                    };
                                    send(answer.expect("the request waits for this answer"));
                                }
                                ClipboardOutput::FilesReleased { list_id } => {
                                    let _ = seen_tx.send(Seen::Released(list_id));
                                }
                                other => panic!("nothing else was asked for: {other:?}"),
                            }
                        }
                        // A request the helper refused never reached the host.
                        if let Ok(ClipboardPdu::FileContentsRequest(r)) = &raw
                            && served_in.lock().unwrap().len() == served_before
                        {
                            eprintln!("refused: {r:?}");
                            served_in.lock().unwrap().push((r.clip_data_id, None));
                        }
                    },
                    &mut commands,
                    &cancel,
                ),
            )
            .await;
            let driven = driver.await.expect("the driver task");
            ended
                .expect("the session ended within 360 s")
                .expect("the session ran without a protocol failure");
            for lock in server_locks.lock().unwrap().iter() {
                eprintln!("server lock: {lock}");
            }
            let served = served.lock().unwrap().clone();
            eprintln!("served {} requests: {served:?}", served.len());
            let (small, verdict, late, released) = driven.expect("the desktop was driven");

            assert_eq!(
                small,
                SMALL_TEXT.as_bytes(),
                "small.txt arrives before the host copies"
            );
            assert!(
                verdict.starts_with("pasted big=True small=True n=2 f=FileGroupDescriptorW"),
                "the server pastes the host's files with the host's lock held: {verdict}"
            );
            let host = host_list_id
                .lock()
                .unwrap()
                .expect("the host announced files");
            assert!(
                served
                    .iter()
                    .all(|&(lock, list)| lock.is_some() && list == Some(host)),
                "the server locks the host's files and every request is served: {served:?}"
            );
            let late = late.expect("the server's files are fetched under the lock held throughout");
            assert!(
                late == big[..RANGE as usize],
                "big.bin's first range arrives byte-exact"
            );
            assert_eq!(
                released, host,
                "the server's unlock after a later host copy releases the host's files"
            );
            let locks = server_locks.lock().unwrap().clone();
            assert!(
                locks.contains(&"UnlockClipData { clip_data_id: 0 }".to_string()),
                "the server still unlocks the host's files: {locks:?}"
            );
        })
        .await
    }

    /// Real-VM acceptance for #336: the device redirection initialization completes and the
    /// server accepts a host drive. `rdpsnd` is requested beside `rdpdr`, because this server
    /// starts `rdpdr` only then, and nothing ever answers it. The host has no files here, so
    /// it refuses whatever the server asks; the requests the server sends unprompted are
    /// recorded.
    #[tokio::test]
    #[ignore = "requires the live RDP test VM at 192.168.136.136:3389 and JUSTRDP_TEST_* env vars"]
    async fn the_device_redirection_handshake_accepts_a_drive_on_the_real_vm() {
        use justrdp::rdpdr::{
            self, DeviceRedirection, DeviceRedirectionOutput, Drive, DriveRequest,
        };
        use justrdp_pdu::rdpdr::RdpdrPdu;

        with_vm_session(|vm| async move {
            let mut config = legacy_graphics_config();
            config.channels = vec![
                rdpdr::channel_def(),
                gcc::ChannelDef::new("rdpsnd", gcc::CHANNEL_OPTION_INITIALIZED).unwrap(),
            ];
            let session_capabilities = config.capabilities.clone();
            let outcome = vm.connect(config).await;
            let granted = |name: &str| {
                outcome
                    .mcs
                    .static_channels
                    .iter()
                    .find(|c| c.name == name)
                    .unwrap_or_else(|| panic!("the VM grants {name}"))
                    .id
            };
            let (channel, rdpsnd) = (granted("rdpdr"), granted("rdpsnd"));
            let session_config = session_config_from(&outcome, session_capabilities);
            let mut machine = SessionStateMachine::new(session_config, outcome.activation.leftover)
                .expect("the test desktop size is within MAX_DESKTOP_DIM");
            let mut stream = outcome.stream;

            use std::sync::Arc;
            use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
            let (tx, mut commands) = tokio::sync::mpsc::channel(64);
            let cancel = CancellationToken::new();
            let frames = Arc::new(AtomicUsize::new(0));
            let answered = Arc::new(AtomicBool::new(false));
            // The session ends once the drive is answered, the server has had 10 s more to send
            // requests of its own, and the desktop has painted and settled.
            let watcher = {
                let (frames, answered, done) = (frames.clone(), answered.clone(), cancel.clone());
                tokio::spawn(async move {
                    let settled = vm::await_desktop(&frames, vm::DESKTOP_DEADLINE).await;
                    while !answered.load(Ordering::SeqCst) {
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                    tokio::time::sleep(Duration::from_secs(10)).await;
                    done.cancel();
                    settled
                })
            };
            let frames_in_sink = frames.clone();
            let mut redirection = DeviceRedirection::new(
                "justrdp-test",
                vec![Drive {
                    device_id: 1,
                    name: "justrdp".to_string(),
                }],
                0x5EED_1D00,
            )
            .expect("the drive is valid");
            let mut answers = Vec::new();
            let mut requests = Vec::new();
            let mut rdpsnd_messages = 0;
            let ended = tokio::time::timeout(
                Duration::from_secs(120),
                run_session_with_commands(
                    &mut stream,
                    &mut machine,
                    |_, _| {
                        frames_in_sink.fetch_add(1, Ordering::SeqCst);
                    },
                    |_| {},
                    |event| {
                        let SessionEvent::ChannelData { channel: on, data } = event else {
                            return;
                        };
                        if on == rdpsnd {
                            rdpsnd_messages += 1;
                            return;
                        }
                        assert_eq!(on, channel, "only rdpdr and rdpsnd were requested");
                        match RdpdrPdu::decode(&data) {
                            Ok(RdpdrPdu::IoRequest(request)) => requests.push(request),
                            other => eprintln!("server: {other:?}"),
                        }
                        for output in redirection.process(&data) {
                            match output {
                                DeviceRedirectionOutput::Send(data) => tx
                                    .try_send(SessionCommand::ChannelData { channel, data })
                                    .expect("the command queue has room"),
                                DeviceRedirectionOutput::Terminated(error) => {
                                    panic!("the VM's rdpdr messages decode: {error}")
                                }
                                DeviceRedirectionOutput::DriveRequest {
                                    completion_id,
                                    request: DriveRequest::Open { .. },
                                    ..
                                } => {
                                    let refused = redirection
                                        .respond_open(completion_id, Err(0xC000_0022))
                                        .expect("the Open waits for this answer");
                                    tx.try_send(SessionCommand::ChannelData {
                                        channel,
                                        data: refused,
                                    })
                                    .expect("the command queue has room");
                                }
                                other @ DeviceRedirectionOutput::DriveRequest { .. } => {
                                    panic!("only files are opened, and none exist: {other:?}")
                                }
                                answer => {
                                    answers.push(answer);
                                    answered.store(true, Ordering::SeqCst);
                                }
                            }
                        }
                    },
                    &mut commands,
                    &cancel,
                ),
            )
            .await;
            ended
                .expect("the drive was answered and the desktop settled within 120 s")
                .expect("the session ran without a protocol failure");
            watcher
                .await
                .expect("the watcher task")
                .expect("the desktop painted and settled");
            eprintln!("rdpsnd messages, unanswered: {rdpsnd_messages}");
            for request in &requests {
                eprintln!("refused: {request:?}");
            }
            assert_eq!(
                answers,
                vec![DeviceRedirectionOutput::DriveAccepted { device_id: 1 }],
                "the server accepts the drive"
            );
        })
        .await
    }

    /// Real-VM acceptance for #337: the server lists a host drive's folders. The host serves an
    /// in-memory tree; PowerShell lists `\\tsclient\justrdp` recursively and copies the names
    /// and sizes as text, which comes back over the clipboard. Every Device I/O Request is
    /// recorded by major and minor function and information class.
    #[tokio::test]
    #[ignore = "requires the live RDP test VM at 192.168.136.136:3389 and JUSTRDP_TEST_* env vars"]
    async fn the_server_lists_reads_and_writes_a_host_drive_on_the_real_vm() {
        use drive_host::{Host, HostDrive, at};
        use justrdp::cliprdr::{self, Clipboard, ClipboardOutput};
        use justrdp::rdpdr::{
            self, DeviceRedirection, DeviceRedirectionOutput, Drive, FileInformation,
            VolumeInformation,
        };
        use justrdp_pdu::cliprdr::{CF_UNICODETEXT, decode_unicode_text};
        use justrdp_pdu::rdpdr::{IoBody, RdpdrPdu};
        use std::collections::HashMap;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::sync::{Arc, Mutex};

        const SCRIPT: &str = "try{$r=(gci \\\\tsclient\\justrdp -r -ea Stop|%{$_.Name+'='+\
            $(if($_.PSIsContainer){'d'}else{$_.Length})}|sort) -join ';';\
            $d=(cmd /c dir \\\\tsclient\\justrdp\\sub 2>&1) -join '|';\
            $t=\"$env:TEMP\\jr\";ri $t -r -fo -ea 0;md $t|out-null;\
            copy \\\\tsclient\\justrdp\\hello.txt,\\\\tsclient\\justrdp\\big.bin $t -ea Stop;\
            $h=[BitConverter]::ToString([IO.File]::ReadAllBytes(\"$t\\hello.txt\"));\
            $b=[IO.File]::ReadAllBytes(\"$t\\big.bin\");$x=0;\
            for($i=0;$i -lt $b.Length;$i++){if($b[$i] -ne $i%251){$x++}};\
            $w='\\\\tsclient\\justrdp';[IO.File]::WriteAllText(\"$w\\w.txt\",'written by the server');\
            Rename-Item \"$w\\w.txt\" r.txt -ea Stop;[IO.File]::WriteAllText(\"$w\\d.txt\",'doomed');\
            Remove-Item \"$w\\d.txt\" -ea Stop;$wr=[IO.File]::ReadAllText(\"$w\\r.txt\");\
            $ro='ok';try{[IO.File]::WriteAllText('\\\\tsclient\\ro\\x.txt','no')}catch{$ro=$_.Exception.Message};\
            Set-Clipboard -Value \"listed $r ## $d ## $h ## $($b.Length) $x ## $wr ## $ro\"}\
            catch{Set-Clipboard -Value \"listed error $_\"}";
        /// `hello.txt`, twelve bytes of UTF-8.
        const HELLO: &str = "안녕 world";
        const WRITTEN: &str = "written by the server";

        /// The writable drive's tree: every path, and what is there.
        fn tree() -> HashMap<Vec<String>, FileInformation> {
            let path = |p: &[&str]| p.iter().map(|s| s.to_string()).collect::<Vec<_>>();
            HashMap::from([
                (path(&[]), at(0, true)),
                (path(&["hello.txt"]), at(HELLO.len() as u64, false)),
                (path(&["big.bin"]), at(300_000, false)),
                (path(&["sub"]), at(0, true)),
                (path(&["sub", "inner.txt"]), at(5, false)),
            ])
        }

        /// What the host's files hold: `hello.txt`, and `big.bin`, whose byte `i` is `i % 251`.
        fn contents() -> HashMap<Vec<String>, Vec<u8>> {
            HashMap::from([
                (vec!["hello.txt".to_string()], HELLO.as_bytes().to_vec()),
                (
                    vec!["big.bin".to_string()],
                    (0..300_000u32).map(|i| (i % 251) as u8).collect(),
                ),
                (
                    vec!["sub".to_string(), "inner.txt".to_string()],
                    b"inner".to_vec(),
                ),
            ])
        }

        with_vm_session(|vm| async move {
            let mut config = legacy_graphics_config();
            config.channels = vec![
                rdpdr::channel_def(),
                gcc::ChannelDef::new("rdpsnd", gcc::CHANNEL_OPTION_INITIALIZED).unwrap(),
                cliprdr::channel_def(),
            ];
            let session_capabilities = config.capabilities.clone();
            let outcome = vm.connect(config).await;
            let granted = |name: &str| {
                outcome
                    .mcs
                    .static_channels
                    .iter()
                    .find(|c| c.name == name)
                    .unwrap_or_else(|| panic!("the VM grants {name}"))
                    .id
            };
            let (drive_channel, clip_channel) = (granted("rdpdr"), granted("cliprdr"));
            let session_config = session_config_from(&outcome, session_capabilities);
            let desktop = session_config.desktop_size;
            let mut machine = SessionStateMachine::new(session_config, outcome.activation.leftover)
                .expect("the test desktop size is within MAX_DESKTOP_DIM");
            let mut stream = outcome.stream;

            let (commands_tx, mut commands) = tokio::sync::mpsc::channel(4096);
            let cancel = CancellationToken::new();
            let frames = Arc::new(AtomicUsize::new(0));
            let ready = Arc::new(AtomicUsize::new(0));
            let (verdict_tx, mut verdict) = tokio::sync::mpsc::unbounded_channel::<String>();
            let requests = Arc::new(Mutex::new(Vec::<String>::new()));
            let terminated = Arc::new(AtomicBool::new(false));

            let (input_tx, mut input_rx) = tokio::sync::mpsc::channel::<Vec<InputEvent>>(64);
            {
                let commands_tx = commands_tx.clone();
                tokio::spawn(async move {
                    while let Some(events) = input_rx.recv().await {
                        if commands_tx
                            .send(SessionCommand::Input(events))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                });
            }

            let driver = {
                let (frames, cancel, ready) = (frames.clone(), cancel.clone(), ready.clone());
                tokio::spawn(async move {
                    let result = async {
                        vm::await_desktop(&frames, vm::DESKTOP_DEADLINE).await?;
                        // The clipboard handshake and the drive's acceptance.
                        let start = tokio::time::Instant::now();
                        while ready.load(Ordering::SeqCst) < 2 {
                            if start.elapsed() > Duration::from_secs(30) {
                                return Err(
                                    "the clipboard or the drive never became ready".to_string()
                                );
                            }
                            tokio::time::sleep(Duration::from_millis(100)).await;
                        }
                        let enter = {
                            let key = justrdp::input::scancode_from_windows_vk(0x0D).unwrap();
                            vec![key.press(), key.release()]
                        };
                        vm::start_menu_run(&input_tx, &frames, desktop, "powershell").await?;
                        vm::await_desktop(&frames, vm::MENU_DEADLINE).await?;
                        vm::type_ascii(&input_tx, &vm::console_line(SCRIPT)).await?;
                        input_tx
                            .send(enter)
                            .await
                            .map_err(|_| "the session closed".to_string())?;
                        tokio::time::timeout(Duration::from_secs(120), verdict.recv())
                            .await
                            .map_err(|_| "no listing from the server within 120 s".to_string())?
                            .ok_or_else(|| "the session closed".to_string())
                    }
                    .await;
                    cancel.cancel();
                    result
                })
            };

            let frames_in_sink = frames.clone();
            let (requests_in, terminated_in, ready_in) =
                (requests.clone(), terminated.clone(), ready.clone());
            let mut clipboard = Clipboard::new();
            let mut redirection = DeviceRedirection::new(
                "justrdp-test",
                vec![
                    Drive {
                        device_id: 1,
                        name: "justrdp".to_string(),
                    },
                    Drive {
                        device_id: 2,
                        name: "ro".to_string(),
                    },
                ],
                0x5EED_1D00,
            )
            .expect("the drives are valid");
            let mut host = Host::default();
            host.drives.insert(
                1,
                HostDrive {
                    read_only: false,
                    tree: tree(),
                    contents: contents(),
                },
            );
            host.drives.insert(
                2,
                HostDrive {
                    read_only: true,
                    tree: HashMap::from([(Vec::new(), at(0, true))]),
                    contents: HashMap::new(),
                },
            );
            let volume = VolumeInformation {
                label: "justrdp".to_string(),
                serial_number: 0x1D00_5EED,
                creation_time: 134_116_992_000_000_000,
                total_units: 1 << 20,
                available_units: 1 << 19,
                sectors_per_unit: 8,
                bytes_per_sector: 512,
                file_system: "NTFS".to_string(),
                file_system_attributes: 0x0000_0007,
                max_component_length: 255,
            };
            let ended = tokio::time::timeout(
                Duration::from_secs(300),
                run_session_with_commands(
                    &mut stream,
                    &mut machine,
                    |_, _| {
                        frames_in_sink.fetch_add(1, Ordering::SeqCst);
                    },
                    |_| {},
                    |event| {
                        let SessionEvent::ChannelData { channel, data } = event else {
                            return;
                        };
                        let send = |channel, data| {
                            commands_tx
                                .try_send(SessionCommand::ChannelData { channel, data })
                                .expect("the command queue has room")
                        };
                        if channel == clip_channel {
                            for output in clipboard
                                .process(&data)
                                .expect("the VM's clipboard message decodes")
                            {
                                match output {
                                    ClipboardOutput::Send(data) => send(clip_channel, data),
                                    ClipboardOutput::FormatListResponse { .. } => {
                                        ready_in.fetch_add(1, Ordering::SeqCst);
                                    }
                                    ClipboardOutput::RemoteFormatList(formats) => {
                                        if formats.iter().any(|f| f.id == CF_UNICODETEXT)
                                            && let Ok(request) = clipboard.request(CF_UNICODETEXT)
                                        {
                                            send(clip_channel, request);
                                        }
                                    }
                                    ClipboardOutput::FormatData { data, .. } => {
                                        let text = decode_unicode_text(&data.unwrap_or_default());
                                        if text.starts_with("listed") {
                                            let _ = verdict_tx.send(text);
                                        }
                                    }
                                    other => eprintln!("clipboard: {other:?}"),
                                }
                            }
                            return;
                        }
                        if channel != drive_channel {
                            return;
                        }
                        if let Ok(RdpdrPdu::IoRequest(r)) = RdpdrPdu::decode(&data) {
                            let class = match &r.body {
                                Ok(IoBody::QueryVolumeInformation { class })
                                | Ok(IoBody::QueryInformation { class })
                                | Ok(IoBody::QueryDirectory { class, .. }) => {
                                    format!(" class {class}")
                                }
                                Ok(IoBody::SetInformation { info, .. }) => {
                                    let info = format!("{info:?}");
                                    format!(" {}", info.split([' ', '(']).next().unwrap_or(""))
                                }
                                _ => String::new(),
                            };
                            eprintln!(
                                "irp cid {} file {} major {} minor {}{class} body {:?}",
                                r.completion_id, r.file_id, r.major, r.minor, r.body
                            );
                            requests_in
                                .lock()
                                .unwrap()
                                .push(format!("major {} minor {}{class}", r.major, r.minor));
                        }
                        for output in redirection.process(&data) {
                            let answer = match output {
                                DeviceRedirectionOutput::Send(data) => Some(data),
                                DeviceRedirectionOutput::DriveAccepted { .. } => {
                                    ready_in.fetch_add(1, Ordering::SeqCst);
                                    None
                                }
                                DeviceRedirectionOutput::DriveRequest {
                                    completion_id,
                                    device_id,
                                    request,
                                } => Some(
                                    host.answer(
                                        &mut redirection,
                                        completion_id,
                                        device_id,
                                        request,
                                        &volume,
                                    )
                                    .expect("the request waits for this answer"),
                                ),
                                DeviceRedirectionOutput::FileClosed {
                                    file_id, delete, ..
                                } => {
                                    host.closed(file_id, delete);
                                    None
                                }
                                DeviceRedirectionOutput::Terminated(error) => {
                                    eprintln!("rdpdr ended: {error}");
                                    terminated_in.store(true, Ordering::SeqCst);
                                    None
                                }
                                other => {
                                    eprintln!("rdpdr: {other:?}");
                                    None
                                }
                            };
                            if let Some(data) = answer {
                                send(drive_channel, data);
                            }
                        }
                    },
                    &mut commands,
                    &cancel,
                ),
            )
            .await;
            let driven = driver.await.expect("the driver task");
            ended
                .expect("the session ended within 300 s")
                .expect("the session ran without a protocol failure");
            let requests = requests.lock().unwrap().clone();
            let mut kinds = requests.clone();
            kinds.sort();
            kinds.dedup();
            eprintln!("{} requests; kinds: {kinds:#?}", requests.len());
            eprintln!("reads (offset, length): {:?}", host.reads);
            eprintln!("writes (offset, length): {:?}", host.writes);
            eprintln!("set information: {:#?}", host.sets);
            let verdict = driven.expect("the desktop was driven");
            assert!(!terminated.load(Ordering::SeqCst), "the channel stayed up");
            let [listed, dir, hello, big, written, read_only] =
                verdict.split(" ## ").collect::<Vec<_>>()[..]
            else {
                panic!("the listing, the copy and the writes ran: {verdict}");
            };
            eprintln!("dir: {dir}");
            assert_eq!(
                listed,
                "listed big.bin=300000;hello.txt=12;inner.txt=5;sub=d"
            );
            assert!(
                dir.contains("inner.txt"),
                "cmd's dir lists the folder: {dir}"
            );
            let hello_hex = HELLO
                .bytes()
                .map(|b| format!("{b:02X}"))
                .collect::<Vec<_>>()
                .join("-");
            assert_eq!(hello, hello_hex, "hello.txt is copied byte-exact");
            assert_eq!(
                big, "300000 0",
                "big.bin is copied whole, no byte differing"
            );
            assert_eq!(written, WRITTEN, "the server reads back what it wrote");
            let drive = &host.drives[&1];
            let path = |p: &str| vec![p.to_string()];
            assert_eq!(
                drive.contents.get(&path("r.txt")).map(Vec::as_slice),
                Some(WRITTEN.as_bytes()),
                "the host holds the written file under its new name"
            );
            assert_eq!(drive.tree[&path("r.txt")].end_of_file, WRITTEN.len() as u64);
            for gone in ["w.txt", "d.txt"] {
                assert!(
                    !drive.tree.contains_key(&path(gone)),
                    "{gone} is gone from the host"
                );
            }
            eprintln!("read-only refusal on the server: {read_only}");
            assert_ne!(read_only, "ok", "the read-only drive refused the write");
            assert_eq!(
                host.drives[&2].tree.len(),
                1,
                "the read-only drive is unchanged"
            );
        })
        .await
    }

    /// Real-VM acceptance for #340: a drive the host adds once the desktop is up appears on the
    /// server, and one it removes disappears. The helper starts with no drive at all.
    #[tokio::test]
    #[ignore = "requires the live RDP test VM at 192.168.136.136:3389 and JUSTRDP_TEST_* env vars"]
    async fn a_drive_added_and_removed_mid_session_comes_and_goes_on_the_real_vm() {
        use drive_host::{Host, HostDrive, at};
        use justrdp::cliprdr::{self, Clipboard, ClipboardOutput};
        use justrdp::rdpdr::{
            self, DeviceRedirection, DeviceRedirectionOutput, Drive, VolumeInformation,
        };
        use justrdp_pdu::cliprdr::{CF_UNICODETEXT, decode_unicode_text};
        use std::collections::HashMap;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::sync::{Arc, Mutex};

        /// Waits up to 30 s for the drive, lists it, reports it, then waits up to 30 s for it to
        /// go and reports whether it went.
        const SCRIPT: &str = "$n=0;while(!(Test-Path \\\\tsclient\\late) -and $n -lt 60)\
            {sleep -m 500;$n++};$s=(gci \\\\tsclient\\late -Name -ea SilentlyContinue) -join ',';\
            $f=[IO.File]::OpenRead('\\\\tsclient\\late\\a.txt');\
            Set-Clipboard -Value \"late seen $n $s\";$n=0;\
            while((Test-Path \\\\tsclient\\late) -and $n -lt 60){sleep -m 500;$n++};\
            $e='read';try{$f.Position=0;$f.ReadByte()|out-null;$f.Length|out-null}catch{$e='refused'};\
            try{$f.Close()}catch{};\
            Set-Clipboard -Value \"late gone $(!(Test-Path \\\\tsclient\\late)) $n $e\"";
        const LATE: u32 = 7;

        with_vm_session(|vm| async move {
            let mut config = legacy_graphics_config();
            config.channels = vec![
                rdpdr::channel_def(),
                gcc::ChannelDef::new("rdpsnd", gcc::CHANNEL_OPTION_INITIALIZED).unwrap(),
                cliprdr::channel_def(),
            ];
            let session_capabilities = config.capabilities.clone();
            let outcome = vm.connect(config).await;
            let granted = |name: &str| {
                outcome
                    .mcs
                    .static_channels
                    .iter()
                    .find(|c| c.name == name)
                    .unwrap_or_else(|| panic!("the VM grants {name}"))
                    .id
            };
            let (drive_channel, clip_channel) = (granted("rdpdr"), granted("cliprdr"));
            let session_config = session_config_from(&outcome, session_capabilities);
            let desktop = session_config.desktop_size;
            let mut machine = SessionStateMachine::new(session_config, outcome.activation.leftover)
                .expect("the test desktop size is within MAX_DESKTOP_DIM");
            let mut stream = outcome.stream;

            let (commands_tx, mut commands) = tokio::sync::mpsc::channel(4096);
            let cancel = CancellationToken::new();
            let frames = Arc::new(AtomicUsize::new(0));
            let clipboard_ready = Arc::new(AtomicBool::new(false));
            let accepted = Arc::new(AtomicBool::new(false));
            let removed = Arc::new(Mutex::new(None::<Vec<DeviceRedirectionOutput>>));
            // Requests for the drive after its removal: only ones already in flight when the
            // server read the Remove, since the server forgets a removed device.
            let after_removal = Arc::new(AtomicUsize::new(0));
            let (verdict_tx, mut verdict) = tokio::sync::mpsc::unbounded_channel::<String>();
            let terminated = Arc::new(AtomicBool::new(false));
            let redirection = Arc::new(Mutex::new(
                DeviceRedirection::new("justrdp-test", Vec::new(), 0x5EED_1D00)
                    .expect("no drive is valid"),
            ));
            let host = Arc::new(Mutex::new(Host::default()));
            host.lock().unwrap().drives.insert(
                LATE,
                HostDrive {
                    read_only: false,
                    tree: HashMap::from([
                        (Vec::new(), at(0, true)),
                        (vec!["a.txt".to_string()], at(3, false)),
                    ]),
                    contents: HashMap::from([(vec!["a.txt".to_string()], b"abc".to_vec())]),
                },
            );

            let (input_tx, mut input_rx) = tokio::sync::mpsc::channel::<Vec<InputEvent>>(64);
            {
                let commands_tx = commands_tx.clone();
                tokio::spawn(async move {
                    while let Some(events) = input_rx.recv().await {
                        if commands_tx
                            .send(SessionCommand::Input(events))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                });
            }

            let driver = {
                let (frames, cancel, clipboard_ready, accepted) = (
                    frames.clone(),
                    cancel.clone(),
                    clipboard_ready.clone(),
                    accepted.clone(),
                );
                let (redirection, commands_tx) = (redirection.clone(), commands_tx.clone());
                tokio::spawn(async move {
                    let result = async {
                        vm::await_desktop(&frames, vm::DESKTOP_DEADLINE).await?;
                        let start = tokio::time::Instant::now();
                        while !clipboard_ready.load(Ordering::SeqCst) {
                            if start.elapsed() > Duration::from_secs(30) {
                                return Err("the clipboard never became ready".to_string());
                            }
                            tokio::time::sleep(Duration::from_millis(100)).await;
                        }
                        // The desktop is up: the drive arrives mid-session.
                        let outputs = redirection
                            .lock()
                            .unwrap()
                            .add_drive(Drive {
                                device_id: LATE,
                                name: "late".to_string(),
                            })
                            .map_err(|e| format!("add_drive: {e:?}"))?;
                        for output in outputs {
                            if let DeviceRedirectionOutput::Send(data) = output {
                                commands_tx
                                    .send(SessionCommand::ChannelData {
                                        channel: drive_channel,
                                        data,
                                    })
                                    .await
                                    .map_err(|_| "the session closed".to_string())?;
                            }
                        }
                        let enter = {
                            let key = justrdp::input::scancode_from_windows_vk(0x0D).unwrap();
                            vec![key.press(), key.release()]
                        };
                        vm::start_menu_run(&input_tx, &frames, desktop, "powershell").await?;
                        vm::await_desktop(&frames, vm::MENU_DEADLINE).await?;
                        vm::type_ascii(&input_tx, &vm::console_line(SCRIPT)).await?;
                        input_tx
                            .send(enter)
                            .await
                            .map_err(|_| "the session closed".to_string())?;
                        let mut seen = Vec::new();
                        loop {
                            let text =
                                tokio::time::timeout(Duration::from_secs(120), verdict.recv())
                                    .await
                                    .map_err(|_| format!("no verdict within 120 s, saw {seen:?}"))?
                                    .ok_or_else(|| "the session closed".to_string())?;
                            let done = text.starts_with("late gone");
                            seen.push(text);
                            if done {
                                break;
                            }
                        }
                        if !accepted.load(Ordering::SeqCst) {
                            return Err("the server never accepted the added drive".to_string());
                        }
                        Ok(seen)
                    }
                    .await;
                    cancel.cancel();
                    result
                })
            };

            let frames_in_sink = frames.clone();
            let (terminated_in, clipboard_ready_in, accepted_in, removed_in, after_removal_in) = (
                terminated.clone(),
                clipboard_ready.clone(),
                accepted.clone(),
                removed.clone(),
                after_removal.clone(),
            );
            let (redirection_in, host_in) = (redirection.clone(), host.clone());
            let mut clipboard = Clipboard::new();
            let volume = VolumeInformation {
                label: "late".to_string(),
                ..VolumeInformation::default()
            };
            let ended = tokio::time::timeout(
                Duration::from_secs(300),
                run_session_with_commands(
                    &mut stream,
                    &mut machine,
                    |_, _| {
                        frames_in_sink.fetch_add(1, Ordering::SeqCst);
                    },
                    |_| {},
                    |event| {
                        let SessionEvent::ChannelData { channel, data } = event else {
                            return;
                        };
                        let send = |channel, data| {
                            commands_tx
                                .try_send(SessionCommand::ChannelData { channel, data })
                                .expect("the command queue has room")
                        };
                        let mut redirection = redirection_in.lock().unwrap();
                        let mut host = host_in.lock().unwrap();
                        let mut drive_outputs = Vec::new();
                        if channel == clip_channel {
                            for output in clipboard
                                .process(&data)
                                .expect("the VM's clipboard message decodes")
                            {
                                match output {
                                    ClipboardOutput::Send(data) => send(clip_channel, data),
                                    ClipboardOutput::FormatListResponse { .. } => {
                                        clipboard_ready_in.store(true, Ordering::SeqCst);
                                    }
                                    ClipboardOutput::RemoteFormatList(formats) => {
                                        eprintln!("clipboard: Format List {formats:?}");
                                        if formats.iter().any(|f| f.id == CF_UNICODETEXT)
                                            && let Ok(request) = clipboard.request(CF_UNICODETEXT)
                                        {
                                            send(clip_channel, request);
                                        }
                                    }
                                    ClipboardOutput::FormatData { data, .. } => {
                                        let text = decode_unicode_text(&data.unwrap_or_default());
                                        eprintln!("clipboard: text {text:?}");
                                        if text.starts_with("late seen")
                                            && removed_in.lock().unwrap().is_none()
                                        {
                                            // The server saw the drive: the host removes it, once.
                                            let outputs = redirection
                                                .remove_drive(LATE)
                                                .expect("the VM allows removing a drive");
                                            eprintln!("removed the drive: {outputs:?}");
                                            *removed_in.lock().unwrap() = Some(outputs.clone());
                                            drive_outputs.extend(outputs);
                                        }
                                        if text.starts_with("late") {
                                            let _ = verdict_tx.send(text);
                                        }
                                    }
                                    other => eprintln!("clipboard: {other:?}"),
                                }
                            }
                        } else if channel == drive_channel {
                            drive_outputs = redirection.process(&data);
                            if let Ok(justrdp_pdu::rdpdr::RdpdrPdu::IoRequest(r)) =
                                justrdp_pdu::rdpdr::RdpdrPdu::decode(&data)
                            {
                                if r.device_id == LATE && removed_in.lock().unwrap().is_some() {
                                    after_removal_in.fetch_add(1, Ordering::SeqCst);
                                }
                                eprintln!(
                                    "irp device {} cid {} file {} major {} minor {}{}",
                                    r.device_id,
                                    r.completion_id,
                                    r.file_id,
                                    r.major,
                                    r.minor,
                                    if drive_outputs.is_empty() {
                                        " IGNORED"
                                    } else {
                                        ""
                                    }
                                );
                            }
                        }
                        for output in drive_outputs {
                            let answer = match output {
                                DeviceRedirectionOutput::Send(data) => Some(data),
                                DeviceRedirectionOutput::DriveAccepted { device_id } => {
                                    eprintln!("drive {device_id} accepted");
                                    accepted_in.store(device_id == LATE, Ordering::SeqCst);
                                    None
                                }
                                DeviceRedirectionOutput::DriveRequest {
                                    completion_id,
                                    device_id,
                                    request,
                                } => Some(
                                    host.answer(
                                        &mut redirection,
                                        completion_id,
                                        device_id,
                                        request,
                                        &volume,
                                    )
                                    .expect("the request waits for this answer"),
                                ),
                                DeviceRedirectionOutput::FileClosed {
                                    file_id, delete, ..
                                } => {
                                    host.closed(file_id, delete);
                                    None
                                }
                                DeviceRedirectionOutput::Terminated(error) => {
                                    eprintln!("rdpdr ended: {error}");
                                    terminated_in.store(true, Ordering::SeqCst);
                                    None
                                }
                                other => {
                                    eprintln!("rdpdr: {other:?}");
                                    None
                                }
                            };
                            if let Some(data) = answer {
                                send(drive_channel, data);
                            }
                        }
                    },
                    &mut commands,
                    &cancel,
                ),
            )
            .await;
            let driven = driver.await.expect("the driver task");
            ended
                .expect("the session ended within 300 s")
                .expect("the session ran without a protocol failure");
            let seen = driven.expect("the desktop was driven");
            eprintln!("verdicts: {seen:?}");
            assert!(!terminated.load(Ordering::SeqCst), "the channel stayed up");
            // A removed drive gets only the requests that crossed the removal on the wire.
            let late_requests = after_removal.load(Ordering::SeqCst);
            assert!(
                late_requests <= 2,
                "the server forgot the removed drive: {late_requests} requests after the removal"
            );
            let removal = removed
                .lock()
                .unwrap()
                .clone()
                .expect("the host removed the drive");
            eprintln!("removal: {removal:?}");
            assert_eq!(
                removal.last(),
                Some(&DeviceRedirectionOutput::Send(
                    justrdp_pdu::rdpdr::encode_device_list_remove(&[LATE])
                )),
                "the removal ends with Device List Remove"
            );
            let seen_line = seen
                .iter()
                .find(|t| t.starts_with("late seen"))
                .expect("the server saw the drive");
            assert!(
                seen_line.ends_with(" a.txt"),
                "the added drive lists its file: {seen_line}"
            );
            let gone_line = seen.last().expect("a verdict");
            assert!(
                gone_line.starts_with("late gone True"),
                "the removed drive is gone from the server: {gone_line}"
            );
        })
        .await
    }

    /// Issue #304's DoD ④: the logon notification actually reaches a host, against the real
    /// server rather than against bytes this repo wrote.
    ///
    /// **Which leg was the open question, and it is now measured.** The connect leg sees
    /// **none** and the session leg sees **two** — an `INFOTYPE_LOGON_EXTENDED_INFO` followed by
    /// an `INFOTYPE_LOGON_LONG` — so `ActivationResult::save_session_info` is empty on this VM
    /// and `SessionOutput::SaveSessionInfo` carries everything. Both legs are built because the
    /// PDU is not bound to either by the spec; only one of them fires here, and a capture from
    /// one WS2019 box on one advertised configuration proves what *this* server does
    /// (`docs/map/invariant/capture-coverage-follows-what-we-advertise.md`).
    ///
    /// **This is also why `crates/justrdp-pdu/tests/fixtures/session/` exists.**
    /// `capture_connect_chunk` runs only in the connect read loop and stops at
    /// `Action::SessionActive`, so the repo's committable-capture mechanism structurally cannot
    /// see this PDU. The fixture beside that README was teed by hand during #304 and the offline
    /// assertions live in `justrdp-pdu/tests/real_server_session.rs`; this test is the live half,
    /// and what it adds is that the bytes reach a **host sink** rather than merely decoding.
    #[tokio::test]
    #[ignore = "requires the live RDP test VM at 192.168.136.136:3389 and JUSTRDP_TEST_* env vars"]
    async fn save_session_info_reaches_the_host_against_real_vm() {
        use justrdp_pdu::session_info::SaveSessionInfo;

        with_vm_session(|vm| async move {
            let config = test_config();
            let session_capabilities = config.capabilities.clone();
            let outcome = vm.connect(config).await;

            let connect_leg = outcome.activation.save_session_info.clone();
            let session_config = session_config_from(&outcome, session_capabilities);
            let mut machine = SessionStateMachine::new(session_config, outcome.activation.leftover)
                .expect("the test desktop size is within MAX_DESKTOP_DIM");
            let mut stream = outcome.stream;
            let (_tx, mut commands) = tokio::sync::mpsc::channel(4);
            let cancel = CancellationToken::new();
            let canceller = cancel.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(20)).await;
                canceller.cancel();
            });

            let mut session_leg: Vec<SaveSessionInfo> = Vec::new();
            let _ = tokio::time::timeout(
                Duration::from_secs(40),
                run_session_with_commands(
                    &mut stream,
                    &mut machine,
                    |_, _| {},
                    |_| {},
                    |event| {
                        if let SessionEvent::SaveSessionInfo(info) = event {
                            session_leg.push(info);
                        }
                    },
                    &mut commands,
                    &cancel,
                ),
            )
            .await;

            eprintln!(
                "#304: connect leg {} PDU(s), session leg {} PDU(s)",
                connect_leg.len(),
                session_leg.len()
            );
            for info in connect_leg.iter().chain(session_leg.iter()) {
                eprintln!("  {info:?}");
            }

            // The host's view is both legs together: the PDU is not bound to either, so a test
            // that asserted only one would encode this VM's timing as the contract.
            let all: Vec<&SaveSessionInfo> = connect_leg.iter().chain(session_leg.iter()).collect();

            // **The count is not fixed, and asserting one was this test's own defect.** Five
            // logons: four produced `LogonLong` + `Extended`, one produced `LogonLong` alone.
            // The first three agreed, which is exactly how a transient becomes a contract — so
            // what is asserted now is the *shape* of what arrives, not how much of it. The
            // condition that decides whether `Extended` comes is not established; the run that
            // lacked it was the first logon after the VM's account was reset.
            //
            // The `Vec` handover is *reinforced* by this, not weakened: one logon has been seen
            // to produce both one notification and two, so no fixed-arity carrier is right.
            assert!(
                !all.is_empty(),
                "a logon produced no notification at all, on either leg"
            );
            for info in &all {
                assert!(
                    matches!(
                        info,
                        SaveSessionInfo::LogonLong(_) | SaveSessionInfo::Extended(_)
                    ),
                    "this server has only ever sent LogonLong and Extended; {info:?} is news \
                     and the fixture README needs it"
                );
            }

            // Exactly one names the account, always.
            let logons: Vec<_> = all
                .iter()
                .filter_map(|i| match i {
                    SaveSessionInfo::Logon(l) | SaveSessionInfo::LogonLong(l) => Some(l.clone()),
                    _ => None,
                })
                .collect();
            assert_eq!(
                logons.len(),
                1,
                "one logon names the account once, got {logons:?}"
            );
            let logon = &logons[0];
            assert_eq!(
                logon.user,
                std::env::var("JUSTRDP_TEST_USERNAME").expect("set JUSTRDP_TEST_USERNAME"),
                "the server names the account this test logged on with"
            );
            assert_ne!(logon.session_id, 0, "the server assigns a session");

            // Two `Extended` PDUs can arrive, each carrying one field: the logon notification
            // (`LOGON_EX_LOGONERRORS`) and, since #306 advertises `AUTORECONNECT_SUPPORTED`, the
            // auto-reconnect cookie (`LOGON_EX_AUTORECONNECTCOOKIE`).
            let extended: Vec<_> = all
                .iter()
                .filter_map(|i| match i {
                    SaveSessionInfo::Extended(e) => Some(e),
                    _ => None,
                })
                .collect();

            // The notification is optional *and the optionality is reported*, which is the
            // difference between a conditional assertion and a vacuous one.
            match extended.iter().find_map(|e| e.logon_error) {
                None => eprintln!(
                    "#304: no logon notification this run — the session-ID assertion did not                      execute"
                ),
                Some(err) => {
                    // `errorNotificationData` is the session ID for this notification type, not
                    // an error code — which is why `LogonErrorsInfo` carries a raw `u32` rather
                    // than IronRDP's enum, whose `0..=3` mapping reads it as a bogus code.
                    assert_eq!(
                        err.notification_data, logon.session_id,
                        "the notification data tracks the session, so it is an ID not a code"
                    );
                    eprintln!(
                        "#304: notification present; data {} == session id",
                        err.notification_data
                    );
                }
            }

            // The cookie is not optional: it is what advertising `AUTORECONNECT_SUPPORTED` buys.
            let cookie = extended
                .iter()
                .find_map(|e| e.auto_reconnect.as_ref())
                .expect("a client that advertises AUTORECONNECT_SUPPORTED is issued a cookie");
            assert_eq!(cookie.version, 1, "AUTO_RECONNECT_VERSION_1");
            assert_eq!(
                cookie.logon_id, logon.session_id,
                "the cookie resumes the session this logon landed in"
            );
        })
        .await
    }

    /// Real-VM acceptance for issue #306: the cookie one session is issued is sent on the next
    /// connect, after a drop with no Shutdown or Disconnect Provider Ultimatum, and the server
    /// accepts it and puts the client back in the same session.
    ///
    /// What this cannot show: that the server *checked* the verifier. The VM enforces NLA, so
    /// CredSSP reattaches the session whatever the cookie holds — a corrupted verifier and no
    /// cookie at all measured identical. The verifier's correctness rests on
    /// `auto_reconnect`'s known answers and a cross-check against FreeRDP's own reconnect
    /// (`docs/map/territory/logon-session-info.md`).
    #[tokio::test]
    #[ignore = "requires the live RDP test VM at 192.168.136.136:3389 and JUSTRDP_TEST_* env vars"]
    async fn auto_reconnect_cookie_is_accepted_on_reconnect_against_real_vm() {
        use justrdp_pdu::session_info::{SaveSessionInfo, ServerAutoReconnect};
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::{Arc, Mutex};

        /// Connect with `cookie`, let the desktop settle, and return the session ID and the
        /// cookie this logon was issued. The stream is dropped without a word to the server.
        async fn session(
            vm: &vm::Vm,
            cookie: Option<ServerAutoReconnect>,
        ) -> (u32, Option<ServerAutoReconnect>) {
            let mut config = test_config();
            config.client_info.reconnect_cookie = cookie;
            let capabilities = config.capabilities.clone();
            let outcome = vm.connect(config).await;
            let mut infos: Vec<SaveSessionInfo> = outcome.activation.save_session_info.clone();
            let mut machine = SessionStateMachine::new(
                session_config_from(&outcome, capabilities),
                outcome.activation.leftover,
            )
            .expect("the test desktop size is within MAX_DESKTOP_DIM");
            let mut stream = outcome.stream;
            let frames = Arc::new(AtomicUsize::new(0));
            let frames_in_sink = frames.clone();
            let seen = Arc::new(Mutex::new(Vec::new()));
            let seen_in_event = seen.clone();
            let (_tx, mut commands) = tokio::sync::mpsc::channel(4);
            let cancel = CancellationToken::new();
            let canceller = cancel.clone();
            tokio::spawn(async move {
                let _ = vm::await_desktop(&frames, vm::DESKTOP_DEADLINE).await;
                canceller.cancel();
            });
            tokio::time::timeout(
                Duration::from_secs(90),
                run_session_with_commands(
                    &mut stream,
                    &mut machine,
                    move |_, _| {
                        frames_in_sink.fetch_add(1, Ordering::SeqCst);
                    },
                    |_| {},
                    move |event| {
                        if let SessionEvent::SaveSessionInfo(info) = event {
                            seen_in_event.lock().unwrap().push(info);
                        }
                    },
                    &mut commands,
                    &cancel,
                ),
            )
            .await
            .expect("the session settles within its window")
            .expect("the session runs until the desktop settles");
            infos.extend(seen.lock().unwrap().iter().cloned());
            drop(stream);
            let session_id = infos
                .iter()
                .find_map(|i| match i {
                    SaveSessionInfo::Logon(l) | SaveSessionInfo::LogonLong(l) => Some(l.session_id),
                    _ => None,
                })
                .expect("the logon names its session");
            let issued = infos.iter().rev().find_map(|i| match i {
                SaveSessionInfo::Extended(e) => e.auto_reconnect.clone(),
                _ => None,
            });
            (session_id, issued)
        }

        with_vm_session(|vm| async move {
            let (first, cookie) = session(&vm, None).await;
            let cookie = cookie.expect("the first logon is issued a cookie");
            let (second, reissued) = session(&vm, Some(cookie)).await;
            eprintln!("#306: session {first} -> {second}");
            assert_eq!(second, first, "the reconnect lands in the same session");
            assert!(
                reissued.is_some_and(|c| c.logon_id == second),
                "the resumed session is issued a fresh cookie for itself"
            );
        })
        .await
    }

    /// Probe for issue #305: every lock stimulus a client can send, and any Set Keyboard
    /// Indicators the server answers with. Advisory: it asserts only that the session survives
    /// the stimuli, never that an indicator arrives, because this VM has never sent one to
    /// these stimuli (`docs/map/territory/input-scancodes.md`). Run with `--nocapture`.
    #[tokio::test]
    #[ignore = "requires the live RDP test VM at 192.168.136.136:3389 and JUSTRDP_TEST_* env vars"]
    async fn keyboard_indicators_probe_against_real_vm() {
        use justrdp_pdu::input::{
            KeyboardIndicators, PTRFLAGS_BUTTON1, PTRFLAGS_DOWN, PTRFLAGS_MOVE, SYNC_CAPS_LOCK,
            SYNC_NUM_LOCK, SYNC_SCROLL_LOCK,
        };
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::{Arc, Mutex};

        with_vm_session(|vm| async move {
            let config = test_config();
            let session_capabilities = config.capabilities.clone();
            let outcome = vm.connect(config).await;
            let session_config = session_config_from(&outcome, session_capabilities);
            let mut machine = SessionStateMachine::new(session_config, outcome.activation.leftover)
                .expect("the test desktop size is within MAX_DESKTOP_DIM");
            let mut stream = outcome.stream;

            let frames = Arc::new(AtomicUsize::new(0));
            let frames_in_sink = frames.clone();
            let seen: Arc<Mutex<Vec<(&'static str, KeyboardIndicators)>>> =
                Arc::new(Mutex::new(Vec::new()));
            let seen_in_event = seen.clone();
            let stage: Arc<Mutex<&'static str>> = Arc::new(Mutex::new("logon"));
            let stage_in_event = stage.clone();
            let (tx, mut commands) = tokio::sync::mpsc::channel(8);
            let cancel = CancellationToken::new();
            let canceller = cancel.clone();

            let driver = tokio::spawn(async move {
                let result = async {
                    vm::await_desktop(&frames, vm::DESKTOP_DEADLINE).await?;
                    let (x, y) = (400u16, 300u16);
                    let click = vec![
                        InputEvent::Mouse {
                            flags: PTRFLAGS_MOVE,
                            wheel_units: 0,
                            x,
                            y,
                        },
                        InputEvent::Mouse {
                            flags: PTRFLAGS_DOWN | PTRFLAGS_BUTTON1,
                            wheel_units: 0,
                            x,
                            y,
                        },
                        InputEvent::Mouse {
                            flags: PTRFLAGS_BUTTON1,
                            wheel_units: 0,
                            x,
                            y,
                        },
                    ];
                    let sync = |toggle_flags| vec![InputEvent::Sync { toggle_flags }];
                    // A click first: a fresh logon has focus on nothing and swallows keys.
                    // Every lock pressed twice, so the session ends with the state it began.
                    for (label, events) in [
                        ("click", click),
                        ("sync none", sync(0)),
                        ("sync caps", sync(SYNC_CAPS_LOCK)),
                        (
                            "sync all",
                            sync(SYNC_SCROLL_LOCK | SYNC_NUM_LOCK | SYNC_CAPS_LOCK),
                        ),
                        ("sync none", sync(0)),
                        ("caps", tap(0x14)),
                        ("caps", tap(0x14)),
                        ("num lock", tap(0x90)),
                        ("num lock", tap(0x90)),
                        ("scroll lock", tap(0x91)),
                        ("scroll lock", tap(0x91)),
                    ] {
                        *stage.lock().unwrap() = label;
                        tx.send(SessionCommand::Input(events))
                            .await
                            .map_err(|_| format!("the session loop closed before {label}"))?;
                        tokio::time::sleep(Duration::from_secs(2)).await;
                    }
                    Ok::<_, String>(())
                }
                .await;
                canceller.cancel();
                result
            });

            let ended = tokio::time::timeout(
                Duration::from_secs(120),
                run_session_with_commands(
                    &mut stream,
                    &mut machine,
                    move |_, _| {
                        frames_in_sink.fetch_add(1, Ordering::SeqCst);
                    },
                    |_| {},
                    move |event| {
                        if let SessionEvent::KeyboardIndicators(k) = event {
                            let after = *stage_in_event.lock().unwrap();
                            seen_in_event.lock().unwrap().push((after, k));
                        }
                    },
                    &mut commands,
                    &cancel,
                ),
            )
            .await
            .expect("the probe finishes within its window");

            driver
                .await
                .expect("the driver task ran")
                .expect("the desktop should paint and settle");
            assert_eq!(
                ended.expect("the session survives every lock stimulus"),
                DisconnectReason::LocalClosed
            );
            let seen = seen.lock().unwrap();
            eprintln!("#305: {} Set Keyboard Indicators PDU(s)", seen.len());
            for (after, k) in seen.iter() {
                eprintln!("  after {after}: ledFlags {:#06x}", k.led_flags);
            }
        })
        .await
    }

    /// Probe for #354: PowerShell plays a beep four ways, and every Play Sound the server answers
    /// with is printed. Advisory: it asserts only that the session survives the stimuli, because
    /// this VM sends none (`docs/map/territory/session-loop-dispatch.md`). Run with
    /// `--nocapture`.
    #[tokio::test]
    #[ignore = "requires the live RDP test VM at 192.168.136.136:3389 and JUSTRDP_TEST_* env vars"]
    async fn play_sound_probe_against_real_vm() {
        use justrdp_pdu::sound::PlaySound;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::{Arc, Mutex};

        with_vm_session(|vm| async move {
            let mut config = legacy_graphics_config();
            config.channels = Vec::new();
            let session_capabilities = config.capabilities.clone();
            let outcome = vm.connect(config).await;
            let session_config = session_config_from(&outcome, session_capabilities);
            let desktop = session_config.desktop_size;
            let mut machine = SessionStateMachine::new(session_config, outcome.activation.leftover)
                .expect("the test desktop size is within MAX_DESKTOP_DIM");
            let mut stream = outcome.stream;

            let (commands_tx, mut commands) = tokio::sync::mpsc::channel(64);
            let cancel = CancellationToken::new();
            let frames = Arc::new(AtomicUsize::new(0));
            let beeps: Arc<Mutex<Vec<PlaySound>>> = Arc::new(Mutex::new(Vec::new()));

            let (input_tx, mut input_rx) = tokio::sync::mpsc::channel::<Vec<InputEvent>>(64);
            tokio::spawn(async move {
                while let Some(events) = input_rx.recv().await {
                    if commands_tx
                        .send(SessionCommand::Input(events))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            });

            let driver = {
                let (frames, cancel) = (frames.clone(), cancel.clone());
                tokio::spawn(async move {
                    let result = async {
                        vm::await_desktop(&frames, vm::DESKTOP_DEADLINE).await?;
                        vm::start_menu_run(&input_tx, &frames, desktop, "powershell").await?;
                        vm::await_desktop(&frames, vm::MENU_DEADLINE).await?;
                        const SCRIPT: &str = "[console]::beep(800,300);[console]::Write([char]7);                            [Media.SystemSounds]::Beep.Play();[Media.SystemSounds]::Asterisk.Play()";
                        vm::type_ascii(&input_tx, &vm::console_line(SCRIPT)).await?;
                        let enter = justrdp::input::scancode_from_windows_vk(0x0D).unwrap();
                        input_tx
                            .send(vec![enter.press(), enter.release()])
                            .await
                            .map_err(|_| "the session closed".to_string())?;
                        tokio::time::sleep(Duration::from_secs(10)).await;
                        vm::await_desktop(&frames, vm::MENU_DEADLINE).await?;
                        Ok::<_, String>(())
                    }
                    .await;
                    cancel.cancel();
                    result
                })
            };

            let ended = {
                let (frames, beeps) = (frames.clone(), beeps.clone());
                tokio::time::timeout(
                    Duration::from_secs(180),
                    run_session_with_commands(
                        &mut stream,
                        &mut machine,
                        move |_, _| {
                            frames.fetch_add(1, Ordering::SeqCst);
                        },
                        |_| {},
                        move |event| {
                            if let SessionEvent::PlaySound(beep) = event {
                                beeps.lock().unwrap().push(beep);
                            }
                        },
                        &mut commands,
                        &cancel,
                    ),
                )
                .await
                .expect("the session finishes within its window")
            };

            driver
                .await
                .expect("the driver task ran")
                .expect("the desktop should paint and run the script");
            assert_eq!(
                ended.expect("the session survives every beep"),
                DisconnectReason::LocalClosed
            );
            let beeps = beeps.lock().unwrap();
            eprintln!("#354: {} Play Sound PDU(s): {beeps:?}", beeps.len());
        })
        .await
    }

    /// Prints one row of the interop matrix (#428) for the server `JUSTRDP_TEST_SERVER` names:
    /// the selected security protocol, the negotiated desktop size and colour depth, the
    /// Bitmap Codecs the server advertises, and the EGFX caps version it confirms. Advisory: it
    /// asserts only that each session reached session-active. Run with `--nocapture`.
    #[tokio::test]
    #[tracing_test::traced_test]
    #[ignore = "requires the live RDP test VM at 192.168.136.136:3389 and JUSTRDP_TEST_* env vars"]
    async fn interop_matrix_row_probe_against_real_vm() {
        with_vm_session(|vm| async move {
            use justrdp_pdu::capability::CapabilitySet;

            let outcome = vm.connect(legacy_graphics_config()).await;
            let caps = &outcome.activation.server_capabilities;
            let bpp = caps.iter().find_map(|set| match set {
                CapabilitySet::Bitmap(b) => Some(b.preferred_bits_per_pixel),
                _ => None,
            });
            let codecs: Vec<String> = caps
                .iter()
                .filter_map(|set| match set {
                    CapabilitySet::BitmapCodecs(b) => Some(&b.codecs),
                    _ => None,
                })
                .flatten()
                .map(|c| format!("id={} guid={:02x?}", c.id, c.guid))
                .collect();
            eprintln!(
                "#428 row: selected={:?} desktop={:?} bpp={bpp:?} codecs={codecs:?}",
                outcome.mcs.selected, outcome.activation.desktop_size
            );
            drop(outcome);

            let config = test_config();
            let session_capabilities = config.capabilities.clone();
            let outcome = vm.connect(config).await;
            let session_config = session_config_from(&outcome, session_capabilities);
            let mut machine = SessionStateMachine::new(session_config, outcome.activation.leftover)
                .expect("the test desktop size is within MAX_DESKTOP_DIM");
            let mut stream = outcome.stream;
            let mut frames = 0usize;
            let ended = tokio::time::timeout(
                Duration::from_secs(10),
                run_session(&mut stream, &mut machine, |_, _| frames += 1, |_| {}),
            )
            .await;
            use justrdp_pdu::egfx::*;
            let confirmed: Vec<String> = [
                CAPVERSION_8,
                CAPVERSION_8_1,
                CAPVERSION_10,
                CAPVERSION_101,
                CAPVERSION_102,
                CAPVERSION_103,
                CAPVERSION_104,
                CAPVERSION_105,
                CAPVERSION_106,
                CAPVERSION_106_ERR,
                CAPVERSION_107,
            ]
            .into_iter()
            .filter(|v| logs_contain(&format!("version={v} flags")))
            .map(|v| format!("{v:#010x}"))
            .collect();
            eprintln!("#428 row: egfx_confirmed={confirmed:?} frames={frames} ended={ended:?}");
        })
        .await
    }

    /// Prints the server's Demand Active capability sets, flagging the two Surface Bits with
    /// NSCodec needs: a Surface Commands set and NSCodec among the Bitmap Codecs. Advisory: it
    /// asserts only that session-active was reached. A server advertising both need not send
    /// either (#150: this VM advertised both while capping legacy sessions at 16 bpp, and sent
    /// no Surface Bits until its colour-depth policy allowed 32). Run with `--nocapture`.
    #[tokio::test]
    #[ignore = "requires the live RDP test VM at 192.168.136.136:3389 and JUSTRDP_TEST_* env vars"]
    async fn vm_advertised_bitmap_codecs_and_surface_commands() {
        with_vm_session(|vm| async move {
        let outcome = vm.connect(legacy_graphics_config()).await;

        let caps = &outcome.activation.server_capabilities;
        eprintln!("server advertised {} capability sets:", caps.len());
        let (mut has_surface_commands, mut has_nscodec) = (false, false);
        for set in caps {
            use justrdp_pdu::capability::CapabilitySet;
            match set {
                CapabilitySet::BitmapCodecs(b) => {
                    for c in &b.codecs {
                        let is_nsc = c.guid == justrdp_pdu::capability::CODEC_GUID_NSCODEC;
                        has_nscodec |= is_nsc;
                        eprintln!(
                            "  BitmapCodecs codec id={} guid={:02x?}{}",
                            c.id,
                            c.guid,
                            if is_nsc { "  <- NSCodec" } else { "" }
                        );
                    }
                }
                CapabilitySet::SurfaceCommands(c) => {
                    has_surface_commands = true;
                    eprintln!("  SurfaceCommands cmdFlags={:#010x}", c.cmd_flags);
                }
                CapabilitySet::Unknown { set_type, data } => {
                    eprintln!(
                        "  Unknown capset type={set_type:#06x} ({} body bytes)",
                        data.len()
                    );
                }
                other => eprintln!("  {other:?}"),
            }
        }
        eprintln!(
            "#150 probe: SurfaceCommands(0x1C)={has_surface_commands}  NSCodec-in-BitmapCodecs={has_nscodec}"
        );
        })
        .await
    }

    /// Issue #150: with the default capability sets and a 32-bpp session, the VM paints the
    /// whole desktop as NSCodec Set Surface Bits, and the session decodes every one. The test
    /// drives the socket itself so it can count which fast-path update each frame arrived in.
    ///
    /// Needs the VM's *Limit maximum color depth* policy at 32 bpp: at 16 bpp the server never
    /// sends Surface Bits, so the first assertion names that dependency rather than a codec.
    #[tokio::test]
    #[ignore = "requires the live RDP test VM at 192.168.136.136:3389 and JUSTRDP_TEST_* env vars"]
    async fn nscodec_surface_bits_paint_the_desktop_on_the_real_vm() {
        with_vm_session(|vm| async move {
            use justrdp_pdu::capability::CapabilitySet;
            use justrdp_pdu::fastpath;

            let config = legacy_graphics_config();
            let session_capabilities = config.capabilities.clone();
            let outcome = vm.connect(config).await;
            let server_bpp = outcome
                .activation
                .server_capabilities
                .iter()
                .find_map(|set| match set {
                    CapabilitySet::Bitmap(b) => Some(b.preferred_bits_per_pixel),
                    _ => None,
                });
            eprintln!("#150: the server's Demand Active colour depth is {server_bpp:?}");

            let mut machine = SessionStateMachine::new(
                session_config_from(&outcome, session_capabilities),
                outcome.activation.leftover.clone(),
            )
            .expect("the test desktop size is within MAX_DESKTOP_DIM");
            let mut stream = outcome.stream;
            let mut inbox = outcome.activation.leftover;
            let mut readbuf = [0u8; 16 * 1024];
            let mut updates = std::collections::BTreeMap::<u8, usize>::new();
            let (width, height) = outcome.activation.desktop_size;
            let (width, height) = (usize::from(width), usize::from(height));
            let mut painted = vec![false; width * height];
            let mut frames = 0usize;
            let mut pending = feed_drained(&mut machine, &[]).expect("leftover bytes process");
            let mut fed = 0usize;
            let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
            loop {
                for output in pending.drain(..) {
                    match output {
                        justrdp::SessionOutput::Frame(frame) => {
                            frames += 1;
                            for y in usize::from(frame.y)..usize::from(frame.y + frame.height) {
                                let row = y * width + usize::from(frame.x);
                                painted[row..row + usize::from(frame.width)].fill(true);
                            }
                        }
                        justrdp::SessionOutput::WriteBytes(bytes) => {
                            stream.write_all(&bytes).await.expect("write to the VM");
                        }
                        _ => {}
                    }
                }
                // Classify a copy of the stream by fast-path update code.
                while let Some(&first) = inbox.first() {
                    let len = if fastpath::is_fastpath(first) {
                        fastpath::frame_len(&inbox)
                    } else {
                        justrdp_pdu::tpkt::frame_len(&inbox)
                    };
                    let Ok(len) = len else { break };
                    if inbox.len() < len {
                        break;
                    }
                    let frame: Vec<u8> = inbox.drain(..len).collect();
                    if fastpath::is_fastpath(first) {
                        for section in fastpath::decode_updates(&frame).expect("fast-path frame") {
                            *updates.entry(section.code).or_default() += 1;
                        }
                    }
                }
                match tokio::time::timeout_at(deadline, stream.read(&mut readbuf)).await {
                    Ok(Ok(0)) => panic!("the server closed the session: {updates:?}"),
                    Ok(Ok(n)) => {
                        inbox.extend_from_slice(&readbuf[..n]);
                        fed += n;
                        pending = feed_drained(&mut machine, &readbuf[..n])
                            .expect("every surface command decodes");
                    }
                    Ok(Err(e)) => panic!("read failed: {e}"),
                    Err(_) => break,
                }
            }

            let fb = machine.framebuffer();
            let covered = painted.iter().filter(|&&p| p).count();
            eprintln!(
                "#150: updates by code {updates:?}, frames={frames}, painted {covered} of {} pixels, {fed} session bytes fed",
                width * height
            );
            assert!(
                updates.get(&fastpath::FP_UPDATE_SURFCMDS).copied().unwrap_or(0) > 0,
                "no Surface Commands update arrived at {server_bpp:?} bpp: {updates:?} — at 16 bpp the VM sends none (its Limit maximum color depth policy)"
            );
            assert_eq!(
                updates.get(&fastpath::FP_UPDATE_BITMAP),
                None,
                "the desktop arrived as bitmap updates, not surface bits"
            );
            assert_eq!(covered, width * height, "every pixel of the desktop is painted");
            let mut distinct = std::collections::HashSet::new();
            for px in fb.pixels().as_chunks::<4>().0 {
                distinct.insert([px[0], px[1], px[2]]);
                if distinct.len() > 16 {
                    break;
                }
            }
            assert!(
                distinct.len() > 16,
                "framebuffer is near-monochrome ({} colors) — decode likely broken",
                distinct.len()
            );

            let path = std::env::temp_dir().join("justrdp-150-nscodec-surface-bits.ppm");
            let mut ppm = format!("P6\n{} {}\n255\n", fb.width(), fb.height()).into_bytes();
            for px in fb.pixels().as_chunks::<4>().0 {
                ppm.extend_from_slice(&px[..3]);
            }
            std::fs::write(&path, ppm).expect("write the visual dump");
            eprintln!("visual dump for confirmation: {}", path.display());
        })
        .await
    }

    /// Issue #454: advertising MPPC 64K bulk compression, the VM compresses the desktop's
    /// fast-path updates with it, and the session decompresses and paints every pixel.
    /// `JUSTRDP_SESSION_CAPTURE_FILE` records the bytes the committed fixture was carved from.
    #[tokio::test]
    #[ignore = "requires the live RDP test VM at 192.168.136.136:3389 and JUSTRDP_TEST_* env vars"]
    async fn mppc_compressed_updates_paint_the_desktop_on_the_real_vm() {
        with_vm_session(|vm| compressed_updates_paint_the_desktop(vm, 1, "454-mppc")).await
    }

    /// A legacy-graphics config with drawing orders on: no Surface Commands, Bitmap Codecs or
    /// Revision 1 set; `orders` in `orderSupport`; a Revision 2 cache of 120, 120 and 2553
    /// entries; 16 bpp in the Bitmap set and `highColorDepth`.
    fn legacy_orders_config(orders: &[usize]) -> ConnectConfig {
        use justrdp_pdu::capability::{self, CapabilitySet};
        let mut config = legacy_graphics_config();
        config.core.high_color_depth = gcc::HIGH_COLOR_DEPTH_16BPP;
        config.capabilities.retain(|set| {
            !matches!(
                set,
                CapabilitySet::SurfaceCommands(_)
                    | CapabilitySet::BitmapCodecs(_)
                    | CapabilitySet::BitmapCache(_)
            )
        });
        for set in &mut config.capabilities {
            match set {
                CapabilitySet::Order(o) => {
                    for &index in orders {
                        o.order_support[index] = 1;
                    }
                }
                CapabilitySet::Bitmap(b) => b.preferred_bits_per_pixel = 16,
                _ => {}
            }
        }
        config.capabilities.push(CapabilitySet::BitmapCacheRev2(
            capability::BitmapCacheRev2CapabilitySet {
                cache_flags: 0,
                cells: [120, 120, 2553]
                    .map(|entries| capability::BitmapCacheCellInfo {
                        entries,
                        persistent: false,
                    })
                    .to_vec(),
            },
        ));
        config
    }

    /// A census of a session's server bytes, decoded apart from the session: fast-path updates
    /// by code, and every drawing order by kind.
    #[derive(Default)]
    struct OrderCensus {
        inbox: Vec<u8>,
        history: justrdp_pdu::orders::OrderHistory,
        fragment: Vec<u8>,
        updates: std::collections::BTreeMap<u8, usize>,
        orders: std::collections::BTreeMap<String, usize>,
        slow_path_frames: usize,
        /// Every ScrBlt's `[left, top, width, height]` and `[nXSrc, nYSrc]`.
        scrblts: Vec<([i16; 4], [i16; 2])>,
        /// Every DstBlt's, OpaqueRect's and PatBlt's `[left, top, width, height]`.
        fills: Vec<[i16; 4]>,
        /// Every GlyphIndex's text background rectangle and, when it has one, its opaque
        /// rectangle, `[left, top, right, bottom]`.
        glyph_rects: Vec<[i16; 4]>,
        /// The surface the next order paints: the last Switch Surface's `bitmapId`, the screen
        /// before any.
        surface: Option<u16>,
        /// Every Polyline, in arrival order.
        polylines: Vec<PolylineSeen>,
    }

    /// One Polyline a census saw.
    #[derive(Debug)]
    struct PolylineSeen {
        /// The surface it painted: an offscreen bitmap's id, or `SCREEN_BITMAP_SURFACE`.
        surface: u16,
        /// `(xStart, yStart)`.
        start: [i16; 2],
        /// Its points, each a delta from the one before.
        points: Vec<[i16; 2]>,
        /// `bRop2`.
        rop2: u8,
    }

    impl OrderCensus {
        fn feed(&mut self, bytes: &[u8]) {
            use justrdp_pdu::cursor::ReadCursor;
            use justrdp_pdu::fastpath;
            use justrdp_pdu::orders::{self, DrawingOrder, OrdersUpdate};
            self.inbox.extend_from_slice(bytes);
            while let Some(&first) = self.inbox.first() {
                let len = if fastpath::is_fastpath(first) {
                    fastpath::frame_len(&self.inbox)
                } else {
                    justrdp_pdu::tpkt::frame_len(&self.inbox)
                };
                let Ok(len) = len else { break };
                if self.inbox.len() < len {
                    break;
                }
                let frame: Vec<u8> = self.inbox.drain(..len).collect();
                if !fastpath::is_fastpath(first) {
                    self.slow_path_frames += 1;
                    continue;
                }
                for section in fastpath::decode_updates(&frame).expect("fast-path frame") {
                    *self.updates.entry(section.code).or_default() += 1;
                    if section.code != fastpath::FP_UPDATE_ORDERS {
                        continue;
                    }
                    self.fragment.extend_from_slice(section.data);
                    if !matches!(
                        section.fragmentation,
                        fastpath::FP_FRAGMENT_SINGLE | fastpath::FP_FRAGMENT_LAST
                    ) {
                        continue;
                    }
                    let body = std::mem::take(&mut self.fragment);
                    let mut cur = ReadCursor::new(&body, "census orders");
                    let update = OrdersUpdate::decode_fast_path(&mut cur).expect("orders");
                    let mut cur = ReadCursor::new(update.order_data, "census order data");
                    for _ in 0..update.number_orders {
                        let name = match orders::decode_order(&mut cur, &mut self.history) {
                            Ok(DrawingOrder::CacheColorTable(order)) => {
                                format!("CacheColorTable {}", order.cache_index)
                            }
                            Ok(DrawingOrder::CacheGlyph(order)) => {
                                format!("CacheGlyph cache {}", order.cache_id)
                            }
                            Ok(DrawingOrder::GlyphIndex { order, .. }) => {
                                self.glyph_rects.push(order.bk);
                                if order.op_redundant == 0 && order.op != [0; 4] {
                                    self.glyph_rects.push(order.op);
                                }
                                "GlyphIndex".to_string()
                            }
                            Ok(DrawingOrder::DstBlt { order, .. }) => {
                                self.fills
                                    .push([order.left, order.top, order.width, order.height]);
                                format!("DstBlt rop {:#04x}", order.rop)
                            }
                            Ok(DrawingOrder::PatBlt { order, .. }) => {
                                self.fills
                                    .push([order.left, order.top, order.width, order.height]);
                                format!(
                                    "PatBlt rop {:#04x} brush {:#04x}",
                                    order.rop, order.brush.style
                                )
                            }
                            Ok(DrawingOrder::OpaqueRect { order, .. }) => {
                                self.fills
                                    .push([order.left, order.top, order.width, order.height]);
                                "OpaqueRect".to_string()
                            }
                            Ok(DrawingOrder::Polyline { order, .. }) => {
                                self.polylines.push(PolylineSeen {
                                    surface: self.surface.unwrap_or(orders::SCREEN_BITMAP_SURFACE),
                                    start: [order.x_start, order.y_start],
                                    points: self.history.polyline_points().to_vec(),
                                    rop2: order.rop2,
                                });
                                format!("Polyline rop2 {}", order.rop2)
                            }
                            Ok(DrawingOrder::MultiOpaqueRect { .. }) => {
                                self.fills
                                    .extend_from_slice(self.history.multi_opaque_rect_rects());
                                "MultiOpaqueRect".to_string()
                            }
                            Ok(DrawingOrder::ScrBlt { order, .. }) => {
                                self.scrblts.push((
                                    [order.left, order.top, order.width, order.height],
                                    [order.x_src, order.y_src],
                                ));
                                format!("ScrBlt rop {:#04x}", order.rop)
                            }
                            Ok(DrawingOrder::MemBlt { order, .. }) => {
                                if order.cache_id & 0xFF == 0xFF {
                                    format!("MemBlt from offscreen rop {:#04x}", order.rop)
                                } else {
                                    format!("MemBlt rop {:#04x}", order.rop)
                                }
                            }
                            Ok(DrawingOrder::SwitchSurface { bitmap_id }) => {
                                self.surface = Some(bitmap_id);
                                "SwitchSurface".to_string()
                            }
                            Ok(DrawingOrder::CreateOffscreenBitmap(_)) => {
                                "CreateOffscreenBitmap".to_string()
                            }
                            Ok(DrawingOrder::Mem3Blt { order, .. }) => {
                                format!("Mem3Blt rop {:#04x}", order.blt.rop)
                            }
                            Ok(DrawingOrder::CacheBitmapRev2(order)) => format!(
                                "CacheBitmapRev2 cache {} compressed {} {} bpp{}{}",
                                order.cache_id,
                                order.compressed,
                                order.bits_per_pixel,
                                if order.key.is_some() { " keyed" } else { "" },
                                if order.cache_index == orders::BITMAPCACHE_WAITING_LIST_INDEX {
                                    " waiting"
                                } else {
                                    ""
                                },
                            ),
                            Ok(DrawingOrder::FrameMarker { action }) => {
                                format!("FrameMarker {action}")
                            }
                            Ok(DrawingOrder::SkippedSecondary { order_type }) => {
                                format!("secondary {order_type:#04x}")
                            }
                            Err(error) => {
                                *self.orders.entry(format!("stopped: {error}")).or_default() += 1;
                                break;
                            }
                        };
                        *self.orders.entry(name).or_default() += 1;
                    }
                }
            }
        }

        /// How many orders of a kind whose census name starts with `prefix` arrived.
        fn count(&self, prefix: &str) -> usize {
            self.orders
                .iter()
                .filter(|(name, _)| name.starts_with(prefix))
                .map(|(_, count)| count)
                .sum()
        }

        fn print(&self, tag: &str) {
            eprintln!(
                "{tag}: fast-path updates by code {:?}, {} slow-path frames",
                self.updates, self.slow_path_frames
            );
            for (name, count) in &self.orders {
                eprintln!("{tag}:   {count:>6}  {name}");
            }
        }
    }

    /// Write `ppm` of the framebuffer's RGB to the temp directory and return its path.
    fn dump_ppm(fb: &justrdp::Framebuffer, name: &str) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(name);
        let mut ppm = format!("P6\n{} {}\n255\n", fb.width(), fb.height()).into_bytes();
        for px in fb.pixels().as_chunks::<4>().0 {
            ppm.extend_from_slice(&px[..3]);
        }
        std::fs::write(&path, ppm).expect("write the visual dump");
        path
    }

    /// Issue #570: with every Revision 2 cell advertised persistent, the VM gives each bitmap
    /// it caches a key, and each one in a real entry reaches the host with that key.
    #[tokio::test]
    #[ignore = "requires the live RDP test VM at 192.168.136.136:3389 and JUSTRDP_TEST_* env vars"]
    async fn persistent_bitmap_keys_reach_the_host_on_the_real_vm() {
        with_vm_session(|vm| async move {
            use justrdp_pdu::capability::{self, CapabilitySet};
            let mut config = legacy_orders_config(&[
                capability::ORDER_NEG_MEMBLT_INDEX,
                capability::ORDER_NEG_MEM3BLT_INDEX,
            ]);
            for set in &mut config.capabilities {
                if let CapabilitySet::BitmapCacheRev2(c) = set {
                    for cell in &mut c.cells {
                        cell.persistent = true;
                    }
                }
            }
            let session_capabilities = config.capabilities.clone();
            let outcome = vm.connect(config).await;
            let mut machine = SessionStateMachine::new(
                session_config_from(&outcome, session_capabilities),
                outcome.activation.leftover.clone(),
            )
            .expect("the test desktop size is within MAX_DESKTOP_DIM");
            let mut stream = outcome.stream;
            let mut census = OrderCensus::default();
            census.feed(&outcome.activation.leftover);
            let mut readbuf = [0u8; 16 * 1024];
            let mut persisted = Vec::new();
            let mut frames = 0usize;
            let mut pending = feed_drained(&mut machine, &[]).expect("leftover bytes process");
            let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
            loop {
                for output in pending.drain(..) {
                    match output {
                        justrdp::SessionOutput::Frame(_) => frames += 1,
                        justrdp::SessionOutput::PersistentBitmap(bitmap) => persisted.push(bitmap),
                        justrdp::SessionOutput::WriteBytes(bytes) => {
                            stream.write_all(&bytes).await.expect("write to the VM");
                        }
                        _ => {}
                    }
                }
                match tokio::time::timeout_at(deadline, stream.read(&mut readbuf)).await {
                    Ok(Ok(0)) => panic!("the server closed the session: {:?}", census.orders),
                    Ok(Ok(n)) => {
                        census.feed(&readbuf[..n]);
                        pending = feed_drained(&mut machine, &readbuf[..n])
                            .expect("every drawing order decodes");
                    }
                    Ok(Err(e)) => panic!("read failed: {e}"),
                    Err(_) => break,
                }
            }
            census.print("#570");
            let keys: std::collections::HashSet<u64> = persisted.iter().map(|b| b.key).collect();
            eprintln!(
                "#570: {frames} frames, {} keyed bitmaps reached the host, {} distinct keys",
                persisted.len(),
                keys.len()
            );
            assert!(frames > 0, "the desktop painted nothing");
            let fills = |keyed: bool, waiting: bool| -> usize {
                census
                    .orders
                    .iter()
                    .filter(|(name, _)| name.starts_with("CacheBitmapRev2"))
                    .filter(|(name, _)| name.contains(" keyed") == keyed)
                    .filter(|(name, _)| name.ends_with(" waiting") == waiting)
                    .map(|(_, count)| count)
                    .sum()
            };
            assert_eq!(
                fills(true, false),
                persisted.len(),
                "every keyed fill of a real entry reaches the host: {:?}",
                census.orders
            );
            assert_eq!(
                fills(false, false) + fills(false, true),
                0,
                "the VM cached a bitmap with no key: {:?}",
                census.orders
            );
            for bitmap in &persisted {
                assert_eq!(
                    bitmap.rgba.len(),
                    usize::from(bitmap.width) * usize::from(bitmap.height) * 4
                );
            }
        })
        .await
    }

    /// One session of [`persistent_key_list_sessions_on_the_real_vm`], read for 10 s.
    struct KeyedSession {
        census: OrderCensus,
        persisted: Vec<justrdp::PersistentBitmap>,
        announced: usize,
        bytes: usize,
        framebuffer: justrdp::Framebuffer,
    }

    /// Connect to `vm` with persistent Revision 2 cells and, when `bitmaps` is not empty, a key
    /// list announcing them; read the session for 10 s.
    async fn keyed_session(vm: &vm::Vm, bitmaps: Vec<justrdp::PersistentBitmap>) -> KeyedSession {
        use justrdp_pdu::capability::{self, CapabilitySet};
        let mut config = legacy_orders_config(&[
            capability::ORDER_NEG_MEMBLT_INDEX,
            capability::ORDER_NEG_MEM3BLT_INDEX,
        ]);
        for set in &mut config.capabilities {
            if let CapabilitySet::BitmapCacheRev2(c) = set {
                for cell in &mut c.cells {
                    cell.persistent = true;
                }
                if !bitmaps.is_empty() {
                    c.cache_flags |= capability::PERSISTENT_KEYS_EXPECTED_FLAG;
                }
            }
        }
        config.persistent_bitmaps = bitmaps;
        let session_capabilities = config.capabilities.clone();
        let outcome = vm.connect(config).await;
        let announced = outcome.activation.persistent_bitmaps.len();
        let mut machine = SessionStateMachine::new(
            session_config_from(&outcome, session_capabilities),
            outcome.activation.leftover.clone(),
        )
        .expect("the announced bitmaps fit the advertised caches");
        let mut stream = outcome.stream;
        let mut census = OrderCensus::default();
        census.feed(&outcome.activation.leftover);
        let mut bytes = outcome.activation.leftover.len();
        let mut readbuf = [0u8; 16 * 1024];
        let mut persisted = Vec::new();
        let mut pending = feed_drained(&mut machine, &[]).expect("leftover bytes process");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            for output in pending.drain(..) {
                match output {
                    justrdp::SessionOutput::PersistentBitmap(bitmap) => persisted.push(bitmap),
                    justrdp::SessionOutput::WriteBytes(bytes) => {
                        stream.write_all(&bytes).await.expect("write to the VM");
                    }
                    _ => {}
                }
            }
            match tokio::time::timeout_at(deadline, stream.read(&mut readbuf)).await {
                Ok(Ok(0)) => panic!("the server closed the session: {:?}", census.orders),
                Ok(Ok(n)) => {
                    census.feed(&readbuf[..n]);
                    bytes += n;
                    pending = feed_drained(&mut machine, &readbuf[..n])
                        .expect("every drawing order decodes");
                }
                Ok(Err(e)) => panic!("read failed: {e}"),
                Err(_) => break,
            }
        }
        KeyedSession {
            census,
            persisted,
            announced,
            bytes,
            framebuffer: machine.framebuffer().clone(),
        }
    }

    /// Issue #571: the keyed bitmaps one session cached, announced by the next session's key
    /// list, fill its caches, and the server sends fewer of them again than to a session that
    /// announces none. Three sessions on one desktop: A collects, B announces, C is B without
    /// the key list.
    #[tokio::test]
    #[traced_test]
    #[ignore = "requires the live RDP test VM at 192.168.136.136:3389 and JUSTRDP_TEST_* env vars"]
    async fn persistent_key_list_sessions_on_the_real_vm() {
        with_vm_session(|vm| async move {
            let mut first = keyed_session(&vm, Vec::new()).await;
            // The host's renumbering: the last bitmap each entry held, each cache's entries
            // 0..n in their old order.
            let mut kept: std::collections::BTreeMap<(u8, u16), justrdp::PersistentBitmap> =
                std::collections::BTreeMap::new();
            for bitmap in std::mem::take(&mut first.persisted) {
                kept.insert((bitmap.cache_id, bitmap.cache_index), bitmap);
            }
            let mut next = [0u16; 5];
            let bitmaps: Vec<justrdp::PersistentBitmap> = kept
                .into_values()
                .map(|mut bitmap| {
                    bitmap.cache_index = next[usize::from(bitmap.cache_id)];
                    next[usize::from(bitmap.cache_id)] += 1;
                    bitmap
                })
                .collect();
            let offered = bitmaps.len();
            let announced = keyed_session(&vm, bitmaps).await;
            let control = keyed_session(&vm, Vec::new()).await;
            let fills = |session: &KeyedSession| session.census.count("CacheBitmapRev2");
            // Above the taskbar, whose clock may tick between B and C.
            let width = usize::from(control.framebuffer.width());
            let above_taskbar = (usize::from(control.framebuffer.height()) - 40) * width;
            let differing = announced
                .framebuffer
                .pixels()
                .as_chunks::<4>()
                .0
                .iter()
                .zip(control.framebuffer.pixels().as_chunks::<4>().0)
                .take(above_taskbar)
                .filter(|(a, b)| a != b)
                .count();
            eprintln!(
                "#571: A {} fills, {} bytes; offered {offered}, announced {}; \
                 B {} fills, {} bytes; C {} fills, {} bytes; B and C differ in {differing} px above the taskbar",
                fills(&first),
                first.bytes,
                announced.announced,
                fills(&announced),
                announced.bytes,
                fills(&control),
                control.bytes
            );
            announced.census.print("#571 B");
            control.census.print("#571 C");
            dump_ppm(&announced.framebuffer, "justrdp-571-announced.ppm");
            dump_ppm(&control.framebuffer, "justrdp-571-control.ppm");
            assert!(offered > 0, "session A cached no keyed bitmap");
            assert_eq!(announced.announced, offered, "the server took no key list");
            assert!(
                fills(&announced) < fills(&control),
                "the key list spared no fill"
            );
            assert!(!logs_contain("reason=CacheMiss"), "a MemBlt missed the cache");
            assert_eq!(
                differing, 0,
                "B, painted from the announced bitmaps, differs from C above the taskbar"
            );
        })
        .await
    }

    /// Issue #460: advertising MemBlt and Mem3Blt over a Revision 2 bitmap cache at 16 bpp,
    /// with no Surface Commands to fall back on, the VM paints the desktop in drawing orders and
    /// the session paints every pixel from the cache, one frame per painting order, unadvertised
    /// ones included (#479). `JUSTRDP_SESSION_CAPTURE_FILE` records the bytes a committed fixture
    /// is carved from.
    #[tokio::test]
    #[ignore = "requires the live RDP test VM at 192.168.136.136:3389 and JUSTRDP_TEST_* env vars"]
    async fn memblt_orders_paint_the_desktop_on_the_real_vm() {
        with_vm_session(|vm| async move {
            use justrdp_pdu::capability;
            use justrdp_pdu::fastpath;

            let config = legacy_orders_config(&[
                capability::ORDER_NEG_MEMBLT_INDEX,
                capability::ORDER_NEG_MEM3BLT_INDEX,
            ]);
            let session_capabilities = config.capabilities.clone();
            let outcome = vm.connect(config).await;
            let server_bpp = justrdp::ServerAnnouncement::from_capabilities(
                &outcome.activation.server_capabilities,
            )
            .bits_per_pixel;
            let mut machine = SessionStateMachine::new(
                session_config_from(&outcome, session_capabilities),
                outcome.activation.leftover.clone(),
            )
            .expect("the test desktop size is within MAX_DESKTOP_DIM");
            let mut stream = outcome.stream;
            let mut census = OrderCensus::default();
            census.feed(&outcome.activation.leftover);
            let mut readbuf = [0u8; 16 * 1024];
            let (width, height) = outcome.activation.desktop_size;
            let (width, height) = (usize::from(width), usize::from(height));
            let mut painted = vec![false; width * height];
            let mut frames = 0usize;
            let mut pending = feed_drained(&mut machine, &[]).expect("leftover bytes process");
            let mut fed = 0usize;
            let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
            loop {
                for output in pending.drain(..) {
                    match output {
                        justrdp::SessionOutput::Frame(frame) => {
                            frames += 1;
                            for y in usize::from(frame.y)..usize::from(frame.y + frame.height) {
                                let row = y * width + usize::from(frame.x);
                                painted[row..row + usize::from(frame.width)].fill(true);
                            }
                        }
                        justrdp::SessionOutput::WriteBytes(bytes) => {
                            stream.write_all(&bytes).await.expect("write to the VM");
                        }
                        _ => {}
                    }
                }
                match tokio::time::timeout_at(deadline, stream.read(&mut readbuf)).await {
                    Ok(Ok(0)) => panic!("the server closed the session: {:?}", census.orders),
                    Ok(Ok(n)) => {
                        census.feed(&readbuf[..n]);
                        fed += n;
                        pending = feed_drained(&mut machine, &readbuf[..n])
                            .expect("every drawing order decodes");
                    }
                    Ok(Err(e)) => panic!("read failed: {e}"),
                    Err(_) => break,
                }
            }

            let covered = painted.iter().filter(|&&p| p).count();
            eprintln!(
                "#460: server bpp {server_bpp}, frames={frames}, painted {covered} of {} pixels, {fed} session bytes fed",
                width * height
            );
            census.print("#460");
            assert!(
                census
                    .updates
                    .get(&fastpath::FP_UPDATE_ORDERS)
                    .copied()
                    .unwrap_or(0)
                    > 0,
                "no Orders update arrived at {server_bpp} bpp: {:?}",
                census.updates
            );
            assert_eq!(census.count("stopped"), 0, "an order the session cannot decode arrived");
            assert_eq!(
                census.updates.get(&fastpath::FP_UPDATE_BITMAP),
                None,
                "the desktop arrived as bitmap updates, not orders"
            );
            assert_eq!(
                census.count("FrameMarker"),
                0,
                "a Frame Marker pair holds its orders' rects for one delivery"
            );
            assert_eq!(
                census.count("GlyphIndex"),
                0,
                "a GlyphIndex with an opaque rect delivers two frames"
            );
            let painting: usize = [
                "MemBlt",
                "Mem3Blt",
                "ScrBlt",
                "DstBlt",
                "PatBlt",
                "OpaqueRect",
            ]
            .map(|kind| census.count(kind))
            .iter()
            .sum();
            assert_eq!(
                frames, painting,
                "every frame is one painting order's, advertised or not: {:?}",
                census.orders
            );
            assert_eq!(covered, width * height, "every pixel of the desktop is painted");
            let fb = machine.framebuffer();
            let mut distinct = std::collections::HashSet::new();
            for px in fb.pixels().as_chunks::<4>().0 {
                distinct.insert([px[0], px[1], px[2]]);
                if distinct.len() > 16 {
                    break;
                }
            }
            assert!(
                distinct.len() > 16,
                "framebuffer is near-monochrome ({} colors) — the cache path is likely broken",
                distinct.len()
            );
            let path = dump_ppm(fb, "justrdp-460-memblt.ppm");
            eprintln!("visual dump for confirmation: {}", path.display());
        })
        .await
    }

    /// A session with drawing orders, driven by keystrokes and read until it goes quiet.
    struct OrderDrive {
        machine: SessionStateMachine,
        stream: SessionStream,
        census: OrderCensus,
        frames: usize,
        /// Every rect handed to the host, in order.
        delivered: Vec<FrameUpdate>,
    }

    impl OrderDrive {
        /// How long the frame stream must stay quiet before the logon counts as finished.
        const LOGON_QUIET: Duration = Duration::from_secs(15);

        /// Read until no byte has arrived for 2 s, or for 45 s at most; with `need_frame`,
        /// not before something has painted.
        async fn settle(&mut self, step: &str, need_frame: bool) {
            self.settle_quiet(step, need_frame, Duration::from_secs(2))
                .await
        }

        /// Read until something has painted and then no byte has arrived for
        /// [`Self::LOGON_QUIET`].
        async fn settle_logon(&mut self) {
            self.settle_quiet("the logon", true, Self::LOGON_QUIET)
                .await
        }

        /// Read until no byte has arrived for `quiet`, or for `quiet` + 45 s at most; with
        /// `need_frame`, not before something has painted.
        async fn settle_quiet(&mut self, step: &str, need_frame: bool, quiet: Duration) {
            let start = tokio::time::Instant::now();
            let frames_before = self.frames;
            let mut readbuf = [0u8; 16 * 1024];
            loop {
                match tokio::time::timeout(quiet, self.stream.read(&mut readbuf)).await {
                    Ok(Ok(0)) => panic!("the server closed the session: {:?}", self.census.orders),
                    Ok(Ok(n)) => {
                        self.census.feed(&readbuf[..n]);
                        let outputs = feed_drained(&mut self.machine, &readbuf[..n])
                            .expect("every drawing order decodes");
                        self.handle(outputs).await;
                    }
                    Ok(Err(e)) => panic!("read failed: {e}"),
                    Err(_) if !need_frame || self.frames > frames_before => return,
                    Err(_) => {}
                }
                let deadline = quiet + Duration::from_secs(45);
                if start.elapsed() > deadline {
                    self.census.print("#461");
                    let path = dump_ppm(self.machine.framebuffer(), "justrdp-461-stuck.ppm");
                    panic!(
                        "after {step}: no quiet {quiet:?}, or no frame, within {deadline:?} ({})",
                        path.display()
                    );
                }
            }
        }

        async fn handle(&mut self, outputs: Vec<justrdp::SessionOutput>) {
            for output in outputs {
                match output {
                    justrdp::SessionOutput::Frame(frame) => {
                        self.frames += 1;
                        self.delivered.push(frame);
                    }
                    justrdp::SessionOutput::WriteBytes(bytes) => {
                        self.stream
                            .write_all(&bytes)
                            .await
                            .expect("write to the VM");
                    }
                    _ => {}
                }
            }
        }

        async fn send(&mut self, events: &[InputEvent]) {
            for frame in self.machine.encode_input(events) {
                self.stream
                    .write_all(&frame)
                    .await
                    .expect("write to the VM");
            }
        }

        /// Press and release each Windows VK in turn, holding `modifier` around them if any.
        async fn keys(&mut self, modifier: Option<u16>, vks: &[u16]) {
            let scancode = |vk: u16| {
                justrdp::input::scancode_from_windows_vk(vk)
                    .unwrap_or_else(|| panic!("VK {vk:#04x} should map to a set-1 scancode"))
            };
            if let Some(m) = modifier {
                self.send(&[scancode(m).press()]).await;
            }
            for &vk in vks {
                self.send(&tap(vk)).await;
                tokio::time::sleep(Duration::from_millis(150)).await;
            }
            if let Some(m) = modifier {
                self.send(&[scancode(m).release()]).await;
            }
        }

        /// Click the Start button, as `vm::start_menu_run` does.
        async fn click_start(&mut self) {
            use justrdp_pdu::input::{PTRFLAGS_BUTTON1, PTRFLAGS_DOWN, PTRFLAGS_MOVE};
            let (x, y) = (
                24u16,
                self.machine.framebuffer().height().saturating_sub(20),
            );
            let mouse = |flags| InputEvent::Mouse {
                flags,
                wheel_units: 0,
                x,
                y,
            };
            self.send(&[
                mouse(PTRFLAGS_MOVE),
                mouse(PTRFLAGS_DOWN | PTRFLAGS_BUTTON1),
                mouse(PTRFLAGS_BUTTON1),
            ])
            .await;
        }
    }

    /// What one order-advertising session did in its first seconds (#463).
    #[derive(Debug)]
    struct OrderProbe {
        server_bpp: u16,
        closed: bool,
        orders_updates: usize,
        blits: usize,
        frames: usize,
        stopped: usize,
    }

    /// Connect with `config`, read until something has painted and no byte has arrived for 2 s
    /// (30 s at most), and report what arrived. A closed connection is a result here.
    async fn probe_orders(vm: &vm::Vm, config: ConnectConfig) -> OrderProbe {
        use justrdp_pdu::fastpath;
        let session_capabilities = config.capabilities.clone();
        let outcome = vm.connect(config).await;
        let server_bpp =
            justrdp::ServerAnnouncement::from_capabilities(&outcome.activation.server_capabilities)
                .bits_per_pixel;
        let mut machine = SessionStateMachine::new(
            session_config_from(&outcome, session_capabilities),
            outcome.activation.leftover.clone(),
        )
        .expect("the test desktop size is within MAX_DESKTOP_DIM");
        let mut stream = outcome.stream;
        let mut census = OrderCensus::default();
        census.feed(&outcome.activation.leftover);
        let mut frames = 0usize;
        let mut closed = false;
        let mut pending = feed_drained(&mut machine, &[]).expect("leftover bytes process");
        let mut readbuf = [0u8; 16 * 1024];
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        loop {
            for output in pending.drain(..) {
                match output {
                    justrdp::SessionOutput::Frame(_) => frames += 1,
                    justrdp::SessionOutput::WriteBytes(bytes) => {
                        closed |= stream.write_all(&bytes).await.is_err();
                    }
                    _ => {}
                }
            }
            if closed || tokio::time::Instant::now() >= deadline {
                break;
            }
            match tokio::time::timeout(Duration::from_secs(2), stream.read(&mut readbuf)).await {
                Ok(Ok(0)) | Ok(Err(_)) => closed = true,
                Ok(Ok(n)) => {
                    census.feed(&readbuf[..n]);
                    pending = feed_drained(&mut machine, &readbuf[..n])
                        .expect("the session machine takes every byte the server sent");
                }
                Err(_) if frames > 0 => break,
                Err(_) => {}
            }
        }
        OrderProbe {
            server_bpp,
            closed,
            orders_updates: census
                .updates
                .get(&fastpath::FP_UPDATE_ORDERS)
                .copied()
                .unwrap_or(0),
            blits: census.count("MemBlt") + census.count("Mem3Blt") + census.count("ScrBlt"),
            frames,
            stopped: census.count("stopped"),
        }
    }

    /// [`legacy_orders_config`] with ScrBlt, MemBlt and Mem3Blt, asking for `bpp`: 16 in the
    /// Bitmap set and `highColorDepth`, or 24 there with `WANT_32BPP_SESSION` for 32.
    fn orders_at_depth(bpp: u16) -> ConnectConfig {
        use justrdp_pdu::capability::{self, CapabilitySet};
        let mut config = legacy_orders_config(&[
            capability::ORDER_NEG_SCRBLT_INDEX,
            capability::ORDER_NEG_MEMBLT_INDEX,
            capability::ORDER_NEG_MEM3BLT_INDEX,
        ]);
        for set in &mut config.capabilities {
            if let CapabilitySet::Bitmap(b) = set {
                b.preferred_bits_per_pixel = bpp;
            }
        }
        config.core.high_color_depth = match bpp {
            16 => gcc::HIGH_COLOR_DEPTH_16BPP,
            24 | 32 => gcc::HIGH_COLOR_DEPTH_24BPP,
            _ => panic!("orders_at_depth takes 16, 24 or 32, not {bpp}"),
        };
        if bpp == 32 {
            config.core.early_capability_flags = config.core.early_capability_flags
                | gcc::ClientEarlyCapabilityFlags::WANT_32_BPP_SESSION;
        }
        config
    }

    /// Issue #463: the bitmap-cache order advertisement asking for 32, 24 and 16 bpp, and three
    /// variations of it at 32 bpp, each in its own connection to one Windows session: none is
    /// closed, and each gets orders at the depth the server answers.
    #[tokio::test]
    #[ignore = "requires the live RDP test VM at 192.168.136.136:3389 and JUSTRDP_TEST_* env vars"]
    async fn bitmap_cache_order_sessions_are_not_reset_on_the_real_vm() {
        with_vm_session(|vm| async move {
            use justrdp_pdu::capability::{self, CapabilitySet};
            let rev2 = |mut config: ConnectConfig, flags: u16, cells: &[u32]| {
                for set in &mut config.capabilities {
                    if let CapabilitySet::BitmapCacheRev2(c) = set {
                        c.cache_flags = flags;
                        c.cells = cells
                            .iter()
                            .map(|&entries| capability::BitmapCacheCellInfo {
                                entries,
                                persistent: false,
                            })
                            .collect();
                    }
                }
                config
            };
            let freerdp_cells = [600, 600, 2048, 4096, 2048];
            let mut frame_markers = rev2(
                orders_at_depth(32),
                capability::ALLOW_CACHE_WAITING_LIST_FLAG,
                &freerdp_cells,
            );
            for set in &mut frame_markers.capabilities {
                if let CapabilitySet::Order(o) = set {
                    o.order_flags |= capability::ORDER_FLAGS_EXTRA_FLAGS;
                    o.order_support_ex_flags =
                        capability::ORDERFLAGS_EX_ALTSEC_FRAME_MARKER_SUPPORT;
                }
            }
            let variants = [
                ("32 bpp", 32, orders_at_depth(32)),
                (
                    "32 bpp, waiting list",
                    32,
                    rev2(
                        orders_at_depth(32),
                        capability::ALLOW_CACHE_WAITING_LIST_FLAG,
                        &[120, 120, 2553],
                    ),
                ),
                (
                    "32 bpp, FreeRDP's five cells, waiting list",
                    32,
                    rev2(
                        orders_at_depth(32),
                        capability::ALLOW_CACHE_WAITING_LIST_FLAG,
                        &freerdp_cells,
                    ),
                ),
                ("32 bpp, the same with Frame Marker", 32, frame_markers),
                ("24 bpp asked", 32, orders_at_depth(24)),
                ("16 bpp", 16, orders_at_depth(16)),
            ];
            for (name, depth, config) in variants {
                let probe = probe_orders(&vm, config).await;
                eprintln!("#463: {name}: {probe:?}");
                assert!(!probe.closed, "{name}: the server closed the connection");
                assert_eq!(probe.server_bpp, depth, "{name}: the server's depth");
                assert!(
                    probe.orders_updates > 0 && probe.blits > 0 && probe.frames > 0,
                    "{name}: no order painted"
                );
                assert_eq!(
                    probe.stopped, 0,
                    "{name}: an order the session cannot decode"
                );
            }
        })
        .await
    }

    /// Issue #463: a 32 bpp order session caches 32 bpp bitmaps and paints what the server paints
    /// when asked to redraw the whole desktop.
    #[tokio::test]
    #[ignore = "requires the live RDP test VM at 192.168.136.136:3389 and JUSTRDP_TEST_* env vars"]
    async fn orders_at_32_bpp_paint_what_a_redraw_paints_on_the_real_vm() {
        with_vm_session(|vm| async move {
            let config = orders_at_depth(32);
            let session_capabilities = config.capabilities.clone();
            let outcome = vm.connect(config).await;
            assert_eq!(
                justrdp::ServerAnnouncement::from_capabilities(
                    &outcome.activation.server_capabilities
                )
                .bits_per_pixel,
                32,
                "the server's depth"
            );
            let machine = SessionStateMachine::new(
                session_config_from(&outcome, session_capabilities),
                outcome.activation.leftover.clone(),
            )
            .expect("the test desktop size is within MAX_DESKTOP_DIM");
            let mut drive = OrderDrive {
                machine,
                stream: outcome.stream,
                census: OrderCensus::default(),
                frames: 0,
                delivered: Vec::new(),
            };
            drive.census.feed(&outcome.activation.leftover);
            let first = feed_drained(&mut drive.machine, &[]).expect("leftover bytes process");
            drive.handle(first).await;
            drive.settle_logon().await;
            drive.click_start().await;
            drive.settle("the Start click", true).await;
            let painted = drive.machine.framebuffer().pixels().to_vec();
            let (width, height) = (
                drive.machine.framebuffer().width(),
                drive.machine.framebuffer().height(),
            );
            let refresh = drive
                .machine
                .request_refresh_rect(&[FrameUpdate {
                    x: 0,
                    y: 0,
                    width,
                    height,
                }])
                .expect("the VM announces Refresh Rect");
            for frame in refresh {
                drive
                    .stream
                    .write_all(&frame)
                    .await
                    .expect("write to the VM");
            }
            drive.settle("the Refresh Rect", true).await;
            let redrawn = drive.machine.framebuffer().pixels().to_vec();
            drive.keys(None, &[0x1B]).await;
            drive.settle("Esc", false).await;

            drive.census.print("#463");
            let path = dump_ppm(drive.machine.framebuffer(), "justrdp-463-32bpp.ppm");
            eprintln!("visual dump for confirmation: {}", path.display());
            assert_eq!(
                drive.census.count("stopped"),
                0,
                "an order the session cannot decode arrived"
            );
            assert!(
                drive
                    .census
                    .count("CacheBitmapRev2 cache 2 compressed true 32 bpp")
                    > 0,
                "no 32 bpp cache fill: {:?}",
                drive.census.orders
            );
            let mut distinct = std::collections::HashSet::new();
            for px in painted.as_chunks::<4>().0 {
                distinct.insert([px[0], px[1], px[2]]);
                if distinct.len() > 16 {
                    break;
                }
            }
            assert!(
                distinct.len() > 16,
                "near-monochrome: {} colours",
                distinct.len()
            );
            let differing = painted
                .as_chunks::<4>()
                .0
                .iter()
                .zip(redrawn.as_chunks::<4>().0)
                .filter(|(a, b)| a[..3] != b[..3])
                .count();
            assert_eq!(differing, 0, "pixels differ from the redraw");
        })
        .await
    }

    /// Issue #462: with Frame Marker advertised, the VM brackets its orders in frames; the
    /// session hands the host each frame at its end, fewer rects than it blits, and the desktop
    /// it paints, after the logon and the Start menu, is what a Refresh Rect redraw paints.
    #[tokio::test]
    #[ignore = "requires the live RDP test VM at 192.168.136.136:3389 and JUSTRDP_TEST_* env vars"]
    async fn frame_markers_bracket_what_a_redraw_paints_on_the_real_vm() {
        with_vm_session(|vm| async move {
            use justrdp_pdu::capability::{self, CapabilitySet};

            let mut config = legacy_orders_config(&[
                capability::ORDER_NEG_SCRBLT_INDEX,
                capability::ORDER_NEG_MEMBLT_INDEX,
                capability::ORDER_NEG_MEM3BLT_INDEX,
            ]);
            for set in &mut config.capabilities {
                if let CapabilitySet::Order(o) = set {
                    o.order_flags |= capability::ORDER_FLAGS_EXTRA_FLAGS;
                    o.order_support_ex_flags =
                        capability::ORDERFLAGS_EX_ALTSEC_FRAME_MARKER_SUPPORT;
                }
            }
            let session_capabilities = config.capabilities.clone();
            let outcome = vm.connect(config).await;
            let machine = SessionStateMachine::new(
                session_config_from(&outcome, session_capabilities),
                outcome.activation.leftover.clone(),
            )
            .expect("the test desktop size is within MAX_DESKTOP_DIM");
            let mut drive = OrderDrive {
                machine,
                stream: outcome.stream,
                census: OrderCensus::default(),
                frames: 0,
                delivered: Vec::new(),
            };
            drive.census.feed(&outcome.activation.leftover);
            let first = feed_drained(&mut drive.machine, &[]).expect("leftover bytes process");
            drive.handle(first).await;
            drive.settle_logon().await;
            let before_click = drive.machine.framebuffer().pixels().to_vec();
            let delivered_before = drive.delivered.len();
            drive.click_start().await;
            drive.settle("the Start click", true).await;

            let painted = drive.machine.framebuffer().pixels().to_vec();
            let (width, height) = (
                drive.machine.framebuffer().width(),
                drive.machine.framebuffer().height(),
            );
            // Every pixel the click changed lies in a rect the host was handed: nothing painted
            // is still held when the session goes quiet.
            let handed = &drive.delivered[delivered_before..];
            let unreported = before_click
                .as_chunks::<4>()
                .0
                .iter()
                .zip(painted.as_chunks::<4>().0)
                .enumerate()
                .filter(|(_, (a, b))| a[..3] != b[..3])
                .filter(|(i, _)| {
                    let x = (i % usize::from(width)) as u16;
                    let y = (i / usize::from(width)) as u16;
                    !handed.iter().any(|r| {
                        (r.x..r.x + r.width).contains(&x) && (r.y..r.y + r.height).contains(&y)
                    })
                })
                .count();
            let blits = drive.census.count("MemBlt")
                + drive.census.count("Mem3Blt")
                + drive.census.count("ScrBlt");
            let frames = drive.frames;
            let refresh = drive
                .machine
                .request_refresh_rect(&[FrameUpdate {
                    x: 0,
                    y: 0,
                    width,
                    height,
                }])
                .expect("the VM announces Refresh Rect");
            for frame in refresh {
                drive
                    .stream
                    .write_all(&frame)
                    .await
                    .expect("write to the VM");
            }
            drive.settle("the Refresh Rect", true).await;
            let redrawn = drive.machine.framebuffer().pixels().to_vec();
            drive.keys(None, &[0x1B]).await;
            drive.settle("Esc", false).await;

            drive.census.print("#462");
            eprintln!("#462: {blits} blits reached the host as {frames} frame updates");
            assert_eq!(
                drive.census.count("stopped"),
                0,
                "an order the session cannot decode arrived"
            );
            assert!(
                drive.census.count("FrameMarker 0") > 0,
                "no frame started: {:?}",
                drive.census.orders
            );
            assert_eq!(
                drive.census.count("FrameMarker 0"),
                drive.census.count("FrameMarker 1"),
                "every frame that started ended"
            );
            assert!(
                frames > 0 && frames < blits,
                "{blits} blits as {frames} frame updates"
            );
            assert_eq!(
                unreported, 0,
                "pixels the click changed that no frame update named"
            );
            let differing = painted
                .as_chunks::<4>()
                .0
                .iter()
                .zip(redrawn.as_chunks::<4>().0)
                .filter(|(a, b)| a[..3] != b[..3])
                .count();
            assert_eq!(differing, 0, "pixels differ from the redraw");
        })
        .await
    }

    /// Issue #461: with ScrBlt advertised beside MemBlt and Mem3Blt and a LAN experience, the VM
    /// slides the Start menu open in ScrBlts whose source and destination overlap, and what the
    /// session painted is what the server paints when asked to redraw the whole desktop from
    /// scratch (a Refresh Rect).
    #[tokio::test]
    #[ignore = "requires the live RDP test VM at 192.168.136.136:3389 and JUSTRDP_TEST_* env vars"]
    async fn scrblt_slides_the_start_menu_as_a_redraw_paints_it_on_the_real_vm() {
        with_vm_session(|vm| async move {
            use justrdp_pdu::capability;

            let mut config = legacy_orders_config(&[
                capability::ORDER_NEG_SCRBLT_INDEX,
                capability::ORDER_NEG_MEMBLT_INDEX,
                capability::ORDER_NEG_MEM3BLT_INDEX,
            ]);
            // A LAN experience, as FreeRDP's `/network:lan` census had: this server reads the
            // connection type, not `performanceFlags`, and animates menus only on a fast link.
            config.core.early_capability_flags = config.core.early_capability_flags
                | gcc::ClientEarlyCapabilityFlags::VALID_CONNECTION_TYPE;
            config.core.connection_type = 0x06;
            config.client_info.performance_flags = 0;
            let session_capabilities = config.capabilities.clone();
            let outcome = vm.connect(config).await;
            let machine = SessionStateMachine::new(
                session_config_from(&outcome, session_capabilities),
                outcome.activation.leftover.clone(),
            )
            .expect("the test desktop size is within MAX_DESKTOP_DIM");
            let mut drive = OrderDrive {
                machine,
                stream: outcome.stream,
                census: OrderCensus::default(),
                frames: 0,
                delivered: Vec::new(),
            };
            drive.census.feed(&outcome.activation.leftover);
            let first = feed_drained(&mut drive.machine, &[]).expect("leftover bytes process");
            drive.handle(first).await;
            drive.settle_logon().await;

            let before = drive.census.scrblts.len();
            drive.click_start().await;
            drive.settle("the Start click", true).await;
            let slide = drive.census.scrblts[before..].to_vec();
            // Whether a copy's source and destination overlap: what makes the copy order matter.
            let overlapping = slide
                .iter()
                .filter(|([x, y, w, h], [sx, sy])| (x - sx).abs() < *w && (y - sy).abs() < *h)
                .count();

            let painted = drive.machine.framebuffer().pixels().to_vec();
            let (width, height) = (
                drive.machine.framebuffer().width(),
                drive.machine.framebuffer().height(),
            );
            let desktop = FrameUpdate {
                x: 0,
                y: 0,
                width,
                height,
            };
            let refresh = drive
                .machine
                .request_refresh_rect(&[desktop])
                .expect("the VM announces Refresh Rect");
            for frame in refresh {
                drive
                    .stream
                    .write_all(&frame)
                    .await
                    .expect("write to the VM");
            }
            drive.settle("the Refresh Rect", true).await;
            let redrawn = drive.machine.framebuffer().pixels().to_vec();
            drive.keys(None, &[0x1B]).await;
            drive.settle("Esc", false).await;

            drive.census.print("#461");
            eprintln!("#461: the slide's ScrBlts {slide:?}, {overlapping} overlapping");
            let painted_path = {
                let mut fb = justrdp::Framebuffer::new(width, height).expect("desktop size");
                fb.blit(0, 0, width, height, &painted, usize::from(width));
                dump_ppm(&fb, "justrdp-461-slid.ppm")
            };
            let redrawn_path = dump_ppm(drive.machine.framebuffer(), "justrdp-461-redrawn.ppm");
            eprintln!(
                "visual dumps: {} and {}",
                painted_path.display(),
                redrawn_path.display()
            );
            assert_eq!(
                drive.census.count("stopped"),
                0,
                "an order the session cannot decode arrived"
            );
            assert!(
                overlapping > 0,
                "no ScrBlt of the slide overlapped its source: {slide:?}"
            );
            let differing: Vec<usize> = painted
                .as_chunks::<4>()
                .0
                .iter()
                .zip(redrawn.as_chunks::<4>().0)
                .enumerate()
                .filter(|(_, (a, b))| a[..3] != b[..3])
                .map(|(i, _)| i)
                .collect();
            if let (Some(first), Some(last)) = (differing.first(), differing.last()) {
                let w = usize::from(width);
                panic!(
                    "{} pixels differ from the redraw, rows {}..={}, first at ({}, {})",
                    differing.len(),
                    first / w,
                    last / w,
                    first % w,
                    first / w
                );
            }
        })
        .await
    }

    /// Issue #455: the same, advertising NCRUSH (RDP 6.0).
    #[tokio::test]
    #[ignore = "requires the live RDP test VM at 192.168.136.136:3389 and JUSTRDP_TEST_* env vars"]
    async fn ncrush_compressed_updates_paint_the_desktop_on_the_real_vm() {
        with_vm_session(|vm| compressed_updates_paint_the_desktop(vm, 2, "455-ncrush")).await
    }

    /// Issue #456: the same, advertising XCRUSH (RDP 6.1).
    #[tokio::test]
    #[ignore = "requires the live RDP test VM at 192.168.136.136:3389 and JUSTRDP_TEST_* env vars"]
    async fn xcrush_compressed_updates_paint_the_desktop_on_the_real_vm() {
        with_vm_session(|vm| compressed_updates_paint_the_desktop(vm, 3, "456-xcrush")).await
    }

    /// Connect a legacy-graphics session advertising bulk compression type `ty`, read the desktop
    /// for 10 s, and assert that updates of that type arrived and every pixel was painted. Dumps
    /// the framebuffer to `justrdp-{tag}.ppm` in the temp directory.
    async fn compressed_updates_paint_the_desktop(vm: vm::Vm, ty: u8, tag: &'static str) {
        use justrdp_pdu::client_info::ClientInfoFlags;
        use justrdp_pdu::fastpath;

        let mut config = legacy_graphics_config();
        config.client_info.flags = config.client_info.flags
            | ClientInfoFlags::COMPRESSION
            | ClientInfoFlags::from_bits(u32::from(ty) << 9);
        let session_capabilities = config.capabilities.clone();
        let outcome = vm.connect(config).await;
        let mut machine = SessionStateMachine::new(
            session_config_from(&outcome, session_capabilities),
            outcome.activation.leftover.clone(),
        )
        .expect("the test desktop size is within MAX_DESKTOP_DIM");
        let mut stream = outcome.stream;
        let mut inbox = outcome.activation.leftover;
        let mut readbuf = [0u8; 16 * 1024];
        // compressionFlags of every fast-path update.
        let mut flags = std::collections::BTreeMap::<u8, usize>::new();
        let (width, height) = outcome.activation.desktop_size;
        let (width, height) = (usize::from(width), usize::from(height));
        let mut painted = vec![false; width * height];
        let mut pending = feed_drained(&mut machine, &[]).expect("leftover bytes process");
        let mut fed = 0usize;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            for output in pending.drain(..) {
                match output {
                    justrdp::SessionOutput::Frame(frame) => {
                        for y in usize::from(frame.y)..usize::from(frame.y + frame.height) {
                            let row = y * width + usize::from(frame.x);
                            painted[row..row + usize::from(frame.width)].fill(true);
                        }
                    }
                    justrdp::SessionOutput::WriteBytes(bytes) => {
                        stream.write_all(&bytes).await.expect("write to the VM");
                    }
                    _ => {}
                }
            }
            while let Some(&first) = inbox.first() {
                let len = if fastpath::is_fastpath(first) {
                    fastpath::frame_len(&inbox)
                } else {
                    justrdp_pdu::tpkt::frame_len(&inbox)
                };
                let Ok(len) = len else { break };
                if inbox.len() < len {
                    break;
                }
                let frame: Vec<u8> = inbox.drain(..len).collect();
                if fastpath::is_fastpath(first) {
                    for section in fastpath::decode_updates(&frame).expect("fast-path frame") {
                        *flags.entry(section.compression_flags).or_default() += 1;
                    }
                }
            }
            match tokio::time::timeout_at(deadline, stream.read(&mut readbuf)).await {
                Ok(Ok(0)) => panic!("the server closed the session: {flags:?}"),
                Ok(Ok(n)) => {
                    inbox.extend_from_slice(&readbuf[..n]);
                    fed += n;
                    pending = feed_drained(&mut machine, &readbuf[..n])
                        .expect("every compressed update decompresses and decodes");
                }
                Ok(Err(e)) => panic!("read failed: {e}"),
                Err(_) => break,
            }
        }

        let compressed: usize = flags
            .iter()
            .filter(|&(f, _)| f & 0x20 != 0 && f & 0x0F == ty)
            .map(|(_, n)| n)
            .sum();
        let covered = painted.iter().filter(|&&p| p).count();
        eprintln!(
            "#{tag}: fast-path compressionFlags {flags:?}, painted {covered} of {} pixels, {fed} session bytes fed",
            width * height
        );
        assert!(
            compressed > 0,
            "no type-{ty} compressed update arrived: {flags:?}"
        );
        assert_eq!(
            covered,
            width * height,
            "every pixel of the desktop is painted"
        );
        let fb = machine.framebuffer();
        let mut distinct = std::collections::HashSet::new();
        for px in fb.pixels().as_chunks::<4>().0 {
            distinct.insert([px[0], px[1], px[2]]);
            if distinct.len() > 16 {
                break;
            }
        }
        assert!(
            distinct.len() > 16,
            "framebuffer is near-monochrome ({} colors) — decompression likely broken",
            distinct.len()
        );
        let path = std::env::temp_dir().join(format!("justrdp-{tag}.ppm"));
        let mut ppm = format!("P6\n{} {}\n255\n", fb.width(), fb.height()).into_bytes();
        for px in fb.pixels().as_chunks::<4>().0 {
            ppm.extend_from_slice(&px[..3]);
        }
        std::fs::write(&path, ppm).expect("write the visual dump");
        eprintln!("visual dump for confirmation: {}", path.display());
    }

    /// Caller policy for a *legacy-graphics* session: do NOT advertise
    /// SUPPORT_DYN_VC_GFX_PROTOCOL (and skip drdynvc). A server seeing the EGFX gate flag
    /// negotiates graphics over the dynamic channel and never falls back to the legacy path
    /// (verified against this VM: with the flag set it sends only drdynvc DVC requests and
    /// zero bitmap data). The capability sets are the defaults, so the server paints in bitmap
    /// updates or, at 32 bpp, NSCodec Set Surface Bits (#150).
    fn legacy_graphics_config() -> ConnectConfig {
        let mut config = test_config();
        config.core.early_capability_flags = gcc::ClientEarlyCapabilityFlags::SUPPORT_ERR_INFO_PDU
            | gcc::ClientEarlyCapabilityFlags::SUPPORT_SKIP_CHANNELJOIN;
        config.channels =
            vec![gcc::ChannelDef::new("cliprdr", gcc::CHANNEL_OPTION_INITIALIZED).unwrap()];
        config
    }

    /// [`legacy_graphics_config`] without Surface Commands or Bitmap Codecs, asking for `bpp` in
    /// the Bitmap set and `highColorDepth`, or 24 there with `WANT_32BPP_SESSION` for 32: the
    /// server paints in bitmap updates, interleaved RLE below 32 bpp and RDP6 planar at 32.
    fn bitmap_updates_at_depth(bpp: u16) -> ConnectConfig {
        use justrdp_pdu::capability::CapabilitySet;
        let mut config = legacy_graphics_config();
        config.capabilities.retain(|set| {
            !matches!(
                set,
                CapabilitySet::SurfaceCommands(_) | CapabilitySet::BitmapCodecs(_)
            )
        });
        for set in &mut config.capabilities {
            if let CapabilitySet::Bitmap(b) = set {
                b.preferred_bits_per_pixel = bpp;
            }
        }
        config.core.high_color_depth = match bpp {
            8 => gcc::HIGH_COLOR_DEPTH_8BPP,
            15 => gcc::HIGH_COLOR_DEPTH_15BPP,
            16 => gcc::HIGH_COLOR_DEPTH_16BPP,
            24 | 32 => gcc::HIGH_COLOR_DEPTH_24BPP,
            _ => panic!("bitmap_updates_at_depth takes 8, 15, 16, 24 or 32, not {bpp}"),
        };
        if bpp == 15 {
            config.core.supported_color_depths |= gcc::SUPPORTED_COLOR_DEPTH_15BPP;
        }
        if bpp == 32 {
            config.core.early_capability_flags = config.core.early_capability_flags
                | gcc::ClientEarlyCapabilityFlags::WANT_32_BPP_SESSION;
        }
        config
    }

    /// One desktop session driven for a codec corpus (#554): Notepad is launched from the Start
    /// menu, the pointer crosses the whole desktop on a grid, so it passes over text, window edges
    /// and the taskbar, and Notepad is closed again. Returns the frame count and how many distinct
    /// colours the framebuffer holds.
    ///
    /// With `JUSTRDP_SESSION_CAPTURE_FILE` set, the capture's length when this session ends is
    /// printed, because the harness's sign-out session appends to the same file after it.
    async fn corpus_session(
        vm: vm::Vm,
        config: ConnectConfig,
        egfx: justrdp::EgfxConfig,
        tag: &str,
    ) -> (usize, usize) {
        let session_capabilities = config.capabilities.clone();
        let outcome = vm.connect(config).await;
        let mut session_config = session_config_from(&outcome, session_capabilities);
        session_config.egfx = egfx;
        let desktop = session_config.desktop_size;
        let mut machine = SessionStateMachine::new(session_config, outcome.activation.leftover)
            .expect("the test desktop size is within MAX_DESKTOP_DIM");
        let mut stream = outcome.stream;

        let frames = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<InputEvent>>(64);
        let driver = {
            let frames = frames.clone();
            tokio::spawn(async move {
                let mv = |x: u16, y: u16| {
                    vec![InputEvent::Mouse {
                        flags: justrdp_pdu::input::PTRFLAGS_MOVE,
                        wheel_units: 0,
                        x,
                        y,
                    }]
                };
                vm::start_menu_run(&tx, &frames, desktop, "notepad").await?;
                vm::await_desktop(&frames, vm::MENU_DEADLINE).await?;
                for row in 1..16u16 {
                    for column in 1..20u16 {
                        let point = (desktop.0 / 20 * column, desktop.1 / 16 * row);
                        tx.send(mv(point.0, point.1))
                            .await
                            .map_err(|_| "the session closed".to_string())?;
                        tokio::time::sleep(Duration::from_millis(40)).await;
                    }
                }
                let key = |vk: u16| {
                    justrdp::input::scancode_from_windows_vk(vk)
                        .unwrap_or_else(|| panic!("VK {vk:#04x} maps to a scancode"))
                };
                let (alt, f4) = (key(0x12), key(0x73));
                tx.send(vec![alt.press(), f4.press(), f4.release(), alt.release()])
                    .await
                    .map_err(|_| "the session closed".to_string())?;
                vm::await_desktop(&frames, vm::MENU_DEADLINE).await
            })
        };

        let session = run_session_with_input(
            &mut stream,
            &mut machine,
            |_, _| {
                frames.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            },
            |_| {},
            &mut rx,
        );
        tokio::select! {
            ended = session => panic!("{tag}: the session ended during the corpus run: {ended:?}"),
            driven = driver => {
                driven.expect("the driver task").unwrap_or_else(|why| panic!("{tag}: {why}"));
            }
        }
        let colours = machine
            .framebuffer()
            .pixels()
            .as_chunks::<4>()
            .0
            .iter()
            .map(|px| [px[0], px[1], px[2]])
            .collect::<std::collections::HashSet<_>>()
            .len();
        let dump = dump_ppm(
            machine.framebuffer(),
            &format!("justrdp-{}.ppm", tag.replace(['#', ' '], "")),
        );
        eprintln!("{tag}: visual dump for confirmation: {}", dump.display());
        if let Ok(path) = std::env::var(SESSION_CAPTURE_FILE) {
            let len = std::fs::metadata(&path).map_or(0, |m| m.len());
            eprintln!("{tag}: the session capture holds {len} bytes when this session ends");
        }
        (frames.load(std::sync::atomic::Ordering::SeqCst), colours)
    }

    /// The account whose logon runs the #556 workload and then signs itself out.
    const BASELINE_ACCOUNT: &str = "rdpbench";

    /// Whether `username` is [`BASELINE_ACCOUNT`], whose case Windows ignores.
    fn runs_the_baseline(username: Option<&str>) -> bool {
        username.is_some_and(|name| name.eq_ignore_ascii_case(BASELINE_ACCOUNT))
    }

    #[test]
    fn only_the_baseline_account_runs_the_baseline() {
        assert!(runs_the_baseline(Some("rdpbench")));
        assert!(runs_the_baseline(Some("RDPBench")));
        assert!(!runs_the_baseline(Some("rdptest")));
        assert!(!runs_the_baseline(None));
    }

    /// Issue #556: one logon of the `rdpbench` account on the real VM, which runs the office and
    /// heavy workloads and signs itself out, timed from inside: when each connect stage began,
    /// when the first graphics update's bytes arrived, and how long each `FrameUpdate` took from
    /// the read that completed it. Printed as one `E2E` line for the parser. Run with
    /// `JUSTRDP_NO_LOG_CAPTURE=1`, so no subscriber is listening.
    #[tokio::test]
    #[ignore = "requires the live RDP test VM, its rdpbench account and JUSTRDP_TEST_* env vars"]
    async fn end_to_end_baseline_session_on_the_real_vm() {
        let username = std::env::var("JUSTRDP_TEST_USERNAME").ok();
        if !runs_the_baseline(username.as_deref()) {
            eprintln!("skipped: this test runs only as {BASELINE_ACCOUNT}");
            return;
        }
        vm::with_self_ending_vm_session(|vm| async move {
            let start = std::time::Instant::now();
            let mut stages: Vec<(String, u128)> = Vec::new();
            let config = test_config();
            let capabilities = config.capabilities.clone();
            let outcome = vm
                .try_connect(config, |stage| {
                    stages.push((stage.to_string(), start.elapsed().as_millis()));
                })
                .await
                .unwrap_or_else(|e| panic!("connect failed: {e:?}"));
            let active = start.elapsed().as_millis();
            let mut machine = SessionStateMachine::new(
                session_config_from(&outcome, capabilities),
                outcome.activation.leftover,
            )
            .expect("the test desktop size is within MAX_DESKTOP_DIM");
            let mut stream = outcome.stream;
            let mut readbuf = [0u8; 16 * 1024];
            let mut latencies: Vec<u128> = Vec::new();
            let mut first_graphics = None;
            let mut pending = feed_drained(&mut machine, &[]).expect("leftover bytes process");
            let mut arrived = std::time::Instant::now();
            let ended = loop {
                for output in pending.drain(..) {
                    match output {
                        justrdp::SessionOutput::Frame(_) => {
                            first_graphics.get_or_insert((arrived - start).as_millis());
                            latencies.push(arrived.elapsed().as_micros());
                        }
                        justrdp::SessionOutput::WriteBytes(bytes) => {
                            stream.write_all(&bytes).await.expect("write to the VM");
                        }
                        _ => {}
                    }
                }
                let read = stream.read(&mut readbuf);
                match tokio::time::timeout(Duration::from_secs(180), read).await {
                    Ok(Ok(0)) => break "closed".to_string(),
                    Ok(Ok(n)) => {
                        arrived = std::time::Instant::now();
                        match feed_drained(&mut machine, &readbuf[..n]) {
                            Ok(outputs) => pending = outputs,
                            Err(e) => break format!("{e:?}"),
                        }
                    }
                    Ok(Err(e)) => break format!("read: {e}"),
                    Err(_) => panic!("the session did not sign itself out within 180 s of a read"),
                }
            };
            latencies.sort_unstable();
            let pct = |p: usize| {
                latencies
                    .get(latencies.len() * p / 100)
                    .copied()
                    .unwrap_or(0)
            };
            let stages = stages
                .iter()
                .map(|(name, ms)| format!("\"{name}\":{ms}"))
                .collect::<Vec<_>>()
                .join(",");
            println!(
                "E2E {{\"stages\":{{{stages}}},\"active_ms\":{active},\"first_graphics_ms\":{},\
                 \"frames\":{},\"latency_p50_us\":{},\"latency_p95_us\":{},\"session_ms\":{},\
                 \"ended\":\"{}\"}}",
                first_graphics.unwrap_or(0),
                latencies.len(),
                pct(50),
                pct(95),
                start.elapsed().as_millis(),
                ended.replace('"', "'"),
            );
            assert!(first_graphics.is_some(), "no graphics update arrived");
        })
        .await
    }

    /// Issue #554: asked for `bpp` with no Surface Commands to fall back on, the VM paints the
    /// desktop in bitmap updates and the session paints it. `JUSTRDP_SESSION_CAPTURE_FILE`
    /// records the bytes the codec corpus is carved from.
    async fn bitmap_updates_paint_the_desktop_at(vm: vm::Vm, bpp: u16) {
        let tag = format!("#554 bitmap updates at {bpp} bpp");
        let (frames, colours) =
            corpus_session(vm, bitmap_updates_at_depth(bpp), Default::default(), &tag).await;
        eprintln!("{tag}: {frames} frames, {colours} distinct colours");
        assert!(
            colours > 16,
            "{tag}: the desktop was not painted ({colours} colours)"
        );
    }

    #[tokio::test]
    #[ignore = "requires the live RDP test VM at 192.168.136.136:3389 and JUSTRDP_TEST_* env vars"]
    async fn bitmap_updates_at_32_bpp_paint_the_desktop_on_the_real_vm() {
        with_vm_session(|vm| bitmap_updates_paint_the_desktop_at(vm, 32)).await
    }

    #[tokio::test]
    #[ignore = "requires the live RDP test VM at 192.168.136.136:3389 and JUSTRDP_TEST_* env vars"]
    async fn bitmap_updates_at_24_bpp_paint_the_desktop_on_the_real_vm() {
        with_vm_session(|vm| bitmap_updates_paint_the_desktop_at(vm, 24)).await
    }

    #[tokio::test]
    #[ignore = "requires the live RDP test VM at 192.168.136.136:3389 and JUSTRDP_TEST_* env vars"]
    async fn bitmap_updates_at_15_bpp_paint_the_desktop_on_the_real_vm() {
        with_vm_session(|vm| bitmap_updates_paint_the_desktop_at(vm, 15)).await
    }

    #[tokio::test]
    #[ignore = "requires the live RDP test VM at 192.168.136.136:3389 and JUSTRDP_TEST_* env vars"]
    async fn bitmap_updates_at_8_bpp_paint_the_desktop_on_the_real_vm() {
        with_vm_session(|vm| bitmap_updates_paint_the_desktop_at(vm, 8)).await
    }

    /// Issue #554: the same driven session over the Graphics Pipeline, for the zgfx corpus.
    /// `JUSTRDP_SESSION_CAPTURE_FILE` records the bytes it is carved from.
    #[tokio::test]
    #[ignore = "requires the live RDP test VM at 192.168.136.136:3389 and JUSTRDP_TEST_* env vars"]
    async fn a_driven_egfx_session_paints_the_desktop_on_the_real_vm() {
        with_vm_session(|vm| async move {
            let tag = "#554 EGFX";
            let (frames, colours) =
                corpus_session(vm, test_config(), Default::default(), tag).await;
            eprintln!("{tag}: {frames} frames, {colours} distinct colours");
            assert!(
                colours > 16,
                "{tag}: the desktop was not painted ({colours} colours)"
            );
        })
        .await
    }

    /// Issue #554: advertising only 8 and 8.1 with `THINCLIENT`, the VM paints in RemoteFX
    /// (`CODECID_CAVIDEO`) in place of RemoteFX Progressive, and every RemoteFX payload decodes
    /// (#558). `JUSTRDP_SESSION_CAPTURE_FILE` records the bytes the RemoteFX corpus is carved from.
    #[tokio::test]
    #[traced_test]
    #[ignore = "requires the live RDP test VM at 192.168.136.136:3389 and JUSTRDP_TEST_* env vars"]
    async fn a_driven_thin_client_egfx_session_paints_the_desktop_on_the_real_vm() {
        with_vm_session(|vm| async move {
            let tag = "#554 EGFX thin client";
            let egfx = justrdp::EgfxConfig {
                versions: Some(vec![
                    justrdp_pdu::egfx::CAPVERSION_8,
                    justrdp_pdu::egfx::CAPVERSION_8_1,
                ]),
                cache: justrdp::EgfxCacheMode::ThinClient,
                ..justrdp::EgfxConfig::default()
            };
            let (frames, colours) = corpus_session(vm, test_config(), egfx, tag).await;
            eprintln!("{tag}: {frames} frames, {colours} distinct colours");
            assert!(
                colours > 16,
                "{tag}: the desktop was not painted ({colours} colours)"
            );
            assert!(
                logs_contain("codec_id=3"),
                "{tag}: no RemoteFX WireToSurface1 arrived"
            );
            assert!(
                !logs_contain("RemoteFX WTS1 decode failed"),
                "{tag}: a RemoteFX payload was skipped"
            );
        })
        .await
    }

    /// Real-VM differential test (gate #6 fix note 3): capture live bitmap rectangles from
    /// the server and decode the identical bytes with both our codecs and ironrdp-graphics,
    /// asserting byte-identical pixels. The VM delivers them as fast-path updates — the
    /// `TS_BITMAP_DATA` payload inside is the same structure slow-path updates carry
    /// (MS-RDPBCGR 2.2.9.1.1.3.1.2.2), as recorded in the gate verdict.
    #[tokio::test]
    #[ignore = "requires the live RDP test VM at 192.168.136.136:3389 and JUSTRDP_TEST_* env vars"]
    async fn captured_bitmap_rectangles_decode_identically_in_ironrdp() {
        with_vm_session(|vm| async move {
            // Without Surface Commands and Bitmap Codecs the server falls back to bitmap updates,
            // which are this test's subject (#150).
            let mut config = legacy_graphics_config();
            config.capabilities.retain(|set| {
                !matches!(
                    set,
                    justrdp_pdu::capability::CapabilitySet::SurfaceCommands(_)
                        | justrdp_pdu::capability::CapabilitySet::BitmapCodecs(_)
                )
            });
            let outcome = vm.connect(config).await;
            let mut stream = outcome.stream;
            let mut inbox = outcome.activation.leftover;
            let mut buf = [0u8; 16384];

            // Capture compressed rectangles straight off the wire, reassembling fragmented
            // fast-path bitmap updates (large compressed bitmaps are exactly the ones servers
            // fragment).
            let mut captured: Vec<justrdp_pdu::update::BitmapData> = Vec::new();
            let mut fragment: Vec<u8> = Vec::new();
            let mut total_rects = 0usize;
            let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
            'capture: while captured.len() < 32 {
                while let Some(&first) = inbox.first() {
                    let len = if justrdp_pdu::fastpath::is_fastpath(first) {
                        justrdp_pdu::fastpath::frame_len(&inbox)
                    } else {
                        justrdp_pdu::tpkt::frame_len(&inbox)
                    };
                    let len = match len {
                        Ok(n) if inbox.len() >= n => n,
                        _ => break,
                    };
                    let frame: Vec<u8> = inbox.drain(..len).collect();
                    if !justrdp_pdu::fastpath::is_fastpath(first) {
                        continue;
                    }
                    for section in justrdp_pdu::fastpath::decode_updates(&frame).unwrap() {
                        if section.code != justrdp_pdu::fastpath::FP_UPDATE_BITMAP {
                            continue;
                        }
                        // Reassemble fragmented updates too — large (compressed) bitmaps are
                        // exactly the ones servers fragment.
                        let complete: Option<Vec<u8>> = match section.fragmentation {
                            justrdp_pdu::fastpath::FP_FRAGMENT_SINGLE => {
                                Some(section.data.to_vec())
                            }
                            justrdp_pdu::fastpath::FP_FRAGMENT_FIRST => {
                                fragment = section.data.to_vec();
                                None
                            }
                            _ => {
                                fragment.extend_from_slice(section.data);
                                if section.fragmentation == justrdp_pdu::fastpath::FP_FRAGMENT_LAST
                                {
                                    Some(std::mem::take(&mut fragment))
                                } else {
                                    None
                                }
                            }
                        };
                        let Some(data) = complete else { continue };
                        let mut cur = justrdp_pdu::cursor::ReadCursor::new(&data, "capture");
                        cur.read_u16_le().unwrap(); // updateType
                        let update = justrdp_pdu::update::BitmapUpdate::decode(&mut cur)
                            .expect("captured bitmap update decodes");
                        for rect in update.rectangles {
                            total_rects += 1;
                            if rect.compressed {
                                captured.push(rect);
                            }
                        }
                    }
                }
                match tokio::time::timeout_at(deadline, stream.read(&mut buf)).await {
                    Ok(Ok(n)) if n > 0 => inbox.extend_from_slice(&buf[..n]),
                    _ => break 'capture,
                }
            }
            eprintln!(
                "captured {} compressed rectangles from the live server ({total_rects} total)",
                captured.len()
            );
            assert!(
                captured.len() >= 4,
                "expected the server to produce compressed bitmap rectangles to capture"
            );

            for (i, rect) in captured.iter().enumerate() {
                let (w, h) = (usize::from(rect.width), usize::from(rect.height));
                if rect.bits_per_pixel == 32 {
                    let ours = justrdp_codecs::planar::decompress(&rect.data, w, h)
                        .unwrap_or_else(|e| panic!("rect {i}: ours failed: {e}"));
                    let mut theirs = Vec::new();
                    ironrdp_graphics::rdp6::BitmapStreamDecoder::default()
                        .decode_bitmap_stream_to_rgb24(&rect.data, &mut theirs, w, h)
                        .unwrap_or_else(|e| panic!("rect {i}: oracle failed: {e:?}"));
                    let ours_rgb: Vec<u8> = ours
                        .as_chunks::<3>()
                        .0
                        .iter()
                        .flat_map(|bgr| [bgr[2], bgr[1], bgr[0]])
                        .collect();
                    assert_eq!(ours_rgb, theirs, "rect {i} ({w}x{h} planar) diverged");
                } else {
                    let ours =
                        justrdp_codecs::rle::decompress(&rect.data, w, h, rect.bits_per_pixel)
                            .unwrap_or_else(|e| panic!("rect {i}: ours failed: {e}"));
                    let mut theirs = Vec::new();
                    ironrdp_graphics::rle::decompress(
                        &rect.data,
                        &mut theirs,
                        w,
                        h,
                        usize::from(rect.bits_per_pixel),
                    )
                    .unwrap_or_else(|e| panic!("rect {i}: oracle failed: {e:?}"));
                    assert_eq!(
                        ours, theirs,
                        "rect {i} ({w}x{h} @ {} bpp RLE) diverged",
                        rect.bits_per_pixel
                    );
                }
            }
            eprintln!(
                "all {} captured rectangles byte-identical in both stacks",
                captured.len()
            );
        })
        .await
    }

    /// Assemble the [`justrdp::SessionConfig`] from a connect outcome, the server's part through
    /// [`justrdp::ServerAnnouncement::from_capabilities`].
    fn session_config_from(
        outcome: &ConnectOutcome,
        capabilities: Vec<justrdp_pdu::capability::CapabilitySet>,
    ) -> justrdp::SessionConfig {
        justrdp::SessionConfig {
            user_channel_id: outcome.mcs.user_channel_id,
            io_channel_id: outcome.mcs.io_channel_id,
            share_id: outcome.activation.share_id,
            desktop_size: outcome.activation.desktop_size,
            capabilities,
            server: justrdp::ServerAnnouncement::from_capabilities(
                &outcome.activation.server_capabilities,
            ),
            drdynvc_channel_id: outcome
                .mcs
                .static_channels
                .iter()
                .find(|c| c.name == "drdynvc")
                .map(|c| c.id),
            static_channels: outcome.mcs.static_channels.clone(),
            dynamic_channels: Vec::new(),
            egfx: Default::default(),
            persistent_bitmaps: outcome.activation.persistent_bitmaps.clone(),
        }
    }

    /// Real-VM acceptance test for slice-6: connect to session-active, run the session loop,
    /// and verify the first decoded frames actually render the desktop — at least one
    /// FrameUpdate arrives, most of the screen gets painted, and the framebuffer is visibly
    /// not monochrome (taskbar/wallpaper/icons produce many distinct colors). A PPM dump of
    /// the framebuffer is written to the temp directory for human visual confirmation.
    #[tokio::test]
    #[ignore = "requires the live RDP test VM at 192.168.136.136:3389 and JUSTRDP_TEST_* env vars"]
    async fn first_frames_render_the_desktop_against_real_vm() {
        with_vm_session(|vm| async move {
            let config = legacy_graphics_config();
            let session_capabilities = config.capabilities.clone();
            let outcome = vm.connect(config).await;

            let mut machine = SessionStateMachine::new(
                session_config_from(&outcome, session_capabilities),
                outcome.activation.leftover,
            )
            .expect("the test desktop size is within MAX_DESKTOP_DIM");
            let mut stream = outcome.stream;

            // Let the session run for a few seconds: the server paints the full desktop right
            // after activation. The timeout is the expected exit (a session never ends itself).
            let mut frames = 0usize;
            let mut covered: u64 = 0;
            let ended = tokio::time::timeout(
                Duration::from_secs(8),
                run_session(
                    &mut stream,
                    &mut machine,
                    |frame, _fb| {
                        frames += 1;
                        covered += u64::from(frame.width) * u64::from(frame.height);
                    },
                    |_| {},
                ),
            )
            .await;
            if let Ok(result) = ended {
                result.expect("session failed before the observation window closed");
                panic!("server closed the session unexpectedly early");
            }

            let fb = machine.framebuffer();
            let total = u64::from(fb.width()) * u64::from(fb.height());
            eprintln!(
                "frames={frames} covered={covered}px of {total}px ({}x{})",
                fb.width(),
                fb.height()
            );
            assert!(frames >= 1, "no FrameUpdate was emitted");
            assert!(
                covered >= total / 2,
                "expected at least half the desktop painted, got {covered} of {total}"
            );

            // Monochrome output would mean the decode silently produced garbage.
            let mut distinct = std::collections::HashSet::new();
            for px in fb.pixels().as_chunks::<4>().0 {
                distinct.insert([px[0], px[1], px[2]]);
                if distinct.len() > 16 {
                    break;
                }
            }
            assert!(
                distinct.len() > 16,
                "framebuffer is near-monochrome ({} colors) — decode likely broken",
                distinct.len()
            );

            // Visual confirmation artifact (open with any image viewer).
            let path = std::env::temp_dir().join("justrdp-slice6-first-frame.ppm");
            let mut ppm = format!("P6\n{} {}\n255\n", fb.width(), fb.height()).into_bytes();
            for px in fb.pixels().as_chunks::<4>().0 {
                ppm.extend_from_slice(&px[..3]);
            }
            std::fs::write(&path, ppm).expect("write the visual dump");
            eprintln!("visual dump for confirmation: {}", path.display());
        })
        .await
    }

    /// The real-VM harness (issue #182) — **the only way a test reaches the test VM**.
    ///
    /// Every `#[ignore]`d VM test runs its body inside [`with_vm_session`], or
    /// [`with_vm_session_on`] for a VM other than the main one, which owns the three things a
    /// session needs and exports none of them: each VM's address, the credentials, and each VM's
    /// process-wide serialisation lock. A test that tried to call [`connect_danger`] itself
    /// would have no server to name and no account to name it with, so "go through the harness"
    /// is enforced by construction rather than by review.
    ///
    /// It exists because the suite previously shared one Windows session across all twelve tests
    /// and never tore it down. Each connect reattaches to the previous test's *disconnected*
    /// session, so a window one test opened was still open for the next one — and the failure did
    /// not look like that. One leftover Notepad made `logoff_…` stall on Windows' *"close N apps
    /// and sign out"* screen, and that modal then swallowed the input of every later test: one
    /// leftover window read as three or four independent bugs, and the failing set moved between
    /// runs.
    /// The in-memory host the drive tests redirect: drives by `device_id`, each a tree of
    /// paths and what its files hold, answering every `DriveRequest` as a file system would.
    mod drive_host {
        use justrdp::rdpdr::{
            DeviceRedirection, DirectoryEntry, Disposition, DriveRequest, FileInformation,
            OpenKind, Opened, RespondError, VolumeInformation, WriteOffset,
        };
        use justrdp_pdu::rdpdr::FILE_ATTRIBUTE_DIRECTORY;
        use std::collections::HashMap;

        const STATUS_END_OF_FILE: u32 = 0xC000_0011;
        const STATUS_OBJECT_NAME_NOT_FOUND: u32 = 0xC000_0034;
        const STATUS_NOT_A_DIRECTORY: u32 = 0xC000_0103;
        const STATUS_OBJECT_NAME_COLLISION: u32 = 0xC000_0035;
        const STATUS_OBJECT_PATH_NOT_FOUND: u32 = 0xC000_003A;
        const STATUS_FILE_IS_A_DIRECTORY: u32 = 0xC000_00BA;
        const STATUS_DIRECTORY_NOT_EMPTY: u32 = 0xC000_0101;
        const STATUS_MEDIA_WRITE_PROTECTED: u32 = 0xC000_00A2;
        /// `FILE_WRITE_DATA`, `FILE_APPEND_DATA`, `FILE_WRITE_ATTRIBUTES`, `DELETE` and
        /// `GENERIC_WRITE`: access a read-only drive refuses.
        const WRITE_ACCESS: u32 =
            0x0000_0002 | 0x0000_0004 | 0x0000_0100 | 0x0001_0000 | 0x4000_0000;
        /// 2026-01-01 as a FILETIME.
        const T: u64 = 134_116_992_000_000_000;

        pub(super) fn at(size: u64, directory: bool) -> FileInformation {
            FileInformation {
                creation_time: T,
                last_access_time: T,
                last_write_time: T,
                change_time: T,
                end_of_file: size,
                allocation_size: size.div_ceil(4096) * 4096,
                attributes: if directory {
                    FILE_ATTRIBUTE_DIRECTORY
                } else {
                    0x20
                },
            }
        }

        /// One drive the host redirects: its tree, what its files hold, and whether it refuses
        /// every change.
        pub(super) struct HostDrive {
            pub(super) read_only: bool,
            pub(super) tree: HashMap<Vec<String>, FileInformation>,
            pub(super) contents: HashMap<Vec<String>, Vec<u8>>,
        }

        /// The test's host: its drives by `device_id`, its open files, and what the server asked.
        #[derive(Default)]
        pub(super) struct Host {
            pub(super) drives: HashMap<u32, HostDrive>,
            open: HashMap<u32, (u32, Vec<String>)>,
            pub(super) reads: Vec<(u64, u32)>,
            pub(super) writes: Vec<(WriteOffset, usize)>,
            pub(super) sets: Vec<String>,
        }

        impl Host {
            pub(super) fn answer(
                &mut self,
                redirection: &mut DeviceRedirection,
                completion_id: u32,
                device_id: u32,
                request: DriveRequest,
                volume: &VolumeInformation,
            ) -> Result<Vec<u8>, RespondError> {
                let drive = self.drives.get_mut(&device_id).expect("an announced drive");
                let path_of = |open: &HashMap<u32, (u32, Vec<String>)>, file_id| {
                    open.get(&file_id)
                        .map(|(_, p)| p.clone())
                        .expect("an open file")
                };
                match request {
                    DriveRequest::Open {
                        file_id,
                        path,
                        kind,
                        disposition,
                        desired_access,
                        delete_on_close,
                    } => {
                        let exists = drive.tree.get(&path).copied();
                        let mutates = match disposition {
                            Disposition::Open => false,
                            Disposition::OpenIf => exists.is_none(),
                            _ => true,
                        } || desired_access & WRITE_ACCESS != 0
                            || delete_on_close;
                        let answer = match exists {
                            _ if drive.read_only && mutates => Err(STATUS_MEDIA_WRITE_PROTECTED),
                            Some(info) if kind == OpenKind::Directory && !info.is_directory() => {
                                Err(STATUS_NOT_A_DIRECTORY)
                            }
                            Some(info) if kind == OpenKind::File && info.is_directory() => {
                                Err(STATUS_FILE_IS_A_DIRECTORY)
                            }
                            Some(_) if disposition == Disposition::Create => {
                                Err(STATUS_OBJECT_NAME_COLLISION)
                            }
                            Some(info) => {
                                if !info.is_directory()
                                    && matches!(
                                        disposition,
                                        Disposition::Supersede
                                            | Disposition::Overwrite
                                            | Disposition::OverwriteIf
                                    )
                                {
                                    drive.contents.insert(path.clone(), Vec::new());
                                    drive.tree.insert(path.clone(), at(0, false));
                                }
                                Ok(if info.is_directory() {
                                    Opened::Directory
                                } else {
                                    Opened::File
                                })
                            }
                            None if matches!(
                                disposition,
                                Disposition::Open | Disposition::Overwrite
                            ) =>
                            {
                                Err(STATUS_OBJECT_NAME_NOT_FOUND)
                            }
                            None if !drive
                                .tree
                                .get(&path[..path.len().saturating_sub(1)])
                                .is_some_and(FileInformation::is_directory) =>
                            {
                                Err(STATUS_OBJECT_PATH_NOT_FOUND)
                            }
                            None => {
                                let directory = kind == OpenKind::Directory;
                                drive.tree.insert(path.clone(), at(0, directory));
                                if !directory {
                                    drive.contents.insert(path.clone(), Vec::new());
                                }
                                Ok(if directory {
                                    Opened::Directory
                                } else {
                                    Opened::File
                                })
                            }
                        };
                        if answer.is_ok() {
                            self.open.insert(file_id, (device_id, path));
                        }
                        redirection.respond_open(completion_id, answer)
                    }
                    DriveRequest::Read {
                        file_id,
                        offset,
                        length,
                    } => {
                        self.reads.push((offset, length));
                        let path = path_of(&self.open, file_id);
                        let data = drive
                            .contents
                            .get(&path)
                            .ok_or(STATUS_OBJECT_NAME_NOT_FOUND)
                            .and_then(|data| {
                                let from = usize::try_from(offset)
                                    .ok()
                                    .filter(|&from| from < data.len())
                                    .ok_or(STATUS_END_OF_FILE)?;
                                let to = data.len().min(from + length as usize);
                                Ok(&data[from..to])
                            });
                        redirection.respond_read(completion_id, data)
                    }
                    DriveRequest::Write {
                        file_id,
                        offset,
                        data,
                    } => {
                        self.writes.push((offset, data.len()));
                        if drive.read_only {
                            return redirection
                                .respond_write(completion_id, Err(STATUS_MEDIA_WRITE_PROTECTED));
                        }
                        let path = path_of(&self.open, file_id);
                        let content = drive.contents.entry(path.clone()).or_default();
                        let from = match offset {
                            WriteOffset::At(offset) => offset as usize,
                            WriteOffset::Append => content.len(),
                        };
                        if content.len() < from + data.len() {
                            content.resize(from + data.len(), 0);
                        }
                        content[from..from + data.len()].copy_from_slice(&data);
                        let size = content.len() as u64;
                        drive.tree.insert(path, at(size, false));
                        redirection.respond_write(completion_id, Ok(data.len() as u32))
                    }
                    DriveRequest::SetEndOfFile { file_id, size }
                    | DriveRequest::SetAllocationSize { file_id, size } => {
                        let end_of_file = matches!(request, DriveRequest::SetEndOfFile { .. });
                        self.sets.push(format!(
                            "{} {size}",
                            if end_of_file {
                                "end of file"
                            } else {
                                "allocation"
                            }
                        ));
                        if drive.read_only {
                            return redirection
                                .respond_set(completion_id, Err(STATUS_MEDIA_WRITE_PROTECTED));
                        }
                        if end_of_file {
                            let path = path_of(&self.open, file_id);
                            drive
                                .contents
                                .entry(path.clone())
                                .or_default()
                                .resize(size as usize, 0);
                            drive.tree.insert(path, at(size, false));
                        }
                        redirection.respond_set(completion_id, Ok(()))
                    }
                    DriveRequest::SetBasic { info, .. } => {
                        self.sets.push(format!("basic {info:?}"));
                        let answer = if drive.read_only {
                            Err(STATUS_MEDIA_WRITE_PROTECTED)
                        } else {
                            Ok(())
                        };
                        redirection.respond_set(completion_id, answer)
                    }
                    DriveRequest::Rename {
                        file_id,
                        path: to,
                        replace_if_exists,
                    } => {
                        self.sets
                            .push(format!("rename to {to:?} replace {replace_if_exists}"));
                        let from = path_of(&self.open, file_id);
                        let parent_exists = drive
                            .tree
                            .get(&to[..to.len() - 1])
                            .is_some_and(FileInformation::is_directory);
                        let answer = if drive.read_only {
                            Err(STATUS_MEDIA_WRITE_PROTECTED)
                        } else if drive.tree.contains_key(&to) && !replace_if_exists {
                            Err(STATUS_OBJECT_NAME_COLLISION)
                        } else if !parent_exists {
                            Err(STATUS_OBJECT_PATH_NOT_FOUND)
                        } else {
                            let moved = |p: &Vec<String>| {
                                p.starts_with(&from).then(|| {
                                    let mut q = to.clone();
                                    q.extend_from_slice(&p[from.len()..]);
                                    q
                                })
                            };
                            drive.tree = std::mem::take(&mut drive.tree)
                                .into_iter()
                                .map(|(p, i)| (moved(&p).unwrap_or(p), i))
                                .collect();
                            drive.contents = std::mem::take(&mut drive.contents)
                                .into_iter()
                                .map(|(p, c)| (moved(&p).unwrap_or(p), c))
                                .collect();
                            for (_, p) in self.open.values_mut() {
                                if let Some(q) = moved(p) {
                                    *p = q;
                                }
                            }
                            Ok(())
                        };
                        redirection.respond_set(completion_id, answer)
                    }
                    DriveRequest::Delete { file_id, delete } => {
                        self.sets.push(format!("delete {delete}"));
                        let path = path_of(&self.open, file_id);
                        let answer = if drive.read_only {
                            Err(STATUS_MEDIA_WRITE_PROTECTED)
                        } else if delete
                            && drive
                                .tree
                                .keys()
                                .any(|p| p.len() > path.len() && p.starts_with(&path))
                        {
                            Err(STATUS_DIRECTORY_NOT_EMPTY)
                        } else {
                            Ok(())
                        };
                        redirection.respond_set(completion_id, answer)
                    }
                    DriveRequest::QueryVolume => {
                        redirection.respond_volume(completion_id, Ok(volume))
                    }
                    DriveRequest::QueryInformation { file_id } => {
                        let path = path_of(&self.open, file_id);
                        redirection.respond_information(
                            completion_id,
                            drive.tree.get(&path).ok_or(STATUS_OBJECT_NAME_NOT_FOUND),
                        )
                    }
                    DriveRequest::ListDirectory { path, .. } => {
                        let entries = drive
                            .tree
                            .iter()
                            .filter(|(p, _)| {
                                p.len() == path.len() + 1 && p[..path.len()] == path[..]
                            })
                            .map(|(p, info)| DirectoryEntry {
                                name: p[path.len()].clone(),
                                info: *info,
                            })
                            .collect();
                        redirection.respond_listing(completion_id, Ok(entries))
                    }
                }
            }

            /// A file closed: forget it, and delete it and what is below it when asked.
            pub(super) fn closed(&mut self, file_id: u32, delete: bool) {
                let Some((device_id, path)) = self.open.remove(&file_id) else {
                    return;
                };
                if delete {
                    let drive = self.drives.get_mut(&device_id).expect("an announced drive");
                    drive.tree.retain(|p, _| !p.starts_with(&path));
                    drive.contents.retain(|p, _| !p.starts_with(&path));
                }
            }
        }
    }

    mod vm {
        use super::*;
        use std::any::Any;
        use std::future::Future;
        use std::panic::AssertUnwindSafe;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::task::Poll;

        /// The test VM, Windows Server 2019. Deliberately private: see the module docs.
        const VM_ADDR: &str = "192.168.136.136:3389";

        /// The audio input VM, a Windows 11 Enterprise evaluation.
        const AUDIO_INPUT_VM_ADDR: &str = "192.168.136.163:3389";

        /// The GDI orders VM, Windows Server 2008 R2.
        const GDI_ORDERS_VM_ADDR: &str = "192.168.136.167:3389";

        /// Which VM a test drives. Each is its own Windows session, so each has its own lock.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub(super) enum Target {
            /// [`VM_ADDR`], which every test drives unless it names another.
            Main,
            /// [`AUDIO_INPUT_VM_ADDR`].
            AudioInput,
            /// [`GDI_ORDERS_VM_ADDR`].
            GdiOrders,
        }

        impl Target {
            /// The VM the main suite drives: [`Target::Main`], or the server named by
            /// `JUSTRDP_TEST_SERVER` (`ws2019`, `ws2008r2`, `win11`), so the suite can run
            /// against each row of the interop matrix.
            fn from_env() -> Target {
                match std::env::var("JUSTRDP_TEST_SERVER").as_deref() {
                    Err(std::env::VarError::NotPresent) | Ok("ws2019") => Target::Main,
                    Ok("ws2008r2") => Target::GdiOrders,
                    Ok("win11") => Target::AudioInput,
                    other => {
                        panic!("JUSTRDP_TEST_SERVER is ws2019, ws2008r2 or win11, not {other:?}")
                    }
                }
            }

            fn addr(self) -> &'static str {
                match self {
                    Target::Main => VM_ADDR,
                    Target::AudioInput => AUDIO_INPUT_VM_ADDR,
                    Target::GdiOrders => GDI_ORDERS_VM_ADDR,
                }
            }

            fn lock(self) -> &'static tokio::sync::Mutex<()> {
                match self {
                    Target::Main => &VM_SESSION,
                    Target::AudioInput => &AUDIO_INPUT_VM_SESSION,
                    Target::GdiOrders => &GDI_ORDERS_VM_SESSION,
                }
            }

            /// The command the teardown types into the Start menu to sign the session out.
            fn sign_out(self) -> &'static str {
                match self {
                    Target::Main | Target::GdiOrders => SIGN_OUT,
                    Target::AudioInput => "logoff",
                }
            }
        }

        /// All real-VM tests on the main VM drive the same Windows session, so they must not
        /// overlap: a
        /// concurrent logon with the same account takes the session over and kicks the other
        /// test mid-run.
        ///
        /// This lock is **not** what `--test-threads=1` used to provide. A static
        /// `tokio::sync::Mutex` already serialises across the separate current-thread runtimes
        /// `#[tokio::test]` builds (measured: six tests holding a 300 ms critical section never
        /// overlap and take 1.85 s in total). What running in parallel actually changed was the
        /// *order* tests acquired it in — and an order-dependent suite is what the teardown
        /// below exists to abolish.
        static VM_SESSION: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

        /// [`VM_SESSION`] for [`AUDIO_INPUT_VM_ADDR`].
        static AUDIO_INPUT_VM_SESSION: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

        /// [`VM_SESSION`] for [`GDI_ORDERS_VM_ADDR`].
        static GDI_ORDERS_VM_SESSION: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

        /// Credentials from the environment, so none is committed to the repo.
        fn credentials() -> Credentials {
            Credentials {
                username: std::env::var("JUSTRDP_TEST_USERNAME")
                    .expect("set JUSTRDP_TEST_USERNAME"),
                password: std::env::var("JUSTRDP_TEST_PASSWORD")
                    .expect("set JUSTRDP_TEST_PASSWORD")
                    .into(),
                domain: std::env::var("JUSTRDP_TEST_DOMAIN").ok(),
            }
        }

        /// A claim on the test VM, handed to the body of [`with_vm_session`]. Holding one means
        /// the lock is held and the desktop will be tidied afterwards.
        pub(super) struct Vm {
            target: Target,
        }

        impl Vm {
            /// The VM's address — for a test that must interpose something (a proxy) in front
            /// of it. An address alone reaches no session; the credentials stay in here.
            pub(super) fn addr(&self) -> SocketAddr {
                self.target
                    .addr()
                    .parse()
                    .expect("the VM address is a literal")
            }

            /// Connect and require session-active.
            pub(super) async fn connect(&self, config: ConnectConfig) -> ConnectOutcome {
                self.try_connect_through(self.addr(), config, |_| {})
                    .await
                    .expect("connect should reach session-active")
            }

            /// [`Vm::connect`] through `addr` rather than straight at the VM — for the
            /// severed-transport test, which dials its own kill-switch proxy.
            pub(super) async fn connect_through(
                &self,
                addr: SocketAddr,
                config: ConnectConfig,
            ) -> ConnectOutcome {
                self.try_connect_through(addr, config, |_| {})
                    .await
                    .expect("connect should reach session-active")
            }

            /// Connect, reporting each stage as it is entered, and surface the failure rather
            /// than panicking — the stage-sequence acceptance test asserts on both.
            pub(super) async fn try_connect(
                &self,
                config: ConnectConfig,
                on_stage: impl FnMut(&str),
            ) -> Result<ConnectOutcome, ConnectFailure> {
                self.try_connect_through(self.addr(), config, on_stage)
                    .await
            }

            pub(super) async fn try_connect_with_options(
                &self,
                config: ConnectConfig,
                on_stage: impl FnMut(&str),
                options: ConnectOptions,
            ) -> Result<ConnectOutcome, ConnectFailure> {
                connect_with_options(self.addr(), config, credentials(), on_stage, options).await
            }

            async fn try_connect_through(
                &self,
                addr: SocketAddr,
                config: ConnectConfig,
                on_stage: impl FnMut(&str),
            ) -> Result<ConnectOutcome, ConnectFailure> {
                connect_danger(addr, config, credentials(), on_stage).await
            }
        }

        /// How long the frame stream must stay quiet before the desktop counts as painted.
        const DESKTOP_QUIET: Duration = Duration::from_secs(2);
        /// How long a desktop gets to paint and settle before it is declared absent. Measured
        /// at 4–8 s on this VM's cold logon, so this is ~6x headroom rather than a guess.
        pub(super) const DESKTOP_DEADLINE: Duration = Duration::from_secs(45);
        /// How long the teardown's reattach gets for its first paint: Windows 11 has been
        /// measured silent for 60 s after a session dropped early in its logon (#540).
        const TEARDOWN_DESKTOP_DEADLINE: Duration = Duration::from_secs(90);
        /// How long one synthesised step gets to draw something before it is retried.
        const STEP_ACK: Duration = Duration::from_secs(5);
        /// How many times the Start button is re-clicked before the shell is declared absent.
        const START_ATTEMPTS: usize = 6;
        /// How long a menu or a search result gets to *finish* drawing. Shorter than
        /// [`DESKTOP_DEADLINE`] because something is already known to be painting by then.
        pub(super) const MENU_DEADLINE: Duration = Duration::from_secs(15);
        /// How long each step of a sign-out typed without acknowledgements waits before the
        /// next.
        const BLIND_STEP: Duration = Duration::from_secs(3);

        /// Wait until the server has painted *something* and then gone quiet for
        /// [`DESKTOP_QUIET`]; returns the frame count it settled at.
        ///
        /// The `> 0` half is the whole point, and it is not defensive padding. Every VM test
        /// spun on "the frame count stopped changing", which is trivially true **before the
        /// first frame ever arrives** — so on the cold logon that #197's teardown introduced,
        /// the loop fell straight through and the body drove a desktop that had not painted.
        /// Three of the five copies carried the guard; of the two that did not, one is the
        /// test #198 records as typing `notepad` into a shell that was not up, and the other
        /// escaped only because it drives the Apps key rather than the Start menu — it needs
        /// no shell, so it never had to notice.
        pub(super) async fn await_desktop(
            frames: &AtomicUsize,
            deadline: Duration,
        ) -> Result<usize, String> {
            let start = tokio::time::Instant::now();
            let mut last = frames.load(Ordering::SeqCst);
            loop {
                tokio::time::sleep(DESKTOP_QUIET).await;
                let now = frames.load(Ordering::SeqCst);
                if now == last && now > 0 {
                    return Ok(now);
                }
                if start.elapsed() > deadline {
                    return Err(format!(
                        "the desktop never painted and settled within {deadline:?} ({now} frames)"
                    ));
                }
                last = now;
            }
        }

        /// Wait until at least `want` pixels are non-black.
        ///
        /// [`await_desktop`] answers *"the screen stopped changing"*. A test that measures how
        /// much of the desktop got assembled needs *"the screen is painted"*, and on a slow
        /// logon the first is true well before the second: painting pauses while the shell is
        /// still putting the desktop together. Measured on this VM, same code both times —
        /// alone the assembly test saw 36 payloads / 5429 tiles / 1 023 562 lit px; run
        /// back-to-back in the suite, 15–19 payloads / ~750 tiles / ~7 400 lit. It was not
        /// receiving a broken desktop, it was measuring one that had not arrived.
        ///
        /// Sharing the threshold with the assertion is the point, and it is the same shape as
        /// [`start_menu_run`] returning the counts slice-7 asserts on: the wait and the claim
        /// are one measurement, so they cannot drift apart and the wait cannot silently become
        /// weaker than the thing it guards.
        pub(super) async fn await_painted(
            lit: &AtomicUsize,
            want: usize,
            deadline: Duration,
        ) -> Result<usize, String> {
            let start = tokio::time::Instant::now();
            loop {
                let now = lit.load(Ordering::SeqCst);
                if now >= want {
                    return Ok(now);
                }
                if start.elapsed() > deadline {
                    return Err(format!(
                        "the desktop never painted more than {now} px within {deadline:?} \
                         (wanted {want})"
                    ));
                }
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
        }

        /// Count the non-black pixels of `fb`. Cheap enough to run on a sampled frame, not on
        /// every one: a 1280x800 scan is ~1 ms.
        pub(super) fn lit_pixels(fb: &Framebuffer) -> usize {
            fb.pixels()
                .as_chunks::<4>()
                .0
                .iter()
                .filter(|px| px[..3].iter().any(|&b| b != 0))
                .count()
        }

        /// True when the frame count rises above `from` within `within` — the acknowledgement
        /// that a synthesised step reached something that draws.
        async fn painted_since(frames: &AtomicUsize, from: usize, within: Duration) -> bool {
            let start = tokio::time::Instant::now();
            while start.elapsed() < within {
                if frames.load(Ordering::SeqCst) > from {
                    return true;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            false
        }

        /// Side of the one-colour light square a point must sit in to count as inside an edit
        /// area.
        const EDIT_AREA_PROBE: usize = 120;
        /// The darkest channel an edit area's colour may have: white on WS2019, (249, 249, 249)
        /// in Windows 11's Notepad.
        const EDIT_AREA_LIGHTEST: u8 = 0xF0;

        /// A point inside the edit area of the window on screen, read from an RGBA8888
        /// framebuffer: the midpoint of every position where an [`EDIT_AREA_PROBE`]-sided square
        /// is one light colour. `None` when no such square exists or the midpoint is not one of
        /// them.
        pub(super) fn edit_area_point(rgba: &[u8], width: u16, height: u16) -> Option<(u16, u16)> {
            let (w, h) = (usize::from(width), usize::from(height));
            let half = EDIT_AREA_PROBE / 2;
            let px = |x: usize, y: usize| rgba.get((y * w + x) * 4..(y * w + x) * 4 + 3);
            let clear = |cx: usize, cy: usize| {
                let Some(colour) = px(cx - half, cy - half) else {
                    return false;
                };
                colour.iter().all(|&c| c >= EDIT_AREA_LIGHTEST)
                    && (cy - half..cy + half).step_by(4).all(|y| {
                        (cx - half..cx + half)
                            .step_by(4)
                            .all(|x| px(x, y) == Some(colour))
                    })
            };
            let (mut lo, mut hi) = ((usize::MAX, usize::MAX), (0, 0));
            for cy in (half..h.saturating_sub(half)).step_by(16) {
                for cx in (half..w.saturating_sub(half)).step_by(16) {
                    if clear(cx, cy) {
                        lo = (lo.0.min(cx), lo.1.min(cy));
                        hi = (hi.0.max(cx), hi.1.max(cy));
                    }
                }
            }
            if lo.0 > hi.0 {
                return None;
            }
            let (x, y) = ((lo.0 + hi.0) / 2, (lo.1 + hi.1) / 2);
            if !clear(x, y) {
                return None;
            }
            Some((u16::try_from(x).ok()?, u16::try_from(y).ok()?))
        }

        /// The Windows VK for one character of a Start-search command. Deliberately partial:
        /// a character with no mapping is a caller bug, surfaced rather than silently dropped.
        fn vk_for(ch: char) -> Option<u16> {
            match ch {
                'a'..='z' => Some(ch.to_ascii_uppercase() as u16),
                'A'..='Z' | '0'..='9' => Some(ch as u16),
                ' ' => Some(0x20),
                '/' => Some(0xBF), // VK_OEM_2
                '.' => Some(0xBE), // VK_OEM_PERIOD
                _ => None,
            }
        }

        /// The US-layout key that types `ch`: its Windows VK, and whether Shift is held.
        /// `None` for a character the layout has no key for.
        pub(super) fn us_key(ch: char) -> Option<(u16, bool)> {
            const SHIFTED_DIGITS: &str = ")!@#$%^&*(";
            // (VK, unshifted, shifted) for the OEM keys.
            const OEM: [(u16, char, char); 11] = [
                (0xBA, ';', ':'),
                (0xBB, '=', '+'),
                (0xBC, ',', '<'),
                (0xBD, '-', '_'),
                (0xBE, '.', '>'),
                (0xBF, '/', '?'),
                (0xC0, '`', '~'),
                (0xDB, '[', '{'),
                (0xDC, '\\', '|'),
                (0xDD, ']', '}'),
                (0xDE, '\'', '"'),
            ];
            match ch {
                'a'..='z' => Some((ch.to_ascii_uppercase() as u16, false)),
                'A'..='Z' => Some((ch as u16, true)),
                '0'..='9' => Some((ch as u16, false)),
                ' ' => Some((0x20, false)),
                _ => SHIFTED_DIGITS
                    .find(ch)
                    .map(|digit| (0x30 + digit as u16, true))
                    .or_else(|| {
                        OEM.iter().find_map(|&(vk, plain, shifted)| {
                            (ch == plain)
                                .then_some((vk, false))
                                .or((ch == shifted).then_some((vk, true)))
                        })
                    }),
            }
        }

        /// `line` as a console can take it in scancodes: unchanged when it is ASCII, otherwise
        /// a PowerShell `-EncodedCommand` that runs it.
        pub(super) fn console_line(line: &str) -> String {
            if line.is_ascii() {
                return line.to_string();
            }
            let utf16le: Vec<u8> = line.encode_utf16().flat_map(u16::to_le_bytes).collect();
            format!("powershell -NoProfile -EncodedCommand {}", base64(&utf16le))
        }

        /// Standard base64 (RFC 4648, padded).
        pub(super) fn base64(bytes: &[u8]) -> String {
            const ALPHABET: &[u8; 64] =
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
            for chunk in bytes.chunks(3) {
                let n = chunk
                    .iter()
                    .enumerate()
                    .fold(0u32, |n, (i, &b)| n | u32::from(b) << (16 - 8 * i));
                for i in 0..4 {
                    out.push(if i <= chunk.len() {
                        char::from(ALPHABET[(n >> (18 - 6 * i) & 0x3F) as usize])
                    } else {
                        '='
                    });
                }
            }
            out
        }

        /// Type `line` as US-layout scancodes, one character per batch with Shift around the
        /// shifted ones. A line with a character the layout has no key for is refused whole,
        /// before anything is sent.
        pub(super) async fn type_ascii(
            tx: &tokio::sync::mpsc::Sender<Vec<InputEvent>>,
            line: &str,
        ) -> Result<(), String> {
            let scancode = |vk| {
                justrdp::input::scancode_from_windows_vk(vk)
                    .unwrap_or_else(|| panic!("VK {vk:#04x} maps to a scancode"))
            };
            let keys = line
                .chars()
                .map(|ch| us_key(ch).ok_or_else(|| format!("no US key for {ch:?}")))
                .collect::<Result<Vec<_>, _>>()?;
            let shift = scancode(0x10);
            for (vk, shifted) in keys {
                let key = scancode(vk);
                let events = if shifted {
                    vec![shift.press(), key.press(), key.release(), shift.release()]
                } else {
                    vec![key.press(), key.release()]
                };
                tx.send(events)
                    .await
                    .map_err(|_| "the session closed".to_string())?;
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
            Ok(())
        }

        /// What [`start_menu_run`] observed on its way through: the frame count at each step,
        /// and how many input events it sent.
        ///
        /// These are not diagnostics bolted on afterwards — they *are* the acknowledgements the
        /// driver waited for, which is why slice-7 no longer asserts *"the mouse visibly
        /// responded"* and *"the keyboard visibly responded"* itself: those were the driver's
        /// preconditions all along, and `start_menu_run` cannot return without both. What the
        /// numbers buy the caller is the next claim up — that keystrokes reached a *launched
        /// application* and not merely the shell — which needs `after_typing` as its baseline
        /// and which the single "after typing" count slice-7 kept before #198 could not
        /// separate from the search box responding.
        #[derive(Debug)]
        pub(super) struct StartMenuRun {
            /// Frames at the moment the desktop settled, before any input was sent.
            pub(super) idle: usize,
            /// Frames once the Start click had been acknowledged by a repaint.
            pub(super) after_click: usize,
            /// Frames once the typed command had been acknowledged by a repaint.
            pub(super) after_typing: usize,
            /// Input events sent (press and release count separately).
            pub(super) sent: usize,
        }

        /// Run `command` from the Start menu, **checking each step against the frame stream**
        /// instead of sleeping and hoping (issue #198).
        ///
        /// #198's finding is that driving Windows by synthesised keystrokes is *open-loop*:
        /// the harness types into whatever happens to be on screen and finds out much later
        /// that it was not what it assumed. Every failure in that issue's table has that
        /// shape, and this suite open-coded the same blind sequence in four places.
        ///
        /// But the acknowledgement is already in hand — **we are the RDP client**, so the
        /// server tells us when the screen changed. A Start click that opened the menu
        /// repaints; one that landed on a shell still coming up does not. Re-clicking until
        /// that repaint arrives is what turns *the click was sent* into *the click worked*,
        /// and it is why this survives a cold logon where a fixed sleep does not.
        ///
        /// The mouse leads for a second reason, measured in #197: a session that has just
        /// logged on has focus on **nothing**, and every keystroke is swallowed — a click is
        /// the only input class that always lands.
        pub(super) async fn start_menu_run(
            tx: &tokio::sync::mpsc::Sender<Vec<InputEvent>>,
            frames: &AtomicUsize,
            desktop: (u16, u16),
            command: &str,
        ) -> Result<StartMenuRun, String> {
            let closed = || "the session loop closed the input channel".to_string();
            let idle = await_desktop(frames, DESKTOP_DEADLINE).await?;
            let mut sent = 0usize;

            // Esc first, so the click below always opens the Start menu rather than toggling
            // shut one that is already open.
            let esc = tap(0x1B);
            sent += esc.len();
            tx.send(esc).await.map_err(|_| closed())?;
            await_desktop(frames, MENU_DEADLINE)
                .await
                .map_err(|why| format!("the desktop never settled after Esc: {why}"))?;

            let (x, y) = (24u16, desktop.1.saturating_sub(20));
            let click = vec![
                InputEvent::Mouse {
                    flags: justrdp_pdu::input::PTRFLAGS_MOVE,
                    wheel_units: 0,
                    x,
                    y,
                },
                InputEvent::Mouse {
                    flags: justrdp_pdu::input::PTRFLAGS_DOWN | justrdp_pdu::input::PTRFLAGS_BUTTON1,
                    wheel_units: 0,
                    x,
                    y,
                },
                InputEvent::Mouse {
                    flags: justrdp_pdu::input::PTRFLAGS_BUTTON1,
                    wheel_units: 0,
                    x,
                    y,
                },
            ];
            let mut after_click = None;
            for attempt in 1..=START_ATTEMPTS {
                let before = frames.load(Ordering::SeqCst);
                sent += click.len();
                tx.send(click.clone()).await.map_err(|_| closed())?;
                if painted_since(frames, before, STEP_ACK).await {
                    after_click = Some(frames.load(Ordering::SeqCst));
                    break;
                }
                eprintln!("vm harness: Start click {attempt} drew nothing — the shell is not up");
            }
            let Some(after_click) = after_click else {
                return Err(format!(
                    "the Start button drew nothing after {START_ATTEMPTS} clicks — the shell \
                     never came up"
                ));
            };

            // Now wait for the menu to *finish* opening. `painted_since` above answered a
            // different question — "it started" — and the two are not the same
            // acknowledgement. Typing into a menu that is still painting **loses the leading
            // character**: measured on the real VM, the search box read `hutdown /l /f` and
            // Windows answered "no results", so the sign-out was never run and the teardown
            // timed out 150 s later with no indication of why but the screenshot.
            //
            // The blind `sleep(2s)` this replaced happened to cover it. That is worth stating
            // plainly rather than quietly fixing: a fixed sleep is not *wrong* about
            // everything, it is unfalsifiable — it covered this and missed the cold logon,
            // and neither was visible from the code. Quiescence covers both and says which
            // it is waiting for.
            await_desktop(frames, MENU_DEADLINE)
                .await
                .map_err(|why| format!("the Start menu never finished opening: {why}"))?;

            // Type the command into the search box. That it draws at all is the proof the
            // keystrokes reached a search box rather than the bare desktop.
            let before = frames.load(Ordering::SeqCst);
            for ch in command.chars() {
                let vk = vk_for(ch).ok_or_else(|| format!("no VK mapping for {ch:?}"))?;
                let events = tap(vk);
                sent += events.len();
                tx.send(events).await.map_err(|_| closed())?;
                tokio::time::sleep(Duration::from_millis(150)).await;
            }
            if !painted_since(frames, before, STEP_ACK).await {
                return Err(format!(
                    "typing {command:?} drew nothing — the keystrokes reached no search box"
                ));
            }
            let after_typing = frames.load(Ordering::SeqCst);
            // Let the search settle on its best match before committing to it — the same
            // "finished, not started" distinction as above, and the same reason: Enter
            // commits whatever the highlighted result happens to be at that instant.
            await_desktop(frames, MENU_DEADLINE)
                .await
                .map_err(|why| format!("the Start search never settled: {why}"))?;
            let enter = tap(0x0D);
            sent += enter.len();
            tx.send(enter).await.map_err(|_| closed())?;
            Ok(StartMenuRun {
                idle,
                after_click,
                after_typing,
                sent,
            })
        }

        /// The sign-out command the teardown types into the Start search.
        ///
        /// **The `/f` is load-bearing, and Microsoft's own reference says it cannot be.** That
        /// page states, verbatim: *"The **/l** parameter works independently and can't be
        /// combined with any other parameters. Attempts to combine **/l** with any other
        /// parameter is ignored."* #198 was filed on the strength of that sentence — the flag
        /// is dead text, so the comment crediting it with forcing applications closed is false.
        /// It is not. A/B against this VM, same test, same clean starting session, one variable:
        ///
        /// | command | `keyboard_and_mouse_input_drive_the_real_vm` leaves Notepad holding `aaa` |
        /// |---|---|
        /// | `shutdown /l /f` | teardown signs out, 63 s |
        /// | `shutdown /l` | teardown **blocked** on Notepad's *"save changes?"* prompt, 150 s |
        ///
        /// That test still leaves the unsaved buffer, so this A/B is reproducible from the suite
        /// as it stands. #198 briefly removed the veto instead — a console, closed with `exit` —
        /// and the VM priced it: the console never makes the server push a decoded pointer shape,
        /// so #41's proof in that test went with it. The `/f` is the cheaper of the two.
        ///
        /// The full-suite runs agree at the other scale: 15/15 with the flag, and without it a
        /// failure at exactly that test. So the `/f` is what force-closes an application holding
        /// unsaved work before it can veto the sign-out, and the documentation does not describe
        /// what this path does.
        ///
        /// Keeping it is the same discipline as ADR-0009 one layer out: **for what a real system
        /// does, the real system is the authority** — a vendor sentence read correctly off its
        /// primary source is still a claim, and it lost to a measurement. The screenshot is the
        /// reason this is knowable at all: the teardown dumps the desktop as a PPM on timeout,
        /// and it showed Notepad's save dialog rather than the *"close N apps and sign out"*
        /// screen #182 had trained everyone to expect.
        const SIGN_OUT: &str = "shutdown /l /f";

        /// Run `body` against the test VM under the suite lock, then **always** return the
        /// Windows session to a known-clean state — including when the body panicked, which is
        /// the case that matters: a failing test that leaves a window open is exactly how one
        /// defect became four.
        pub(super) async fn with_vm_session<F, Fut, T>(body: F) -> T
        where
            F: FnOnce(Vm) -> Fut,
            Fut: Future<Output = T>,
        {
            with_vm_session_on(Target::from_env(), body).await
        }

        /// [`with_vm_session`] against `target`.
        pub(super) async fn with_vm_session_on<F, Fut, T>(target: Target, body: F) -> T
        where
            F: FnOnce(Vm) -> Fut,
            Fut: Future<Output = T>,
        {
            let _guard = target.lock().lock().await;
            let outcome = catch_panic(body(Vm { target })).await;
            let tidy = catch_panic(tidy_session(target)).await;
            match (outcome, tidy) {
                // The body's verdict wins: a teardown failure must never mask it, but it must
                // still be visible, because the next test is about to inherit the mess.
                (Err(panic), tidy) => {
                    if tidy.is_err() {
                        eprintln!(
                            "vm harness: teardown ALSO failed after the test panicked — the \
                             next test starts from a dirty session"
                        );
                    }
                    std::panic::resume_unwind(panic)
                }
                (Ok(_), Err(panic)) => std::panic::resume_unwind(panic),
                (Ok(value), Ok(())) => value,
            }
        }

        pub(super) async fn with_self_ending_vm_session<F, Fut, T>(body: F) -> T
        where
            F: FnOnce(Vm) -> Fut,
            Fut: Future<Output = T>,
        {
            let target = Target::from_env();
            let _guard = target.lock().lock().await;
            body(Vm { target }).await
        }

        /// How [`sign_out_drive`] typed the sign-out.
        #[derive(Debug, PartialEq)]
        enum SignOutPath {
            /// Through [`start_menu_run`], each step acknowledged by the frame stream.
            Acknowledged,
            /// At [`BLIND_STEP`] intervals, because the desktop painted but never went quiet.
            Blind,
        }

        /// Type `command` into the Start search and press Enter, so the session signs out.
        ///
        /// A desktop that settles within `deadline` gets [`start_menu_run`]. One that paints
        /// but never goes quiet, such as an application that repaints without pause, gets the
        /// same keystrokes at [`BLIND_STEP`] intervals: Esc, a Start click, the command, Enter.
        /// One that never paints gets nothing.
        async fn sign_out_drive(
            tx: &tokio::sync::mpsc::Sender<Vec<InputEvent>>,
            frames: &AtomicUsize,
            desktop: (u16, u16),
            command: &str,
            deadline: Duration,
        ) -> Result<SignOutPath, String> {
            match await_desktop(frames, deadline).await {
                Ok(_) => start_menu_run(tx, frames, desktop, command)
                    .await
                    .map(|_| SignOutPath::Acknowledged),
                Err(why) if frames.load(Ordering::SeqCst) == 0 => Err(why),
                Err(why) => {
                    eprintln!("vm harness: {why}; typing the sign-out without acknowledgements");
                    let closed = || "the session loop closed the input channel".to_string();
                    tx.send(tap(0x1B)).await.map_err(|_| closed())?;
                    tokio::time::sleep(BLIND_STEP).await;
                    let (x, y) = (24u16, desktop.1.saturating_sub(20));
                    let click = [
                        justrdp_pdu::input::PTRFLAGS_MOVE,
                        justrdp_pdu::input::PTRFLAGS_DOWN | justrdp_pdu::input::PTRFLAGS_BUTTON1,
                        justrdp_pdu::input::PTRFLAGS_BUTTON1,
                    ]
                    .map(|flags| InputEvent::Mouse {
                        flags,
                        wheel_units: 0,
                        x,
                        y,
                    });
                    tx.send(click.to_vec()).await.map_err(|_| closed())?;
                    tokio::time::sleep(BLIND_STEP).await;
                    for ch in command.chars() {
                        let vk = vk_for(ch).ok_or_else(|| format!("no VK mapping for {ch:?}"))?;
                        tx.send(tap(vk)).await.map_err(|_| closed())?;
                        tokio::time::sleep(Duration::from_millis(150)).await;
                    }
                    tokio::time::sleep(BLIND_STEP).await;
                    tx.send(tap(0x0D)).await.map_err(|_| closed())?;
                    Ok(SignOutPath::Blind)
                }
            }
        }

        /// Return the VM to a clean desktop by **signing the Windows session out**, forcibly.
        ///
        /// Why a sign-out and not a sweep of the open windows: closing windows from the client
        /// side means synthesising keystrokes, and a reattached RDP session has focus on
        /// *nothing* — measured, twice: with no focus every keystroke is swallowed (Alt+F4 five
        /// times over, zero repaint), and a click is the only input class that always lands.
        /// A keyboard sweep therefore has to guess what is on screen, and guessing wrong is not
        /// free: an Alt+F4 that reaches the bare desktop raises the *Shut Down Windows* dialog
        /// on Server 2019, which a later stray Enter would act on.
        ///
        /// The sign-out costs the *connect* nothing — a cold logon reaches session-active in
        /// ~380 ms, indistinguishable from the ~350 ms reattach it replaces, because the connect
        /// returns at session-active and Windows finishes the profile work behind it. What it
        /// does cost is that everything after session-active now starts from a shell that is
        /// still coming up, which is what [`start_menu_run`] exists to survive (#198).
        ///
        /// The command is the target's [`Target::sign_out`]: [`SIGN_OUT`] on the main VM and the
        /// GDI orders VM.
        async fn tidy_session(target: Target) -> () {
            let vm = Vm { target };
            let config = legacy_graphics_config();
            let capabilities = config.capabilities.clone();
            let Ok(outcome) = vm.try_connect_through(vm.addr(), config, |_| {}).await else {
                // Nothing to tidy that we can reach; say so rather than failing the test that
                // just passed.
                eprintln!("vm harness: teardown could not connect — session left as-is");
                return;
            };
            let desktop = outcome.activation.desktop_size;
            let mut machine = SessionStateMachine::new(
                session_config_from(&outcome, capabilities),
                outcome.activation.leftover,
            )
            .expect("the test desktop size is within MAX_DESKTOP_DIM");
            let mut stream = outcome.stream;
            let frames = Arc::new(AtomicUsize::new(0));
            let frames_in_sink = frames.clone();
            let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<InputEvent>>(32);
            let driver = tokio::spawn(async move {
                // A reattach can wait a long time for its first paint (Windows 11 sent nothing
                // for 60 s after a session dropped 0.1 s into its logon, #540), so the teardown
                // waits longer than a test does before `start_menu_run` waits its own way.
                let signed = sign_out_drive(
                    &tx,
                    &frames,
                    desktop,
                    target.sign_out(),
                    TEARDOWN_DESKTOP_DEADLINE,
                )
                .await;
                if let Err(why) = signed {
                    // Say it here rather than only failing below: this is the sentence that
                    // distinguishes "the sign-out was refused" from "the sign-out was never
                    // typed", and #182's whole cost was not being able to tell those apart.
                    eprintln!("vm harness: teardown could not type the sign-out: {why}");
                    return;
                }
                // Hold the input channel open so the session loop keeps its input branch until
                // the server closes the session.
                tokio::time::sleep(Duration::from_secs(60)).await;
            });
            // The sign-out ends the session, so the session loop returning *is* the success
            // signal; a timeout means the sign-out never took.
            //
            // This budget must **exceed the driver's own worst case**, or the parent gives up
            // while the driver is still waiting and the sentence that says *why* — the one
            // `start_menu_run` returns — is never printed, which is the failure mode this
            // whole change exists to remove. The driver's worst case is
            // `TEARDOWN_DESKTOP_DEADLINE` (90 s) + the settled desktop `start_menu_run` sees
            // again (~2 s) + `START_ATTEMPTS` x `STEP_ACK` (30 s) + the typing and its
            // acknowledgement (~8 s) = ~130 s, and Windows' own sign-out measures ~20 s on top
            // of a measured ~28 s happy path. A desktop that never settles takes the blind path
            // instead: 90 s + ~11 s of typing, then the sign-out.
            let ended = tokio::time::timeout(
                Duration::from_secs(180),
                run_session_with_input(
                    &mut stream,
                    &mut machine,
                    |_, _| {
                        frames_in_sink.fetch_add(1, Ordering::SeqCst);
                    },
                    |_| {},
                    &mut rx,
                ),
            )
            .await;
            driver.abort();
            match ended {
                Ok(Ok(reason)) => {
                    tracing::debug!(?reason, "vm harness: session signed out");
                }
                Ok(Err(e)) => panic!("vm harness: teardown session failed: {e}"),
                Err(_elapsed) => {
                    // Dump what the desktop looked like: reading that PPM is what made #182
                    // diagnosable in the first place.
                    let fb = machine.framebuffer();
                    // Name the dump after the test whose teardown failed. One fixed path
                    // meant a run with three failures kept only the **last** screenshot —
                    // and the first is the root cause, the other two its dominoes. #182's
                    // whole lesson is that this image is what makes the difference between
                    // one diagnosis and three separate investigations.
                    let path = std::env::temp_dir().join(format!(
                        "justrdp-vm-teardown-{}.ppm",
                        std::thread::current()
                            .name()
                            .unwrap_or("unnamed")
                            .replace("::", "-")
                    ));
                    let mut ppm = format!("P6\n{} {}\n255\n", fb.width(), fb.height()).into_bytes();
                    for px in fb.pixels().as_chunks::<4>().0 {
                        ppm.extend_from_slice(&px[..3]);
                    }
                    let _ = std::fs::write(&path, ppm);
                    panic!(
                        "vm harness: the session did not sign out within 180s — the next test \
                         would inherit this desktop; dumped to {}",
                        path.display()
                    );
                }
            }
        }

        /// A desktop that repaints without pause never settles, and the teardown still has to
        /// sign it out: the sign-out is typed blind, Esc first and Enter last.
        #[tokio::test(start_paused = true)]
        async fn sign_out_drive_types_blind_on_a_desktop_that_never_settles() {
            let frames = Arc::new(AtomicUsize::new(0));
            let painting = frames.clone();
            let animation = tokio::spawn(async move {
                loop {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    painting.fetch_add(1, Ordering::SeqCst);
                }
            });
            let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<InputEvent>>(64);
            let path = sign_out_drive(&tx, &frames, (1280, 800), SIGN_OUT, Duration::from_secs(10))
                .await
                .expect("a painting desktop is signed out blind");
            animation.abort();
            drop(tx);
            let mut sent = Vec::new();
            while let Some(events) = rx.recv().await {
                sent.push(events);
            }
            assert_eq!(path, SignOutPath::Blind);
            assert_eq!(sent.first(), Some(&tap(0x1B)), "Esc first");
            assert!(
                sent[1]
                    .iter()
                    .any(|e| matches!(e, InputEvent::Mouse { .. })),
                "then the Start click: {:?}",
                sent[1]
            );
            assert_eq!(sent.len(), 2 + SIGN_OUT.chars().count() + 1);
            assert_eq!(sent.last(), Some(&tap(0x0D)), "Enter last");
        }

        /// A desktop that never paints gets no keystrokes at all.
        #[tokio::test(start_paused = true)]
        async fn sign_out_drive_types_nothing_into_a_desktop_that_never_painted() {
            let frames = AtomicUsize::new(0);
            let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<InputEvent>>(64);
            let err = sign_out_drive(&tx, &frames, (1280, 800), SIGN_OUT, Duration::from_secs(10))
                .await
                .expect_err("nothing painted, so nothing is typed");
            drop(tx);
            assert!(err.contains("(0 frames)"), "{err}");
            assert!(rx.recv().await.is_none(), "no input was sent");
        }

        /// The `> 0` half of [`await_desktop`], which is the whole of #198's cold-logon
        /// failure: *"the frame count stopped changing"* is trivially true of `0 == 0`, so a
        /// settle loop without it hands over a desktop that has not painted a single pixel.
        /// Two of the five copies in this file were missing it, and one of those two is the
        /// test #197 measured red.
        #[tokio::test(start_paused = true)]
        async fn await_desktop_refuses_a_desktop_that_never_painted() {
            let frames = AtomicUsize::new(0);
            let err = await_desktop(&frames, Duration::from_secs(30))
                .await
                .expect_err("a desktop that never painted has not settled");
            assert!(err.contains("(0 frames)"), "{err}");
        }

        /// …and it returns the count it settled at, not an intermediate one: the caller uses
        /// that number as the baseline every later "did this draw?" is measured against, so a
        /// count read mid-burst would make the next step's acknowledgement unfalsifiable.
        #[tokio::test(start_paused = true)]
        async fn await_desktop_returns_the_count_it_settled_at() {
            let frames = Arc::new(AtomicUsize::new(0));
            let painting = frames.clone();
            tokio::spawn(async move {
                for _ in 0..3 {
                    tokio::time::sleep(Duration::from_millis(700)).await;
                    painting.fetch_add(5, Ordering::SeqCst);
                }
            });
            assert_eq!(
                await_desktop(&frames, Duration::from_secs(60)).await,
                Ok(15)
            );
        }

        /// A desktop that never stops repainting is a failure with a name, not a hang. The
        /// deadline exists because the caller is a teardown: the honest outcome is a message
        /// the next run can read, and #182's whole cost was a symptom with no message.
        #[tokio::test(start_paused = true)]
        async fn await_desktop_gives_up_on_a_desktop_that_never_settles() {
            let frames = Arc::new(AtomicUsize::new(0));
            let painting = frames.clone();
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(Duration::from_millis(700)).await;
                    painting.fetch_add(1, Ordering::SeqCst);
                }
            });
            let err = await_desktop(&frames, Duration::from_secs(10))
                .await
                .expect_err("a desktop that keeps repainting never settles");
            assert!(err.contains("never painted and settled"), "{err}");
        }

        /// The per-step acknowledgement: it is false when nothing draws — which is what makes
        /// a Start click retryable instead of merely sent — and true as soon as something does.
        #[tokio::test(start_paused = true)]
        async fn painted_since_answers_whether_the_step_drew_anything() {
            let frames = Arc::new(AtomicUsize::new(7));
            assert!(
                !painted_since(&frames, 7, Duration::from_secs(3)).await,
                "a step that drew nothing must not read as acknowledged"
            );
            let drawing = frames.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(1)).await;
                drawing.fetch_add(1, Ordering::SeqCst);
            });
            assert!(painted_since(&frames, 7, Duration::from_secs(3)).await);
            // A count that rose *before* the step is not the step's acknowledgement: the
            // caller re-reads `before` immediately prior to sending, and this is the property
            // that makes that discipline load-bearing rather than stylistic.
            assert!(!painted_since(&frames, 8, Duration::from_secs(3)).await);
        }

        /// Every command this suite types has a VK for every character — checked here rather
        /// than discovered on the VM, where a command that typed six of its eight letters
        /// would not fail, it would run *something else*.
        #[test]
        fn vk_for_covers_every_character_the_suite_types() {
            for command in [SIGN_OUT, "logoff", "tsdiscon", "notepad"] {
                for ch in command.chars() {
                    let vk =
                        vk_for(ch).unwrap_or_else(|| panic!("{command:?} needs a VK for {ch:?}"));
                    // Both halves of the chain, because `tap` panics on the second: a VK this
                    // table names but the scancode table does not is indistinguishable, here,
                    // from a character it never mapped at all.
                    assert!(
                        justrdp::input::scancode_from_windows_vk(vk).is_some(),
                        "{command:?}: VK {vk:#04x} for {ch:?} has no set-1 scancode"
                    );
                }
            }
            // Unmapped characters are surfaced, never silently dropped — see above for why
            // dropping one is worse than refusing it.
            assert_eq!(vk_for('!'), None);
            assert_eq!(vk_for('한'), None);
            // A set-1 scancode does not change with shift, so the letter keys are the VKs of
            // their uppercase forms either way.
            assert_eq!(vk_for('l'), vk_for('L'));
            assert_eq!(vk_for('/'), Some(0xBF));
            assert_eq!(vk_for(' '), Some(0x20));
        }

        /// Every printable ASCII character has a US-layout key, and that key has a scancode:
        /// every script the suite types into a console is ASCII (#533).
        #[test]
        fn us_key_types_every_printable_ascii_character() {
            for ch in (0x20u8..=0x7E).map(char::from) {
                let (vk, _) = us_key(ch).unwrap_or_else(|| panic!("no US key for {ch:?}"));
                assert!(
                    justrdp::input::scancode_from_windows_vk(vk).is_some(),
                    "VK {vk:#04x} for {ch:?} has no set-1 scancode"
                );
            }
            assert_eq!(us_key('$'), Some((0x34, true)));
            assert_eq!(us_key('\\'), Some((0xDC, false)));
            assert_eq!(us_key('"'), Some((0xDE, true)));
            assert_eq!(us_key('a'), Some((0x41, false)));
            assert_eq!(us_key('A'), Some((0x41, true)));
            assert_eq!(us_key('é'), None);
            assert_eq!(us_key('\n'), None);
        }

        /// An ASCII line is typed as it is; any other line becomes a PowerShell
        /// `-EncodedCommand` (UTF-16LE, base64), which is all ASCII.
        #[test]
        fn console_line_encodes_only_a_line_with_non_ascii() {
            assert_eq!(
                console_line("Set-Clipboard -Value later"),
                "Set-Clipboard -Value later"
            );
            // `powershell -EncodedCommand ZABpAHIA` runs `dir` (the documented example).
            assert_eq!(
                console_line("dir한"),
                "powershell -NoProfile -EncodedCommand ZABpAHIAXNU="
            );
            assert_eq!(base64(b"dir"), "ZGly");
            assert_eq!(base64(b"di"), "ZGk=");
            assert_eq!(base64(b"d"), "ZA==");
            assert!(console_line("hello 한글 😀").is_ascii());
        }

        /// A shifted character is typed inside a Shift press and release; an unshifted one
        /// is not, and a character with no key is refused before anything is sent.
        #[tokio::test]
        async fn type_ascii_holds_shift_only_around_a_shifted_character() {
            let key = |vk| justrdp::input::scancode_from_windows_vk(vk).unwrap();
            let (tx, mut rx) = tokio::sync::mpsc::channel(8);
            type_ascii(&tx, "a$").await.expect("ASCII types");
            assert_eq!(
                rx.recv().await.unwrap(),
                vec![key(0x41).press(), key(0x41).release()]
            );
            assert_eq!(
                rx.recv().await.unwrap(),
                vec![
                    key(0x10).press(),
                    key(0x34).press(),
                    key(0x34).release(),
                    key(0x10).release()
                ]
            );
            let err = type_ascii(&tx, "é").await.expect_err("no US key for é");
            assert!(err.contains("'é'"), "{err}");
            assert!(rx.try_recv().is_err(), "nothing is sent for a refused line");
        }

        /// An RGBA8888 black desktop with `white` rectangles `(x, y, w, h)` painted on it.
        fn desktop_with(
            width: u16,
            height: u16,
            white: &[(usize, usize, usize, usize)],
        ) -> Vec<u8> {
            let w = usize::from(width);
            let mut rgba = vec![0u8; w * usize::from(height) * 4];
            for &(x0, y0, rw, rh) in white {
                for y in y0..y0 + rh {
                    for x in x0..x0 + rw {
                        rgba[(y * w + x) * 4..][..4].copy_from_slice(&[0xFF; 4]);
                    }
                }
            }
            rgba
        }

        /// Notepad as the VM restored it: a white title + menu block (y 364–411) over a
        /// separator, then the white edit area. The desktop centre (640, 400) is on the menu
        /// bar, so the point must come from the pixels, and must be below the separator.
        #[test]
        fn edit_area_point_lands_in_the_edit_area_not_the_menu_bar() {
            let mut rgba = desktop_with(1280, 800, &[(186, 364, 944, 48), (186, 414, 928, 346)]);
            // The separator under the menu bar, in the colour the VM paints it.
            for y in 412..414 {
                for x in 186..1130 {
                    rgba[(y * 1280 + x) * 4..][..4].copy_from_slice(&[247, 243, 247, 0xFF]);
                }
            }
            // "aaa" and the caret at the edit area's top-left.
            for y in 418..436 {
                for x in 190..216 {
                    rgba[(y * 1280 + x) * 4..][..4].copy_from_slice(&[0, 0, 0, 0xFF]);
                }
            }
            let (x, y) = edit_area_point(&rgba, 1280, 800).expect("an edit area is on screen");
            assert!(
                (186..1114).contains(&x) && (414..760).contains(&y),
                "({x}, {y})"
            );
            assert_ne!((x, y), (640, 400));
        }

        /// Windows 11's Notepad paints its edit area (249, 249, 249), not white (#525): a
        /// uniform light square counts, and the point lands in it.
        #[test]
        fn edit_area_point_takes_a_uniform_light_grey_edit_area() {
            let mut rgba = desktop_with(1280, 800, &[]);
            for y in 100..500 {
                for x in 32..980 {
                    rgba[(y * 1280 + x) * 4..][..4].copy_from_slice(&[249, 249, 249, 0xFF]);
                }
            }
            let (x, y) = edit_area_point(&rgba, 1280, 800).expect("an edit area is on screen");
            assert!(
                (32..980).contains(&x) && (100..500).contains(&y),
                "({x}, {y})"
            );
        }

        /// A light square that is not one colour is not an edit area.
        #[test]
        fn edit_area_point_refuses_a_light_square_of_two_colours() {
            let mut rgba = desktop_with(1280, 800, &[]);
            for y in 100..500 {
                for x in 32..980 {
                    let shade = if (x / 8 + y / 8) % 2 == 0 { 249 } else { 255 };
                    rgba[(y * 1280 + x) * 4..][..4].copy_from_slice(&[shade, shade, shade, 0xFF]);
                }
            }
            assert_eq!(edit_area_point(&rgba, 1280, 800), None);
        }

        /// The same window restored somewhere else: the point follows it.
        #[test]
        fn edit_area_point_follows_the_window() {
            let rgba = desktop_with(1280, 800, &[(0, 0, 600, 40), (0, 50, 600, 450)]);
            let (x, y) = edit_area_point(&rgba, 1280, 800).expect("an edit area is on screen");
            assert!(
                (0..600).contains(&x) && (50..500).contains(&y),
                "({x}, {y})"
            );
        }

        /// White too thin to hold the probe square — a title bar, a menu bar — is not an edit
        /// area, and neither is a desktop with no white on it.
        #[test]
        fn edit_area_point_refuses_a_screen_with_no_edit_area() {
            let strip = desktop_with(1280, 800, &[(186, 364, 944, 48)]);
            assert_eq!(edit_area_point(&strip, 1280, 800), None);
            assert_eq!(
                edit_area_point(&desktop_with(1280, 800, &[]), 1280, 800),
                None
            );
        }

        /// Two white windows side by side: their shared midpoint is the black gap between
        /// them, which is inside neither, so there is no single edit area to point at.
        #[test]
        fn edit_area_point_refuses_a_midpoint_outside_every_white_square() {
            let two = desktop_with(1280, 800, &[(0, 200, 400, 400), (880, 200, 400, 400)]);
            assert_eq!(edit_area_point(&two, 1280, 800), None);
        }

        /// The Start button is a toggle. This shell starts with the menu **open** — the state a run
        /// that failed after its click leaves behind — and counts the keystrokes that reach the
        /// window behind the menu instead of the search box.
        #[tokio::test(start_paused = true)]
        async fn start_menu_run_does_not_assume_the_menu_starts_closed() {
            let frames = Arc::new(AtomicUsize::new(1));
            let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<InputEvent>>(64);
            let painting = frames.clone();
            let closing = Arc::new(AtomicBool::new(false));
            let shell = tokio::spawn(async move {
                let mut open = true;
                let (mut searched, mut misdirected) = (0usize, 0usize);
                while let Some(events) = rx.recv().await {
                    if events.iter().any(|e| matches!(e, InputEvent::Mouse { .. })) {
                        // A click while the menu is still closing is swallowed — but the
                        // closing animation keeps drawing, which is what a click's
                        // acknowledgement would otherwise read.
                        if !closing.load(Ordering::SeqCst) {
                            open = !open;
                            painting.fetch_add(1, Ordering::SeqCst);
                        }
                    } else if events
                        .iter()
                        .any(|e| matches!(e, InputEvent::ScanCode { code: 0x01, .. }))
                    {
                        if open {
                            open = false;
                            closing.store(true, Ordering::SeqCst);
                            let (painting, closing) = (painting.clone(), closing.clone());
                            tokio::spawn(async move {
                                for _ in 0..5 {
                                    tokio::time::sleep(Duration::from_millis(200)).await;
                                    painting.fetch_add(1, Ordering::SeqCst);
                                }
                                closing.store(false, Ordering::SeqCst);
                            });
                        }
                    } else if open {
                        searched += 1;
                        painting.fetch_add(1, Ordering::SeqCst);
                    } else {
                        // The window behind the menu takes it, and draws it.
                        misdirected += 1;
                        painting.fetch_add(1, Ordering::SeqCst);
                    }
                }
                (searched, misdirected)
            });

            start_menu_run(&tx, &frames, (1280, 800), SIGN_OUT)
                .await
                .expect("both acknowledgements are satisfied whichever way the click toggled");
            drop(tx);
            let (searched, misdirected) = shell.await.expect("the fake shell");
            assert_eq!(
                misdirected, 0,
                "no keystroke may reach the window behind the menu"
            );
            assert_eq!(
                searched,
                SIGN_OUT.chars().count() + 1,
                "the command and its Enter reach the search box"
            );
        }

        /// The retry is the behaviour #198 adds, so it is the one worth proving without a VM.
        /// A shell that ignores the first two clicks and only then starts drawing *is* the
        /// cold logon #197 introduced — the desktop is up, the taskbar is not — and a single
        /// blind click is exactly what that issue records failing against it.
        #[tokio::test(start_paused = true)]
        async fn start_menu_run_re_clicks_until_the_shell_answers() {
            let frames = Arc::new(AtomicUsize::new(1)); // the desktop itself has painted
            let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<InputEvent>>(64);
            let painting = frames.clone();
            let shell = tokio::spawn(async move {
                let (mut clicks, mut typed) = (0usize, 0usize);
                while let Some(events) = rx.recv().await {
                    if events.iter().any(|e| matches!(e, InputEvent::Mouse { .. })) {
                        clicks += 1;
                        // The first two land on a shell that is not up yet: nothing draws.
                        if clicks >= 3 {
                            painting.fetch_add(1, Ordering::SeqCst);
                        }
                    } else if events
                        .iter()
                        .any(|e| matches!(e, InputEvent::ScanCode { code: 0x01, .. }))
                    {
                        // Esc with no menu open: nothing to close, nothing drawn.
                    } else {
                        typed += 1;
                        painting.fetch_add(1, Ordering::SeqCst);
                    }
                }
                (clicks, typed)
            });

            let run = start_menu_run(&tx, &frames, (1280, 800), "logoff")
                .await
                .expect("the third click draws, so the run should succeed");
            drop(tx);
            let (clicks, typed) = shell.await.expect("the fake shell");

            assert_eq!(
                clicks, 3,
                "it must keep clicking until one draws — and stop there"
            );
            assert_eq!(typed, 7, "six letters and the Enter that commits them");
            // The retried clicks are counted, not quietly forgotten: slice-7 asserts on this
            // number, and an undercount would let a run that clicked six times report as one
            // that clicked once.
            assert_eq!(
                run.sent,
                2 + 3 * 3 + 6 * 2 + 2,
                "Esc, three clicks, six letters, Enter"
            );
            assert_eq!(run.idle, 1);
            assert!(run.after_click > run.idle);
            assert!(run.after_typing > run.after_click);
        }

        /// The defect the real VM found in this change, modelled so it cannot come back.
        ///
        /// `painted_since` answers *"the menu started opening"*; typing on that signal reaches
        /// a menu that is not yet taking input, and the **leading character is dropped**.
        /// Measured: the Start search box read `hutdown /l /f`, Windows answered "no results",
        /// the sign-out never ran, and the teardown timed out 150 s later saying nothing about
        /// why. This shell reproduces it — a click makes it paint for three seconds, and
        /// anything typed while it is still painting is swallowed exactly as Windows swallowed
        /// the `s`.
        ///
        /// It is also the case the *blind sleep this change removed* happened to cover. Worth
        /// having as a test rather than a restored `sleep(2s)`: the sleep covered this and
        /// missed the cold logon, and nothing in the code said which it was for.
        ///
        /// The shell paints again after the **last** character, for the same reason and with
        /// the same consequence one step later: Enter commits whatever result is highlighted
        /// at that instant, so pressing it while the search is still resolving runs something
        /// nobody chose. That guard went red under no test until this shell modelled it —
        /// which is the only reason it is a guard rather than a decoration.
        #[tokio::test(start_paused = true)]
        async fn start_menu_run_waits_for_the_menu_to_finish_opening_before_typing() {
            let frames = Arc::new(AtomicUsize::new(1));
            let animating = Arc::new(AtomicBool::new(false));
            let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<InputEvent>>(64);
            let painting = frames.clone();
            let still_opening = animating.clone();
            let shell = tokio::spawn(async move {
                let (mut delivered, mut swallowed) = (0usize, 0usize);
                // Paint for `ticks` x 200 ms, refusing input for as long as it lasts.
                let busy = |ticks: usize| {
                    let painting = painting.clone();
                    let still_opening = still_opening.clone();
                    still_opening.store(true, Ordering::SeqCst);
                    tokio::spawn(async move {
                        for _ in 0..ticks {
                            tokio::time::sleep(Duration::from_millis(200)).await;
                            painting.fetch_add(1, Ordering::SeqCst);
                        }
                        still_opening.store(false, Ordering::SeqCst);
                    });
                };
                let command_len = SIGN_OUT.chars().count();
                while let Some(events) = rx.recv().await {
                    if events.iter().any(|e| matches!(e, InputEvent::Mouse { .. })) {
                        busy(15); // the menu takes three seconds to open
                    } else if events
                        .iter()
                        .any(|e| matches!(e, InputEvent::ScanCode { code: 0x01, .. }))
                    {
                        // Esc with no menu open: nothing to close, nothing drawn.
                    } else if still_opening.load(Ordering::SeqCst) {
                        swallowed += 1; // still drawing; the keystroke is lost
                    } else {
                        delivered += 1;
                        painting.fetch_add(1, Ordering::SeqCst);
                        if delivered == command_len {
                            busy(10); // the search takes two seconds to resolve
                        }
                    }
                }
                (delivered, swallowed)
            });

            let run = start_menu_run(&tx, &frames, (1280, 800), SIGN_OUT)
                .await
                .expect("the menu opens, so the run should succeed");
            drop(tx);
            let (delivered, swallowed) = shell.await.expect("the fake shell");

            assert_eq!(
                swallowed, 0,
                "every keystroke must reach a menu that has finished drawing — the leading \
                 character of the command, and the Enter that commits it"
            );
            assert_eq!(
                delivered,
                SIGN_OUT.chars().count() + 1,
                "the whole command, and the Enter that commits it"
            );
            assert!(run.after_typing > run.after_click);
        }

        /// …and a shell that never comes up at all is a message, not a hang. This is the
        /// sentence that separates *"the sign-out was refused"* from *"the sign-out was never
        /// typed"* — telling those apart is the entire cost #182 paid.
        #[tokio::test(start_paused = true)]
        async fn start_menu_run_reports_a_shell_that_never_comes_up() {
            let frames = Arc::new(AtomicUsize::new(1));
            let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<InputEvent>>(64);
            tokio::spawn(async move { while rx.recv().await.is_some() {} });
            let err = start_menu_run(&tx, &frames, (1280, 800), SIGN_OUT)
                .await
                .expect_err("a shell that draws nothing cannot have run the command");
            assert!(err.contains("the Start button drew nothing"), "{err}");
        }

        /// Await `fut`, converting a panic in it into an `Err` instead of unwinding through the
        /// harness — so teardown still runs when the body fails.
        ///
        /// `AssertUnwindSafe` is load-bearing and honest here: the state a panicking test body
        /// leaves behind is exactly what we are about to discard by signing the session out.
        async fn catch_panic<T>(
            fut: impl Future<Output = T>,
        ) -> Result<T, Box<dyn Any + Send + 'static>> {
            let mut fut = Box::pin(fut);
            std::future::poll_fn(move |cx| {
                match std::panic::catch_unwind(AssertUnwindSafe(|| fut.as_mut().poll(cx))) {
                    Ok(Poll::Pending) => Poll::Pending,
                    Ok(Poll::Ready(value)) => Poll::Ready(Ok(value)),
                    Err(panic) => Poll::Ready(Err(panic)),
                }
            })
            .await
        }
    }
    use vm::{start_menu_run, with_vm_session, with_vm_session_on};

    /// Cancel-safety (issue #8): cancelling the token ends `run_session_with_commands`
    /// promptly and cleanly even while the server is silent and a refused resize command is
    /// queued — no deadlock, no error. The mock completes a real TLS handshake and then holds
    /// the connection open without sending a byte.
    #[tokio::test]
    async fn cancellation_ends_the_session_loop_promptly() {
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert = ck.cert.der().clone();
        let key = ck.signing_key.serialize_der();
        let acceptor = TlsAcceptor::from(Arc::new(server_config(cert, key)));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(sock).await.unwrap();
            let mut buf = [0u8; 256];
            // Hold the session open, consuming whatever the client writes (the refused
            // resize writes nothing, but input commands would land here).
            loop {
                match tls.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
        });

        let sock = TcpStream::connect(addr).await.unwrap();
        // This raw session-loop test trusts the throwaway cert explicitly; trust policy is
        // exercised by the connect-level tests.
        let connector = TlsConnector::from(Arc::new(
            client_config(
                &TrustPolicy::DangerAcceptAny,
                "localhost",
                &trust::default_crypto_provider(),
            )
            .unwrap(),
        ));
        let mut stream = connector
            .connect(ServerName::try_from("localhost").unwrap(), sock)
            .await
            .unwrap();
        let mut machine = SessionStateMachine::new(
            justrdp::SessionConfig {
                user_channel_id: 1007,
                io_channel_id: 1003,
                share_id: 0x0001_03EA,
                desktop_size: (16, 8),
                capabilities: Vec::new(),
                server: justrdp::ServerAnnouncement::default(),
                drdynvc_channel_id: None,
                static_channels: Vec::new(),
                dynamic_channels: Vec::new(),
                egfx: Default::default(),
                persistent_bitmaps: Vec::new(),
            },
            Vec::new(),
        )
        .expect("the test desktop size is within MAX_DESKTOP_DIM");

        let (tx, mut commands) = tokio::sync::mpsc::channel(4);
        // A resize before DisplayControlReady: refused (warn + drop), session keeps running.
        tx.send(SessionCommand::Resize(ResizeRequest::new(1024, 768)))
            .await
            .unwrap();
        let cancel = CancellationToken::new();
        let canceller = cancel.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(100)).await;
            canceller.cancel();
        });

        let result = tokio::time::timeout(
            Duration::from_secs(5),
            run_session_with_commands(
                &mut stream,
                &mut machine,
                |_, _fb| {},
                |_| {},
                |_| {},
                &mut commands,
                &cancel,
            ),
        )
        .await;
        assert!(
            matches!(result, Ok(Ok(DisconnectReason::LocalClosed))),
            "cancellation should end the loop cleanly as LocalClosed, got {result:?}"
        );
    }

    /// A large channel message reaches the server whole with nothing written after it (#325).
    /// The mock reads nothing at first, so the client's socket fills mid-message, then reads
    /// slowly. TLS ciphertext that could not be written when the socket filled leaves only on a
    /// flush or a later write, and the client writes nothing later.
    #[tokio::test]
    async fn a_large_channel_message_is_written_whole() {
        const CHANNEL: u16 = 1004;
        let config = justrdp::SessionConfig {
            user_channel_id: 1007,
            io_channel_id: 1003,
            share_id: 0x0001_03EA,
            desktop_size: (16, 8),
            capabilities: Vec::new(),
            server: justrdp::ServerAnnouncement::default(),
            drdynvc_channel_id: None,
            static_channels: vec![justrdp::StaticChannel {
                name: "cliprdr".to_string(),
                id: CHANNEL,
                options: 0,
            }],
            dynamic_channels: Vec::new(),
            egfx: Default::default(),
            persistent_bitmaps: Vec::new(),
        };
        let message = vec![0x5A; 8 * 1024 * 1024];
        let expected: usize = SessionStateMachine::new(config.clone(), Vec::new())
            .unwrap()
            .send_channel(CHANNEL, &message)
            .unwrap()
            .iter()
            .map(Vec::len)
            .sum();

        let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert = ck.cert.der().clone();
        let key = ck.signing_key.serialize_der();
        let acceptor = TlsAcceptor::from(Arc::new(server_config(cert, key)));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (received_tx, received_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(sock).await.unwrap();
            tokio::time::sleep(Duration::from_millis(500)).await;
            let mut buf = vec![0u8; 16 * 1024];
            let mut received = 0;
            while received < expected {
                match tls.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => received += n,
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            let _ = received_tx.send(received);
            let mut rest = [0u8; 256];
            while let Ok(n) = tls.read(&mut rest).await {
                if n == 0 {
                    break;
                }
            }
        });

        let sock = TcpStream::connect(addr).await.unwrap();
        let connector = TlsConnector::from(Arc::new(
            client_config(
                &TrustPolicy::DangerAcceptAny,
                "localhost",
                &trust::default_crypto_provider(),
            )
            .unwrap(),
        ));
        let mut stream = connector
            .connect(ServerName::try_from("localhost").unwrap(), sock)
            .await
            .unwrap();
        let mut machine = SessionStateMachine::new(config, Vec::new()).unwrap();
        let (tx, mut commands) = tokio::sync::mpsc::channel(4);
        tx.send(SessionCommand::ChannelData {
            channel: CHANNEL,
            data: message,
        })
        .await
        .unwrap();
        let cancel = CancellationToken::new();
        let session = run_session_with_commands(
            &mut stream,
            &mut machine,
            |_, _fb| {},
            |_| {},
            |_| {},
            &mut commands,
            &cancel,
        );
        let received = tokio::select! {
            received = tokio::time::timeout(Duration::from_secs(20), received_rx) => received,
            ended = session => panic!("the session ended first: {ended:?}"),
        };
        let received = received
            .expect("the whole message within 20 s")
            .expect("the mock reports what it received");
        assert_eq!(received, expected);
    }

    /// Cursor events reach the host's synchronous cursor sink (issue #41), mirroring the
    /// frame sink: a mock session server sends one fast-path New Pointer update (a 1×1
    /// 32-bpp shape) and closes; the `on_cursor` callback must observe the decoded shape.
    #[tokio::test]
    async fn run_session_surfaces_cursor_events_to_the_host() {
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert = ck.cert.der().clone();
        let key = ck.signing_key.serialize_der();
        let acceptor = TlsAcceptor::from(Arc::new(server_config(cert, key)));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(sock).await.unwrap();
            // TS_FP_POINTERATTRIBUTE: xorBpp 32, cacheIndex 0, hotspot (3,1), 1×1,
            // lengthAndMask 2, lengthXorMask 4, BGRA pixel, opaque AND mask.
            let mut body = Vec::new();
            for v in [32u16, 0, 3, 1, 1, 1, 2, 4] {
                body.extend_from_slice(&v.to_le_bytes());
            }
            body.extend_from_slice(&[10, 20, 30, 255]); // B G R A
            body.extend_from_slice(&[0x00, 0x00]);
            let pdu = justrdp_pdu::fastpath::encode_pdu(&[(
                justrdp_pdu::fastpath::FP_UPDATE_NEW_POINTER,
                justrdp_pdu::fastpath::FP_FRAGMENT_SINGLE,
                &body,
            )])
            .unwrap();
            tls.write_all(&pdu).await.unwrap();
            // Orderly TLS close (close_notify) → run_session returns Ok after draining.
            let _ = tls.shutdown().await;
        });

        let sock = TcpStream::connect(addr).await.unwrap();
        let connector = TlsConnector::from(Arc::new(
            client_config(
                &TrustPolicy::DangerAcceptAny,
                "localhost",
                &trust::default_crypto_provider(),
            )
            .unwrap(),
        ));
        let mut stream = connector
            .connect(ServerName::try_from("localhost").unwrap(), sock)
            .await
            .unwrap();
        let mut machine = SessionStateMachine::new(
            justrdp::SessionConfig {
                user_channel_id: 1007,
                io_channel_id: 1003,
                share_id: 0x0001_03EA,
                desktop_size: (16, 8),
                // The pointer cache is sized from this advertisement.
                capabilities: vec![justrdp_pdu::capability::CapabilitySet::Pointer(
                    justrdp_pdu::capability::PointerCapabilitySet {
                        color_pointer_flag: 1,
                        color_pointer_cache_size: 20,
                        pointer_cache_size: 20,
                    },
                )],
                server: justrdp::ServerAnnouncement::default(),
                drdynvc_channel_id: None,
                static_channels: Vec::new(),
                dynamic_channels: Vec::new(),
                egfx: Default::default(),
                persistent_bitmaps: Vec::new(),
            },
            Vec::new(),
        )
        .expect("the test desktop size is within MAX_DESKTOP_DIM");

        let mut cursors: Vec<justrdp::CursorEvent> = Vec::new();
        run_session(
            &mut stream,
            &mut machine,
            |_, _fb| {},
            |c| cursors.push(c.clone()),
        )
        .await
        .unwrap();

        let [justrdp::CursorEvent::Set(image)] = cursors.as_slice() else {
            panic!("expected one SetCursor event, got {cursors:?}");
        };
        assert_eq!((image.width, image.height), (1, 1));
        assert_eq!((image.hotspot_x, image.hotspot_y), (3, 1));
        assert_eq!(image.rgba, [30, 20, 10, 255]); // BGRA wire → RGBA out
    }

    /// A bare mock session server: TLS handshake, then it writes `frames` to the client and
    /// closes cleanly (close_notify). No X.224/CredSSP — the machine under test is the
    /// *session* loop.
    async fn mock_session_server(frames: Vec<Vec<u8>>) -> SocketAddr {
        let done = Arc::new(tokio::sync::Notify::new());
        done.notify_one();
        scripted_session_server(
            frames.into_iter().map(|f| (Duration::ZERO, f)).collect(),
            done,
        )
        .await
    }

    /// Connect a raw TLS client to `addr` and run `run_session` over it with a fresh
    /// machine, returning the session's terminal value.
    async fn session_terminal_value(
        addr: SocketAddr,
    ) -> Result<justrdp::DisconnectReason, SessionFailure> {
        let sock = TcpStream::connect(addr).await.unwrap();
        let connector = TlsConnector::from(Arc::new(
            client_config(
                &TrustPolicy::DangerAcceptAny,
                "localhost",
                &trust::default_crypto_provider(),
            )
            .unwrap(),
        ));
        let mut stream = connector
            .connect(ServerName::try_from("localhost").unwrap(), sock)
            .await
            .unwrap();
        let mut machine = terminal_value_machine();
        run_session(&mut stream, &mut machine, |_, _fb| {}, |_| {}).await
    }

    /// A fresh session machine for the mock session servers.
    fn terminal_value_machine() -> SessionStateMachine {
        SessionStateMachine::new(
            justrdp::SessionConfig {
                user_channel_id: 1007,
                io_channel_id: 1003,
                share_id: 0x0001_03EA,
                desktop_size: (16, 8),
                capabilities: Vec::new(),
                server: justrdp::ServerAnnouncement::default(),
                drdynvc_channel_id: None,
                static_channels: Vec::new(),
                dynamic_channels: Vec::new(),
                egfx: Default::default(),
                persistent_bitmaps: Vec::new(),
            },
            Vec::new(),
        )
        .expect("the test desktop size is within MAX_DESKTOP_DIM")
    }

    /// A session runner reads and writes a tunnel as it does a socket: the target's frames
    /// arrive through the gateway, and the disconnect is attributed the same way.
    #[tokio::test]
    async fn a_session_runs_inside_a_gateway_tunnel() {
        let error_info = justrdp_pdu::share::encode_share_data(
            1002,
            0x0001_03EA,
            justrdp_pdu::share::STREAM_MED,
            justrdp_pdu::share::PDU_TYPE2_SET_ERROR_INFO,
            &0x0000_000Cu32.to_le_bytes(),
        )
        .unwrap();
        let target = mock_session_server(vec![server_io_frame(1003, &error_info)]).await;
        let tunnel = open_gateway(
            relay_gateway().await,
            gateway_config(target),
            |_| {},
            async |_: &str| false,
            GatewayOptions {
                trust: TrustPolicy::DangerAcceptAny,
                ..GatewayOptions::default()
            },
        )
        .await
        .unwrap();
        let connector = TlsConnector::from(Arc::new(
            client_config(
                &TrustPolicy::DangerAcceptAny,
                "localhost",
                &trust::default_crypto_provider(),
            )
            .unwrap(),
        ));
        let tls = connector
            .connect(ServerName::try_from("localhost").unwrap(), tunnel)
            .await
            .unwrap();
        let mut stream = SessionStream::GatewayTls(Box::new(tls));
        let mut machine = terminal_value_machine();

        let reason = run_session(&mut stream, &mut machine, |_, _fb| {}, |_| {})
            .await
            .unwrap();

        assert!(
            matches!(
                reason,
                justrdp::DisconnectReason::ServerDisconnected(
                    justrdp::ServerDisconnectCause::ErrorInfo(_)
                )
            ),
            "expected the Error Info attribution, got {reason:?}"
        );
    }

    async fn gateway_terminal_values(packets: &[u8]) -> [justrdp::DisconnectReason; 2] {
        gateway_session_ends(packets, terminal_value_machine)
            .await
            .map(Result::unwrap)
    }

    async fn gateway_session_ends(
        packets: &[u8],
        machine: fn() -> SessionStateMachine,
    ) -> [Result<justrdp::DisconnectReason, SessionFailure>; 2] {
        let (mut stream, mut gateway) = crate::gateway::tests::opened().await;
        gateway.send(packets).await;
        let by_input = run_session(&mut stream, &mut machine(), |_, _fb| {}, |_| {}).await;

        let (mut stream, mut gateway) = crate::gateway::tests::opened().await;
        gateway.send(packets).await;
        let (_commands_tx, mut commands) = tokio::sync::mpsc::channel(1);
        let by_commands = run_session_with_commands(
            &mut stream,
            &mut machine(),
            |_, _fb| {},
            |_| {},
            |_| {},
            &mut commands,
            &CancellationToken::new(),
        )
        .await;
        [by_input, by_commands]
    }

    fn drdynvc_machine() -> SessionStateMachine {
        drdynvc_machine_with(justrdp::EgfxConfig::default())
    }

    fn drdynvc_machine_with(egfx: justrdp::EgfxConfig) -> SessionStateMachine {
        let config = justrdp::SessionConfig {
            user_channel_id: 1007,
            io_channel_id: 1003,
            share_id: 0x0001_03EA,
            desktop_size: (16, 8),
            capabilities: Vec::new(),
            server: justrdp::ServerAnnouncement::default(),
            drdynvc_channel_id: Some(1004),
            static_channels: Vec::new(),
            dynamic_channels: Vec::new(),
            egfx,
            persistent_bitmaps: Vec::new(),
        };
        SessionStateMachine::new(config, Vec::new())
            .expect("the test desktop size is within MAX_DESKTOP_DIM")
    }

    fn drdynvc_capabilities_request() -> Vec<u8> {
        let svc = [
            0x04, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x50, 0x00, 0x01, 0x00,
        ];
        server_io_frame(1004, &svc)
    }

    fn tunnelled(frame: &[u8]) -> Vec<u8> {
        justrdp_pdu::tsgu::Packet::Data(frame).encode().unwrap()
    }

    fn gateway_close(status_code: u32) -> Vec<u8> {
        justrdp_pdu::tsgu::Packet::CloseChannel { status_code }
            .encode()
            .unwrap()
    }

    #[tokio::test]
    async fn a_gateway_close_ends_the_session_with_its_status() {
        let reasons = gateway_terminal_values(&gateway_close(0x8007_59F8)).await;
        assert_eq!(
            reasons,
            [justrdp::DisconnectReason::GatewayClosed {
                status: 0x8007_59F8
            }; 2]
        );
    }

    #[tokio::test]
    async fn a_server_attribution_outranks_the_gateway_close_after_it() {
        let error_info = justrdp_pdu::share::encode_share_data(
            1002,
            0x0001_03EA,
            justrdp_pdu::share::STREAM_MED,
            justrdp_pdu::share::PDU_TYPE2_SET_ERROR_INFO,
            &0x0000_000Cu32.to_le_bytes(),
        )
        .unwrap();
        let mut packets = justrdp_pdu::tsgu::Packet::Data(&server_io_frame(1003, &error_info))
            .encode()
            .unwrap();
        packets.extend(gateway_close(0x8007_59F8));

        let reasons = gateway_terminal_values(&packets).await;

        assert_eq!(
            reasons,
            [justrdp::DisconnectReason::ServerDisconnected(
                justrdp::ServerDisconnectCause::ErrorInfo(
                    justrdp_pdu::errinfo::ErrorInfo::from_u32(0x0000_000C)
                )
            ); 2]
        );
    }

    #[tokio::test]
    async fn a_reply_written_after_the_gateway_close_ends_the_session_with_its_status() {
        let mut packets = tunnelled(&drdynvc_capabilities_request());
        packets.extend(gateway_close(0x8007_59F8));

        let ends = gateway_session_ends(&packets, drdynvc_machine).await;

        for end in ends {
            assert!(
                matches!(
                    end,
                    Ok(justrdp::DisconnectReason::GatewayClosed {
                        status: 0x8007_59F8
                    })
                ),
                "expected the gateway's status, got {end:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_server_attribution_outranks_the_gateway_close_a_reply_meets() {
        let error_info = justrdp_pdu::share::encode_share_data(
            1002,
            0x0001_03EA,
            justrdp_pdu::share::STREAM_MED,
            justrdp_pdu::share::PDU_TYPE2_SET_ERROR_INFO,
            &0x0000_000Cu32.to_le_bytes(),
        )
        .unwrap();
        let mut packets = justrdp_pdu::tsgu::Packet::Data(&server_io_frame(1003, &error_info))
            .encode()
            .unwrap();
        packets.extend(tunnelled(&drdynvc_capabilities_request()));
        packets.extend(gateway_close(0x8007_59F8));

        let ends = gateway_session_ends(&packets, drdynvc_machine).await;

        for end in ends {
            assert!(
                matches!(
                    end,
                    Ok(justrdp::DisconnectReason::ServerDisconnected(
                        justrdp::ServerDisconnectCause::ErrorInfo(_)
                    ))
                ),
                "expected the Error Info attribution, got {end:?}"
            );
        }
    }

    #[tokio::test]
    async fn an_acknowledge_frame_command_writes_the_frame_acknowledge() {
        use justrdp_pdu::egfx;
        let mut machine = drdynvc_machine_with(justrdp::EgfxConfig {
            frame_acknowledgement: justrdp::EgfxFrameAcknowledgement::Host,
            ..justrdp::EgfxConfig::default()
        });

        let mut create = vec![0x10, 8];
        create.extend_from_slice(egfx::CHANNEL_NAME.as_bytes());
        create.push(0);
        let mut frame = Vec::new();
        for (cmd_id, body) in [
            (
                egfx::CMDID_START_FRAME,
                [0u32.to_le_bytes(), 7u32.to_le_bytes()].concat(),
            ),
            (egfx::CMDID_END_FRAME, 7u32.to_le_bytes().to_vec()),
        ] {
            frame.extend_from_slice(&cmd_id.to_le_bytes());
            frame.extend_from_slice(&0u16.to_le_bytes());
            frame.extend_from_slice(&((8 + body.len()) as u32).to_le_bytes());
            frame.extend_from_slice(&body);
        }
        let mut data = vec![0x30, 8];
        data.extend_from_slice(&egfx::wrap_uncompressed(&frame).unwrap());
        let mut script = drdynvc_capabilities_request();
        for pdu in [create, data] {
            for chunk in justrdp_pdu::svc::encode_chunks(&pdu).unwrap() {
                script.extend(server_io_frame(1004, &chunk));
            }
        }
        let mut expected = vec![0x30, 8];
        expected.extend_from_slice(&egfx::encode_frame_acknowledge(7, 1));

        let (mut stream, mut server) = tokio::io::duplex(64 * 1024);
        let cancel = CancellationToken::new();
        let stop = cancel.clone();
        let peer = tokio::spawn(async move {
            server.write_all(&script).await.unwrap();
            let mut written = Vec::new();
            let mut buf = [0u8; 4096];
            while !written
                .windows(expected.len())
                .any(|w| w == expected.as_slice())
            {
                match server.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => written.extend_from_slice(&buf[..n]),
                }
            }
            stop.cancel();
            written
                .windows(expected.len())
                .any(|w| w == expected.as_slice())
        });

        let (tx, mut commands) = tokio::sync::mpsc::channel(4);
        let mut ended = Vec::new();
        let session = run_session_with_commands(
            &mut stream,
            &mut machine,
            |_, _fb| {},
            |_| {},
            |event| {
                if let SessionEvent::GraphicsFrameEnded { frame_id } = event {
                    ended.push(frame_id);
                    tx.try_send(SessionCommand::AcknowledgeFrame { frame_id })
                        .unwrap();
                }
            },
            &mut commands,
            &cancel,
        );
        tokio::time::timeout(Duration::from_secs(10), session)
            .await
            .expect("the peer cancels once it reads the acknowledgement")
            .expect("the cancelled session ends cleanly");
        assert!(
            peer.await.unwrap(),
            "the Frame Acknowledge for frame 7 reached the server"
        );
        assert_eq!(ended, [7]);
    }

    #[tokio::test]
    async fn a_failed_write_without_a_gateway_close_is_an_io_failure() {
        let request = drdynvc_capabilities_request();

        let (writer, peer) = tokio::io::duplex(64);
        drop(peer);
        let mut stream = tokio::io::join(request.as_slice(), writer);
        let by_input = run_session(&mut stream, &mut drdynvc_machine(), |_, _fb| {}, |_| {}).await;

        let (writer, peer) = tokio::io::duplex(64);
        drop(peer);
        let mut stream = tokio::io::join(request.as_slice(), writer);
        let (_commands_tx, mut commands) = tokio::sync::mpsc::channel(1);
        let by_commands = run_session_with_commands(
            &mut stream,
            &mut drdynvc_machine(),
            |_, _fb| {},
            |_| {},
            |_| {},
            &mut commands,
            &CancellationToken::new(),
        )
        .await;

        for end in [by_input, by_commands] {
            assert!(
                matches!(end, Err(SessionFailure::Io(_))),
                "expected the write's I/O failure, got {end:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_gateway_close_with_status_zero_is_an_unexpected_disconnect() {
        let reasons = gateway_terminal_values(&gateway_close(0)).await;
        assert_eq!(
            reasons,
            [justrdp::DisconnectReason::UnexpectedDisconnect; 2]
        );
    }

    #[tokio::test]
    async fn a_gateway_close_reaches_the_runner_through_the_targets_tls() {
        let held = Arc::new(tokio::sync::Notify::new());
        let target = scripted_session_server(Vec::new(), held.clone()).await;
        let close = Arc::new(tokio::sync::Notify::new());
        let tunnel = open_gateway(
            relay_gateway_closing(close.clone(), 0x8007_59F8).await,
            gateway_config(target),
            |_| {},
            async |_: &str| false,
            GatewayOptions {
                trust: TrustPolicy::DangerAcceptAny,
                ..GatewayOptions::default()
            },
        )
        .await
        .unwrap();
        let connector = TlsConnector::from(Arc::new(
            client_config(
                &TrustPolicy::DangerAcceptAny,
                "localhost",
                &trust::default_crypto_provider(),
            )
            .unwrap(),
        ));
        let tls = connector
            .connect(ServerName::try_from("localhost").unwrap(), tunnel)
            .await
            .unwrap();
        let mut stream = SessionStream::GatewayTls(Box::new(tls));
        close.notify_one();

        let reason = run_session(
            &mut stream,
            &mut terminal_value_machine(),
            |_, _fb| {},
            |_| {},
        )
        .await
        .unwrap();
        held.notify_one();

        assert_eq!(
            reason,
            justrdp::DisconnectReason::GatewayClosed {
                status: 0x8007_59F8
            }
        );
    }

    #[tokio::test]
    async fn a_reply_written_after_the_gateway_close_ends_the_session_through_the_targets_tls() {
        let go = Arc::new(tokio::sync::Notify::new());
        let held = Arc::new(tokio::sync::Notify::new());
        let target = gated_session_server(
            Some(go.clone()),
            vec![(Duration::ZERO, drdynvc_capabilities_request())],
            held.clone(),
        )
        .await;
        let close = Arc::new(tokio::sync::Notify::new());
        let tunnel = open_gateway(
            relay_gateway_closing_with_next_data(close.clone(), 0x8007_59F8).await,
            gateway_config(target),
            |_| {},
            async |_: &str| false,
            GatewayOptions {
                trust: TrustPolicy::DangerAcceptAny,
                ..GatewayOptions::default()
            },
        )
        .await
        .unwrap();
        let connector = TlsConnector::from(Arc::new(
            client_config(
                &TrustPolicy::DangerAcceptAny,
                "localhost",
                &trust::default_crypto_provider(),
            )
            .unwrap(),
        ));
        let tls = connector
            .connect(ServerName::try_from("localhost").unwrap(), tunnel)
            .await
            .unwrap();
        let mut stream = SessionStream::GatewayTls(Box::new(tls));
        close.notify_one();
        go.notify_one();

        let end = run_session(&mut stream, &mut drdynvc_machine(), |_, _fb| {}, |_| {}).await;
        held.notify_one();

        assert!(
            matches!(
                end,
                Ok(justrdp::DisconnectReason::GatewayClosed {
                    status: 0x8007_59F8
                })
            ),
            "expected the gateway's status, got {end:?}"
        );
    }

    /// A server→client MCS Send Data Indication frame on `channel` (initiator 1002), TPKT
    /// framed — the transport every slow-path Share PDU rides.
    fn server_io_frame(channel: u16, payload: &[u8]) -> Vec<u8> {
        assert!(payload.len() < 0x80, "test helper: short PER length only");
        let mut body = vec![0x68]; // CHOICE sendDataIndication (26 << 2)
        body.extend_from_slice(&(1002u16 - 1001).to_be_bytes());
        body.extend_from_slice(&channel.to_be_bytes());
        body.push(0x70); // dataPriority + segmentation
        body.push(payload.len() as u8);
        body.extend_from_slice(payload);
        justrdp_pdu::tpkt::encode(&justrdp_pdu::x224::encode_data(&body)).unwrap()
    }

    /// A loopback session server: it writes each frame after waiting its delay, then holds the
    /// connection open until `done` is notified, and closes it cleanly.
    async fn scripted_session_server(
        script: Vec<(Duration, Vec<u8>)>,
        done: Arc<tokio::sync::Notify>,
    ) -> SocketAddr {
        gated_session_server(None, script, done).await
    }

    async fn gated_session_server(
        go: Option<Arc<tokio::sync::Notify>>,
        script: Vec<(Duration, Vec<u8>)>,
        done: Arc<tokio::sync::Notify>,
    ) -> SocketAddr {
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert = ck.cert.der().clone();
        let key = ck.signing_key.serialize_der();
        let acceptor = TlsAcceptor::from(Arc::new(server_config(cert, key)));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(sock).await.unwrap();
            if let Some(go) = go {
                go.notified().await;
            }
            for (delay, frame) in script {
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                tls.write_all(&frame).await.unwrap();
            }
            done.notified().await;
            let _ = tls.shutdown().await;
        });
        addr
    }

    /// One fast-path Orders Update carrying `orders`.
    fn orders_update(orders: &[Vec<u8>]) -> Vec<u8> {
        use justrdp_pdu::fastpath;
        let mut body = (orders.len() as u16).to_le_bytes().to_vec();
        body.extend(orders.concat());
        fastpath::encode_pdu(&[(
            fastpath::FP_UPDATE_ORDERS,
            fastpath::FP_FRAGMENT_SINGLE,
            &body,
        )])
        .unwrap()
    }

    /// A Frame Marker of `action`.
    fn frame_marker_order(action: u32) -> Vec<u8> {
        use justrdp_pdu::orders;
        let mut order = vec![orders::TS_ALTSEC_FRAME_MARKER << 2 | orders::TS_SECONDARY];
        order.extend_from_slice(&action.to_le_bytes());
        order
    }

    /// A ScrBlt SRCCOPY onto the one-row rect at `x`, `width` wide.
    fn scrblt_order(x: i16, width: i16) -> Vec<u8> {
        use justrdp_pdu::orders;
        let mut order = vec![
            orders::TS_STANDARD | orders::TS_TYPE_CHANGE,
            orders::TS_ENC_SCRBLT_ORDER,
            0x7F,
        ];
        for value in [x, 0, width, 1] {
            order.extend_from_slice(&value.to_le_bytes());
        }
        order.push(0xCC);
        order.extend_from_slice(&[0; 4]);
        order
    }

    /// The rect `scrblt_order(x, width)` paints.
    fn row(x: u16, width: u16) -> FrameUpdate {
        FrameUpdate {
            x,
            y: 0,
            width,
            height: 1,
        }
    }

    /// Run `runner` over a loopback session the server plays `script` into, until the frame sink
    /// has received `frames` rects, and return each with the virtual time it arrived. The clock
    /// is tokio's paused one, so it advances only to the next timer: the script's delays and the
    /// runner's release. A real-time watchdog ends a run whose frames never come.
    async fn frames_delivered_by(
        runner: &str,
        script: Vec<(Duration, Vec<u8>)>,
        frames: usize,
    ) -> Vec<(Duration, FrameUpdate)> {
        frames_delivered_until(runner, script, frames, None).await.0
    }

    /// [`frames_delivered_by`], cancelling the session when the frame sink has received
    /// `cancel_at` rects (`run_session_with_commands` only), and with how the runner ended.
    async fn frames_delivered_until(
        runner: &str,
        script: Vec<(Duration, Vec<u8>)>,
        frames: usize,
        cancel_at: Option<usize>,
    ) -> (Vec<(Duration, FrameUpdate)>, DisconnectReason) {
        use justrdp_pdu::capability;
        let done = Arc::new(tokio::sync::Notify::new());
        let addr = scripted_session_server(script, done.clone()).await;
        let watchdog = done.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(10));
            watchdog.notify_one();
        });

        let sock = TcpStream::connect(addr).await.unwrap();
        let connector = TlsConnector::from(Arc::new(
            client_config(
                &TrustPolicy::DangerAcceptAny,
                "localhost",
                &trust::default_crypto_provider(),
            )
            .unwrap(),
        ));
        let mut stream = connector
            .connect(ServerName::try_from("localhost").unwrap(), sock)
            .await
            .unwrap();
        let mut machine = SessionStateMachine::new(
            justrdp::SessionConfig {
                user_channel_id: 1007,
                io_channel_id: 1003,
                share_id: 0x0001_03EA,
                desktop_size: (16, 8),
                capabilities: legacy_orders_config(&[capability::ORDER_NEG_SCRBLT_INDEX])
                    .capabilities,
                server: justrdp::ServerAnnouncement::default(),
                drdynvc_channel_id: None,
                static_channels: Vec::new(),
                dynamic_channels: Vec::new(),
                egfx: Default::default(),
                persistent_bitmaps: Vec::new(),
            },
            Vec::new(),
        )
        .expect("the test desktop size is within MAX_DESKTOP_DIM");

        let started = tokio::time::Instant::now();
        let mut delivered = Vec::new();
        let cancel = CancellationToken::new();
        let on_frame = |frame: &FrameUpdate, _: &Framebuffer| {
            delivered.push((started.elapsed(), *frame));
            if delivered.len() == frames {
                done.notify_one();
            }
            if Some(delivered.len()) == cancel_at {
                cancel.cancel();
            }
        };
        let ended = match runner {
            "run_session_with_input" => {
                let (_tx, mut input) = tokio::sync::mpsc::channel(1);
                run_session_with_input(&mut stream, &mut machine, on_frame, |_| {}, &mut input)
                    .await
            }
            _ => {
                let (_tx, mut commands) = tokio::sync::mpsc::channel(1);
                run_session_with_commands(
                    &mut stream,
                    &mut machine,
                    on_frame,
                    |_| {},
                    |_| {},
                    &mut commands,
                    &cancel,
                )
                .await
            }
        };
        let ended = ended.unwrap_or_else(|e| panic!("{runner}: {e:?}"));
        done.notify_one();
        (delivered, ended)
    }

    /// One fast-path PDU of `sections` Orders sections, each `rows` full-width ScrBlt rows:
    /// 128 bytes of the 4096-byte budget a row on the 16 x 8 desktop.
    fn scrblt_burst(sections: usize, rows: usize) -> Vec<u8> {
        use justrdp_pdu::fastpath;
        let mut body = (rows as u16).to_le_bytes().to_vec();
        body.extend((0..rows).flat_map(|_| scrblt_order(0, 16)));
        fastpath::encode_pdu(&vec![
            (
                fastpath::FP_UPDATE_ORDERS,
                fastpath::FP_FRAGMENT_SINGLE,
                &body[..]
            );
            sections
        ])
        .unwrap()
    }

    /// Issue #496: a burst past one call's budget still reaches the frame sink whole: the
    /// runner resumes the paused machine though the server sends nothing more.
    async fn a_burst_is_delivered_whole_by(runner: &str) {
        let script = vec![(Duration::ZERO, scrblt_burst(6, 30))];
        let delivered = frames_delivered_by(runner, script, 180).await;
        assert_eq!(delivered.len(), 180, "{runner}");
    }

    #[tokio::test(start_paused = true)]
    async fn run_session_with_input_delivers_a_burst_whole() {
        a_burst_is_delivered_whole_by("run_session_with_input").await;
    }

    #[tokio::test(start_paused = true)]
    async fn run_session_with_commands_delivers_a_burst_whole() {
        a_burst_is_delivered_whole_by("run_session_with_commands").await;
    }

    /// Issue #496: a paused runner reads nothing, so a server that closes right after a burst
    /// still has the whole burst painted before the close is seen.
    #[tokio::test]
    async fn a_close_after_a_burst_is_read_after_the_burst() {
        use justrdp_pdu::capability;
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(server_config(
            ck.cert.der().clone(),
            ck.signing_key.serialize_der(),
        )));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(sock).await.unwrap();
            tls.write_all(&scrblt_burst(6, 30)).await.unwrap();
            let _ = tls.shutdown().await;
        });
        let sock = TcpStream::connect(addr).await.unwrap();
        let connector = TlsConnector::from(Arc::new(
            client_config(
                &TrustPolicy::DangerAcceptAny,
                "localhost",
                &trust::default_crypto_provider(),
            )
            .unwrap(),
        ));
        let mut stream = connector
            .connect(ServerName::try_from("localhost").unwrap(), sock)
            .await
            .unwrap();
        let mut machine = SessionStateMachine::new(
            justrdp::SessionConfig {
                user_channel_id: 1007,
                io_channel_id: 1003,
                share_id: 0x0001_03EA,
                desktop_size: (16, 8),
                capabilities: legacy_orders_config(&[capability::ORDER_NEG_SCRBLT_INDEX])
                    .capabilities,
                server: justrdp::ServerAnnouncement::default(),
                drdynvc_channel_id: None,
                static_channels: Vec::new(),
                dynamic_channels: Vec::new(),
                egfx: Default::default(),
                persistent_bitmaps: Vec::new(),
            },
            Vec::new(),
        )
        .unwrap();
        let mut frames = 0;
        let ended = run_session(&mut stream, &mut machine, |_, _| frames += 1, |_| {}).await;
        assert!(ended.is_ok(), "{ended:?}");
        assert_eq!(frames, 180, "the whole burst before the close");
    }

    /// Issue #496: a cancellation lands between the calls of a burst, not after the whole
    /// burst: the first call paints its first section and, pausing between orders (#498), two
    /// orders of the second, and the session ends before the rest.
    #[tokio::test(start_paused = true)]
    async fn a_cancellation_lands_mid_burst() {
        let script = vec![(Duration::ZERO, scrblt_burst(6, 30))];
        let (delivered, ended) =
            frames_delivered_until("run_session_with_commands", script, 180, Some(1)).await;
        assert_eq!(ended, DisconnectReason::LocalClosed);
        assert_eq!(delivered.len(), 32, "one call's budget");
    }

    /// Whether `at` is the runners' 1 s interval past `since`, give or take the timer's tick.
    fn one_second_after(at: Duration, since: Duration) -> bool {
        let interval = Duration::from_secs(1);
        at >= since + interval && at < since + interval + Duration::from_millis(100)
    }

    /// Issue #470: a drawing-order frame that starts and never ends reaches the frame sink
    /// through the runner's release, 1 s after it opened, not before, and once.
    async fn an_unended_frame_is_released_by(runner: &str) {
        let script = vec![(
            Duration::ZERO,
            orders_update(&[
                frame_marker_order(justrdp_pdu::orders::TS_FRAME_START),
                scrblt_order(12, 2),
            ]),
        )];
        let delivered = frames_delivered_by(runner, script, 1).await;
        let [(at, frame)] = delivered[..] else {
            panic!("{runner}: one release, got {delivered:?}");
        };
        assert_eq!(frame, row(12, 2), "{runner}");
        assert!(
            one_second_after(at, Duration::ZERO),
            "{runner}: released after {at:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn run_session_with_input_releases_an_unended_frame() {
        an_unended_frame_is_released_by("run_session_with_input").await;
    }

    #[tokio::test(start_paused = true)]
    async fn run_session_with_commands_releases_an_unended_frame() {
        an_unended_frame_is_released_by("run_session_with_commands").await;
    }

    /// Issue #470: the interval runs from the frame open now. A frame that ends in the batch
    /// that opens the next one does not lend the next one its start, and a release restarts
    /// it. The machine is fed directly, so nothing but the test moves the paused clock.
    #[tokio::test(start_paused = true)]
    async fn the_release_deadline_follows_the_frame_open_now() {
        use justrdp_pdu::capability;
        use justrdp_pdu::orders::{TS_FRAME_END, TS_FRAME_START};
        let mut machine = SessionStateMachine::new(
            justrdp::SessionConfig {
                user_channel_id: 1007,
                io_channel_id: 1003,
                share_id: 0x0001_03EA,
                desktop_size: (16, 8),
                capabilities: legacy_orders_config(&[capability::ORDER_NEG_SCRBLT_INDEX])
                    .capabilities,
                server: justrdp::ServerAnnouncement::default(),
                drdynvc_channel_id: None,
                static_channels: Vec::new(),
                dynamic_channels: Vec::new(),
                egfx: Default::default(),
                persistent_bitmaps: Vec::new(),
            },
            Vec::new(),
        )
        .expect("the test desktop size is within MAX_DESKTOP_DIM");
        let start = tokio::time::Instant::now();
        let second = Duration::from_secs(1);
        let mut release = OpenFrameRelease::default();
        release.track(&machine);
        assert_eq!(release.at, None, "no frame open");

        machine
            .process_bytes(&orders_update(&[
                frame_marker_order(TS_FRAME_START),
                scrblt_order(12, 2),
            ]))
            .unwrap();
        release.track(&machine);
        assert_eq!(
            release.at,
            Some(start + second),
            "armed when the frame opened"
        );

        tokio::time::advance(Duration::from_millis(300)).await;
        machine
            .process_bytes(&orders_update(&[scrblt_order(0, 1)]))
            .unwrap();
        release.track(&machine);
        assert_eq!(
            release.at,
            Some(start + second),
            "the same frame keeps its deadline"
        );

        tokio::time::advance(Duration::from_millis(300)).await;
        machine
            .process_bytes(&orders_update(&[
                frame_marker_order(TS_FRAME_END),
                frame_marker_order(TS_FRAME_START),
                scrblt_order(4, 3),
            ]))
            .unwrap();
        release.track(&machine);
        let reopened = start + Duration::from_millis(600);
        assert_eq!(
            release.at,
            Some(reopened + second),
            "an end and a start in one batch restart the interval"
        );
        tokio::time::advance(Duration::from_millis(300)).await;
        machine
            .process_bytes(&orders_update(&[scrblt_order(0, 1)]))
            .unwrap();
        release.track(&machine);
        assert_eq!(
            release.at,
            Some(reopened + second),
            "the reopened frame keeps its deadline"
        );

        tokio::time::advance(Duration::from_millis(700)).await;
        assert_eq!(
            release.release(&mut machine),
            [
                justrdp::SessionOutput::Frame(row(4, 3)),
                justrdp::SessionOutput::Frame(row(0, 1))
            ]
        );
        release.track(&machine);
        assert_eq!(
            release.at,
            Some(reopened + second + second),
            "a frame still open after a release is re-armed"
        );

        machine
            .process_bytes(&orders_update(&[frame_marker_order(TS_FRAME_END)]))
            .unwrap();
        release.track(&machine);
        assert_eq!(
            release.at, None,
            "an end with nothing open after it disarms"
        );
    }

    /// [`feed_session`], then resume until nothing is pending: for a reader that does nothing
    /// between calls.
    fn feed_drained(
        machine: &mut SessionStateMachine,
        bytes: &[u8],
    ) -> Result<Vec<SessionOutput>, SessionFailure> {
        let mut outputs = feed_session(machine, bytes)?;
        while machine.has_pending_input() {
            outputs.extend(feed_session(machine, &[])?);
        }
        Ok(outputs)
    }

    /// What a session received once it had painted and gone quiet.
    struct Settled {
        selected: SecurityProtocol,
        server_capabilities: Vec<justrdp_pdu::capability::CapabilitySet>,
        framebuffer: justrdp::Framebuffer,
        frames: Vec<FrameUpdate>,
        stages: Vec<String>,
        census: OrderCensus,
    }

    /// Connect to the xrdp census server at `JUSTRDP_XRDP_ADDR`
    /// (`docs/map/territory/verification-harness.md`) with `config`, and read until something has
    /// painted and nothing has arrived for 2 s (20 s at most). xrdp refuses Client Info without
    /// `0x33` in its flags, so they are set here. No password is sent, so xrdp shows its login
    /// screen.
    async fn xrdp_login(mut config: ConnectConfig) -> Settled {
        let addr: SocketAddr = std::env::var("JUSTRDP_XRDP_ADDR")
            .expect("JUSTRDP_XRDP_ADDR names the xrdp census server, e.g. 172.27.236.70:3390")
            .parse()
            .expect("JUSTRDP_XRDP_ADDR is ip:port");
        config.client_info.flags = client_info::ClientInfoFlags::MOUSE
            | client_info::ClientInfoFlags::DISABLE_CTRL_ALT_DEL
            | client_info::ClientInfoFlags::MAXIMIZE_SHELL
            | client_info::ClientInfoFlags::LOGON_NOTIFY
            | client_info::ClientInfoFlags::LOGON_ERRORS
            | client_info::ClientInfoFlags::MOUSE_HAS_WHEEL;
        login_screen(addr, config).await
    }

    /// Connect to `addr` with `config` and no password, so the server paints its logon screen,
    /// then [`settle`].
    async fn login_screen(addr: SocketAddr, config: ConnectConfig) -> Settled {
        let capabilities = config.capabilities.clone();
        let mut stages = Vec::new();
        let outcome = connect_danger(addr, config, test_credentials(), |stage| {
            stages.push(stage.to_string())
        })
        .await
        .unwrap_or_else(|e| panic!("connecting to {addr} fails after {stages:?}: {e:?}"));
        settle(outcome, capabilities, stages).await
    }

    /// Read a session until something has painted and nothing has arrived for 2 s (20 s at
    /// most).
    async fn settle(
        outcome: ConnectOutcome,
        capabilities: Vec<justrdp_pdu::capability::CapabilitySet>,
        stages: Vec<String>,
    ) -> Settled {
        let mut session = Driven::new(outcome, capabilities, stages);
        session
            .read_until_quiet(Duration::from_secs(20), true)
            .await;
        session.settled()
    }

    /// A session read in steps: input sent between reads, the census and the frames kept.
    struct Driven {
        selected: SecurityProtocol,
        server_capabilities: Vec<justrdp_pdu::capability::CapabilitySet>,
        machine: SessionStateMachine,
        stream: SessionStream,
        pending: Vec<SessionOutput>,
        frames: Vec<FrameUpdate>,
        stages: Vec<String>,
        census: OrderCensus,
    }

    impl Driven {
        fn new(
            outcome: ConnectOutcome,
            capabilities: Vec<justrdp_pdu::capability::CapabilitySet>,
            stages: Vec<String>,
        ) -> Self {
            let mut census = OrderCensus::default();
            census.feed(&outcome.activation.leftover);
            let mut machine = SessionStateMachine::new(
                session_config_from(&outcome, capabilities),
                outcome.activation.leftover.clone(),
            )
            .expect("the desktop size is within MAX_DESKTOP_DIM")
            .with_standard_security(outcome.standard_security);
            let pending = feed_drained(&mut machine, &[]).expect("leftover bytes process");
            Driven {
                selected: outcome.mcs.selected,
                server_capabilities: outcome.activation.server_capabilities.clone(),
                machine,
                stream: outcome.stream,
                pending,
                frames: Vec::new(),
                stages,
                census,
            }
        }

        /// Read until nothing has arrived for 2 s, or for `most` in all; with `need_frame`, a
        /// quiet spell ends the read only once something has painted.
        async fn read_until_quiet(&mut self, most: Duration, need_frame: bool) {
            let mut readbuf = vec![0u8; 64 * 1024];
            let deadline = tokio::time::Instant::now() + most;
            loop {
                for output in self.pending.drain(..) {
                    match output {
                        SessionOutput::Frame(frame) => self.frames.push(frame),
                        SessionOutput::WriteBytes(bytes) => {
                            write_frame(&mut self.stream, &bytes)
                                .await
                                .expect("write to the server");
                        }
                        _ => {}
                    }
                }
                if tokio::time::Instant::now() >= deadline {
                    break;
                }
                match tokio::time::timeout(Duration::from_secs(2), self.stream.read(&mut readbuf))
                    .await
                {
                    Ok(Ok(0)) => panic!(
                        "the server closed the session after {} frames",
                        self.frames.len()
                    ),
                    Ok(Err(e)) => panic!(
                        "reading from the server failed after {} frames: {e}",
                        self.frames.len()
                    ),
                    Ok(Ok(n)) => {
                        self.census.feed(&readbuf[..n]);
                        self.pending = feed_drained(&mut self.machine, &readbuf[..n])
                            .expect("the session machine takes every byte the server sent");
                    }
                    Err(_) if !need_frame || !self.frames.is_empty() => break,
                    Err(_) => {}
                }
            }
        }

        /// Read in quiet spells until `done` finds something in the framebuffer, for `most` in
        /// all.
        async fn read_until<T>(
            &mut self,
            most: Duration,
            done: impl Fn(&justrdp::Framebuffer) -> Option<T>,
        ) -> Option<T> {
            let deadline = tokio::time::Instant::now() + most;
            loop {
                if let Some(found) = done(self.framebuffer()) {
                    return Some(found);
                }
                let left = deadline.saturating_duration_since(tokio::time::Instant::now());
                if left.is_zero() {
                    return None;
                }
                self.read_until_quiet(left.min(Duration::from_secs(3)), false)
                    .await;
            }
        }

        /// Send `events` to the server.
        async fn send(&mut self, events: &[InputEvent]) {
            for bytes in self.machine.encode_input(events) {
                write_frame(&mut self.stream, &bytes)
                    .await
                    .expect("write to the server");
            }
        }

        fn framebuffer(&self) -> &justrdp::Framebuffer {
            self.machine.framebuffer()
        }

        fn settled(self) -> Settled {
            Settled {
                selected: self.selected,
                server_capabilities: self.server_capabilities,
                framebuffer: self.machine.framebuffer().clone(),
                frames: self.frames,
                stages: self.stages,
                census: self.census,
            }
        }
    }

    /// Issue #474: xrdp selects TLS-only security, and the session reaches session-active and
    /// paints xrdp's login screen.
    #[tokio::test]
    #[ignore = "requires the xrdp census server and JUSTRDP_XRDP_ADDR"]
    async fn a_tls_only_session_paints_the_xrdp_login_screen() {
        let login = xrdp_login(legacy_graphics_config()).await;
        assert!(
            !login.stages.iter().any(|s| s == "nla-credssp"),
            "no NLA under TLS-only security: {:?}",
            login.stages
        );
        let path = dump_ppm(&login.framebuffer, "justrdp-474-xrdp-login.ppm");
        eprintln!(
            "#474: {} frames, stages {:?}, dump {}",
            login.frames.len(),
            login.stages,
            path.display()
        );
        let mut distinct = std::collections::HashSet::new();
        for px in login.framebuffer.pixels().as_chunks::<4>().0 {
            distinct.insert([px[0], px[1], px[2]]);
        }
        assert!(!login.frames.is_empty(), "xrdp painted nothing");
        assert!(
            distinct.len() > 16,
            "near-monochrome: {} colours",
            distinct.len()
        );
    }

    /// [`legacy_orders_config`] advertising every order the core honours, over FreeRDP's ten
    /// default glyph caches and its default offscreen cache.
    fn honoured_orders_config() -> ConnectConfig {
        use justrdp_pdu::capability::{
            self, CapabilitySet, GlyphCacheCapabilitySet, OffscreenCacheCapabilitySet,
        };
        let mut config = legacy_orders_config(&[
            capability::ORDER_NEG_DSTBLT_INDEX,
            capability::ORDER_NEG_PATBLT_INDEX,
            capability::ORDER_NEG_MULTIOPAQUERECT_INDEX,
            capability::ORDER_NEG_POLYLINE_INDEX,
            capability::ORDER_NEG_SCRBLT_INDEX,
            capability::ORDER_NEG_MEMBLT_INDEX,
            capability::ORDER_NEG_MEM3BLT_INDEX,
            capability::ORDER_NEG_INDEX_INDEX,
        ]);
        let glyphs = GlyphCacheCapabilitySet {
            glyph_cache: [
                (254, 4),
                (254, 4),
                (254, 8),
                (254, 8),
                (254, 16),
                (254, 32),
                (254, 64),
                (254, 128),
                (254, 256),
                (64, 2048),
            ],
            frag_cache: 0,
            glyph_support_level: capability::GLYPH_SUPPORT_FULL,
        };
        config.capabilities.retain(|set| {
            !matches!(
                set,
                CapabilitySet::GlyphCache(_) | CapabilitySet::OffscreenCache(_)
            )
        });
        config.capabilities.push(CapabilitySet::GlyphCache(glyphs));
        config
            .capabilities
            .push(CapabilitySet::OffscreenCache(OffscreenCacheCapabilitySet {
                offscreen_support_level: 1,
                offscreen_cache_size: 7680,
                offscreen_cache_entries: 2000,
            }));
        config
    }

    /// xrdp's login screen at `bpp`, painted in drawing orders and its text in glyphs, is the
    /// screen xrdp paints in bitmap updates at that depth for a session that advertises no orders,
    /// pixel for pixel.
    async fn xrdp_paints_its_login_screen_in_orders_as_in_bitmaps_at(bpp: u16) {
        use justrdp_pdu::capability::CapabilitySet;
        let at_depth = |config: &mut ConnectConfig| {
            config.core.high_color_depth = match bpp {
                8 => gcc::HIGH_COLOR_DEPTH_8BPP,
                15 => gcc::HIGH_COLOR_DEPTH_15BPP,
                16 => gcc::HIGH_COLOR_DEPTH_16BPP,
                _ => panic!("the xrdp comparison runs at 8, 15 or 16 bpp, not {bpp}"),
            };
            if bpp == 15 {
                config.core.supported_color_depths |= gcc::SUPPORTED_COLOR_DEPTH_15BPP;
            }
            for set in &mut config.capabilities {
                if let CapabilitySet::Bitmap(b) = set {
                    b.preferred_bits_per_pixel = bpp;
                }
            }
        };
        let mut bitmaps = legacy_graphics_config();
        at_depth(&mut bitmaps);
        let oracle = xrdp_login(bitmaps).await;
        let mut orders = honoured_orders_config();
        at_depth(&mut orders);
        let ordered = xrdp_login(orders).await;
        let tag = format!("xrdp {bpp} bpp");
        ordered.census.print(&tag);
        oracle.census.print(&format!("{tag} oracle"));
        let oracle_path = dump_ppm(
            &oracle.framebuffer,
            &format!("justrdp-xrdp-{bpp}-oracle.ppm"),
        );
        let ordered_path = dump_ppm(
            &ordered.framebuffer,
            &format!("justrdp-xrdp-{bpp}-orders.ppm"),
        );
        eprintln!(
            "{tag}: dumps {} and {}",
            oracle_path.display(),
            ordered_path.display()
        );
        assert!(
            oracle
                .census
                .orders
                .keys()
                .all(|kind| kind.starts_with("CacheColorTable"))
                && oracle.census.slow_path_frames > 0,
            "the oracle is painted in bitmaps, not orders: {:?}",
            oracle.census.orders
        );
        let fill_bpp = if bpp == 15 { 16 } else { bpp };
        assert!(
            ordered.census.count(&format!(
                "CacheBitmapRev2 cache 2 compressed true {fill_bpp} bpp"
            )) > 0,
            "no {bpp} bpp cache fill: the server answered another depth: {:?}",
            ordered.census.orders
        );
        for kind in ["OpaqueRect", "PatBlt", "GlyphIndex", "CacheGlyph"] {
            assert!(ordered.census.count(kind) > 0, "no {kind} arrived");
        }
        assert_eq!(
            ordered.census.count("stopped"),
            0,
            "an update was cut short"
        );
        let differing = differing_pixels(&oracle.framebuffer, &ordered.framebuffer);
        eprintln!("{tag}: {} pixels differ", differing.len());
        let colours = colour_count(&oracle.framebuffer);
        assert!(colours > 16, "near-monochrome: {colours} colours");
        assert_eq!(
            differing.get(..8.min(differing.len())),
            Some(&[][..]),
            "pixels differ"
        );
    }

    /// Issues #475 and #476, at 16 bpp.
    #[tokio::test]
    #[ignore = "requires the xrdp census server and JUSTRDP_XRDP_ADDR"]
    async fn xrdp_paints_its_login_screen_in_orders_as_in_bitmaps() {
        xrdp_paints_its_login_screen_in_orders_as_in_bitmaps_at(16).await;
    }

    /// Issue #590, at 15 bpp: xrdp's cache fills name 16 bpp and hold 15 bpp pixels.
    #[tokio::test]
    #[ignore = "requires the xrdp census server and JUSTRDP_XRDP_ADDR"]
    async fn xrdp_paints_its_login_screen_in_orders_as_in_bitmaps_at_15_bpp() {
        xrdp_paints_its_login_screen_in_orders_as_in_bitmaps_at(15).await;
    }

    /// Issue #477, at 8 bpp: the colours come from the session palette, which xrdp also sends as
    /// colour table 0.
    #[tokio::test]
    #[ignore = "requires the xrdp census server and JUSTRDP_XRDP_ADDR"]
    async fn xrdp_paints_its_login_screen_in_orders_as_in_bitmaps_at_8_bpp() {
        xrdp_paints_its_login_screen_in_orders_as_in_bitmaps_at(8).await;
    }

    /// Issue #484: on the GDI orders VM, a session advertising every order the core honours
    /// reaches its desktop, and every order the server sends decodes.
    #[tokio::test]
    #[traced_test]
    #[ignore = "requires the GDI orders VM at 192.168.136.167:3389 (Windows Server 2008 R2) and \
                JUSTRDP_TEST_* env vars"]
    async fn the_gdi_orders_vm_paints_its_desktop_in_orders() {
        vm::with_vm_session_on(vm::Target::GdiOrders, |vm| async move {
            use justrdp_pdu::fastpath;
            let config = honoured_orders_config();
            let capabilities = config.capabilities.clone();
            let mut stages = Vec::new();
            let outcome = vm
                .try_connect(config, |stage| stages.push(stage.to_string()))
                .await
                .unwrap_or_else(|e| panic!("connect fails after {stages:?}: {e:?}"));
            let desktop = settle(outcome, capabilities, stages).await;
            desktop.census.print("#484 desktop");
            for skip in SKIPPED_PAINT_LOGS {
                assert!(!logs_contain(skip), "a paint was skipped: {skip}");
            }
            let server =
                justrdp::ServerAnnouncement::from_capabilities(&desktop.server_capabilities);
            eprintln!(
                "#484: server bpp {}, capability sets {:?}",
                server.bits_per_pixel,
                desktop
                    .server_capabilities
                    .iter()
                    .map(|set| match set {
                        justrdp_pdu::capability::CapabilitySet::Unknown { set_type, .. } => {
                            format!("{set_type:#04x}")
                        }
                        set => format!("{set:?}")
                            .split(['(', ' ', '{'])
                            .next()
                            .unwrap_or("")
                            .to_string(),
                    })
                    .collect::<Vec<_>>()
            );
            eprintln!(
                "#484: selected {:?}, {} frames, stages {:?}, dump {}",
                desktop.selected,
                desktop.frames.len(),
                desktop.stages,
                dump_ppm(&desktop.framebuffer, "justrdp-484-desktop.ppm").display()
            );
            assert!(
                desktop
                    .census
                    .updates
                    .get(&fastpath::FP_UPDATE_ORDERS)
                    .copied()
                    .unwrap_or(0)
                    > 0,
                "no Orders update arrived: {:?}",
                desktop.census.updates
            );
            assert_eq!(
                desktop.census.count("stopped"),
                0,
                "an update was cut short: {:?}",
                desktop.census.orders
            );
            assert_eq!(desktop.selected, SecurityProtocol::HYBRID);
            let colours = colour_count(&desktop.framebuffer);
            assert!(colours > 16, "near-monochrome: {colours} colours");
        })
        .await
    }

    /// A session under Standard RDP Security that a person could use (#600): a password typed at
    /// the logon screen logs on, the clipboard channel answers both ways, and both directions
    /// run past a key update with every MAC checked. It signs out when it ends. The server is
    /// `JUSTRDP_STANDARD_SECURITY_SERVER`, `host:port`, and the account `JUSTRDP_TEST_*`.
    #[tokio::test]
    #[ignore = "requires a server accepting only Standard RDP Security, named by \
                JUSTRDP_STANDARD_SECURITY_SERVER, and JUSTRDP_TEST_* env vars"]
    async fn a_standard_security_session_logs_on_uses_a_channel_and_outlives_key_updates() {
        use justrdp::cliprdr::{self, Clipboard, ClipboardOutput};

        struct Session {
            machine: SessionStateMachine,
            stream: SessionStream,
            channel: u16,
            clipboard: Clipboard,
            logged_on: bool,
            list_answered: bool,
            frames: usize,
        }

        impl Session {
            async fn write(&mut self, frames: Vec<Vec<u8>>) {
                for frame in frames {
                    write_frame(&mut self.stream, &frame).await.unwrap();
                }
            }

            async fn send(&mut self, events: &[InputEvent]) {
                let frames = self.machine.encode_input(events);
                self.write(frames).await;
            }

            /// Read and answer until `most` has passed. `false` when the server closed.
            async fn pump(&mut self, most: Duration) -> bool {
                let end = tokio::time::Instant::now() + most;
                let mut buf = [0u8; 16 * 1024];
                loop {
                    // A stream that is always readable never lets the timeout fire.
                    if tokio::time::Instant::now() >= end {
                        return true;
                    }
                    let read = tokio::time::timeout_at(end, self.stream.read(&mut buf)).await;
                    let Ok(read) = read else { return true };
                    let n = match read {
                        Ok(0) | Err(_) => return false,
                        Ok(n) => n,
                    };
                    let outputs = self.machine.process_bytes(&buf[..n]).unwrap();
                    self.handle(outputs).await;
                    while self.machine.has_pending_input() {
                        let outputs = self.machine.process_bytes(&[]).unwrap();
                        self.handle(outputs).await;
                    }
                }
            }

            async fn handle(&mut self, outputs: Vec<SessionOutput>) {
                for output in outputs {
                    match output {
                        SessionOutput::WriteBytes(bytes) => self.write(vec![bytes]).await,
                        SessionOutput::Frame(_) => self.frames += 1,
                        SessionOutput::SaveSessionInfo(_) => self.logged_on = true,
                        SessionOutput::ChannelData { channel, data } => {
                            assert_eq!(channel, self.channel, "only cliprdr was requested");
                            for output in self.clipboard.process(&data).unwrap() {
                                match output {
                                    ClipboardOutput::Send(message) => {
                                        let frames =
                                            self.machine.send_channel(channel, &message).unwrap();
                                        self.write(frames).await;
                                    }
                                    ClipboardOutput::FormatListResponse { ok } => {
                                        assert!(ok, "the server accepted the Format List");
                                        self.list_answered = true;
                                    }
                                    _ => {}
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }

            async fn click(&mut self, x: u16, y: u16) {
                use justrdp_pdu::input::{PTRFLAGS_BUTTON1, PTRFLAGS_DOWN, PTRFLAGS_MOVE};
                for flags in [
                    PTRFLAGS_MOVE,
                    PTRFLAGS_DOWN | PTRFLAGS_BUTTON1,
                    PTRFLAGS_BUTTON1,
                ] {
                    self.send(&[InputEvent::Mouse {
                        flags,
                        wheel_units: 0,
                        x,
                        y,
                    }])
                    .await;
                }
            }

            async fn type_text(&mut self, text: &str) {
                for unit in text.encode_utf16() {
                    self.send(&[
                        InputEvent::Unicode {
                            code_unit: unit,
                            release: false,
                        },
                        InputEvent::Unicode {
                            code_unit: unit,
                            release: true,
                        },
                    ])
                    .await;
                    self.pump(Duration::from_millis(15)).await;
                }
            }

            async fn enter(&mut self) {
                self.pump(Duration::from_secs(3)).await;
                self.send(&tap(0x0D)).await;
            }
        }

        let addr: SocketAddr = std::env::var("JUSTRDP_STANDARD_SECURITY_SERVER")
            .expect("JUSTRDP_STANDARD_SECURITY_SERVER names the server")
            .parse()
            .expect("JUSTRDP_STANDARD_SECURITY_SERVER is host:port");
        let password = std::env::var("JUSTRDP_TEST_PASSWORD").expect("JUSTRDP_TEST_PASSWORD");

        let mut config = legacy_graphics_config();
        config.requested = SecurityProtocol::from_bits(0);
        config.security.encryption_methods = 0x01 | 0x02 | 0x08;
        config.standard_security = Some(generate_client_random().unwrap());
        config.channels = vec![cliprdr::channel_def()];
        let capabilities = config.capabilities.clone();
        let mut outcome = connect_danger(addr, config, test_credentials(), |_| {})
            .await
            .unwrap();
        let security = outcome.standard_security.take();
        let channel = outcome.mcs.static_channels[0].id;
        let server =
            justrdp::ServerAnnouncement::from_capabilities(&outcome.activation.server_capabilities);
        assert_ne!(
            server.input_flags
                & (justrdp_pdu::capability::INPUT_FLAG_FASTPATH_INPUT
                    | justrdp_pdu::capability::INPUT_FLAG_FASTPATH_INPUT2),
            0,
            "the input below goes fast-path"
        );
        let machine = SessionStateMachine::new(
            session_config_from(&outcome, capabilities),
            outcome.activation.leftover.clone(),
        )
        .unwrap()
        .with_standard_security(security);
        let (width, height) = outcome.activation.desktop_size;
        let mut session = Session {
            machine,
            stream: outcome.stream,
            channel,
            clipboard: Clipboard::without_file_transfer(),
            logged_on: false,
            list_answered: false,
            frames: 0,
        };

        // The logon screen holds the user name from Client Info; the password goes by input.
        let leftover = session.machine.process_bytes(&[]).unwrap();
        session.handle(leftover).await;
        session.pump(Duration::from_secs(6)).await;
        assert!(session.frames > 0, "the logon screen painted");
        session
            .click(width / 2, (u32::from(height) * 535 / 800) as u16)
            .await;
        session.pump(Duration::from_secs(1)).await;
        session.type_text(&password).await;
        session.enter().await;

        let deadline = tokio::time::Instant::now() + Duration::from_secs(90);
        while !(session.logged_on && session.list_answered) {
            assert!(
                tokio::time::Instant::now() < deadline,
                "logged on {}, Format List answered {}",
                session.logged_on,
                session.list_answered
            );
            assert!(
                session.pump(Duration::from_secs(1)).await,
                "the server closed"
            );
        }

        // A console scrolling a long listing, and the pointer sweeping, past both key updates.
        session.pump(Duration::from_secs(15)).await;
        session.send(&tap(0x1B)).await;
        session.pump(Duration::from_secs(2)).await;
        session.click(24, height - 20).await;
        session.pump(Duration::from_secs(3)).await;
        session.type_text("powershell").await;
        session.enter().await;
        session.pump(Duration::from_secs(6)).await;
        session
            .type_text("while ($true) { dir -r C:\\Windows\\System32 }")
            .await;
        session.enter().await;

        let deadline = tokio::time::Instant::now() + Duration::from_secs(420);
        let mut sweep = 0u16;
        loop {
            let (sent, received) = session.machine.standard_security_packet_counts().unwrap();
            if sent > 4200 && received > 4200 {
                eprintln!("#600: {sent} sent, {received} received");
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "{sent} sent, {received} received"
            );
            for _ in 0..100 {
                sweep = (sweep + 7) % (width / 2);
                session
                    .send(&[InputEvent::Mouse {
                        flags: justrdp_pdu::input::PTRFLAGS_MOVE,
                        wheel_units: 0,
                        x: width / 2 + sweep,
                        y: 40,
                    }])
                    .await;
            }
            assert!(
                session.pump(Duration::from_millis(100)).await,
                "the server closed: a MAC it could not verify would look like this"
            );
        }
        eprintln!(
            "#600: {} frames, dump {}",
            session.frames,
            dump_ppm(session.machine.framebuffer(), "justrdp-600-session.ppm").display()
        );

        // Ctrl+C, then sign out, so the next session starts clean.
        let ctrl = justrdp::input::scancode_from_windows_vk(0x11).unwrap();
        let c = justrdp::input::scancode_from_windows_vk(0x43).unwrap();
        session
            .send(&[ctrl.press(), c.press(), c.release(), ctrl.release()])
            .await;
        session.pump(Duration::from_secs(5)).await;
        session.type_text("shutdown /l /f").await;
        session.enter().await;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(120);
        while session.pump(Duration::from_secs(2)).await {
            assert!(tokio::time::Instant::now() < deadline, "did not sign out");
        }
    }

    /// `[MS-RDPBCGR]` 5.3.2.1: a server with no method to select closes the connection, which the
    /// WS2019 VM did at FIPS level with a reset (#599). A close here is reported as its refusal.
    #[tokio::test]
    async fn a_close_after_the_connect_initial_is_the_servers_refusal_of_standard_security() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = socket.read(&mut buf).await.unwrap();
            // A Connection Confirm whose RDP_NEG_RSP selects PROTOCOL_RDP.
            socket
                .write_all(&[
                    0x03, 0x00, 0x00, 0x13, 0x0e, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00, 0x02, 0x00,
                    0x08, 0x00, 0x00, 0x00, 0x00, 0x00,
                ])
                .await
                .unwrap();
            let _ = socket.read(&mut buf).await.unwrap();
        });
        let mut config = legacy_graphics_config();
        config.requested = SecurityProtocol::from_bits(0);
        config.security.encryption_methods = 0x02;
        config.standard_security = Some(generate_client_random().unwrap());
        let failure = connect_danger(addr, config, test_credentials(), |_| {})
            .await
            .map(|_| ())
            .unwrap_err();
        assert!(
            matches!(failure, ConnectFailure::StandardSecurityRefusedByServer),
            "{failure:?}"
        );
        server.await.unwrap();
    }

    /// A server configured with `SecurityLayer=0` and `UserAuthentication=0` paints its logon
    /// screen for a host that opted in to Standard RDP Security (#599, ADR-0020). The address is
    /// `JUSTRDP_STANDARD_SECURITY_SERVER`, `host:port`.
    #[tokio::test]
    #[ignore = "requires a server accepting only Standard RDP Security, named by \
                JUSTRDP_STANDARD_SECURITY_SERVER"]
    async fn a_server_that_accepts_only_standard_security_paints_its_logon_screen() {
        let addr: SocketAddr = std::env::var("JUSTRDP_STANDARD_SECURITY_SERVER")
            .expect("JUSTRDP_STANDARD_SECURITY_SERVER names the server")
            .parse()
            .expect("JUSTRDP_STANDARD_SECURITY_SERVER is host:port");
        let mut config = legacy_graphics_config();
        config.requested = SecurityProtocol::from_bits(0);
        config.security.encryption_methods = 0x01 | 0x02 | 0x08;
        config.standard_security = Some(generate_client_random().unwrap());
        let screen = login_screen(addr, config).await;

        eprintln!(
            "#599: {} frames, stages {:?}, dump {}",
            screen.frames.len(),
            screen.stages,
            dump_ppm(&screen.framebuffer, "justrdp-599-logon.ppm").display()
        );
        assert_eq!(screen.selected, SecurityProtocol::from_bits(0));
        assert!(
            !screen
                .stages
                .iter()
                .any(|s| s == "tls-handshake" || s == "nla-credssp"),
            "no TLS and no NLA: {:?}",
            screen.stages
        );
        let colours = colour_count(&screen.framebuffer);
        assert!(colours > 16, "near-monochrome: {colours} colours");
    }

    /// Issue #484: the GDI orders VM's logon screen, painted in bitmap updates for a TLS-only
    /// session that advertises no order and sends no password, is the same in two sessions.
    #[tokio::test]
    #[traced_test]
    #[ignore = "requires the GDI orders VM at 192.168.136.167:3389 (Windows Server 2008 R2) and \
                JUSTRDP_TEST_* env vars"]
    async fn the_gdi_orders_vm_logon_screen_is_the_same_in_two_sessions() {
        vm::with_vm_session_on(vm::Target::GdiOrders, |vm| async move {
            let screen = || {
                let mut config = legacy_graphics_config();
                config.requested = SecurityProtocol::SSL;
                login_screen(vm.addr(), config)
            };
            let first = screen().await;
            let second = screen().await;
            first.census.print("#484 logon screen");
            for skip in SKIPPED_PAINT_LOGS {
                assert!(!logs_contain(skip), "a paint was skipped: {skip}");
            }
            eprintln!(
                "#484: {} and {} frames, stages {:?}, dumps {} and {}",
                first.frames.len(),
                second.frames.len(),
                first.stages,
                dump_ppm(&first.framebuffer, "justrdp-484-logon-1.ppm").display(),
                dump_ppm(&second.framebuffer, "justrdp-484-logon-2.ppm").display()
            );
            for screen in [&first, &second] {
                assert_eq!(screen.selected, SecurityProtocol::SSL);
                assert!(
                    !screen.stages.iter().any(|s| s == "nla-credssp"),
                    "no NLA under TLS-only security: {:?}",
                    screen.stages
                );
                assert!(
                    screen.census.orders.is_empty(),
                    "the logon screen is painted in bitmaps, not orders: {:?}",
                    screen.census.orders
                );
            }
            let colours = colour_count(&first.framebuffer);
            assert!(colours > 16, "near-monochrome: {colours} colours");
            let differing = differing_pixels(&first.framebuffer, &second.framebuffer);
            eprintln!("#484: {} pixels differ between the two", differing.len());
            assert_eq!(
                differing.get(..8.min(differing.len())),
                Some(&[][..]),
                "the two logon screens differ"
            );
        })
        .await
    }

    /// Issue #484: the GDI orders VM's logon screen, painted in drawing orders for a TLS-only
    /// session advertising every order the core honours, is the logon screen in bitmap updates,
    /// pixel for pixel.
    #[tokio::test]
    #[traced_test]
    #[ignore = "requires the GDI orders VM at 192.168.136.167:3389 (Windows Server 2008 R2) and \
                JUSTRDP_TEST_* env vars"]
    async fn the_gdi_orders_vm_paints_its_logon_screen_in_orders_as_in_bitmaps() {
        vm::with_vm_session_on(vm::Target::GdiOrders, |vm| async move {
            let tls_only = |mut config: ConnectConfig| {
                config.requested = SecurityProtocol::SSL;
                login_screen(vm.addr(), config)
            };
            let oracle = tls_only(legacy_graphics_config()).await;
            let ordered = tls_only(honoured_orders_config()).await;
            ordered.census.print("#484 logon screen in orders");
            for skip in SKIPPED_PAINT_LOGS {
                assert!(!logs_contain(skip), "a paint was skipped: {skip}");
            }
            eprintln!(
                "#484: dumps {} and {}",
                dump_ppm(&oracle.framebuffer, "justrdp-484-logon-oracle.ppm").display(),
                dump_ppm(&ordered.framebuffer, "justrdp-484-logon-orders.ppm").display()
            );
            assert_eq!(
                (oracle.selected, ordered.selected),
                (SecurityProtocol::SSL, SecurityProtocol::SSL)
            );
            assert!(
                oracle.census.orders.is_empty(),
                "the oracle is painted in bitmaps, not orders: {:?}",
                oracle.census.orders
            );
            for kind in [
                "MemBlt rop",
                "MemBlt from offscreen",
                "OpaqueRect",
                "MultiOpaqueRect",
                "CreateOffscreenBitmap",
                "SwitchSurface",
            ] {
                assert!(ordered.census.count(kind) > 0, "no {kind} arrived");
            }
            assert_eq!(
                ordered.census.count("stopped"),
                0,
                "an update was cut short"
            );
            let colours = colour_count(&oracle.framebuffer);
            assert!(colours > 16, "near-monochrome: {colours} colours");
            let differing = differing_pixels(&oracle.framebuffer, &ordered.framebuffer);
            eprintln!("#484: {} pixels differ", differing.len());
            assert_eq!(
                differing.get(..8.min(differing.len())),
                Some(&[][..]),
                "pixels differ"
            );
        })
        .await
    }

    /// What the core logs when it skips a paint: past the paint budget, on a cache miss, or for a
    /// Create Offscreen Bitmap past the advertised cache (`justrdp::orders`).
    const SKIPPED_PAINT_LOGS: [&str; 3] = [
        "paint budget reached",
        "reason=CacheMiss",
        "past the advertised cache",
    ];

    /// Issue #493: on the GDI orders VM, Server Manager opened from the taskbar and maximised
    /// is drawn with Polyline, on the screen, and equals the same desktop the server repaints
    /// for a session that advertises no Polyline, outside the taskbar's clock.
    #[tokio::test]
    #[traced_test]
    #[ignore = "requires the GDI orders VM at 192.168.136.167:3389 (Windows Server 2008 R2) and \
                JUSTRDP_TEST_* env vars"]
    async fn the_gdi_orders_vm_paints_a_maximised_window_in_polylines_as_without() {
        vm::with_vm_session_on(vm::Target::GdiOrders, |vm| async move {
            use justrdp_pdu::capability::{self, CapabilitySet};
            use justrdp_pdu::input::{PTRFLAGS_BUTTON1, PTRFLAGS_DOWN, PTRFLAGS_MOVE};
            let click = |x, y| {
                [
                    PTRFLAGS_MOVE,
                    PTRFLAGS_DOWN | PTRFLAGS_BUTTON1,
                    PTRFLAGS_BUTTON1,
                ]
                .map(|flags| InputEvent::Mouse {
                    flags,
                    wheel_units: 0,
                    x,
                    y,
                })
            };
            let config = honoured_orders_config();
            let capabilities = config.capabilities.clone();
            let mut session = Driven::new(vm.connect(config).await, capabilities, Vec::new());
            session
                .read_until_quiet(Duration::from_secs(20), true)
                .await;
            // The Initial Configuration Tasks window comes up after the shell.
            let logon = session
                .read_until(Duration::from_secs(120), active_caption)
                .await
                .expect("a window comes up after logon");
            let (width, height) = (
                session.framebuffer().width(),
                session.framebuffer().height(),
            );
            session
                .send(&click(
                    SERVER_MANAGER_ON_TASKBAR,
                    height - TASKBAR_HEIGHT / 2,
                ))
                .await;
            let mut caption = session
                .read_until(Duration::from_secs(60), |fb| {
                    active_caption(fb).filter(|caption| *caption != logon)
                })
                .await
                .expect("Server Manager opens");
            let full_width = |fb: &justrdp::Framebuffer| {
                active_caption(fb).filter(|c| c.left == 0 && c.right == width - 1)
            };
            let mut maximised = None;
            for _ in 0..3 {
                session.send(&click(caption.maximise_x(), caption.y)).await;
                maximised = session
                    .read_until(Duration::from_secs(20), full_width)
                    .await;
                if maximised.is_some() {
                    break;
                }
                caption = active_caption(session.framebuffer()).unwrap_or(caption);
            }
            assert!(maximised.is_some(), "Server Manager never maximised");
            session
                .read_until_quiet(Duration::from_secs(20), false)
                .await;
            let polylined = session.settled();
            polylined.census.print("#493 maximised with Polyline");
            for skip in SKIPPED_PAINT_LOGS {
                assert!(!logs_contain(skip), "a paint was skipped: {skip}");
            }
            eprintln!("#493: Polyline {:?}", polylined.census.polylines);
            assert!(
                polylined
                    .census
                    .polylines
                    .iter()
                    .any(|seen| seen.surface == justrdp_pdu::orders::SCREEN_BITMAP_SURFACE),
                "no Polyline arrived on the screen"
            );

            let mut config = honoured_orders_config();
            for set in &mut config.capabilities {
                if let CapabilitySet::Order(o) = set {
                    o.order_support[capability::ORDER_NEG_POLYLINE_INDEX] = 0;
                }
            }
            let capabilities = config.capabilities.clone();
            let repainted = settle(vm.connect(config).await, capabilities, Vec::new()).await;
            repainted.census.print("#493 repainted without Polyline");
            eprintln!(
                "#493: dumps {} and {}",
                dump_ppm(&polylined.framebuffer, "justrdp-493-polylined.ppm").display(),
                dump_ppm(&repainted.framebuffer, "justrdp-493-repainted.ppm").display()
            );
            assert_eq!(
                repainted.census.count("Polyline"),
                0,
                "Polyline arrived unadvertised"
            );
            let clock = (
                usize::from(width - CLOCK_FROM_RIGHT),
                usize::from(height - TASKBAR_HEIGHT),
            );
            for seen in &polylined.census.polylines {
                let end = seen
                    .points
                    .iter()
                    .fold(seen.start, |[x, y], [dx, dy]| [x + dx, y + dy]);
                for [x, y] in [seen.start, end] {
                    assert!(
                        (x as usize) < clock.0 || (y as usize) < clock.1,
                        "a Polyline in the clock, out of the comparison: {seen:?}"
                    );
                }
            }
            let differing: Vec<_> =
                differing_pixels(&polylined.framebuffer, &repainted.framebuffer)
                    .into_iter()
                    .filter(|&(x, y)| x < clock.0 || y < clock.1)
                    .collect();
            eprintln!("#493: {} pixels differ outside the clock", differing.len());
            assert_eq!(
                differing.get(..8.min(differing.len())),
                Some(&[][..]),
                "pixels differ"
            );
        })
        .await
    }

    /// The polylines [`GDI_POLYLINE_SCRIPT`] draws, in its window's client coordinates, as
    /// `[x0, y0, x1, y1, …]`, each ending on white. The first nine start at their smallest x and
    /// y; their x-major and their y-major segments each pass halfway between two pixels running
    /// in all four diagonal directions. The last six start at their largest x or y, which the
    /// server's bounds leave out (#512).
    const GDI_POLYLINES: [&[i16]; 15] = [
        &[10, 10, 60, 10, 60, 60, 10, 60],
        &[80, 10, 120, 30, 160, 10, 200, 30],
        &[80, 50, 120, 70, 80, 90, 120, 110],
        &[140, 60, 220, 120, 180, 100],
        &[240, 10, 260, 50, 280, 10, 300, 50],
        &[10, 170, 30, 210, 10, 250],
        &[40, 180, 60, 260, 40, 220],
        &[100, 140, 150, 157, 200, 190],
        &[230, 140, 230, 200, 250, 140],
        &[300, 70, 262, 70],
        &[270, 120, 270, 80],
        &[300, 130, 280, 90],
        &[300, 140, 262, 160],
        &[275, 230, 285, 170],
        &[306, 175, 290, 175, 290, 235],
    ];

    /// A PowerShell 2.0 command line showing a topmost white window at (240, 200) whose paint
    /// calls gdi32 `Polyline` with a red pen through each of [`GDI_POLYLINES`].
    const GDI_POLYLINE_SCRIPT: &str = concat!(
        "Add-Type -ReferencedAssemblies System.Windows.Forms,System.Drawing -TypeDefinition '",
        "using System;using System.Drawing;using System.Windows.Forms;",
        "using System.Runtime.InteropServices;public class P500:Form{",
        "[DllImport(\"gdi32.dll\")]static extern bool Polyline(IntPtr h,int[] p,int n);",
        "[DllImport(\"gdi32.dll\")]static extern IntPtr CreatePen(int s,int w,int c);",
        "[DllImport(\"gdi32.dll\")]static extern IntPtr SelectObject(IntPtr h,IntPtr o);",
        "[DllImport(\"gdi32.dll\")]static extern bool DeleteObject(IntPtr o);",
        "public static int[][] L=new int[][]{",
        "new int[]{10,10,60,10,60,60,10,60},new int[]{80,10,120,30,160,10,200,30},",
        "new int[]{80,50,120,70,80,90,120,110},new int[]{140,60,220,120,180,100},",
        "new int[]{240,10,260,50,280,10,300,50},new int[]{10,170,30,210,10,250},",
        "new int[]{40,180,60,260,40,220},",
        "new int[]{100,140,150,157,200,190},new int[]{230,140,230,200,250,140},",
        "new int[]{300,70,262,70},new int[]{270,120,270,80},new int[]{300,130,280,90},",
        "new int[]{300,140,262,160},new int[]{275,230,285,170},",
        "new int[]{306,175,290,175,290,235}};",
        "protected override void OnPaint(PaintEventArgs e){IntPtr h=e.Graphics.GetHdc();",
        "IntPtr pen=CreatePen(0,1,255);IntPtr old=SelectObject(h,pen);",
        "foreach(int[] p in L){Polyline(h,p,p.Length/2);}",
        "SelectObject(h,old);DeleteObject(pen);e.Graphics.ReleaseHdc(h);}}';",
        "$f=New-Object P500;$f.Text='500';$f.StartPosition='Manual';",
        "$f.Location=New-Object Drawing.Point(240,200);$f.Size=New-Object Drawing.Size(320,320);",
        "$f.BackColor='White';$f.TopMost=$true;[Windows.Forms.Application]::Run($f)",
    );

    /// The part of [`GDI_POLYLINE_SCRIPT`]'s client area the comparison covers, from its origin.
    const GDI_POLYLINE_AREA: (usize, usize) = (310, 260);

    /// Click Start, type `command` (letters, digits and dots) into its search box, then Enter.
    async fn start_search_run(session: &mut Driven, command: &str) {
        use justrdp_pdu::input::{PTRFLAGS_BUTTON1, PTRFLAGS_DOWN, PTRFLAGS_MOVE};
        let (x, y) = (24u16, session.framebuffer().height() - 20);
        let mouse = |flags| InputEvent::Mouse {
            flags,
            wheel_units: 0,
            x,
            y,
        };
        session.send(&tap(0x1B)).await;
        session
            .read_until_quiet(Duration::from_secs(4), false)
            .await;
        session
            .send(&[
                mouse(PTRFLAGS_MOVE),
                mouse(PTRFLAGS_DOWN | PTRFLAGS_BUTTON1),
                mouse(PTRFLAGS_BUTTON1),
            ])
            .await;
        session
            .read_until_quiet(Duration::from_secs(6), false)
            .await;
        for ch in command.chars() {
            let vk = match ch {
                'a'..='z' => ch.to_ascii_uppercase() as u16,
                '0'..='9' => ch as u16,
                '.' => 0xBE,
                _ => panic!("no VK for {ch:?}"),
            };
            session.send(&tap(vk)).await;
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
        session
            .read_until_quiet(Duration::from_secs(6), false)
            .await;
        session.send(&tap(0x0D)).await;
    }

    /// Issue #500: on the GDI orders VM, a window whose paint calls gdi32 `Polyline` arrives as
    /// Polyline orders. In the server's repaint for a session without Polyline every line's
    /// last pixel is white, and the window equals the one painted from the orders.
    #[tokio::test]
    #[traced_test]
    #[ignore = "requires the GDI orders VM at 192.168.136.167:3389 (Windows Server 2008 R2) and \
                JUSTRDP_TEST_* env vars"]
    async fn the_gdi_orders_vm_paints_a_gdi_polyline_as_the_server_does() {
        vm::with_vm_session_on(vm::Target::GdiOrders, |vm| async move {
            use justrdp_pdu::capability::{self, CapabilitySet};
            let config = honoured_orders_config();
            let capabilities = config.capabilities.clone();
            let mut session = Driven::new(vm.connect(config).await, capabilities, Vec::new());
            session
                .read_until_quiet(Duration::from_secs(20), true)
                .await;
            session
                .read_until(Duration::from_secs(120), active_caption)
                .await
                .expect("a window comes up after logon");
            start_search_run(&mut session, "powershell").await;
            session
                .read_until_quiet(Duration::from_secs(15), false)
                .await;
            for chunk in GDI_POLYLINE_SCRIPT.as_bytes().chunks(64) {
                let events: Vec<_> = chunk
                    .iter()
                    .flat_map(|&byte| {
                        [false, true].map(|release| InputEvent::Unicode {
                            code_unit: u16::from(byte),
                            release,
                        })
                    })
                    .collect();
                session.send(&events).await;
            }
            session.send(&tap(0x0D)).await;
            let deadline = tokio::time::Instant::now() + Duration::from_secs(90);
            while session.census.polylines.len() < GDI_POLYLINES.len()
                && tokio::time::Instant::now() < deadline
            {
                session
                    .read_until_quiet(Duration::from_secs(3), false)
                    .await;
            }
            session
                .read_until_quiet(Duration::from_secs(20), false)
                .await;
            let polylined = session.settled();
            polylined.census.print("#500 the GDI window with Polyline");
            for skip in SKIPPED_PAINT_LOGS {
                assert!(!logs_contain(skip), "a paint was skipped: {skip}");
            }
            let first = polylined
                .census
                .polylines
                .first()
                .expect("the window's paint arrives as Polyline");
            let origin = [first.start[0] - 10, first.start[1] - 10];
            for seen in &polylined.census.polylines {
                let mut at = [seen.start[0] - origin[0], seen.start[1] - origin[1]];
                let mut vertices = at.to_vec();
                for [dx, dy] in &seen.points {
                    at = [at[0] + dx, at[1] + dy];
                    vertices.extend(at);
                }
                assert!(
                    seen.surface == justrdp_pdu::orders::SCREEN_BITMAP_SURFACE
                        && seen.rop2 == 13
                        && GDI_POLYLINES.contains(&&vertices[..]),
                    "a Polyline the window does not draw: {seen:?}"
                );
            }

            let mut config = honoured_orders_config();
            for set in &mut config.capabilities {
                if let CapabilitySet::Order(o) = set {
                    o.order_support[capability::ORDER_NEG_POLYLINE_INDEX] = 0;
                }
            }
            let capabilities = config.capabilities.clone();
            let repainted = settle(vm.connect(config).await, capabilities, Vec::new()).await;
            repainted
                .census
                .print("#500 the GDI window repainted without Polyline");
            eprintln!(
                "#500: dumps {} and {}",
                dump_ppm(&polylined.framebuffer, "justrdp-500-polylined.ppm").display(),
                dump_ppm(&repainted.framebuffer, "justrdp-500-repainted.ppm").display()
            );
            assert_eq!(
                repainted.census.count("Polyline"),
                0,
                "Polyline arrived unadvertised"
            );
            let width = usize::from(repainted.framebuffer.width());
            let rgb = |fb: &justrdp::Framebuffer, x: i16, y: i16| {
                let at = ((y + origin[1]) as usize * width + (x + origin[0]) as usize) * 4;
                [fb.pixels()[at], fb.pixels()[at + 1], fb.pixels()[at + 2]]
            };
            for line in GDI_POLYLINES {
                let [x, y] = [line[line.len() - 2], line[line.len() - 1]];
                assert_eq!(
                    rgb(&repainted.framebuffer, x, y),
                    [0xFF; 3],
                    "the server drew the last pixel of {line:?}"
                );
            }
            let (left, top) = (origin[0] as usize, origin[1] as usize);
            let differing: Vec<_> =
                differing_pixels(&polylined.framebuffer, &repainted.framebuffer)
                    .into_iter()
                    .filter(|&(x, y)| {
                        (left..left + GDI_POLYLINE_AREA.0).contains(&x)
                            && (top..top + GDI_POLYLINE_AREA.1).contains(&y)
                    })
                    .collect();
            eprintln!("#500: {} pixels differ in the window", differing.len());
            assert_eq!(
                differing.get(..8.min(differing.len())),
                Some(&[][..]),
                "pixels differ"
            );
        })
        .await
    }

    /// Server Manager's button on the GDI orders VM's taskbar, its x.
    const SERVER_MANAGER_ON_TASKBAR: u16 = 88;

    /// The GDI orders VM's taskbar, its height at the desktop's bottom.
    const TASKBAR_HEIGHT: u16 = 40;

    /// The taskbar's clock, how far its left edge is from the desktop's right.
    const CLOCK_FROM_RIGHT: u16 = 88;

    /// The active window's caption, in the classic theme's active caption colour.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct Caption {
        /// The caption's middle row.
        y: u16,
        left: u16,
        right: u16,
    }

    impl Caption {
        /// The maximise button's x: the middle of three, at the caption's right end.
        fn maximise_x(self) -> u16 {
            self.right - 28
        }
    }

    /// The topmost run of at least 200 pixels in the classic active caption colour, above the
    /// taskbar.
    fn active_caption(fb: &justrdp::Framebuffer) -> Option<Caption> {
        const ACTIVE_CAPTION: [u8; 3] = [0x08, 0x24, 0x6B];
        let width = usize::from(fb.width());
        let above_taskbar = usize::from(fb.height().saturating_sub(TASKBAR_HEIGHT));
        for (y, row) in fb
            .pixels()
            .chunks_exact(width * 4)
            .take(above_taskbar)
            .enumerate()
        {
            let (mut best, mut run, mut end) = (0, 0, 0);
            for (x, px) in row.as_chunks::<4>().0.iter().enumerate() {
                if px[..3] == ACTIVE_CAPTION {
                    run += 1;
                    if run > best {
                        (best, end) = (run, x);
                    }
                } else {
                    run = 0;
                }
            }
            if best >= 200 {
                return Some(Caption {
                    y: (y + 8) as u16,
                    left: (end + 1 - best) as u16,
                    right: end as u16,
                });
            }
        }
        None
    }

    /// How many distinct colours `fb` holds, up to 17.
    fn colour_count(fb: &justrdp::Framebuffer) -> usize {
        let mut distinct = std::collections::HashSet::new();
        for px in fb.pixels().as_chunks::<4>().0 {
            distinct.insert([px[0], px[1], px[2]]);
            if distinct.len() > 16 {
                break;
            }
        }
        distinct.len()
    }

    /// Every `(x, y)` where `a` and `b`, of the same size, hold different colours.
    fn differing_pixels(a: &justrdp::Framebuffer, b: &justrdp::Framebuffer) -> Vec<(usize, usize)> {
        assert_eq!((a.width(), a.height()), (b.width(), b.height()));
        let width = usize::from(a.width());
        a.pixels()
            .as_chunks::<4>()
            .0
            .iter()
            .zip(b.pixels().as_chunks::<4>().0)
            .enumerate()
            .filter(|(_, (pa, pb))| pa[..3] != pb[..3])
            .map(|(i, _)| (i % width, i / width))
            .collect()
    }

    #[tokio::test]
    async fn an_error_info_before_close_attributes_the_disconnect() {
        // ERRINFO_LOGOFF_BY_USER then an orderly close: the terminal value must carry the
        // server's attribution — not UnexpectedDisconnect (the issue-42 ordering criterion).
        let error_info = justrdp_pdu::share::encode_share_data(
            1002,
            0x0001_03EA,
            justrdp_pdu::share::STREAM_MED,
            justrdp_pdu::share::PDU_TYPE2_SET_ERROR_INFO,
            &0x0000_000Cu32.to_le_bytes(),
        )
        .unwrap();
        let addr = mock_session_server(vec![server_io_frame(1003, &error_info)]).await;

        let reason = session_terminal_value(addr).await.unwrap();

        assert!(
            matches!(
                reason,
                justrdp::DisconnectReason::ServerDisconnected(
                    justrdp::ServerDisconnectCause::ErrorInfo(_)
                )
            ),
            "expected the Error Info attribution, got {reason:?}"
        );
        assert_eq!(reason.class(), justrdp::DisconnectClass::UserLogoff);
    }

    #[tokio::test]
    async fn a_provider_ultimatum_before_close_attributes_the_disconnect() {
        let dpum = justrdp_pdu::tpkt::encode(&justrdp_pdu::x224::encode_data(
            &justrdp_pdu::mcs::encode_disconnect_provider_ultimatum(
                justrdp_pdu::mcs::RN_PROVIDER_INITIATED,
            ),
        ))
        .unwrap();
        let addr = mock_session_server(vec![dpum]).await;

        let reason = session_terminal_value(addr).await.unwrap();

        assert_eq!(
            reason,
            justrdp::DisconnectReason::ServerDisconnected(
                justrdp::ServerDisconnectCause::ProviderUltimatum {
                    reason: justrdp_pdu::mcs::RN_PROVIDER_INITIATED
                }
            )
        );
    }

    #[tokio::test]
    async fn a_silent_close_is_an_unexpected_disconnect() {
        let addr = mock_session_server(Vec::new()).await;
        let reason = session_terminal_value(addr).await.unwrap();
        assert_eq!(reason, justrdp::DisconnectReason::UnexpectedDisconnect);
    }

    /// Real-VM acceptance test for slice-9: the EGFX Graphics Pipeline. Connect with the
    /// EGFX gate flag advertised (`test_config` sets `SUPPORT_DYN_VC_GFX_PROTOCOL` — the flag
    /// ironrdp hardcoded away, the reason justrdp exists) plus the drdynvc channel. On this
    /// VM that flag makes the server send **zero** slow-path bitmap data (verified in
    /// slice-6), so every rendered pixel below necessarily travelled the EGFX path: caps
    /// advertise/confirm → surface create/map → Progressive/Clear/Planar tile decode →
    /// dirty-region frames. Asserts the desktop actually painted (coverage + color variety),
    /// that the EGFX caps handshake was observed on the wire, and dumps a PPM for human
    /// confirmation.
    #[tokio::test]
    #[traced_test]
    #[ignore = "requires the live RDP test VM at 192.168.136.136:3389 and JUSTRDP_TEST_* env vars"]
    async fn egfx_graphics_pipeline_renders_the_desktop_against_real_vm() {
        with_vm_session(|vm| async move {
            let config = test_config(); // EGFX flag ON + drdynvc channel
            let session_capabilities = config.capabilities.clone();
            let outcome = vm.connect(config).await;
            let session_config = session_config_from(&outcome, session_capabilities);
            assert!(
                session_config.drdynvc_channel_id.is_some(),
                "the VM should grant the drdynvc static channel"
            );
            let mut machine = SessionStateMachine::new(session_config, outcome.activation.leftover)
                .expect("the test desktop size is within MAX_DESKTOP_DIM");
            let mut stream = outcome.stream;

            let mut frames = 0usize;
            let mut covered: u64 = 0;
            let ended = tokio::time::timeout(
                Duration::from_secs(10),
                run_session(
                    &mut stream,
                    &mut machine,
                    |frame, _fb| {
                        frames += 1;
                        covered += u64::from(frame.width) * u64::from(frame.height);
                    },
                    |_| {},
                ),
            )
            .await;
            if let Ok(result) = ended {
                result.expect("session failed during the observation window");
                panic!("server closed the session unexpectedly early");
            }

            let fb = machine.framebuffer();
            let total = u64::from(fb.width()) * u64::from(fb.height());
            eprintln!(
                "EGFX frames={frames} covered={covered}px of {total}px ({}x{})",
                fb.width(),
                fb.height()
            );
            assert!(frames >= 1, "no EGFX FrameUpdate was emitted");
            assert!(
                covered >= total / 2,
                "expected at least half the desktop painted via EGFX, got {covered} of {total}"
            );

            // The caps handshake must have been observed on the wire (not inferred).
            assert!(
                logs_contain("rdp_egfx_caps"),
                "EGFX caps milestones never logged"
            );
            assert!(
                logs_contain("EGFX caps confirmed"),
                "server never confirmed EGFX caps"
            );

            // Monochrome output would mean the tile decode silently produced garbage.
            let mut distinct = std::collections::HashSet::new();
            for px in fb.pixels().as_chunks::<4>().0 {
                distinct.insert([px[0], px[1], px[2]]);
                if distinct.len() > 16 {
                    break;
                }
            }
            assert!(
                distinct.len() > 16,
                "framebuffer is near-monochrome ({} colors) — EGFX decode likely broken",
                distinct.len()
            );

            let path = std::env::temp_dir().join("justrdp-slice9-egfx-frame.ppm");
            let mut ppm = format!("P6\n{} {}\n255\n", fb.width(), fb.height()).into_bytes();
            for px in fb.pixels().as_chunks::<4>().0 {
                ppm.extend_from_slice(&px[..3]);
            }
            std::fs::write(&path, ppm).expect("write the visual dump");
            eprintln!("visual dump for confirmation: {}", path.display());
        })
        .await
    }

    /// Real-VM proof for the EGFX capability ladder (#271): the advertised set must produce a
    /// confirmed version **and a painted desktop**, and it must not oblige a command this
    /// client does not implement.
    ///
    /// The third assertion is the one that carries the ticket. Advertising through
    /// `CAPVERSION_106` made this same server confirm 10.6 and send
    /// `RDPGFX_MAP_SURFACE_TO_SCALED_OUTPUT` (`cmdId` 0x0017), which `GraphicsProcessor` skips
    /// as unknown — so the surface was never mapped and **zero** frames reached the host while
    /// the session, the channel and the frame brackets all stayed healthy. A caps-handshake
    /// assertion cannot see that; a frame count can, and "no EGFX command was skipped" names
    /// the cause rather than the symptom.
    ///
    /// **One WS2019 box.** That this server selects 10.4 from the advertised ladder is an
    /// observation about this pair (server + our advertised config), not a fact about servers
    /// — see `docs/map/invariant/capture-coverage-follows-what-we-advertise.md`. What is
    /// asserted is the invariant: whatever it selects is something we offered, and it paints.
    #[tokio::test]
    #[traced_test]
    #[ignore = "requires the live RDP test VM at 192.168.136.136:3389 and JUSTRDP_TEST_* env vars"]
    async fn the_egfx_caps_ladder_is_confirmed_and_paints_against_real_vm() {
        with_vm_session(|vm| async move {
            let config = test_config();
            let session_capabilities = config.capabilities.clone();
            let outcome = vm.connect(config).await;
            let session_config = session_config_from(&outcome, session_capabilities);
            let mut machine = SessionStateMachine::new(session_config, outcome.activation.leftover)
                .expect("the test desktop size is within MAX_DESKTOP_DIM");
            let mut stream = outcome.stream;

            let mut frames = 0usize;
            let mut covered: u64 = 0;
            let _ = tokio::time::timeout(
                Duration::from_secs(10),
                run_session(
                    &mut stream,
                    &mut machine,
                    |frame, _fb| {
                        frames += 1;
                        covered += u64::from(frame.width) * u64::from(frame.height);
                    },
                    |_| {},
                ),
            )
            .await;

            // The server confirmed one of the versions we advertised. `version` is logged in
            // decimal, so the ladder is checked the way the log renders it.
            assert!(
                logs_contain("EGFX caps confirmed"),
                "the server never confirmed EGFX caps"
            );
            // **No assertion on *which* version came back**, deliberately, and both halves of
            // that are load-bearing. A copy of the ladder here is the hand-kept roster beside
            // a derived list that `docs/agents/lessons.md` records drifting (#200). A
            // blacklist of the versions that oblige a scaled map is worse than useless: 10.7
            // carrying `SCALEDMAP_DISABLE` is legitimately advertisable, so such a list turns
            // a future correct ladder red while detecting nothing the assertions below miss.
            // The behaviour is the check — a version whose obligation this client cannot
            // honour shows up as a skipped command and an unpainted desktop, and those are
            // what fail.

            // The failure this ladder exists to avoid: a healthy channel that paints nothing.
            let fb = machine.framebuffer();
            let total = u64::from(fb.width()) * u64::from(fb.height());
            eprintln!("EGFX caps ladder: frames={frames} covered={covered}px of {total}px");
            assert!(frames >= 1, "no EGFX FrameUpdate was emitted");
            assert!(
                covered >= total / 2,
                "expected at least half the desktop painted, got {covered} of {total}"
            );

            // And the cause, not only the symptom: an advertised version must not oblige a
            // command this client skips.
            assert!(
                !logs_contain("unknown EGFX command skipped"),
                "the server sent an EGFX command this client does not implement — the                  advertised ladder obliges something it cannot honour"
            );
        })
        .await
    }

    /// The env var that lets [`capture_connect_response_against_real_vm`] write the committed
    /// connect fixtures. Unset, the test only compares against them (#311).
    const WRITE_CONNECT_FIXTURES: &str = "JUSTRDP_WRITE_CONNECT_FIXTURES";

    /// Capture the MCS Connect-Response a real server sends, and commit it as the fixture that
    /// seeds the `gcc` and `mcs` fuzz targets (#203).
    ///
    /// **It writes only when asked** — `JUSTRDP_WRITE_CONNECT_FIXTURES=1`. Without that it
    /// captures, asserts, and compares the bytes against the committed fixtures, failing if they
    /// differ (#311). Running the VM suite is verification, and verification does not edit
    /// `crates/`.
    ///
    /// The fixture seeds those targets, asserts real-server acceptance in the stable gate, and is
    /// the repo's only offline connect-sequence bytes. It is **not** a rescue from a coverage
    /// wall, which is what #203 expected and what the lane disproved: `gcc` reaches `cov: 515`
    /// from an empty corpus against `cov: 699` seeded, because coverage guidance climbs a magic
    /// prefix on its own. The 11.98% of `gcc.rs`'s regions that 200k undirected inputs reach
    /// measures proptest's half of ADR-0008, not this one.
    ///
    /// The seed has to come from a **real server**, and that is a structural fact rather than a
    /// preference: `justrdp-pdu` contains no encoder that could synthesise one, since its
    /// server-direction encoders are the Connection Confirm, the Send Data Indication framing and
    /// the session PDUs a host's test server sends (ADR-0021), none of them a Connect-Response. The Connect-Response decoders are precisely the half a
    /// round-trip test can never reach -- which is
    /// the same asymmetry that left #98 able to give `decode_connect_response` a no-panic
    /// property but no round-trip.
    ///
    /// The other two candidates were rejected by derivation rather than by taste. Encoding one
    /// with `ironrdp-pdu` (which `differential_ironrdp.rs` already does) would make the seed's
    /// authority the oracle, against ADR-0011's direction, and would put an `ironrdp` dependency
    /// in the fuzz crate. Hand-building one from our own `per`/`ber` writers would be our decoder
    /// grading our encoder.
    ///
    /// Unlike the ClearCodec and Progressive harnesses this asserts rather than only summarises,
    /// because there is exactly one Connect-Response per connect and its shape is not
    /// server-mood-dependent the way a repaint is.
    #[tokio::test]
    #[ignore = "requires the live RDP test VM at 192.168.136.136:3389 and JUSTRDP_TEST_* env vars"]
    async fn capture_connect_response_against_real_vm() {
        with_vm_session(|vm| async move {
            let dump = std::env::temp_dir().join("justrdp-connect-capture.bin");
            let _ = std::fs::remove_file(&dump);
            // SAFETY: set before the connect and removed straight after it; the harness lock
            // serialises real-VM tests and nothing else reads this var, so no concurrent
            // reader/writer races the process environment.
            unsafe {
                std::env::set_var(CONNECT_CAPTURE_FILE, &dump);
            }
            let outcome = vm.connect(test_config()).await;
            // SAFETY: see the matching `set_var` above -- same serialised, single-writer context.
            unsafe {
                std::env::remove_var(CONNECT_CAPTURE_FILE);
            }
            drop(outcome);

            let raw = std::fs::read(&dump).expect("the connect capture file");
            assert!(!raw.is_empty(), "the capture armed but wrote nothing");

            // Walk the TPKT framing with the public parser rather than a private dump format --
            // the adapter captured raw socket chunks precisely so that reassembly stays the
            // core's job and this stays a test of the shipped framing API.
            let mut off = 0usize;
            let mut frames = 0usize;
            let mut connect_response: Option<Vec<u8>> = None;
            while off < raw.len() {
                let Ok(total) = justrdp_pdu::tpkt::frame_len(&raw[off..]) else {
                    break;
                };
                if total == 0 || off + total > raw.len() {
                    break;
                }
                let frame = &raw[off..off + total];
                off += total;
                frames += 1;
                let Ok(payload) = justrdp_pdu::tpkt::decode(frame) else {
                    continue;
                };
                // The X.224 Connection Confirm is not a Data TPDU, so this rejects it and the
                // walk moves on -- the Connect-Response is the first frame that is both.
                let Ok(mcs_body) = justrdp_pdu::x224::decode_data(payload) else {
                    continue;
                };
                if justrdp_pdu::mcs::decode_connect_response(mcs_body).is_ok() {
                    connect_response = Some(mcs_body.to_vec());
                    break;
                }
            }

            let body = connect_response.unwrap_or_else(|| {
                panic!("no MCS Connect-Response in {frames} captured frames ({} bytes)", raw.len())
            });

            // Assert what the fixture is before committing it: a seed nobody checked is a seed
            // that can quietly stop being a Connect-Response.
            let response = justrdp_pdu::mcs::decode_connect_response(&body)
                .expect("the captured body decodes");
            assert_eq!(response.result, 0, "the server did not report rt-successful");
            let blocks = &response.conference.blocks;
            assert_ne!(blocks.network.io_channel, 0, "no I/O channel in the server's network data");

            // The `gcc` target is handed the GCC user data, not the whole MCS body, so the
            // fixture set needs that slice too. It is found by asking the parser rather than by
            // hardcoding the T.124 prefix here: the user data is the first offset at which
            // `ConferenceCreateResponse::decode` succeeds, which cannot silently desync from the
            // parser the way a copied marker could.
            let gcc_offset = (0..body.len())
                .find(|&i| justrdp_pdu::gcc::ConferenceCreateResponse::decode(&body[i..]).is_ok())
                .expect("the captured body contains a decodable ConferenceCreateResponse");
            let user_data = &body[gcc_offset..];
            assert!(
                user_data.len() > 32,
                "implausibly short GCC user data ({} bytes)",
                user_data.len()
            );

            let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("..")
                .join("justrdp-pdu")
                .join("tests")
                .join("fixtures")
                .join("connect");
            let files = [
                ("connect-response.bin", body.as_slice()),
                ("conference-create-response.bin", user_data),
            ];

            // Verifying never writes (#311). This used to write both files on every run, so the
            // documented `--ignored` suite regenerated committed fixtures as a side effect — and
            // a changed server would have rewritten them silently. Regeneration is now an
            // explicit act; the default run compares instead, so divergence fails rather than
            // being absorbed.
            let write = std::env::var(WRITE_CONNECT_FIXTURES).is_ok_and(|v| !v.is_empty());
            if write {
                std::fs::create_dir_all(&fixture).expect("create the fixture dir");
                for (name, bytes) in files {
                    std::fs::write(fixture.join(name), bytes).expect("write the fixture");
                }
            } else {
                for (name, bytes) in files {
                    let committed = std::fs::read(fixture.join(name))
                        .unwrap_or_else(|e| panic!("read the committed {name}: {e}"));
                    assert!(
                        committed == bytes,
                        "{name}: this server sent {} bytes that differ from the committed {} — \
                         the fixture is stale for this server. Regenerate deliberately with \
                         {WRITE_CONNECT_FIXTURES}=1 and review the diff before committing it",
                        bytes.len(),
                        committed.len()
                    );
                }
            }
            eprintln!(
                "walked {} frames; {} a {}-byte Connect-Response and its {}-byte GCC user data (at offset {}) {} {}",
                frames,
                if write { "wrote" } else { "matched" },
                body.len(),
                user_data.len(),
                gcc_offset,
                if write { "to" } else { "against" },
                fixture.display()
            );
        })
        .await
    }

    /// Corpus-capture harness for #56 (the self-owned ClearCodec rewrite). Drives a real-VM
    /// EGFX session with `JUSTRDP_CLEAR_CAPTURE_DIR` pointed at a dump directory; the ClearCodec
    /// chokepoint in `justrdp-codecs` writes every `CODECID_CLEARCODEC` payload there (one
    /// `clear-NNNN.bin` each) plus a `manifest.tsv` recording each stream's dimensions and
    /// decode status (`ok` / `err:<msg>`).
    ///
    /// A row's `err:` status names a stream the self-owned decoder rejected. This test only
    /// *proves capture works* and summarises what the VM emitted —
    /// it does not assert a particular signature appears, because which regions a server
    /// Clear-codes is non-deterministic. Curate the committed fixtures from the dump afterwards
    /// (the manifest's `err:` rows point at the streams worth keeping).
    #[tokio::test]
    #[ignore = "requires the live RDP test VM at 192.168.136.136:3389 and JUSTRDP_TEST_* env vars"]
    async fn capture_clearcodec_corpus_against_real_vm() {
        with_vm_session(|vm| async move {
            let dump = std::env::temp_dir().join("justrdp-clearcodec-corpus");
            let _ = std::fs::remove_dir_all(&dump);
            std::fs::create_dir_all(&dump).expect("create the capture dir");
            // SAFETY: set before the session task spins up and removed after it ends; the harness
            // lock serialises real-VM tests and nothing else touches this var, so no concurrent
            // reader/writer races the process environment.
            unsafe {
                std::env::set_var("JUSTRDP_CLEAR_CAPTURE_DIR", &dump);
            }

            let config = test_config(); // EGFX flag ON + drdynvc channel
            let session_capabilities = config.capabilities.clone();
            let outcome = vm.connect(config).await;
            let session_config = session_config_from(&outcome, session_capabilities);
            let mut machine = SessionStateMachine::new(session_config, outcome.activation.leftover)
                .expect("the test desktop size is within MAX_DESKTOP_DIM");
            let mut stream = outcome.stream;

            // Run long enough to surface Clear-coded regions. The desktop's taskbar/tray was
            // Clear-coded in slice-9; interacting with the desktop (opening windows) widens the
            // Clear area, so a longer window captures a richer corpus.
            let _ = tokio::time::timeout(
                Duration::from_secs(20),
                run_session(&mut stream, &mut machine, |_, _fb| {}, |_| {}),
            )
            .await;

            // SAFETY: see the matching `set_var` above — same serialised, single-writer context.
            unsafe {
                std::env::remove_var("JUSTRDP_CLEAR_CAPTURE_DIR");
            }

            let manifest = std::fs::read_to_string(dump.join("manifest.tsv")).unwrap_or_default();
            let rows: Vec<&str> = manifest.lines().collect();
            let mut ok = 0usize;
            let mut signatures: std::collections::BTreeMap<String, usize> =
                std::collections::BTreeMap::new();
            for row in &rows {
                let status = row.splitn(5, '\t').nth(4).unwrap_or("");
                if status == "ok" {
                    ok += 1;
                } else if let Some(msg) = status.strip_prefix("err:") {
                    // The oracle messages read `ClearCodec decode: [path @ file:line] invalid
                    // `field`: detail`; bucket by the part after the location bracket so the
                    // signature — not the crate path — is the key.
                    let sig = msg
                        .rsplit_once("] ")
                        .map(|(_, s)| s)
                        .unwrap_or(msg)
                        .trim()
                        .to_string();
                    *signatures.entry(sig).or_default() += 1;
                }
            }
            eprintln!(
                "ClearCodec corpus: {} payloads captured ({ok} decoded ok, {} rejected) -> {}",
                rows.len(),
                rows.len() - ok,
                dump.display()
            );
            for (sig, n) in &signatures {
                eprintln!("  rejected x{n}: {sig}");
            }
            assert!(
                !rows.is_empty(),
                "no ClearCodec payloads captured — the VM may not have Clear-coded any region this \
             run; interact with the desktop (open windows) to widen the Clear area and retry"
            );
        })
        .await
    }

    /// Corpus-capture harness for the ClearCodec glyph cache: an EGFX session with
    /// `JUSTRDP_CLEAR_CAPTURE_DIR` set that opens Notepad from the Start menu and types three lines
    /// of text four times, so the server stores text glyphs and draws them again by index. Writes
    /// every payload and `manifest.tsv` to the dump directory, and `replay-text.bin` beside them
    /// in the format `justrdp-codecs/tests/fixtures/clearcodec/README.md` documents, in arrival
    /// order. Run with `--nocapture`.
    #[tokio::test]
    #[ignore = "requires the live RDP test VM at 192.168.136.136:3389 and JUSTRDP_TEST_* env vars"]
    async fn capture_clearcodec_text_corpus_against_real_vm() {
        with_vm_session(|vm| async move {
            let dump = std::env::temp_dir().join("justrdp-clearcodec-text");
            let _ = std::fs::remove_dir_all(&dump);
            std::fs::create_dir_all(&dump).expect("create the capture dir");
            // SAFETY: set before the session task spins up and removed after it ends; the harness
            // lock serialises real-VM tests and nothing else touches this var, so no concurrent
            // reader/writer races the process environment.
            unsafe {
                std::env::set_var("JUSTRDP_CLEAR_CAPTURE_DIR", &dump);
            }
            let config = test_config(); // EGFX flag ON + drdynvc channel
            let session_capabilities = config.capabilities.clone();
            let outcome = vm.connect(config).await;
            let session_config = session_config_from(&outcome, session_capabilities);
            let desktop = session_config.desktop_size;
            let mut machine = SessionStateMachine::new(session_config, outcome.activation.leftover)
                .expect("the test desktop size is within MAX_DESKTOP_DIM");
            let mut stream = outcome.stream;

            let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<InputEvent>>(64);
            let frames = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let frames_in_sink = frames.clone();
            // The driver is aborted without being joined, so its verdict comes back through here.
            let driver_fault = std::sync::Arc::new(std::sync::Mutex::new(None::<String>));
            let fault_in_driver = driver_fault.clone();
            let driver = tokio::spawn(async move {
                let result = async {
                    vm::await_desktop(&frames, vm::DESKTOP_DEADLINE).await?;
                    vm::start_menu_run(&tx, &frames, desktop, "notepad").await?;
                    vm::await_desktop(&frames, vm::MENU_DEADLINE).await?;
                    for _ in 0..4 {
                        for line in [
                            "the quick brown fox jumps over the lazy dog",
                            "THE QUICK BROWN FOX JUMPS OVER THE LAZY DOG 0123456789",
                            "a glyph cache hit should repeat these letters again and again",
                        ] {
                            vm::type_ascii(&tx, line).await?;
                            tx.send(tap(0x0D))
                                .await
                                .map_err(|_| "the session closed".to_string())?;
                        }
                        vm::await_desktop(&frames, vm::MENU_DEADLINE).await?;
                    }
                    Ok::<(), String>(())
                }
                .await;
                if let Err(why) = result {
                    *fault_in_driver.lock().expect("driver fault slot") = Some(why);
                }
            });
            // The timeout is the expected exit — a healthy session never ends on its own.
            let _ = tokio::time::timeout(
                Duration::from_secs(150),
                run_session_with_input(
                    &mut stream,
                    &mut machine,
                    move |_: &FrameUpdate, _: &Framebuffer| {
                        frames_in_sink.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    },
                    |_| {},
                    &mut rx,
                ),
            )
            .await;
            driver.abort();
            // SAFETY: see the matching `set_var` above — same serialised, single-writer context.
            unsafe {
                std::env::remove_var("JUSTRDP_CLEAR_CAPTURE_DIR");
            }
            if let Some(why) = driver_fault.lock().expect("driver fault slot").take() {
                panic!("{why} — the corpus this run would have written is not one to keep");
            }

            let manifest = std::fs::read_to_string(dump.join("manifest.tsv")).unwrap_or_default();
            let mut body = Vec::new();
            let mut entries = 0u32;
            let (mut stores, mut hits) = (0usize, 0usize);
            for row in manifest.lines() {
                let f: Vec<&str> = row.split('\t').collect();
                let (Some(idx), Some(w), Some(h)) = (
                    f.first(),
                    f.get(1).and_then(|s| s.parse::<u16>().ok()),
                    f.get(2).and_then(|s| s.parse::<u16>().ok()),
                ) else {
                    continue;
                };
                let bytes = std::fs::read(dump.join(format!("clear-{idx}.bin")))
                    .expect("a manifest row names a payload file");
                match bytes.first() {
                    Some(flags) if flags & 0x02 != 0 => hits += 1,
                    Some(flags) if flags & 0x01 != 0 => stores += 1,
                    _ => {}
                }
                body.extend_from_slice(&w.to_le_bytes());
                body.extend_from_slice(&h.to_le_bytes());
                body.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
                body.extend_from_slice(&bytes);
                entries += 1;
            }
            let mut replay = entries.to_le_bytes().to_vec();
            replay.extend_from_slice(&body);
            std::fs::write(dump.join("replay-text.bin"), &replay).expect("write replay-text.bin");
            eprintln!(
                "ClearCodec text corpus: {entries} payloads, {stores} glyph stores, {hits} glyph \
                 hits -> {}",
                dump.display()
            );
            assert!(hits > 0, "the typed text drew no glyph hit");
        })
        .await
    }

    /// Corpus-capture harness for #719: does a Windows server send a ClearCodec V-bar cache hit on
    /// a slot it never stored? An EGFX session with `JUSTRDP_CLEAR_CAPTURE_DIR` set that opens
    /// Notepad, types long repeated text, sends Win+D twice, opens and closes a second Notepad,
    /// and resizes the desktop through Display Control four times, each a `ResetGraphics`. Writes `replay-reset.bin` in the format
    /// `justrdp-codecs/tests/fixtures/clearcodec/README.md` documents, in arrival order, and
    /// `replay-reset-events.tsv` beside it: each `ResetGraphics`, caps confirm, EGFX channel
    /// reset and ClearCodec refusal, with the number of ClearCodec payloads that arrived before it,
    /// read from the trace records the session wrote. Run with `--nocapture`.
    #[tokio::test]
    #[traced_test]
    #[ignore = "requires the live RDP test VM at 192.168.136.136:3389 and JUSTRDP_TEST_* env vars"]
    async fn capture_clearcodec_reset_corpus_against_real_vm() {
        use justrdp::ResizeRequest;
        use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
        use std::sync::{Arc, Mutex};

        const SIZES: [(u16, u16); 4] = [(1024, 768), (1600, 900), (1152, 864), (1280, 800)];
        const LINES: [&str; 3] = [
            "the quick brown fox jumps over the lazy dog while the cache fills up",
            "THE QUICK BROWN FOX JUMPS OVER THE LAZY DOG 0123456789 AGAIN AND AGAIN",
            "every column of these letters should come back as a cache hit later on",
        ];

        with_vm_session(|vm| async move {
            let dump = std::env::temp_dir().join("justrdp-clearcodec-reset");
            let _ = std::fs::remove_dir_all(&dump);
            std::fs::create_dir_all(&dump).expect("create the capture dir");
            // SAFETY: set before the session task spins up and removed after it ends; the harness
            // lock serialises real-VM tests and nothing else touches this var, so no concurrent
            // reader/writer races the process environment.
            unsafe {
                std::env::set_var("JUSTRDP_CLEAR_CAPTURE_DIR", &dump);
            }
            let config = test_config(); // EGFX flag ON + drdynvc channel
            let session_capabilities = config.capabilities.clone();
            let outcome = vm.connect(config).await;
            let session_config = session_config_from(&outcome, session_capabilities);
            let desktop = session_config.desktop_size;
            let mut machine = SessionStateMachine::new(session_config, outcome.activation.leftover)
                .expect("the test desktop size is within MAX_DESKTOP_DIM");
            let mut stream = outcome.stream;

            let (commands_tx, mut commands) = tokio::sync::mpsc::channel(64);
            let cancel = CancellationToken::new();
            let frames = Arc::new(AtomicUsize::new(0));
            let size = Arc::new(AtomicU32::new(
                u32::from(desktop.0) << 16 | u32::from(desktop.1),
            ));
            let display_ready = Arc::new(AtomicBool::new(false));
            let logged_on = Arc::new(AtomicBool::new(false));
            let (input_tx, mut input_rx) = tokio::sync::mpsc::channel::<Vec<InputEvent>>(64);
            {
                let commands_tx = commands_tx.clone();
                tokio::spawn(async move {
                    while let Some(events) = input_rx.recv().await {
                        if commands_tx
                            .send(SessionCommand::Input(events))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                });
            }
            let chord = |modifier: u16, key: u16| {
                let (m, k) = (
                    justrdp::input::scancode_from_windows_vk(modifier).unwrap(),
                    justrdp::input::scancode_from_windows_vk(key).unwrap(),
                );
                vec![m.press(), k.press(), k.release(), m.release()]
            };

            let driver = {
                let (frames, size, cancel) = (frames.clone(), size.clone(), cancel.clone());
                let (display_ready, logged_on) = (display_ready.clone(), logged_on.clone());
                tokio::spawn(async move {
                    let closed = || "the session closed".to_string();
                    let current = |size: &AtomicU32| {
                        let packed = size.load(Ordering::SeqCst);
                        ((packed >> 16) as u16, packed as u16)
                    };
                    let result = async {
                        vm::await_desktop(&frames, vm::DESKTOP_DEADLINE).await?;
                        let start = tokio::time::Instant::now();
                        while !display_ready.load(Ordering::SeqCst)
                            || !logged_on.load(Ordering::SeqCst)
                        {
                            if start.elapsed() > Duration::from_secs(30) {
                                return Err("Display Control or the logon never came up".to_string());
                            }
                            tokio::time::sleep(Duration::from_millis(100)).await;
                        }
                        vm::start_menu_run(&input_tx, &frames, current(&size), "notepad").await?;
                        vm::await_desktop(&frames, vm::MENU_DEADLINE).await?;
                        for target in SIZES {
                            for _ in 0..2 {
                                for line in LINES {
                                    vm::type_ascii(&input_tx, line).await?;
                                    input_tx.send(tap(0x0D)).await.map_err(|_| closed())?;
                                }
                                vm::await_desktop(&frames, vm::MENU_DEADLINE).await?;
                            }
                            for _ in 0..2 {
                                input_tx.send(chord(0x5B, 0x44)).await.map_err(|_| closed())?;
                                vm::await_desktop(&frames, vm::MENU_DEADLINE).await?;
                            }
                            vm::start_menu_run(&input_tx, &frames, current(&size), "notepad")
                                .await?;
                            vm::await_desktop(&frames, vm::MENU_DEADLINE).await?;
                            input_tx.send(chord(0x12, 0x73)).await.map_err(|_| closed())?;
                            vm::await_desktop(&frames, vm::MENU_DEADLINE).await?;

                            commands_tx
                                .send(SessionCommand::Resize(ResizeRequest::new(
                                    target.0, target.1,
                                )))
                                .await
                                .map_err(|_| closed())?;
                            let start = tokio::time::Instant::now();
                            while current(&size) != target {
                                if start.elapsed() > Duration::from_secs(30) {
                                    return Err(format!("no frame at {target:?} within 30 s"));
                                }
                                tokio::time::sleep(Duration::from_millis(100)).await;
                            }
                            vm::await_desktop(&frames, vm::DESKTOP_DEADLINE).await?;
                        }
                        for line in LINES {
                            vm::type_ascii(&input_tx, line).await?;
                            input_tx.send(tap(0x0D)).await.map_err(|_| closed())?;
                        }
                        vm::await_desktop(&frames, vm::MENU_DEADLINE).await?;
                        Ok::<(), String>(())
                    }
                    .await;
                    cancel.cancel();
                    result
                })
            };

            let (frames_in_sink, size_in_sink) = (frames.clone(), size.clone());
            let ended = tokio::time::timeout(
                Duration::from_secs(330),
                run_session_with_commands(
                    &mut stream,
                    &mut machine,
                    move |frame: &FrameUpdate, fb: &Framebuffer| {
                        // A blinking text caret repaints a 1-pixel-wide rect about twice a second
                        // for as long as it blinks, so it is left out of the settle count.
                        if frame.width > 2 {
                            frames_in_sink.fetch_add(1, Ordering::SeqCst);
                        }
                        size_in_sink.store(
                            u32::from(fb.width()) << 16 | u32::from(fb.height()),
                            Ordering::SeqCst,
                        );
                    },
                    |_| {},
                    |event| match event {
                        SessionEvent::DisplayControlReady => {
                            display_ready.store(true, Ordering::SeqCst);
                        }
                        SessionEvent::SaveSessionInfo(_) => logged_on.store(true, Ordering::SeqCst),
                        _ => {}
                    },
                    &mut commands,
                    &cancel,
                ),
            )
            .await;
            // SAFETY: see the matching `set_var` above — same serialised, single-writer context.
            unsafe {
                std::env::remove_var("JUSTRDP_CLEAR_CAPTURE_DIR");
            }
            let shot = dump_ppm(machine.framebuffer(), "justrdp-clearcodec-reset.ppm");
            eprintln!("ClearCodec reset corpus: last frame -> {}", shot.display());
            let driven = driver.await.expect("the driver task");
            ended
                .expect("the session ended within 330 s")
                .expect("the session ran without a protocol failure");
            if let Err(why) = driven {
                panic!("{why} — the corpus this run would have written is not one to keep");
            }

            let manifest = std::fs::read_to_string(dump.join("manifest.tsv")).unwrap_or_default();
            let mut body = Vec::new();
            let mut entries = 0u32;
            let mut cache_resets = 0usize;
            let mut refused: std::collections::BTreeMap<String, usize> =
                std::collections::BTreeMap::new();
            for row in manifest.lines() {
                let f: Vec<&str> = row.split('\t').collect();
                let (Some(idx), Some(w), Some(h)) = (
                    f.first(),
                    f.get(1).and_then(|s| s.parse::<u16>().ok()),
                    f.get(2).and_then(|s| s.parse::<u16>().ok()),
                ) else {
                    continue;
                };
                if let Some(msg) = f.get(4).and_then(|s| s.strip_prefix("err:")) {
                    *refused.entry(msg.to_string()).or_default() += 1;
                }
                let bytes = std::fs::read(dump.join(format!("clear-{idx}.bin")))
                    .expect("a manifest row names a payload file");
                if bytes.first().is_some_and(|flags| flags & 0x04 != 0) {
                    cache_resets += 1;
                }
                body.extend_from_slice(&w.to_le_bytes());
                body.extend_from_slice(&h.to_le_bytes());
                body.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
                body.extend_from_slice(&bytes);
                entries += 1;
            }
            let mut replay = entries.to_le_bytes().to_vec();
            replay.extend_from_slice(&body);
            std::fs::write(dump.join("replay-reset.bin"), &replay).expect("write replay-reset.bin");

            let events: Arc<Mutex<(usize, Vec<String>)>> = Arc::default();
            let events_in_logs = events.clone();
            logs_assert(move |lines: &[&str]| {
                let mut out = events_in_logs.lock().unwrap();
                let (ref mut payloads, ref mut rows) = *out;
                for line in lines {
                    let tokens: Vec<&str> = line.split_whitespace().collect();
                    let field = |name: &str| {
                        tokens
                            .iter()
                            .find_map(|t| t.strip_prefix(name)?.strip_prefix('='))
                            .unwrap_or("?")
                            .to_string()
                    };
                    if tokens.contains(&"WireToSurface1") && tokens.contains(&"codec_id=8") {
                        *payloads += 1;
                    } else if tokens.contains(&"ResetGraphics") {
                        rows.push(format!(
                            "{payloads}\treset-graphics\t{}x{}",
                            field("width"),
                            field("height")
                        ));
                    } else if line.contains("EGFX caps confirmed") {
                        rows.push(format!("{payloads}\tcaps-confirm\t{}", field("version")));
                    } else if line.contains("EGFX channel reset (3.3.5.19)") {
                        rows.push(format!("{payloads}\tchannel-reset\t-"));
                    } else if line.contains("ClearCodec WTS1 decode failed") {
                        rows.push(format!("{payloads}\tclear-refused\t-"));
                    }
                }
                Ok(())
            });
            let (traced, rows) = std::mem::take(&mut *events.lock().unwrap());
            let mut tsv = String::new();
            for row in &rows {
                tsv.push_str(row);
                tsv.push('\n');
            }
            std::fs::write(dump.join("replay-reset-events.tsv"), &tsv)
                .expect("write replay-reset-events.tsv");

            eprintln!(
                "ClearCodec reset corpus: {entries} payloads ({traced} traced), {cache_resets} with \
                 FLAG_CACHE_RESET, {} bytes -> {}",
                replay.len(),
                dump.display()
            );
            for row in &rows {
                eprintln!("  event: {}", row.replace('\t', " "));
            }
            for (msg, n) in &refused {
                eprintln!("  refused x{n}: {msg}");
            }
            assert_eq!(
                traced as u32, entries,
                "the trace records and the capture disagree on the payload count"
            );
            assert!(
                rows.iter().any(|r| r.contains("reset-graphics")),
                "no ResetGraphics was traced"
            );
        })
        .await
    }

    /// DoD ④ for #193: does a WireToSurface2 payload from a real server actually **decode**?
    ///
    /// Before the `bitmapDataLength` fix it could not — the four length bytes reached the codec
    /// as the head of the block stream, every Progressive pass failed, and `justrdp`'s EGFX
    /// processor warn-and-skipped it, so a session still painted (via ClearCodec and
    /// WireToSurface1) and nothing in the suite went red. A synthetic vector could not catch
    /// that, because the vector was written to the same wrong layout as the parser.
    ///
    /// Runs an EGFX session with `JUSTRDP_PROGRESSIVE_CAPTURE_DIR` set, then reads the manifest
    /// the codec chokepoint wrote. Every captured payload is also re-parsed with the self-owned
    /// slice-1 parser (`justrdp_pdu::rfx::progressive`) and censused by block type — which is
    /// what epic #158 needs from a real server, and in particular whether this one ever sends
    /// `WBT_TILE_UPGRADE`. Run with `--nocapture`.
    #[tokio::test]
    #[ignore = "requires the live RDP test VM at 192.168.136.136:3389 and JUSTRDP_TEST_* env vars"]
    async fn progressive_payloads_decode_against_real_vm() {
        with_vm_session(|vm| async move {
        use justrdp_pdu::rfx::progressive::{self, ProgressiveMessage, ProgressiveTile};

        let dump = std::env::temp_dir().join("justrdp-progressive-corpus");
        let _ = std::fs::remove_dir_all(&dump);
        std::fs::create_dir_all(&dump).expect("create the capture dir");
        // SAFETY: set before the session task spins up and removed after it ends; the harness
        // lock serialises real-VM tests and nothing else touches this var, so no concurrent
        // reader/writer races the process environment.
        unsafe {
            std::env::set_var("JUSTRDP_PROGRESSIVE_CAPTURE_DIR", &dump);
        }

        let config = test_config(); // EGFX flag ON + drdynvc channel
        let session_capabilities = config.capabilities.clone();
        let outcome = vm.connect(config).await;
        let session_config = session_config_from(&outcome, session_capabilities);
        let mut machine = SessionStateMachine::new(session_config, outcome.activation.leftover).expect("the test desktop size is within MAX_DESKTOP_DIM");
        let mut stream = outcome.stream;

        // Upgrade passes refine a tile the server already sent coarsely, so they only appear
        // once a region has been left alone long enough for the server to spend bandwidth
        // improving it. A short window can miss them — which would be a negative result about
        // the window, not about the server.
        let _ = tokio::time::timeout(
            Duration::from_secs(25),
            run_session(&mut stream, &mut machine, |_, _fb| {}, |_| {}),
        )
        .await;

        // SAFETY: see the matching `set_var` above — same serialised, single-writer context.
        unsafe {
            std::env::remove_var("JUSTRDP_PROGRESSIVE_CAPTURE_DIR");
        }

        let manifest = std::fs::read_to_string(dump.join("manifest.tsv")).unwrap_or_default();
        let rows: Vec<&str> = manifest.lines().collect();

        let mut decoded_ok = 0usize;
        let mut tiles_decoded = 0usize;
        let mut decode_errors: std::collections::BTreeMap<String, usize> =
            std::collections::BTreeMap::new();
        let (mut simple, mut first, mut upgrade) = (0usize, 0usize, 0usize);
        let mut parse_errors: std::collections::BTreeMap<String, usize> =
            std::collections::BTreeMap::new();
        let mut region_flags: std::collections::BTreeMap<u8, usize> =
            std::collections::BTreeMap::new();
        let mut context_flags: std::collections::BTreeMap<u8, usize> =
            std::collections::BTreeMap::new();
        let mut qualities: std::collections::BTreeSet<u8> = std::collections::BTreeSet::new();
        let mut prog_quant_counts: std::collections::BTreeSet<usize> =
            std::collections::BTreeSet::new();

        for row in &rows {
            let fields: Vec<&str> = row.split('\t').collect();
            let Some(idx) = fields.first().and_then(|s| s.parse::<usize>().ok()) else {
                continue;
            };
            match fields.get(5) {
                Some(s) if s.starts_with("ok:") => {
                    decoded_ok += 1;
                    tiles_decoded += s["ok:".len()..].parse::<usize>().unwrap_or(0);
                }
                Some(s) => {
                    let sig = s
                        .strip_prefix("err:")
                        .unwrap_or(s)
                        .rsplit_once("] ")
                        .map(|(_, t)| t)
                        .unwrap_or(s)
                        .trim()
                        .to_string();
                    *decode_errors.entry(sig).or_default() += 1;
                }
                None => {}
            }

            let Ok(bytes) = std::fs::read(dump.join(format!("prog-{idx:04}.bin"))) else {
                continue;
            };
            match progressive::decode_all(&bytes) {
                Ok(messages) => {
                    for message in &messages {
                        match message {
                            ProgressiveMessage::Context { flags, .. } => {
                                *context_flags.entry(*flags).or_default() += 1;
                            }
                            ProgressiveMessage::Region(region) => {
                                *region_flags.entry(region.flags).or_default() += 1;
                                prog_quant_counts.insert(region.prog_quants.len());
                                for tile in &region.tiles {
                                    match tile {
                                        ProgressiveTile::Simple(_) => simple += 1,
                                        ProgressiveTile::First(t) => {
                                            first += 1;
                                            if let Some(q) = t.quality {
                                                qualities.insert(q);
                                            }
                                        }
                                        ProgressiveTile::Upgrade(t) => {
                                            upgrade += 1;
                                            qualities.insert(t.quality);
                                        }
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
                Err(e) => *parse_errors.entry(format!("{e}")).or_default() += 1,
            }
        }

        eprintln!(
            "#193 proof: {} WireToSurface2 payloads captured, {decoded_ok} decoded -> {}",
            rows.len(),
            dump.display()
        );
        eprintln!("  TILE_SIMPLE={simple}  TILE_FIRST={first}  TILE_UPGRADE={upgrade}");
        eprintln!("  context flags: {context_flags:?}  (bit0 = RFX_SUBBAND_DIFFING)");
        eprintln!("  region flags:  {region_flags:?}  (bit0 = RFX_DWT_REDUCE_EXTRAPOLATE)");
        eprintln!("  quality values: {qualities:?}   numProgQuant values: {prog_quant_counts:?}");
        for (sig, n) in &decode_errors {
            eprintln!("  DECODE ERROR x{n}: {sig}");
        }
        for (sig, n) in &parse_errors {
            eprintln!("  PARSE ERROR x{n}: {sig}");
        }

        assert!(
            !rows.is_empty(),
            "no WireToSurface2 payloads captured — the VM may not have used Progressive this run"
        );
        // What this fix proves: the **self-owned** parser accepts every stream the real server
        // sends. Before the `bitmapDataLength` fix it accepted none of them.
        assert!(
            parse_errors.is_empty(),
            "the self-owned parser rejected a stream the real server sent: {parse_errors:?}"
        );
        // And the self-owned decoder decodes every one of them, every tile included.
        assert_eq!(
            decoded_ok,
            rows.len(),
            "the decoder rejected a stream the real server sent: {decode_errors:?}"
        );
        assert_eq!(
            tiles_decoded,
            simple + first + upgrade,
            "the decoder skipped a tile the real server sent"
        );
        })
        .await
    }

    /// Harvest the RemoteFX Progressive corpus that #194 makes Progressive's **primary**
    /// verification gate (ADR-0011: the oracle is scaffolding, an owned basis retires it).
    ///
    /// Sibling of `capture_clearcodec_corpus_against_real_vm`, with two differences that a
    /// static-desktop capture proved necessary — the harness #193 left behind captured
    /// **one** payload per run, which is not a corpus:
    ///
    /// 1. **It drives the desktop.** A connect-and-wait session paints once and then has
    ///    nothing to send. Mouse sweeps and Start-menu open/close force large repaints, so
    ///    the server actually spends WireToSurface2 traffic. Nothing is *launched* — the
    ///    session is left as it was found, because no VM test tears its session down (#198).
    /// 2. **It advertises a slow link.** `connectionType` ([MS-RDPBCGR] 2.2.1.3.2) is the
    ///    hint the server sizes its quality ladder against, and on `LAN` it sent
    ///    `TILE_FIRST` at `quality = 0xFF` — full quality, first pass, nothing left to
    ///    refine, hence **zero** `TILE_UPGRADE` and no SRL bytes on the wire. Overridable
    ///    via `JUSTRDP_CAPTURE_CONNECTION_TYPE` so the ladder can be swept without a rebuild.
    ///    Performance flags are cleared too (the default `0x7` suppresses wallpaper, full
    ///    window drag and menu animation — exactly the repaint this wants).
    ///
    /// Writes `replay.bin` beside the raw dump in the corpus format
    /// `tests/fixtures/progressive/README.md` documents, **in arrival order**: Progressive is
    /// stateful across PDUs (codec contexts, and cross-pass tile coefficients), so a payload
    /// decoded in isolation is a different input from the same payload decoded in sequence —
    /// the same reason ClearCodec's corpus is one ordered file. Run with `--nocapture`.
    #[tokio::test]
    #[ignore = "requires the live RDP test VM at 192.168.136.136:3389 and JUSTRDP_TEST_* env vars"]
    async fn capture_progressive_corpus_against_real_vm() {
        with_vm_session(|vm| async move {
        use justrdp_pdu::rfx::progressive::{self, ProgressiveMessage, ProgressiveTile};

        let dump = std::env::temp_dir().join("justrdp-progressive-corpus");
        let _ = std::fs::remove_dir_all(&dump);
        std::fs::create_dir_all(&dump).expect("create the capture dir");
        // SAFETY: set before the session task spins up and removed after it ends; the harness
        // lock serialises real-VM tests and nothing else touches this var, so no concurrent
        // reader/writer races the process environment.
        unsafe {
            std::env::set_var("JUSTRDP_PROGRESSIVE_CAPTURE_DIR", &dump);
        }

        // 0x01 MODEM … 0x06 LAN ([MS-RDPBCGR] 2.2.1.3.2). Default to the slowest rung: it is
        // the one that gives the server a reason to send a coarse first pass and refine it.
        let connection_type: u8 = std::env::var("JUSTRDP_CAPTURE_CONNECTION_TYPE")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(0x01);

        let mut config = test_config(); // EGFX flag ON + drdynvc channel
        config.core.connection_type = connection_type;
        config.client_info.performance_flags = 0; // wallpaper/drag/animation ON → more repaint
        let session_capabilities = config.capabilities.clone();
        let outcome = vm.connect(config).await;
        let session_config = session_config_from(&outcome, session_capabilities);
        let desktop = session_config.desktop_size;
        let mut machine = SessionStateMachine::new(session_config, outcome.activation.leftover).expect("the test desktop size is within MAX_DESKTOP_DIM");
        let mut stream = outcome.stream;

        let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<InputEvent>>(64);
        let lit = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let lit_in_sink = lit.clone();
        // The driver is spawned and later aborted without ever being joined, so a panic inside
        // it goes nowhere. This carries its verdict back out.
        let driver_fault = std::sync::Arc::new(std::sync::Mutex::new(None::<String>));
        let fault_in_driver = driver_fault.clone();
        let driver = tokio::spawn(async move {
            let mv = |x: u16, y: u16| {
                vec![InputEvent::Mouse {
                    flags: justrdp_pdu::input::PTRFLAGS_MOVE,
                    wheel_units: 0,
                    x,
                    y,
                }]
            };
            // Let the initial full-desktop paint drain before adding traffic of our own —
            // waited for, not slept at (#198). This is the sibling of
            // `progressive_assembles`, which had the identical `sleep(3s)` and measured a
            // quarter of the desktop when it ran behind another test's sign-out. Here the
            // same miss is **silent**: this test captures a corpus rather than asserting on
            // one, so starting early writes a thin corpus that every later differential test
            // then treats as coverage.
            if let Err(why) = vm::await_painted(&lit, 2_000, Duration::from_secs(90)).await {
                *fault_in_driver.lock().expect("driver fault slot") =
                    Some(format!("the desktop never painted before the capture: {why}"));
                return;
            }

            for round in 0..3u16 {
                // A diagonal sweep: the cursor crosses taskbar, desktop and window chrome,
                // so the server repaints a wide, visually varied band rather than one rect.
                for step in 0..12u16 {
                    let x = (desktop.0 / 12).saturating_mul(step).max(4);
                    let y = (desktop.1 / 12)
                        .saturating_mul((step + round * 4) % 12)
                        .max(4);
                    if tx.send(mv(x, y)).await.is_err() {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(120)).await;
                }
                // Start menu: the largest single repaint reachable without launching an app.
                let start = (24u16, desktop.1.saturating_sub(20));
                let click = vec![
                    InputEvent::Mouse {
                        flags: justrdp_pdu::input::PTRFLAGS_MOVE,
                        wheel_units: 0,
                        x: start.0,
                        y: start.1,
                    },
                    InputEvent::Mouse {
                        flags: justrdp_pdu::input::PTRFLAGS_DOWN
                            | justrdp_pdu::input::PTRFLAGS_BUTTON1,
                        wheel_units: 0,
                        x: start.0,
                        y: start.1,
                    },
                    InputEvent::Mouse {
                        flags: justrdp_pdu::input::PTRFLAGS_BUTTON1,
                        wheel_units: 0,
                        x: start.0,
                        y: start.1,
                    },
                ];
                if tx.send(click).await.is_err() {
                    return;
                }
                // Hold still. An upgrade pass is what a server sends when a region has been
                // left alone long enough to be worth refining, so the idle is not padding —
                // it is the condition being probed.
                tokio::time::sleep(Duration::from_secs(5)).await;
                if tx.send(tap(0x1B)).await.is_err() {
                    return; // Esc — closes the menu, leaves no window behind
                }
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
            // tx drops here: the input branch disables, the session stays up for the tail.
        });

        // The timeout is the expected exit — a healthy session never ends on its own.
        let _ = tokio::time::timeout(
            // Covers the settle above plus the driver's own sweeps; a cold logon behind a
            // sign-out is the slow case this has to leave room for.
            Duration::from_secs(140),
            run_session_with_input(
                &mut stream,
                &mut machine,
                {
                    let mut seen = 0usize;
                    move |_: &FrameUpdate, fb: &Framebuffer| {
                        seen += 1;
                        if seen.is_multiple_of(16) {
                            lit_in_sink
                                .store(vm::lit_pixels(fb), std::sync::atomic::Ordering::SeqCst);
                        }
                    }
                },
                |_| {},
                &mut rx,
            ),
        )
        .await;
        driver.abort();
        if let Some(why) = driver_fault.lock().expect("driver fault slot").take() {
            panic!("{why} — the corpus this run would have written is not one to keep");
        }

        // SAFETY: see the matching `set_var` above — same serialised, single-writer context.
        unsafe {
            std::env::remove_var("JUSTRDP_PROGRESSIVE_CAPTURE_DIR");
        }

        // Assemble `replay.bin` from the raw dump, in arrival order.
        let manifest = std::fs::read_to_string(dump.join("manifest.tsv")).unwrap_or_default();
        let mut replay: Vec<u8> = Vec::new();
        let mut entries = 0u32;
        let mut body: Vec<u8> = Vec::new();
        let (mut simple, mut first, mut upgrade) = (0usize, 0usize, 0usize);
        let mut qualities: std::collections::BTreeSet<u8> = std::collections::BTreeSet::new();
        let mut prog_quant_counts: std::collections::BTreeSet<usize> =
            std::collections::BTreeSet::new();
        let mut context_flags: std::collections::BTreeMap<u8, usize> =
            std::collections::BTreeMap::new();
        let mut region_flags: std::collections::BTreeMap<u8, usize> =
            std::collections::BTreeMap::new();
        let mut parse_errors: std::collections::BTreeMap<String, usize> =
            std::collections::BTreeMap::new();

        for row in manifest.lines() {
            let f: Vec<&str> = row.split('\t').collect();
            let (Some(idx), Some(ctx), Some(w), Some(h)) = (
                f.first().and_then(|s| s.parse::<usize>().ok()),
                f.get(1).and_then(|s| s.parse::<u32>().ok()),
                f.get(2).and_then(|s| s.parse::<u16>().ok()),
                f.get(3).and_then(|s| s.parse::<u16>().ok()),
            ) else {
                continue;
            };
            let Ok(bytes) = std::fs::read(dump.join(format!("prog-{idx:04}.bin"))) else {
                continue;
            };
            body.extend_from_slice(&ctx.to_le_bytes());
            body.extend_from_slice(&w.to_le_bytes());
            body.extend_from_slice(&h.to_le_bytes());
            body.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
            body.extend_from_slice(&bytes);
            entries += 1;

            match progressive::decode_all(&bytes) {
                Ok(messages) => {
                    for message in &messages {
                        match message {
                            ProgressiveMessage::Context { flags, .. } => {
                                *context_flags.entry(*flags).or_default() += 1;
                            }
                            ProgressiveMessage::Region(region) => {
                                *region_flags.entry(region.flags).or_default() += 1;
                                prog_quant_counts.insert(region.prog_quants.len());
                                for tile in &region.tiles {
                                    match tile {
                                        ProgressiveTile::Simple(_) => simple += 1,
                                        ProgressiveTile::First(t) => {
                                            first += 1;
                                            if let Some(q) = t.quality {
                                                qualities.insert(q);
                                            }
                                        }
                                        ProgressiveTile::Upgrade(t) => {
                                            upgrade += 1;
                                            qualities.insert(t.quality);
                                        }
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
                Err(e) => *parse_errors.entry(format!("{e}")).or_default() += 1,
            }
        }
        replay.extend_from_slice(&entries.to_le_bytes());
        replay.extend_from_slice(&body);
        let replay_path = dump.join("replay.bin");
        std::fs::write(&replay_path, &replay).expect("write replay.bin");

        eprintln!(
            "#194 corpus: {entries} payloads, {} bytes -> {}",
            replay.len(),
            replay_path.display()
        );
        eprintln!("  connectionType={connection_type:#04x}  (0x01 MODEM … 0x06 LAN)");
        eprintln!("  TILE_SIMPLE={simple}  TILE_FIRST={first}  TILE_UPGRADE={upgrade}");
        eprintln!("  context flags: {context_flags:?}  (bit0 = RFX_SUBBAND_DIFFING)");
        eprintln!("  region flags:  {region_flags:?}  (bit0 = RFX_DWT_REDUCE_EXTRAPOLATE)");
        eprintln!("  quality values: {qualities:?}   numProgQuant values: {prog_quant_counts:?}");
        for (sig, n) in &parse_errors {
            eprintln!("  PARSE ERROR x{n}: {sig}");
        }
        if upgrade == 0 {
            eprintln!(
                "  note: no TILE_UPGRADE at connectionType={connection_type:#04x} — sweep \
                 JUSTRDP_CAPTURE_CONNECTION_TYPE before concluding this server never sends them"
            );
        }

        assert!(
            entries > 0,
            "no WireToSurface2 payloads captured — the VM may not have used Progressive this run"
        );
        assert!(
            parse_errors.is_empty(),
            "the self-owned parser rejected a stream the real server sent: {parse_errors:?}"
        );
        })
        .await;
    }

    /// **Slice 5's real-VM gate (#171).** Drive a live EGFX session, then assemble the pixels
    /// the server actually sent with the **self-owned** Progressive decoder — parse, block
    /// ordering, multi-pass tile decode, region clipping — and assert the result is a desktop.
    ///
    /// # Why this is a round-trip and not a second corpus replay
    ///
    /// `progressive_assembly_corpus.rs` gates the decoder against 52 payloads committed on
    /// 2026-08-13. This runs against whatever the server sends *today*: a different session, a
    /// different desktop, a different refinement schedule (which regions a server codes is
    /// non-deterministic — the corpus README says so). A decoder that had been fitted to the
    /// committed bytes would pass there and fail here, which is the whole point of keeping both.
    ///
    /// # What #172 added, and why it is not a tautology
    ///
    /// The paragraph that stood here said this was deliberately *not* a claim about the live
    /// client, because `justrdp::egfx` routed WireToSurface2 through the bootstrap oracle and
    /// the only proof available was *these bytes through this decoder*. #172 wired the
    /// self-owned decoder into that path, so that rationale is retired and the live framebuffer
    /// became evidence about this codec rather than about ClearCodec.
    ///
    /// So the run now proves two things from one session: that these bytes assemble into a
    /// desktop through this decoder (slice 5's claim, the canvas below), and that the **live
    /// client** paints a desktop over a WireToSurface2 path with no other decoder behind it
    /// (slice 6's). A pixel-diff between the two looks like the obvious third claim and is not
    /// one — see the comment where that comparison used to be.
    ///
    /// # Two traps this inherits rather than rediscovers
    ///
    /// - **`connectionType` decides whether refinement exists at all**
    ///   (`docs/map/invariant/capture-coverage-follows-what-we-advertise.md`). On `LAN` the
    ///   server has bandwidth to spare and sends `TILE_FIRST` at `quality = 0xFF` with **zero**
    ///   upgrades, so a run that forgot this would measure half the codec and report success.
    ///   `MODEM`.
    /// - **A static desktop sends one payload.** The mouse sweeps and Start-menu open/close are
    ///   what make the server spend WireToSurface2 traffic, and the idle windows between them
    ///   are the condition an upgrade pass is sent under, not padding.
    ///
    /// Run with `--nocapture`; it dumps a PPM of the assembled surface for human confirmation.
    #[tokio::test]
    #[ignore = "requires the live RDP test VM at 192.168.136.136:3389 and JUSTRDP_TEST_* env vars"]
    async fn progressive_assembles_the_desktop_against_real_vm() {
        with_vm_session(|vm| async move {
            use justrdp_codecs::rfx::progressive::Progressive;
            use justrdp_pdu::rfx::progressive::{self, ProgressiveMessage, ProgressiveTile};

            let dump = std::env::temp_dir().join("justrdp-progressive-assembly");
            let _ = std::fs::remove_dir_all(&dump);
            std::fs::create_dir_all(&dump).expect("create the capture dir");
            // SAFETY: set before the session task spins up and removed after it ends; the
            // harness lock serialises real-VM tests and nothing else touches this var.
            unsafe {
                std::env::set_var("JUSTRDP_PROGRESSIVE_CAPTURE_DIR", &dump);
            }

            let mut config = test_config(); // EGFX flag ON + drdynvc channel
            config.core.connection_type = 0x01; // MODEM — see the doc above
            config.client_info.performance_flags = 0; // wallpaper/drag/animation ON
            let session_capabilities = config.capabilities.clone();
            let outcome = vm.connect(config).await;
            let session_config = session_config_from(&outcome, session_capabilities);
            let desktop = session_config.desktop_size;
            let mut machine = SessionStateMachine::new(session_config, outcome.activation.leftover).expect("the test desktop size is within MAX_DESKTOP_DIM");
            let mut stream = outcome.stream;

            let lit = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let lit_in_sink = lit.clone();
            let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<InputEvent>>(64);
            let driver = tokio::spawn(async move {
                let mv = |x: u16, y: u16| {
                    vec![InputEvent::Mouse {
                        flags: justrdp_pdu::input::PTRFLAGS_MOVE,
                        wheel_units: 0,
                        x,
                        y,
                    }]
                };
                // Wait for the desktop to be *painted*, not merely to stop changing (#198).
                // This test measures how much of the screen the decoder assembled, so starting
                // before the screen exists does not make it slow — it makes it **wrong**, and
                // its failure then reads as a decoder fault. The threshold here is the same one
                // asserted below, deliberately: the wait and the claim are one measurement.
                if let Err(why) =
                    vm::await_painted(&lit, LIVE_FURNITURE_FLOOR as usize, Duration::from_secs(90))
                        .await
                {
                    panic!("the desktop never painted before the assembly probe: {why}");
                }
                for round in 0..2u16 {
                    for step in 0..12u16 {
                        let x = (desktop.0 / 12).saturating_mul(step).max(4);
                        let y = (desktop.1 / 12)
                            .saturating_mul((step + round * 4) % 12)
                            .max(4);
                        if tx.send(mv(x, y)).await.is_err() {
                            return;
                        }
                        tokio::time::sleep(Duration::from_millis(120)).await;
                    }
                    let start = (24u16, desktop.1.saturating_sub(20));
                    let click = vec![
                        InputEvent::Mouse {
                            flags: justrdp_pdu::input::PTRFLAGS_MOVE,
                            wheel_units: 0,
                            x: start.0,
                            y: start.1,
                        },
                        InputEvent::Mouse {
                            flags: justrdp_pdu::input::PTRFLAGS_DOWN
                                | justrdp_pdu::input::PTRFLAGS_BUTTON1,
                            wheel_units: 0,
                            x: start.0,
                            y: start.1,
                        },
                        InputEvent::Mouse {
                            flags: justrdp_pdu::input::PTRFLAGS_BUTTON1,
                            wheel_units: 0,
                            x: start.0,
                            y: start.1,
                        },
                    ];
                    if tx.send(click).await.is_err() {
                        return;
                    }
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    if tx.send(tap(0x1B)).await.is_err() {
                        return; // Esc — closes the menu, leaves no window behind
                    }
                    tokio::time::sleep(Duration::from_secs(4)).await;
                }
            });

            // The timeout is the expected exit — a healthy session never ends on its own.
            let _ = tokio::time::timeout(
                // Covers the settle above plus the driver's own ~21 s of mouse work; a cold
                // logon behind a sign-out is the slow case this has to leave room for.
                Duration::from_secs(120),
                run_session_with_input(
                    &mut stream,
                    &mut machine,
                    {
                        // Sampled, not per-frame: a full scan is ~1 ms and the desktop paint
                        // arrives over hundreds of frames.
                        let mut seen = 0usize;
                        move |_: &FrameUpdate, fb: &Framebuffer| {
                            seen += 1;
                            if seen.is_multiple_of(16) {
                                lit_in_sink
                                    .store(vm::lit_pixels(fb), std::sync::atomic::Ordering::SeqCst);
                            }
                        }
                    },
                    |_| {},
                    &mut rx,
                ),
            )
            .await;
            driver.abort();

            // SAFETY: see the matching `set_var` above — same serialised, single-writer context.
            unsafe {
                std::env::remove_var("JUSTRDP_PROGRESSIVE_CAPTURE_DIR");
            }

            // ---- assemble the captured payloads with the self-owned decoder ----------------
            const SURFACE_ID: u16 = 0;
            let manifest = std::fs::read_to_string(dump.join("manifest.tsv")).unwrap_or_default();
            let mut decoder = Progressive::new();
            let mut canvas: Vec<u8> = Vec::new();
            let mut painted_mask: Vec<bool> = Vec::new();
            let (mut canvas_w, mut canvas_h) = (0usize, 0usize);

            let mut payloads = 0usize;
            let (mut simple, mut first, mut upgrade) = (0usize, 0usize, 0usize);
            let mut tiles_decoded = 0usize;
            let mut tiles_skipped = 0usize;
            let mut rects_painted = 0usize;
            let mut painted_px = 0u64;
            let mut clipped_rects = 0usize;
            let mut anomalies: std::collections::BTreeMap<String, usize> =
                std::collections::BTreeMap::new();
            let mut failures: std::collections::BTreeMap<String, usize> =
                std::collections::BTreeMap::new();
            let mut qualities: std::collections::BTreeSet<u8> = std::collections::BTreeSet::new();

            for row in manifest.lines() {
                let f: Vec<&str> = row.split('\t').collect();
                let (Some(idx), Some(w), Some(h)) = (
                    f.first().and_then(|s| s.parse::<usize>().ok()),
                    f.get(2).and_then(|s| s.parse::<u16>().ok()),
                    f.get(3).and_then(|s| s.parse::<u16>().ok()),
                ) else {
                    continue;
                };
                let Ok(bytes) = std::fs::read(dump.join(format!("prog-{idx:04}.bin"))) else {
                    continue;
                };
                payloads += 1;

                // Census the block stream independently of the decode, so "it decoded" and
                // "it contained upgrade passes" stay separate claims.
                if let Ok(messages) = progressive::decode_all(&bytes) {
                    for message in &messages {
                        if let ProgressiveMessage::Region(region) = message {
                            for tile in &region.tiles {
                                match tile {
                                    ProgressiveTile::Simple(_) => simple += 1,
                                    ProgressiveTile::First(t) => {
                                        first += 1;
                                        if let Some(q) = t.quality {
                                            qualities.insert(q);
                                        }
                                    }
                                    ProgressiveTile::Upgrade(t) => {
                                        upgrade += 1;
                                        qualities.insert(t.quality);
                                    }
                                }
                            }
                        }
                    }
                }

                if canvas.is_empty() {
                    canvas_w = usize::from(w);
                    canvas_h = usize::from(h);
                    canvas = vec![0; canvas_w * canvas_h * 4];
                    // Which pixels WireToSurface2 ever wrote. Needed for the #172 comparison
                    // below: an unpainted canvas pixel is black, and black is also a perfectly
                    // ordinary desktop pixel, so comparing without the mask would score the
                    // parts neither path touched.
                    painted_mask = vec![false; canvas_w * canvas_h];
                }
                let (cw, ch) = (canvas_w, canvas_h);

                let outcome = decoder.decode(SURFACE_ID, w, h, &bytes, |rect| {
                    rects_painted += 1;
                    painted_px += u64::from(rect.width) * u64::from(rect.height);
                    if rect.width != 64 || rect.height != 64 {
                        clipped_rects += 1;
                    }
                    // The surface the capture was taken against never changes mid-session, so a
                    // rect outside this canvas would be a decoder defect rather than a resize.
                    if usize::from(rect.x) + usize::from(rect.width) > cw
                        || usize::from(rect.y) + usize::from(rect.height) > ch
                    {
                        panic!("painted rect escaped the surface");
                    }
                    for row in 0..usize::from(rect.height) {
                        let src = ((usize::from(rect.src_y) + row) * 64
                            + usize::from(rect.src_x))
                            * 4;
                        let dst_px = (usize::from(rect.y) + row) * cw + usize::from(rect.x);
                        let dst = dst_px * 4;
                        let n = usize::from(rect.width) * 4;
                        canvas[dst..dst + n].copy_from_slice(&rect.tile[src..src + n]);
                        painted_mask[dst_px..dst_px + usize::from(rect.width)].fill(true);
                    }
                });

                match outcome {
                    Ok(o) => {
                        tiles_decoded += o.tiles_decoded;
                        tiles_skipped += o.tiles_skipped;
                        for a in &o.anomalies {
                            *anomalies.entry(format!("{a:?}")).or_default() += 1;
                        }
                        if let Some(e) = &o.fatal {
                            *failures.entry(format!("fatal: {e}")).or_default() += 1;
                        }
                        if let Some(e) = &o.first_error {
                            *failures.entry(format!("tile: {e}")).or_default() += 1;
                        }
                    }
                    Err(e) => *failures.entry(format!("payload: {e}")).or_default() += 1,
                }
            }

            eprintln!(
                "#171 assembly proof: {payloads} WireToSurface2 payloads, surface {canvas_w}x{canvas_h}"
            );
            eprintln!("  TILE_SIMPLE={simple}  TILE_FIRST={first}  TILE_UPGRADE={upgrade}");
            eprintln!("  quality values: {qualities:?}");
            eprintln!(
                "  tiles decoded={tiles_decoded} skipped={tiles_skipped}  \
                 rects painted={rects_painted} (clipped: {clipped_rects})  pixels={painted_px}"
            );
            eprintln!(
                "  store: {} surfaces, {} tiles, {} bytes",
                decoder.live_surfaces(),
                decoder.painted_tiles(),
                decoder.store_bytes()
            );
            for (sig, n) in &anomalies {
                eprintln!("  ORDERING ANOMALY x{n}: {sig}");
            }
            for (sig, n) in &failures {
                eprintln!("  FAILURE x{n}: {sig}");
            }

            assert!(
                payloads > 0,
                "no WireToSurface2 payloads captured — the VM may not have used Progressive"
            );
            assert!(
                failures.is_empty(),
                "the assembled decoder rejected something the real server sent: {failures:?}"
            );
            assert_eq!(
                tiles_skipped, 0,
                "no tile the real server sent may be skipped"
            );
            assert!(tiles_decoded > 0 && rects_painted > 0);
            assert!(
                upgrade > 0,
                "no TILE_UPGRADE at connectionType=MODEM — the refinement half of the codec was \
                 not exercised, so this run proves only the first pass"
            );
            assert!(
                clipped_rects > 0,
                "no tile was clipped by its region's rects — the seam this slice owns was not \
                 exercised, so a green run here would not mean what it looks like"
            );

            // A decode that silently produced garbage looks like a monochrome or barely-painted
            // surface, so both are checked: neither alone rules the other out.
            let total = (canvas_w * canvas_h) as u64;
            let lit = canvas
                .as_chunks::<4>().0.iter()
                .filter(|px| px[..3].iter().any(|&b| b != 0))
                .count() as u64;
            let mut distinct = std::collections::HashSet::new();
            for px in canvas.as_chunks::<4>().0 {
                distinct.insert([px[0], px[1], px[2]]);
                if distinct.len() > 64 {
                    break;
                }
            }
            eprintln!("  lit={lit} of {total}px, {}+ distinct colours", distinct.len());
            assert!(
                distinct.len() > 64,
                "assembled surface is near-monochrome ({} colours) — the decode produced garbage",
                distinct.len()
            );
            assert!(
                lit * 4 >= total,
                "expected at least a quarter of the surface painted, got {lit} of {total}"
            );

            // ---- #172: the live client assembled the same payloads through the core -------
            let fb = machine.framebuffer();
            let (fw, fh) = (usize::from(fb.width()), usize::from(fb.height()));
            let mut live_distinct = std::collections::HashSet::new();
            for px in fb.pixels().as_chunks::<4>().0 {
                live_distinct.insert([px[0], px[1], px[2]]);
                if live_distinct.len() > 64 {
                    break;
                }
            }
            eprintln!(
                "#172 live-path proof: framebuffer {fw}x{fh}, {}+ distinct colours",
                live_distinct.len()
            );
            assert!(
                live_distinct.len() > 64,
                "the live framebuffer is near-monochrome — the wired decoder painted nothing \
                 recognisable, and WireToSurface2 has no other decoder now"
            );

            // ---- what a live/replay pixel diff can and cannot say ------------------------
            //
            // An earlier revision of this test compared the live framebuffer against the canvas
            // above, expecting near-equality because the decoder is shared and only #172's
            // wiring differs. It measured **17-19% agreement**, and the two PPM dumps show why
            // the comparison was ill-posed rather than the wiring broken: the canvas is a
            // WireToSurface2-only *accumulation* that never forgets — it still holds the
            // wallpaper, a Start menu opened and closed 30 seconds ago, and a boot-time overlay
            // — while the live `Surface` receives ClearCodec and WireToSurface1 blits into the
            // same buffer and therefore holds the session's true final screen. The number was
            // the fraction of pixels where WireToSurface2 happened to be the last writer, which
            // is a property of the *server's* codec scheduling and not of this client.
            //
            // ADR-0008's Amendment names exactly this: a measurement that cannot resolve its
            // own effect is indistinguishable from one that found nothing. Recorded rather than deleted, because the comparison is
            // the obvious thing to reach for and re-deriving why it does not work costs another
            // 70-second run. **It would become well-posed** if the replay were driven through a
            // `GraphicsProcessor` rather than onto a bare canvas, so that both sides saw every
            // codec in arrival order; that needs a core-side replay seam which does not exist.
            //
            // What survives is well-posed and is the claim #172 actually makes: the live client
            // paints a real desktop over a WireToSurface2 path that now has **no other decoder**.
            // Before #172 the same assertion in
            // `egfx_graphics_pipeline_renders_the_desktop_against_real_vm` was carried by
            // ClearCodec and WireToSurface1; the counts printed above are what say this run
            // exercised Progressive at all, and `clipped_rects > 0` that it exercised the seam.
            let total_px = u64::from(fb.width()) * u64::from(fb.height());
            let lit_px = fb
                .pixels()
                .as_chunks::<4>().0.iter()
                .filter(|px| px[..3].iter().any(|&b| b != 0))
                .count() as u64;
            eprintln!("  live framebuffer: lit={lit_px} of {total_px}px");
            // A blank-screen detector, and the *second* one — `live_distinct > 64` above is the
            // same claim and is the robust half. This one is an absolute floor, deliberately,
            // and the story of why is worth the paragraph (#198).
            //
            // It used to read `lit_px * 8 >= total_px`: an eighth of the screen, calibrated
            // against a measured 204 054 of 1 024 000 (19.9%). **That measurement included a
            // wallpaper, and this test forbids one.** `connectionType = MODEM` is required here
            // (see the doc comment: LAN sends zero upgrade passes), and the server reads the
            // connection type as an experience setting and strips the wallpaper — measured three
            // ways in one probe, same account, same session: MODEM + `performanceFlags = 0` →
            // 10 322 lit; **LAN + 0 → 1 023 477**; MODEM + 0x7 → 11 574. The flags are ignored;
            // the connection type decides. So `performance_flags = 0` above does *not* turn the
            // wallpaper on, whatever it used to claim, and an eighth of the screen was
            // unreachable by construction.
            //
            // It passed for a long time anyway, on **borrowed pixels**: while the harness
            // teardown was unreliable the Windows session survived between tests, so this one
            // reattached to a desktop another test's session had already painted — wallpaper
            // included. #198 made teardown reliable, every test now gets a fresh logon, and the
            // borrowing stopped. A correctness proof was resting on another test's leftovers.
            //
            // What MODEM does leave is the desktop furniture: icons, taskbar, clock. Measured
            // across five runs it is 7 253 / 7 325 / 7 355 / 7 415 / 7 448 — stable to within
            // 3%. The floor is set well below that and infinitely above a blank screen, which
            // is 0. It is not a coverage target and never was; the `> 64 distinct colours`
            // assertion above is what would catch a decoder painting garbage.
            /// Non-black pixels a MODEM desktop shows with no wallpaper: icons, taskbar,
            /// clock. Measured 7 253–7 448 across five runs; a blank screen is 0.
            const LIVE_FURNITURE_FLOOR: u64 = 2_000;

            // The dump comes *before* the assertion it is evidence for. It used to come
            // after, so the one run that needed the screenshot was the one run that never
            // wrote it — the same defect as the teardown's single fixed PPM path, and it cost
            // two diagnoses in this issue alone.
            let live_path = std::env::temp_dir().join("justrdp-172-live-framebuffer.ppm");
            let mut live_ppm = format!("P6\n{fw} {fh}\n255\n").into_bytes();
            for px in fb.pixels().as_chunks::<4>().0 {
                live_ppm.extend_from_slice(&px[..3]);
            }
            std::fs::write(&live_path, live_ppm).expect("write the live dump");
            eprintln!("live framebuffer dump: {}", live_path.display());
            assert!(
                lit_px >= LIVE_FURNITURE_FLOOR,
                "the live framebuffer is barely painted ({lit_px} of {total_px}, floor \
                 {LIVE_FURNITURE_FLOOR}) — a desktop whose only WireToSurface2 decoder is the \
                 self-owned one should not be blank; dumped to {}",
                live_path.display()
            );

            let path = std::env::temp_dir().join("justrdp-171-progressive-assembly.ppm");
            let mut ppm = format!("P6\n{canvas_w} {canvas_h}\n255\n").into_bytes();
            for px in canvas.as_chunks::<4>().0 {
                ppm.extend_from_slice(&px[..3]);
            }
            std::fs::write(&path, ppm).expect("write the visual dump");
            eprintln!("visual dump for confirmation: {}", path.display());

        })
        .await;
    }

    /// Real-VM acceptance for #356: a resize at 150 percent is honoured. PowerShell reads the
    /// primary monitor's effective DPI, per-monitor aware, and copies it; the host reads it over
    /// the clipboard before and after a Monitor Layout carrying `DesktopScaleFactor` 150.
    #[tokio::test]
    #[ignore = "requires the live RDP test VM at 192.168.136.136:3389 and JUSTRDP_TEST_* env vars"]
    async fn a_resize_at_150_percent_changes_the_server_dpi_on_the_real_vm() {
        use justrdp::cliprdr::{self, Clipboard, ClipboardOutput};
        use justrdp::{DeviceScaleFactor, ResizeRequest};
        use justrdp_pdu::cliprdr::{CF_UNICODETEXT, decode_unicode_text};
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::sync::{Arc, Mutex};

        /// Defines `d`, which copies `dpi=<x>` for the monitor at the origin.
        const DEFINE: &str = "Add-Type -Namespace W -Name U -MemberDefinition '\
            [DllImport(\"user32.dll\")] public static extern \
            IntPtr SetThreadDpiAwarenessContext(IntPtr c);\
            [DllImport(\"user32.dll\")] public static extern \
            IntPtr MonitorFromPoint(long p, uint f);\
            [DllImport(\"shcore.dll\")] public static extern \
            int GetDpiForMonitor(IntPtr m, int t, out uint x, out uint y);';\
            function d{[W.U]::SetThreadDpiAwarenessContext([IntPtr]-4)|out-null;\
            $x=0;$y=0;[W.U]::GetDpiForMonitor([W.U]::MonitorFromPoint(0,1),0,[ref]$x,[ref]$y)|out-null;\
            Set-Clipboard \"dpi=$x\"}";
        const TARGET: (u16, u16) = (1280, 1024);

        with_vm_session(|vm| async move {
            let mut config = legacy_graphics_config();
            config.channels = vec![
                cliprdr::channel_def(),
                gcc::ChannelDef::new("drdynvc", gcc::CHANNEL_OPTION_INITIALIZED).unwrap(),
            ];
            let session_capabilities = config.capabilities.clone();
            let outcome = vm.connect(config).await;
            let channel = outcome
                .mcs
                .static_channels
                .iter()
                .find(|c| c.name == "cliprdr")
                .expect("the VM grants cliprdr")
                .id;
            let session_config = session_config_from(&outcome, session_capabilities);
            let desktop = session_config.desktop_size;
            assert_ne!(desktop, TARGET, "the resize must change the size");
            let mut machine = SessionStateMachine::new(session_config, outcome.activation.leftover)
                .expect("the test desktop size is within MAX_DESKTOP_DIM");
            let mut stream = outcome.stream;

            let (commands_tx, mut commands) = tokio::sync::mpsc::channel(64);
            let cancel = CancellationToken::new();
            let frames = Arc::new(AtomicUsize::new(0));
            let clipboard = Arc::new(Mutex::new(Clipboard::new()));
            let handshake_done = Arc::new(AtomicBool::new(false));
            let display_ready = Arc::new(AtomicBool::new(false));
            let resized = Arc::new(AtomicBool::new(false));
            let (texts_tx, mut texts) = tokio::sync::mpsc::unbounded_channel::<Option<String>>();

            let (input_tx, mut input_rx) = tokio::sync::mpsc::channel::<Vec<InputEvent>>(64);
            {
                let commands_tx = commands_tx.clone();
                tokio::spawn(async move {
                    while let Some(events) = input_rx.recv().await {
                        if commands_tx
                            .send(SessionCommand::Input(events))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                });
            }

            let driver = {
                let (frames, cancel, handshake_done, display_ready, resized) = (
                    frames.clone(),
                    cancel.clone(),
                    handshake_done.clone(),
                    display_ready.clone(),
                    resized.clone(),
                );
                let commands_tx = commands_tx.clone();
                tokio::spawn(async move {
                    let result = async {
                        vm::await_desktop(&frames, vm::DESKTOP_DEADLINE).await?;
                        let start = tokio::time::Instant::now();
                        while !handshake_done.load(Ordering::SeqCst)
                            || !display_ready.load(Ordering::SeqCst)
                        {
                            if start.elapsed() > Duration::from_secs(30) {
                                return Err(
                                    "the clipboard or Display Control never came up".to_string()
                                );
                            }
                            tokio::time::sleep(Duration::from_millis(100)).await;
                        }
                        let enter = {
                            let key = justrdp::input::scancode_from_windows_vk(0x0D).unwrap();
                            vec![key.press(), key.release()]
                        };
                        let type_line = |line: &str| {
                            let (input_tx, enter, line) =
                                (input_tx.clone(), enter.clone(), line.to_string());
                            async move {
                                vm::type_ascii(&input_tx, &vm::console_line(&line)).await?;
                                input_tx
                                    .send(enter)
                                    .await
                                    .map_err(|_| "the session closed".to_string())
                            }
                        };
                        async fn next_dpi(
                            texts: &mut tokio::sync::mpsc::UnboundedReceiver<Option<String>>,
                        ) -> Result<String, String> {
                            loop {
                                let text =
                                    tokio::time::timeout(Duration::from_secs(60), texts.recv())
                                        .await
                                        .map_err(|_| {
                                            "no DPI reached the host within 60 s".to_string()
                                        })?
                                        .ok_or_else(|| "the session closed".to_string())?
                                        .ok_or_else(|| {
                                            "the server failed the request".to_string()
                                        })?;
                                if let Some(dpi) = text.strip_prefix("dpi=") {
                                    return Ok(dpi.trim().to_string());
                                }
                            }
                        }

                        vm::start_menu_run(&input_tx, &frames, desktop, "powershell").await?;
                        vm::await_desktop(&frames, vm::MENU_DEADLINE).await?;
                        type_line(DEFINE).await?;
                        vm::await_desktop(&frames, vm::MENU_DEADLINE).await?;
                        type_line("d").await?;
                        let before = next_dpi(&mut texts).await?;

                        let request = ResizeRequest::new(TARGET.0, TARGET.1)
                            .with_scale(150, DeviceScaleFactor::Percent100);
                        commands_tx
                            .send(SessionCommand::Resize(request))
                            .await
                            .map_err(|_| "the session closed".to_string())?;
                        let start = tokio::time::Instant::now();
                        while !resized.load(Ordering::SeqCst) {
                            if start.elapsed() > Duration::from_secs(30) {
                                return Err("no full frame at the new size within 30 s".to_string());
                            }
                            tokio::time::sleep(Duration::from_millis(100)).await;
                        }
                        vm::await_desktop(&frames, vm::DESKTOP_DEADLINE).await?;
                        type_line("d").await?;
                        let after = next_dpi(&mut texts).await?;
                        vm::await_desktop(&frames, vm::MENU_DEADLINE).await?;
                        Ok((before, after))
                    }
                    .await;
                    cancel.cancel();
                    result
                })
            };

            let frames_in_sink = frames.clone();
            let resized_in_sink = resized.clone();
            let ended = tokio::time::timeout(
                Duration::from_secs(240),
                run_session_with_commands(
                    &mut stream,
                    &mut machine,
                    |frame, _| {
                        frames_in_sink.fetch_add(1, Ordering::SeqCst);
                        if (frame.x, frame.y, frame.width, frame.height)
                            == (0, 0, TARGET.0, TARGET.1)
                        {
                            resized_in_sink.store(true, Ordering::SeqCst);
                        }
                    },
                    |_| {},
                    |event| match event {
                        SessionEvent::DisplayControlReady => {
                            display_ready.store(true, Ordering::SeqCst);
                        }
                        SessionEvent::ChannelData { channel: on, data } => {
                            assert_eq!(on, channel, "only cliprdr is a host channel");
                            let mut clipboard = clipboard.lock().unwrap();
                            let outputs = clipboard
                                .process(&data)
                                .expect("the VM's clipboard message decodes");
                            let send = |data: Vec<u8>| {
                                commands_tx
                                    .try_send(SessionCommand::ChannelData { channel, data })
                                    .expect("the command queue has room")
                            };
                            for output in outputs {
                                match output {
                                    ClipboardOutput::Send(data) => send(data),
                                    ClipboardOutput::FormatListResponse { .. } => {
                                        handshake_done.store(true, Ordering::SeqCst);
                                    }
                                    ClipboardOutput::RemoteFormatList(formats) => {
                                        if formats.iter().any(|f| f.id == CF_UNICODETEXT)
                                            && let Ok(request) = clipboard.request(CF_UNICODETEXT)
                                        {
                                            send(request);
                                        }
                                    }
                                    ClipboardOutput::FormatData { data, .. } => {
                                        let _ =
                                            texts_tx.send(data.map(|d| decode_unicode_text(&d)));
                                    }
                                    other => panic!("nothing else was asked for: {other:?}"),
                                }
                            }
                        }
                        _ => {}
                    },
                    &mut commands,
                    &cancel,
                ),
            )
            .await;
            let driven = driver.await.expect("the driver task");
            ended
                .expect("the session ended within 240 s")
                .expect("the session ran without a protocol failure");
            let (before, after) = driven.expect("the desktop was driven");
            eprintln!("#356: effective DPI {before} before, {after} after the 150% resize");
            assert_eq!(
                (before.as_str(), after.as_str()),
                ("96", "144"),
                "150 percent is 144 DPI"
            );
        })
        .await
    }

    /// Real-VM acceptance test for slice-8: drdynvc + Display Control resize. Connect with
    /// the `drdynvc` static channel (EGFX gate flag deliberately **off**, so graphics stay on
    /// the proven bitmap path), wait for the server to negotiate drdynvc caps, create the
    /// Display Control channel and send its caps (surfaced as `DisplayControlReady`), then
    /// request a resize to a different resolution. The server answers with the
    /// Deactivation–Reactivation cycle; the test passes when the full-screen re-emit arrives
    /// at the new size and the framebuffer matches.
    ///
    /// Six PDU **milestones** (issue #8's logging criterion) are asserted through the core's
    /// tracing targets — `rdp_drdynvc` (caps/create), `rdp_displaycontrol_caps`,
    /// `rdp_displaycontrol_resize`, `rdp_deactivate_all`, `rdp_demand_active`,
    /// `rdp_font_map` — visible with `--nocapture`.
    ///
    /// The reactivation itself is then asserted **in order**, reply by reply: from the resize
    /// request through `rdp_deactivate_all`, `rdp_demand_active`, the four server replies as
    /// `rdp_finalization` with `leg="reactivation"` (Synchronize, Control Cooperate, Control
    /// Granted Control, Font Map; #429), to `rdp_font_map`. Until #429 the three replies before
    /// the Font Map had no record on this leg, so the test could name six milestones out of
    /// nine PDUs and not their order.
    #[tokio::test]
    #[traced_test]
    #[ignore = "requires the live RDP test VM at 192.168.136.136:3389 and JUSTRDP_TEST_* env vars"]
    async fn display_control_resize_against_real_vm() {
        with_vm_session(|vm| async move {
            use std::sync::Arc;
            use std::sync::atomic::{AtomicBool, Ordering};

            let mut config = legacy_graphics_config();
            config
                .channels
                .push(gcc::ChannelDef::new("drdynvc", gcc::CHANNEL_OPTION_INITIALIZED).unwrap());
            let session_capabilities = config.capabilities.clone();
            let initial_size = (config.core.desktop_width, config.core.desktop_height);
            let target = if initial_size == (1024, 768) {
                (1280, 1024)
            } else {
                (1024, 768)
            };

            let outcome = vm.connect(config).await;
            // The cliprdr channel `legacy_graphics_config` asks for: Windows 11 and WS2008 R2
            // send their Clipboard Capabilities on it during the resize (#525).
            let cliprdr = outcome
                .mcs
                .static_channels
                .iter()
                .find(|c| c.name == "cliprdr")
                .map(|c| c.id);
            let session_config = session_config_from(&outcome, session_capabilities);
            let connect_input_flags = session_config.server.input_flags;
            assert!(
                session_config.drdynvc_channel_id.is_some(),
                "the VM should grant the drdynvc static channel; granted: {:?}",
                outcome.mcs.static_channels
            );
            let mut machine = SessionStateMachine::new(session_config, outcome.activation.leftover)
                .expect("the test desktop size is within MAX_DESKTOP_DIM");
            let mut stream = outcome.stream;

            let (tx, mut commands) = tokio::sync::mpsc::channel(4);
            let cancel = CancellationToken::new();
            let ready_seen = Arc::new(AtomicBool::new(false));
            let resized_seen = Arc::new(AtomicBool::new(false));
            // The Deactivation the resize opens (#442), in the order the host heard it.
            let window: Arc<std::sync::Mutex<Vec<&'static str>>> = Arc::default();
            let window_in_event = window.clone();
            // The Server Announcement `SessionEvent::Reactivated` carried (#449).
            let reactivated_with: Arc<std::sync::Mutex<Option<justrdp::ServerAnnouncement>>> =
                Arc::default();
            let reactivated_with_in_event = reactivated_with.clone();

            let ready_in_event = ready_seen.clone();
            let (mut logged_on, mut resize_sent) = (false, false);
            let on_event = move |event: SessionEvent| {
                // Strict about everything but the logon notification. This was an `assert_eq!`
                // against `DisplayControlReady` alone until #304 added `SaveSessionInfo`, which
                // every logon sends one or two of — the first real-VM run after #304 panicked
                // here on it. The strictness is kept rather than dropped: an event this flow
                // has no reason to produce is still a failure.
                match event {
                    SessionEvent::DisplayControlReady => {
                        eprintln!(
                            "milestone: DisplayControlReady (drdynvc caps + create + EDISP caps                              done)"
                        );
                        ready_in_event.store(true, Ordering::SeqCst);
                    }
                    // Windows 11 takes a Monitor Layout sent before the logon is announced and
                    // never applies it (#525), so the resize waits for the logon too.
                    SessionEvent::SaveSessionInfo(_) => logged_on = true,
                    SessionEvent::ChannelData { channel, .. } if Some(channel) == cliprdr => {
                        return;
                    }
                    // A Shift tap sent inside the window: the machine must drop it.
                    SessionEvent::Deactivated => {
                        window_in_event.lock().unwrap().push("deactivated");
                        tx.try_send(SessionCommand::Input(tap(0x10)))
                            .expect("queue the input sent during the Deactivation");
                        return;
                    }
                    SessionEvent::Reactivated(server) => {
                        window_in_event.lock().unwrap().push("reactivated");
                        *reactivated_with_in_event.lock().unwrap() = Some(server);
                        return;
                    }
                    other => panic!("unexpected session event during resize: {other:?}"),
                }
                if resize_sent || !logged_on || !ready_in_event.load(Ordering::SeqCst) {
                    return;
                }
                resize_sent = true;
                tx.try_send(SessionCommand::Resize(ResizeRequest::new(
                    target.0, target.1,
                )))
                .expect("queue the resize command");
                eprintln!(
                    "milestone: Monitor Layout resize to {}x{} queued",
                    target.0, target.1
                );
            };
            let resized_in_sink = resized_seen.clone();
            let canceller = cancel.clone();
            let on_frame = move |frame: &FrameUpdate, _fb: &Framebuffer| {
                if (frame.width, frame.height) == target && (frame.x, frame.y) == (0, 0) {
                    // The post-reactivation full-screen re-emit at the new size.
                    eprintln!(
                        "milestone: reactivation complete, full frame at {}x{}",
                        frame.width, frame.height
                    );
                    resized_in_sink.store(true, Ordering::SeqCst);
                    canceller.cancel();
                }
            };

            let result = tokio::time::timeout(
                Duration::from_secs(30),
                run_session_with_commands(
                    &mut stream,
                    &mut machine,
                    on_frame,
                    |_| {},
                    on_event,
                    &mut commands,
                    &cancel,
                ),
            )
            .await
            .expect("resize cycle should complete well within the window");
            result.expect("session failed during the resize cycle");

            assert!(
                ready_seen.load(Ordering::SeqCst),
                "DisplayControlReady never fired"
            );
            assert!(
                resized_seen.load(Ordering::SeqCst),
                "no full-screen frame at the new size"
            );
            assert_eq!(
                *window.lock().unwrap(),
                ["deactivated", "reactivated"],
                "the host hears one Deactivation, opened and closed"
            );
            // The same Input set at connect and after the resize (#443): 0x0375 on WS2019,
            // 0x03F5 on Windows 11 (#525).
            let server = reactivated_with
                .lock()
                .unwrap()
                .expect("Reactivated carries the announcement");
            assert_eq!(server.input_flags, connect_input_flags, "{server:?}");
            assert!(
                logs_contain("input dropped during a Deactivation"),
                "the Shift tap sent inside the Deactivation went out"
            );
            let fb = machine.framebuffer();
            assert_eq!(
                (fb.width(), fb.height()),
                target,
                "framebuffer was not rebuilt at the negotiated size"
            );

            // The wire sequence, as observed PDUs (issue #8: "log the sequence of PDU types
            // exchanged") — each milestone must have actually been seen on the wire, not
            // inferred from pixels.
            for (target_name, what) in [
                ("rdp_drdynvc", "DYNVC capabilities/create traffic"),
                ("rdp_displaycontrol_caps", "DISPLAYCONTROL_CAPS"),
                ("rdp_displaycontrol_resize", "Monitor Layout resize request"),
                ("rdp_deactivate_all", "DeactivateAll"),
                ("rdp_demand_active", "Demand Active"),
                ("rdp_font_map", "Font Map (reactivation complete)"),
            ] {
                assert!(
                    logs_contain(target_name),
                    "{what} was never logged ({target_name})"
                );
            }
            // The reactivation in wire order (#429). `leg` keeps the connect leg's records, which
            // this process emitted first, from satisfying the reactivation entries.
            logs_assert(|lines: &[&str]| {
                let leg = "leg=\"reactivation\"";
                records_in_order(
                    lines,
                    &[
                        ("rdp_displaycontrol_resize", &[]),
                        ("rdp_deactivate_all", &[]),
                        ("rdp_demand_active", &[]),
                        ("rdp_finalization", &[leg, "reply=\"synchronize\""]),
                        (
                            "rdp_finalization",
                            &[leg, "reply=\"control\"", "action=0x0004"],
                        ),
                        (
                            "rdp_finalization",
                            &[leg, "reply=\"control\"", "action=0x0002"],
                        ),
                        ("rdp_finalization", &[leg, "reply=\"font-map\""]),
                        ("rdp_font_map", &[]),
                    ],
                )
            });
            eprintln!(
                "PDU milestones asserted: DYNVC caps → create → EDISP caps → Monitor Layout → \
             DeactivateAll → Demand Active → Synchronize → Control(Cooperate) → \
             Control(GrantedControl) → Font Map, the reactivation in order."
            );
            eprintln!(
                "resize verified: {}x{} → {}x{}",
                initial_size.0,
                initial_size.1,
                fb.width(),
                fb.height()
            );
        })
        .await
    }

    /// Queue one press+release pair for the key a Windows VK maps to.
    fn tap(vk: u16) -> Vec<InputEvent> {
        let sc = justrdp::input::scancode_from_windows_vk(vk)
            .unwrap_or_else(|| panic!("VK {vk:#04x} should map to a set-1 scancode"));
        vec![sc.press(), sc.release()]
    }

    /// Real-VM acceptance (issue #228): the client asks the server to end
    /// the session, and the server's **refusal arrives as a typed output** rather than as
    /// nothing at all.
    ///
    /// The assertion was known before this test was written, which is unusual and worth saying:
    /// #198 probed this path with a throwaway build and Windows Server 2019 answered
    /// `PDUTYPE2_SHUTDOWN_DENIED` on a **clean** desktop — nothing open, nothing unsaved — with
    /// the session still alive 30 s later. The build plan of the time had guessed *"Denied
    /// (typical)"* long before either; this pins it for this server
    /// (`docs/map/territory/session-loop-dispatch.md`).
    ///
    /// So what is under test is not *whether* the server grants it. It is that we can ask at
    /// all (the send path, byte-identical to the frame that probe put on the wire — see
    /// `request_shutdown_encodes_the_frame_the_vm_answered`), and that the answer is
    /// distinguishable from silence. Before #228 this `pduType2` fell into the catch-all arm
    /// — skipped with its cursor unread, not decoded (#252) — so a host asking for a shutdown
    /// and a host asking for nothing looked identical from the outside.
    ///
    /// The session surviving is asserted too, and it is not padding: a *grant* would end the
    /// session, so "denied **and** still running" is the pair that says the server understood
    /// the request rather than dropping the connection for an unrelated reason.
    #[tokio::test]
    #[ignore = "requires the live RDP test VM at 192.168.136.136:3389 and JUSTRDP_TEST_* env vars"]
    async fn a_shutdown_request_is_denied_by_the_real_vm() {
        with_vm_session(|vm| async move {
            use std::sync::Arc;
            use std::sync::atomic::{AtomicBool, Ordering};

            let config = legacy_graphics_config();
            let session_capabilities = config.capabilities.clone();
            let outcome = vm.connect(config).await;
            let mut machine = SessionStateMachine::new(
                session_config_from(&outcome, session_capabilities),
                outcome.activation.leftover,
            )
            .expect("the test desktop size is within MAX_DESKTOP_DIM");
            let mut stream = outcome.stream;

            let denied = Arc::new(AtomicBool::new(false));
            let denied_in_sink = denied.clone();
            let (tx, mut rx) = tokio::sync::mpsc::channel::<SessionCommand>(4);
            let cancel = CancellationToken::new();
            let stop = cancel.clone();

            tokio::spawn(async move {
                // Ask once the session has settled, so a refusal cannot be confused with the
                // server still finishing the connect burst.
                tokio::time::sleep(Duration::from_secs(4)).await;
                let _ = tx.send(SessionCommand::Shutdown).await;
                tokio::time::sleep(Duration::from_secs(10)).await;
                stop.cancel();
            });

            let ended = tokio::time::timeout(
                Duration::from_secs(60),
                run_session_with_commands(
                    &mut stream,
                    &mut machine,
                    |_, _| {},
                    |_| {},
                    |event| {
                        if event == SessionEvent::ShutdownDenied {
                            denied_in_sink.store(true, Ordering::SeqCst);
                        }
                    },
                    &mut rx,
                    &cancel,
                ),
            )
            .await
            .expect("the session loop should return on cancel, not hang");

            assert!(
                denied.load(Ordering::SeqCst),
                "the server answered the shutdown request with neither a refusal nor a \
                 disconnect — before #228 that was indistinguishable from never asking"
            );
            // The cancel is what ended the loop, i.e. the session outlived the refusal. A
            // granted shutdown would have closed it first and this would be a server-attributed
            // disconnect instead.
            let reason = ended.expect("the cancelled session ends cleanly");
            eprintln!("shutdown request → denied; session ended by cancel as {reason:?}");
        })
        .await
    }

    #[derive(Debug)]
    struct WithheldAcknowledgements {
        stalled_at: usize,
        while_withheld: usize,
        updates_while_withheld: usize,
        after_acknowledging: usize,
        timeline: Vec<(&'static str, Duration)>,
    }

    #[tokio::test]
    #[ignore = "requires the live RDP test VM at 192.168.136.136:3389 and JUSTRDP_TEST_* env vars"]
    async fn withheld_frame_acknowledgements_stop_the_server_on_the_real_vm() {
        use std::sync::Mutex;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        with_vm_session(|vm| async move {
            let config = test_config();
            let session_capabilities = config.capabilities.clone();
            let outcome = vm.connect(config).await;
            let mut session_config = session_config_from(&outcome, session_capabilities);
            session_config.egfx = justrdp::EgfxConfig {
                frame_acknowledgement: justrdp::EgfxFrameAcknowledgement::Host,
                ..justrdp::EgfxConfig::default()
            };
            let desktop = session_config.desktop_size;
            let mut machine = SessionStateMachine::new(session_config, outcome.activation.leftover)
                .expect("the test desktop size is within MAX_DESKTOP_DIM");
            let mut stream = outcome.stream;

            let ended: Arc<Mutex<Vec<u32>>> = Arc::default();
            let acknowledging = Arc::new(AtomicBool::new(false));
            let started = tokio::time::Instant::now();
            let session_over: Arc<Mutex<Option<Duration>>> = Arc::default();
            let updates = Arc::new(AtomicUsize::new(0));
            let (tx, mut rx) = tokio::sync::mpsc::channel::<SessionCommand>(4096);
            let cancel = CancellationToken::new();
            let stop = cancel.clone();
            let driver = {
                let (ended, acknowledging, updates, tx, session_over) = (
                    ended.clone(),
                    acknowledging.clone(),
                    updates.clone(),
                    tx.clone(),
                    session_over.clone(),
                );
                tokio::spawn(async move {
                    let (x, y) = (24u16, desktop.1.saturating_sub(20));
                    let click = SessionCommand::Input(
                        [
                            justrdp_pdu::input::PTRFLAGS_MOVE,
                            justrdp_pdu::input::PTRFLAGS_DOWN
                                | justrdp_pdu::input::PTRFLAGS_BUTTON1,
                            justrdp_pdu::input::PTRFLAGS_BUTTON1,
                        ]
                        .into_iter()
                        .map(|flags| InputEvent::Mouse {
                            flags,
                            wheel_units: 0,
                            x,
                            y,
                        })
                        .collect(),
                    );
                    let count = || ended.lock().unwrap().len();
                    let mut timeline = Vec::new();
                    let alive = |step: &'static str| match *session_over.lock().unwrap() {
                        Some(at) => Err(format!(
                            "the server ended the session at {at:?}, before \"{step}\" ended at \
                             {:?}, with {} frames ended",
                            started.elapsed(),
                            count()
                        )),
                        None => Ok(()),
                    };
                    let clicking = |seconds: u64| {
                        let (tx, click) = (tx.clone(), click.clone());
                        async move {
                            for _ in 0..seconds {
                                tx.send(click.clone())
                                    .await
                                    .expect("the session loop is running");
                                tokio::time::sleep(Duration::from_secs(1)).await;
                            }
                        }
                    };

                    let mut stalled_at = None;
                    let (mut last, mut quiet) = (0, 0);
                    for _ in 0..90 {
                        clicking(1).await;
                        let now = count();
                        if now == last && now > 0 {
                            quiet += 1;
                            if quiet == 8 {
                                stalled_at = Some(now);
                                break;
                            }
                        } else {
                            quiet = 0;
                        }
                        last = now;
                    }
                    let Some(stalled_at) = stalled_at else {
                        stop.cancel();
                        return Err(format!(
                            "the server never stopped: {} frames ended unacknowledged in 90 s",
                            count()
                        ));
                    };
                    alive("the stop")?;
                    timeline.push(("stopped", started.elapsed()));

                    let (before, updates_before) = (count(), updates.load(Ordering::SeqCst));
                    clicking(10).await;
                    let while_withheld = count() - before;
                    let updates_while_withheld = updates.load(Ordering::SeqCst) - updates_before;
                    alive("10 s more withheld")?;
                    timeline.push(("withheld 10 s more", started.elapsed()));

                    let withheld = ended.lock().unwrap().clone();
                    acknowledging.store(true, Ordering::SeqCst);
                    for frame_id in withheld {
                        tx.send(SessionCommand::AcknowledgeFrame { frame_id })
                            .await
                            .expect("the session loop is running");
                    }
                    timeline.push(("acknowledged", started.elapsed()));
                    let before = count();
                    clicking(15).await;
                    let after_acknowledging = count() - before;
                    alive("15 s after acknowledging")?;
                    timeline.push(("15 s after acknowledging", started.elapsed()));

                    tx.send(SessionCommand::Input(tap(0x1B)))
                        .await
                        .expect("the session loop is running");
                    tokio::time::sleep(Duration::from_secs(3)).await;
                    stop.cancel();
                    Ok(WithheldAcknowledgements {
                        stalled_at,
                        while_withheld,
                        updates_while_withheld,
                        after_acknowledging,
                        timeline,
                    })
                })
            };

            let ended_in_sink = ended.clone();
            let over_in_session = session_over.clone();
            let session = tokio::time::timeout(Duration::from_secs(240), async {
                let ended = run_session_with_commands(
                    &mut stream,
                    &mut machine,
                    |_, _| {
                        updates.fetch_add(1, Ordering::SeqCst);
                    },
                    |_| {},
                    |event| {
                        if let SessionEvent::GraphicsFrameEnded { frame_id } = event {
                            ended_in_sink.lock().unwrap().push(frame_id);
                            if acknowledging.load(Ordering::SeqCst) {
                                tx.try_send(SessionCommand::AcknowledgeFrame { frame_id })
                                    .expect("the command queue has room");
                            }
                        }
                    },
                    &mut rx,
                    &cancel,
                )
                .await;
                *over_in_session.lock().unwrap() = Some(started.elapsed());
                ended
            })
            .await
            .expect("the session loop should return on cancel, not hang");
            let run = driver
                .await
                .expect("the driver task")
                .unwrap_or_else(|why| panic!("#683: {why}"));
            eprintln!(
                "#683: the server stopped at {} unacknowledged frames; timeline {:?}; {run:?}",
                run.stalled_at, run.timeline
            );
            session.expect("the cancelled session ends cleanly");
            assert_eq!(
                (run.while_withheld, run.updates_while_withheld),
                (0, 0),
                "a frame ended, or pixels arrived, while every acknowledgement was withheld: \
                 {run:?}"
            );
            assert!(
                run.after_acknowledging > 0,
                "acknowledging the withheld frames did not resume the stream: {run:?}"
            );
        })
        .await
    }

    /// What [`output_control_on_the_vm`] saw.
    #[derive(Debug)]
    struct OutputControlRun {
        /// Frames that arrived while output was suppressed and the Start menu was clicked open.
        while_suppressed: usize,
        /// The rectangles that arrived within 10 s of resuming output.
        after_resume: Vec<FrameUpdate>,
        /// The desktop the session ran at.
        desktop: (u16, u16),
        /// The rectangles that arrived within 10 s of the Refresh Rect.
        after_refresh: Vec<FrameUpdate>,
    }

    /// The area [`output_control_on_the_vm`] asks the server to redraw.
    const REFRESHED: FrameUpdate = FrameUpdate {
        x: 0,
        y: 0,
        width: 256,
        height: 256,
    };

    /// Connect with `config`, prove the shell answers a Start click, then suppress output,
    /// click Start again, resume, close the menu, and ask for [`REFRESHED`] to be redrawn.
    async fn output_control_on_the_vm(vm: vm::Vm, config: ConnectConfig) -> OutputControlRun {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::{Arc, Mutex};

        let session_capabilities = config.capabilities.clone();
        let outcome = vm.connect(config).await;
        let desktop = outcome.activation.desktop_size;
        let session_config = session_config_from(&outcome, session_capabilities);
        assert!(
            session_config.server.refresh_rect && session_config.server.suppress_output,
            "the server's General set announced neither or only one of Refresh Rect / Suppress \
             Output: {session_config:?}"
        );
        let mut machine = SessionStateMachine::new(session_config, outcome.activation.leftover)
            .expect("the test desktop size is within MAX_DESKTOP_DIM");
        let mut stream = outcome.stream;

        let frames = Arc::new(AtomicUsize::new(0));
        let rects: Arc<Mutex<Vec<FrameUpdate>>> = Arc::default();
        let (frames_in_sink, rects_in_sink) = (frames.clone(), rects.clone());
        let (tx, mut rx) = tokio::sync::mpsc::channel::<SessionCommand>(8);
        let cancel = CancellationToken::new();
        let stop = cancel.clone();

        let driver = tokio::spawn(async move {
            let send = |command| {
                let tx = tx.clone();
                async move { tx.send(command).await.expect("the session loop is running") }
            };
            let (x, y) = (24u16, desktop.1.saturating_sub(20));
            let click = SessionCommand::Input(
                [
                    justrdp_pdu::input::PTRFLAGS_MOVE,
                    justrdp_pdu::input::PTRFLAGS_DOWN | justrdp_pdu::input::PTRFLAGS_BUTTON1,
                    justrdp_pdu::input::PTRFLAGS_BUTTON1,
                ]
                .into_iter()
                .map(|flags| InputEvent::Mouse {
                    flags,
                    wheel_units: 0,
                    x,
                    y,
                })
                .collect(),
            );
            let esc = SessionCommand::Input(tap(0x1B));
            vm::await_desktop(&frames, vm::DESKTOP_DEADLINE)
                .await
                .expect("the desktop paints");

            // The shell is up: a Start click repaints. Without this, a click that drew nothing
            // while suppressed would prove nothing.
            let mut shell_up = false;
            for _ in 0..6 {
                let before = frames.load(Ordering::SeqCst);
                send(click.clone()).await;
                tokio::time::sleep(Duration::from_secs(5)).await;
                if frames.load(Ordering::SeqCst) > before {
                    shell_up = true;
                    break;
                }
            }
            assert!(
                shell_up,
                "the Start button never drew — the shell is not up"
            );
            send(esc.clone()).await;
            vm::await_desktop(&frames, vm::MENU_DEADLINE)
                .await
                .expect("the desktop settles once the menu closes");

            send(SessionCommand::SuppressOutput).await;
            tokio::time::sleep(Duration::from_secs(1)).await;
            let before = frames.load(Ordering::SeqCst);
            send(click.clone()).await;
            tokio::time::sleep(Duration::from_secs(5)).await;
            let while_suppressed = frames.load(Ordering::SeqCst) - before;

            let before = rects.lock().unwrap().len();
            send(SessionCommand::ResumeOutput).await;
            tokio::time::sleep(Duration::from_secs(10)).await;
            let after_resume = rects.lock().unwrap()[before..].to_vec();

            send(esc).await;
            vm::await_desktop(&frames, vm::MENU_DEADLINE)
                .await
                .expect("the desktop settles once the menu closes");
            let before = rects.lock().unwrap().len();
            send(SessionCommand::RefreshRect(vec![REFRESHED])).await;
            tokio::time::sleep(Duration::from_secs(10)).await;
            let after_refresh = rects.lock().unwrap()[before..].to_vec();

            stop.cancel();
            OutputControlRun {
                while_suppressed,
                after_resume,
                after_refresh,
                desktop,
            }
        });

        let ended = tokio::time::timeout(
            Duration::from_secs(180),
            run_session_with_commands(
                &mut stream,
                &mut machine,
                |frame, _| {
                    frames_in_sink.fetch_add(1, Ordering::SeqCst);
                    rects_in_sink.lock().unwrap().push(*frame);
                },
                |_| {},
                |_| {},
                &mut rx,
                &cancel,
            ),
        )
        .await
        .expect("the session loop should return on cancel, not hang");
        let run = driver.await.expect("the driver finished");
        ended.expect("the cancelled session ends cleanly");
        eprintln!(
            "output control: {} frames while suppressed, {} after resume, {} rects after refresh: \
             {:?}",
            run.while_suppressed,
            run.after_resume.len(),
            run.after_refresh.len(),
            run.after_refresh
        );
        run
    }

    /// Every pixel of `area` lies in one of `rects`.
    fn covers(area: FrameUpdate, rects: &[FrameUpdate]) -> bool {
        (area.y..area.y + area.height).all(|y| {
            (area.x..area.x + area.width).all(|x| {
                rects.iter().any(|r| {
                    (r.x..r.x.saturating_add(r.width)).contains(&x)
                        && (r.y..r.y.saturating_add(r.height)).contains(&y)
                })
            })
        })
    }

    /// Real-VM acceptance (issue #438): with output suppressed the server sends nothing even
    /// while the Start menu opens; resuming brings frames back, and a Refresh Rect brings back
    /// the whole area it names. Legacy graphics (no EGFX), which this VM paints in NSCodec
    /// surface bits.
    ///
    /// The resume assertion tells a resume from a second suppress only because the machine
    /// sends no repeated suppress: this server resumes output on one
    /// (`docs/map/territory/session-loop-dispatch.md`).
    #[tokio::test]
    #[ignore = "requires the live RDP test VM at 192.168.136.136:3389 and JUSTRDP_TEST_* env vars"]
    async fn suppress_resume_and_refresh_rect_drive_legacy_graphics_on_the_real_vm() {
        with_vm_session(|vm| async move {
            let run = output_control_on_the_vm(vm, legacy_graphics_config()).await;
            assert_eq!(run.while_suppressed, 0, "{run:?}");
            let desktop = FrameUpdate {
                x: 0,
                y: 0,
                width: run.desktop.0,
                height: run.desktop.1,
            };
            assert!(covers(desktop, &run.after_resume), "{run:?}");
            assert!(covers(REFRESHED, &run.after_refresh), "{run:?}");
        })
        .await
    }

    /// [`suppress_resume_and_refresh_rect_drive_legacy_graphics_on_the_real_vm`] over the
    /// Graphics Pipeline (EGFX).
    #[tokio::test]
    #[ignore = "requires the live RDP test VM at 192.168.136.136:3389 and JUSTRDP_TEST_* env vars"]
    async fn suppress_resume_and_refresh_rect_drive_egfx_on_the_real_vm() {
        with_vm_session(|vm| async move {
            let run = output_control_on_the_vm(vm, test_config()).await;
            assert_eq!(run.while_suppressed, 0, "{run:?}");
            let desktop = FrameUpdate {
                x: 0,
                y: 0,
                width: run.desktop.0,
                height: run.desktop.1,
            };
            assert!(covers(desktop, &run.after_resume), "{run:?}");
            assert!(covers(REFRESHED, &run.after_refresh), "{run:?}");
        })
        .await
    }

    /// Real-VM acceptance (issue #441): a Connection Request carrying an
    /// `RDP_NEG_CORRELATION_INFO` is accepted — the server still selects a protocol, the connect
    /// reaches session-active and the desktop paints.
    #[tokio::test]
    #[traced_test]
    #[ignore = "requires the live RDP test VM at 192.168.136.136:3389 and JUSTRDP_TEST_* env vars"]
    async fn a_correlation_id_in_the_connection_request_is_accepted_by_the_real_vm() {
        with_vm_session(|vm| async move {
            use std::sync::Arc;
            use std::sync::atomic::{AtomicUsize, Ordering};

            let mut config = test_config();
            config.correlation_id = Some([
                0x4A, 0x55, 0x53, 0x54, 0x52, 0x44, 0x50, 0x2D, 0x34, 0x34, 0x31, 0x2D, 0x63, 0x6F,
                0x72, 0x72,
            ]);
            let requested = config.requested;
            let session_capabilities = config.capabilities.clone();
            let outcome = vm.connect(config).await;
            assert!(requested.contains(outcome.mcs.selected));
            assert!(logs_contain("correlation_id=true"));

            let mut machine = SessionStateMachine::new(
                session_config_from(&outcome, session_capabilities),
                outcome.activation.leftover,
            )
            .expect("the test desktop size is within MAX_DESKTOP_DIM");
            let mut stream = outcome.stream;
            let frames = Arc::new(AtomicUsize::new(0));
            let frames_in_sink = frames.clone();
            let (_tx, mut rx) = tokio::sync::mpsc::channel::<SessionCommand>(1);
            let cancel = CancellationToken::new();
            let stop = cancel.clone();
            let driver = tokio::spawn(async move {
                let painted = vm::await_desktop(&frames, vm::DESKTOP_DEADLINE).await;
                stop.cancel();
                painted
            });
            tokio::time::timeout(
                Duration::from_secs(90),
                run_session_with_commands(
                    &mut stream,
                    &mut machine,
                    |_, _| {
                        frames_in_sink.fetch_add(1, Ordering::SeqCst);
                    },
                    |_| {},
                    |_| {},
                    &mut rx,
                    &cancel,
                ),
            )
            .await
            .expect("the session loop should return on cancel, not hang")
            .expect("the cancelled session ends cleanly");
            let painted = driver.await.expect("the driver finished");
            assert!(painted.is_ok(), "{painted:?}");
        })
        .await
    }

    /// Real-VM acceptance (issue #42): logging off inside the session ends it with the
    /// server's **typed** attribution (ERRINFO_LOGOFF_BY_USER → the UserLogoff bucket), not
    /// an unexplained EOF. The logoff is driven the same way slice-7 launches its app —
    /// click Start, type the command into the search, Enter — because this VM ignores the
    /// Windows logo key (server-side policy, probed in slice-7), so Win+R is unavailable.
    #[tokio::test]
    #[ignore = "requires the live RDP test VM at 192.168.136.136:3389 and JUSTRDP_TEST_* env vars"]
    async fn logoff_inside_the_session_yields_the_typed_reason() {
        with_vm_session(|vm| async move {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let config = test_config();
        let session_capabilities = config.capabilities.clone();
        let requested_size = (config.core.desktop_width, config.core.desktop_height);
        let outcome = vm.connect(config).await;
        let mut machine = SessionStateMachine::new(
            session_config_from(&outcome, session_capabilities),
            outcome.activation.leftover,
        ).expect("the test desktop size is within MAX_DESKTOP_DIM");
        let mut stream = outcome.stream;

        let frames_in_sink = Arc::new(AtomicUsize::new(0));
        let frames_in_driver = frames_in_sink.clone();
        let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<InputEvent>>(8);
        tokio::spawn(async move {
            let _ = tx
                .send(vec![InputEvent::Sync {
                    toggle_flags: keyboard_toggle_flags(),
                }])
                .await;
            // Start button, then `logoff` typed into the Start search — each step waited
            // on rather than slept through (#198).
            if let Err(why) =
                start_menu_run(&tx, &frames_in_driver, requested_size, "logoff").await
            {
                panic!("could not reach the Start menu to log off: {why}");
            }
            // Keep tx alive until the session ends so the input branch stays open.
            tokio::time::sleep(Duration::from_secs(60)).await;
        });

        let ended = tokio::time::timeout(
            Duration::from_secs(60),
            run_session_with_input(
                &mut stream,
                &mut machine,
                |_, _fb| {
                    frames_in_sink.fetch_add(1, Ordering::SeqCst);
                },
                |_| {},
                &mut rx,
            ),
        )
        .await;
        let reason = match ended {
            Ok(result) => result.expect("the logoff close must classify, not fail"),
            Err(_elapsed) => {
                // Dump what the desktop looked like so the failure is diagnosable.
                let fb = machine.framebuffer();
                let path = std::env::temp_dir().join("justrdp-issue42-timeout.ppm");
                let mut ppm = format!("P6\n{} {}\n255\n", fb.width(), fb.height()).into_bytes();
                for px in fb.pixels().as_chunks::<4>().0 {
                    ppm.extend_from_slice(&px[..3]);
                }
                std::fs::write(&path, ppm).expect("write the visual dump");
                panic!(
                    "the server did not close the session after the logoff; desktop dumped to {}",
                    path.display()
                );
            }
        };

        eprintln!("logoff terminal value: {reason:?} → {:?}", reason.class());
        assert!(
            matches!(reason, justrdp::DisconnectReason::ServerDisconnected(_)),
            "expected a server-attributed disconnect, got {reason:?}"
        );
        assert_eq!(reason.class(), justrdp::DisconnectClass::UserLogoff);
        })
        .await
    }

    /// Real-VM acceptance (issue #42 C7): a server-side **disconnect** (not logoff) — driven by
    /// running `tsdiscon` inside the session — ends it with the server's *typed* attribution
    /// (an MCS Disconnect Provider Ultimatum, or a Set Error Info PDU), i.e.
    /// [`DisconnectReason::ServerDisconnected`], never an unexplained EOF. The exact class is
    /// VM-policy-dependent (commonly `ProviderUltimatum`), so it is logged rather than pinned;
    /// the invariant under test is *attributed vs unexpected*. `tsdiscon` is launched the same
    /// way slice-7 launches its app — Start button, type the command, Enter — because this VM
    /// ignores the Windows logo key (server-side policy probed in slice-7).
    #[tokio::test]
    #[ignore = "requires the live RDP test VM at 192.168.136.136:3389 and JUSTRDP_TEST_* env vars"]
    async fn tsdiscon_inside_the_session_yields_a_typed_server_disconnect() {
        with_vm_session(|vm| async move {
            use std::sync::Arc;
            use std::sync::atomic::{AtomicUsize, Ordering};

            let config = test_config();
            let session_capabilities = config.capabilities.clone();
            let requested_size = (config.core.desktop_width, config.core.desktop_height);
            let outcome = vm.connect(config).await;
            let mut machine = SessionStateMachine::new(
                session_config_from(&outcome, session_capabilities),
                outcome.activation.leftover,
            )
            .expect("the test desktop size is within MAX_DESKTOP_DIM");
            let mut stream = outcome.stream;

            let frames_in_sink = Arc::new(AtomicUsize::new(0));
            let frames_in_driver = frames_in_sink.clone();
            let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<InputEvent>>(8);
            tokio::spawn(async move {
                let _ = tx
                    .send(vec![InputEvent::Sync {
                        toggle_flags: keyboard_toggle_flags(),
                    }])
                    .await;
                // Start button, then `tsdiscon` typed into the Start search — each step
                // waited on rather than slept through (#198).
                if let Err(why) =
                    start_menu_run(&tx, &frames_in_driver, requested_size, "tsdiscon").await
                {
                    panic!("could not reach the Start menu to run tsdiscon: {why}");
                }
                tokio::time::sleep(Duration::from_secs(60)).await;
            });

            let ended = tokio::time::timeout(
                Duration::from_secs(60),
                run_session_with_input(
                    &mut stream,
                    &mut machine,
                    |_, _fb| {
                        frames_in_sink.fetch_add(1, Ordering::SeqCst);
                    },
                    |_| {},
                    &mut rx,
                ),
            )
            .await;
            let reason = ended
                .expect("the server should disconnect within 60s of tsdiscon")
                .expect("the disconnect must classify, not fail");

            eprintln!("tsdiscon terminal value: {reason:?} → {:?}", reason.class());
            assert!(
                matches!(reason, justrdp::DisconnectReason::ServerDisconnected(_)),
                "tsdiscon should be a server-attributed disconnect, got {reason:?}"
            );
        })
        .await
    }

    /// A controllable TCP forwarding proxy in front of the VM: it accepts one client connection,
    /// pipes bytes both ways to `target`, and tears the whole thing down the instant the returned
    /// kill-switch fires — simulating a pulled cable. TLS is end-to-end (client ↔ VM), so the
    /// byte-level proxy is transparent to the handshake. Returns the local address to dial and
    /// the kill-switch sender.
    async fn kill_switch_proxy(
        target: SocketAddr,
    ) -> (SocketAddr, tokio::sync::oneshot::Sender<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local = listener.local_addr().unwrap();
        let (kill_tx, kill_rx) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(async move {
            let (mut client, _) = listener.accept().await.unwrap();
            let mut server = TcpStream::connect(target).await.unwrap();
            tokio::select! {
                _ = tokio::io::copy_bidirectional(&mut client, &mut server) => {}
                // Kill-switch: returning drops both sockets, abruptly cutting the transport.
                _ = kill_rx => {}
            }
        });
        (local, kill_tx)
    }

    /// Real-VM acceptance (issue #42 C7): when the transport dies mid-session with no graceful
    /// disconnect PDU, the session ends as the *untyped* [`DisconnectReason::UnexpectedDisconnect`]
    /// — the complement of the attributed tsdiscon/logoff closes. The network loss is staged with
    /// [`kill_switch_proxy`]: once the desktop has settled, the proxy is dropped, severing the
    /// connection the way a pulled cable would.
    #[tokio::test]
    #[ignore = "requires the live RDP test VM at 192.168.136.136:3389 and JUSTRDP_TEST_* env vars"]
    async fn a_severed_transport_yields_unexpected_disconnect() {
        with_vm_session(|vm| async move {
            use std::sync::Arc;
            use std::sync::atomic::{AtomicUsize, Ordering};

            // The only test that dials something other than the VM: the kill-switch proxy stands
            // in front of it, which is what [`Vm::addr`] and [`Vm::connect_through`] exist for.
            let (proxy_addr, kill) = kill_switch_proxy(vm.addr()).await;

            let config = test_config();
            let session_capabilities = config.capabilities.clone();
            let outcome = vm.connect_through(proxy_addr, config).await;
            let mut machine = SessionStateMachine::new(
                session_config_from(&outcome, session_capabilities),
                outcome.activation.leftover,
            )
            .expect("the test desktop size is within MAX_DESKTOP_DIM");
            let mut stream = outcome.stream;

            let frames = Arc::new(AtomicUsize::new(0));
            let frames_watch = frames.clone();
            tokio::spawn(async move {
                // Wait until the desktop has painted AND settled, then cut the transport.
                if let Err(why) = vm::await_desktop(&frames_watch, vm::DESKTOP_DEADLINE).await {
                    panic!("the desktop never came up before the transport cut: {why}");
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
                let _ = kill.send(()); // sever the network
            });

            let ended = tokio::time::timeout(
                Duration::from_secs(60),
                run_session(
                    &mut stream,
                    &mut machine,
                    |_, _fb| {
                        frames.fetch_add(1, Ordering::SeqCst);
                    },
                    |_| {},
                ),
            )
            .await;
            let reason = ended
                .expect("the session must end within 60s of the transport being cut")
                .expect("a severed transport is a clean terminal value, not a SessionFailure");

            eprintln!("severed-transport terminal value: {reason:?}");
            assert_eq!(reason, justrdp::DisconnectReason::UnexpectedDisconnect);
        })
        .await
    }

    /// Real-VM acceptance test for slice-7: keyboard + mouse input over fast-path. Clicks
    /// the Start button (mouse), types "notepad" into the Start search and Enter to launch
    /// it, then types "aaa" (every keystroke through the VK→set-1 table) and scrolls the
    /// wheel — verifying the server *visibly responds* at each step: graphics traffic spikes
    /// after the input (a settled desktop paints nothing on its own) and the session survives
    /// 30+ mixed events. A PPM dump (Notepad showing "aaa") is written for human confirmation.
    ///
    /// The launch goes through the Start menu rather than Win+R: this VM ignores the Windows
    /// logo key (probed in isolation — every other key class works: plain scancodes, the
    /// extended-flagged Apps/arrow keys, all mouse paths — so the policy sits server-side,
    /// not in the encoding, which the ironrdp byte-differential pins down).
    #[tokio::test]
    #[ignore = "requires the live RDP test VM at 192.168.136.136:3389 and JUSTRDP_TEST_* env vars"]
    async fn keyboard_and_mouse_input_drive_the_real_vm() {
        with_vm_session(|vm| async move {
            use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
            use std::sync::{Arc, Mutex};

            let config = legacy_graphics_config();
            let session_capabilities = config.capabilities.clone();
            let outcome = vm.connect(config).await;
            let session_config = session_config_from(&outcome, session_capabilities);
            assert!(
                session_config.server.input_flags
                    & (justrdp_pdu::capability::INPUT_FLAG_FASTPATH_INPUT
                        | justrdp_pdu::capability::INPUT_FLAG_FASTPATH_INPUT2)
                    != 0,
                "this VM advertises fast-path input; flags={:#06x}",
                session_config.server.input_flags
            );
            let desktop = session_config.desktop_size;
            let mut machine = SessionStateMachine::new(session_config, outcome.activation.leftover)
                .expect("the test desktop size is within MAX_DESKTOP_DIM");
            let mut stream = outcome.stream;

            let frames = Arc::new(AtomicUsize::new(0));
            let frames_in_sink = frames.clone();
            let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<InputEvent>>(64);
            // The driver asks for one framebuffer copy; the frame sink takes it on its next frame.
            let want_snapshot = Arc::new(AtomicBool::new(false));
            let snapshot = Arc::new(Mutex::new(None::<Vec<u8>>));
            let hovering = Arc::new(AtomicBool::new(false));
            let hovering_in_sink = hovering.clone();

            let frames_in_driver = frames.clone();
            let (want_snapshot_in_driver, snapshot_in_driver) =
                (want_snapshot.clone(), snapshot.clone());
            let driver = tokio::spawn(async move {
                let (want_snapshot, hovering) = (want_snapshot_in_driver, hovering);
                let mut sent = 0usize;
                let send = |events: Vec<InputEvent>, sent: &mut usize| {
                    *sent += events.len();
                    let tx = tx.clone();
                    async move { tx.send(events).await.expect("session loop alive") }
                };
                // Toggle sync first, as a real client would (criterion: lock-state sync on
                // session start, from the OS's live state). It draws nothing, so it does not
                // disturb the settle the driver waits on next.
                send(
                    vec![InputEvent::Sync {
                        toggle_flags: keyboard_toggle_flags(),
                    }],
                    &mut sent,
                )
                .await;

                // Mouse then keyboard, each step held until the server acknowledges it with a
                // repaint (#198). *"The click landed"* and *"the mouse visibly responded"* are
                // the same measurement, so the driver's own precondition is this test's
                // assertion — it cannot return without both, which is why neither is re-asserted
                // below and why this survives the cold logon a fixed sleep raced.
                let run = start_menu_run(&tx, &frames_in_driver, desktop, "notepad")
                    .await
                    .expect("the Start menu should launch Notepad");
                sent += run.sent;

                // Notepad takes a moment to come up. Typing into *it* is a claim the
                // Start-search paint cannot make: those keystrokes reached the shell, these
                // have to reach a launched application.
                //
                // #198 swapped this for a console — nothing unsaved, closes with `exit`, so the
                // teardown's sign-out could never be vetoed — and the VM priced it: a console's
                // client area carries the **same arrow as the desktop**, so the hovers below saw
                // 60 cursor events and not one `Set`. The I-beam over Notepad's edit area is
                // what makes the server push a *decoded* shape at all, which is the whole of
                // #41's proof here. The veto the swap was avoiding is handled by the sign-out's
                // `/f` instead, measured three times; see [`SIGN_OUT`].
                // Wait for Notepad to finish appearing rather than sleeping four seconds at
                // it (#198): `start_menu_run` proved the command was committed, not that the
                // application is up.
                if let Err(why) = vm::await_desktop(&frames_in_driver, vm::MENU_DEADLINE).await {
                    panic!("Notepad never finished appearing: {why}");
                }
                // The first frame the typing paints carries the whole framebuffer, Notepad
                // included; the hover target is read from it (#310).
                want_snapshot.store(true, Ordering::SeqCst);
                for _ in 0..3 {
                    send(tap(0x41), &mut sent).await; // A → "aaa" in Notepad
                    tokio::time::sleep(Duration::from_millis(150)).await;
                }
                let (cx, cy) = {
                    let start = tokio::time::Instant::now();
                    loop {
                        if let Some(pixels) = snapshot_in_driver.lock().unwrap().take() {
                            break vm::edit_area_point(&pixels, desktop.0, desktop.1)
                                .expect("Notepad's edit area should be on screen after typing");
                        }
                        assert!(
                            start.elapsed() < Duration::from_secs(5),
                            "typing into Notepad painted no frame to read the hover target from"
                        );
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                };
                // Wheel scroll for good measure (vertical wheel, both directions).
                send(
                    vec![
                        InputEvent::Mouse {
                            flags: justrdp_pdu::input::PTRFLAGS_WHEEL,
                            wheel_units: -120,
                            x: cx,
                            y: cy,
                        },
                        InputEvent::Mouse {
                            flags: justrdp_pdu::input::PTRFLAGS_WHEEL,
                            wheel_units: 120,
                            x: cx,
                            y: cy,
                        },
                    ],
                    &mut sent,
                )
                .await;
                // Hover moves for the pointer slice (#41): into Notepad's edit area (the I-beam,
                // pushed as a new pointer), out to the desktop edge, and back in (the same
                // I-beam, now from the pointer cache).
                hovering.store(true, Ordering::SeqCst);
                for (x, y) in [(cx, cy), (4, 4), (cx, cy)] {
                    send(
                        vec![InputEvent::Mouse {
                            flags: justrdp_pdu::input::PTRFLAGS_MOVE,
                            wheel_units: 0,
                            x,
                            y,
                        }],
                        &mut sent,
                    )
                    .await;
                    tokio::time::sleep(Duration::from_millis(700)).await;
                }
                tokio::time::sleep(Duration::from_secs(2)).await;
                let after_app = frames_in_driver.load(Ordering::SeqCst);
                (sent, run, after_app, (cx, cy))
                // tx drops here: the input branch disables, the session stays up.
            });

            // The timeout is the expected exit — a healthy session never ends on its own.
            // Each cursor event is paired with whether the hovers had started when it arrived.
            let mut cursor_events: Vec<(bool, justrdp::CursorEvent)> = Vec::new();
            let ended = tokio::time::timeout(
                Duration::from_secs(45),
                run_session_with_input(
                    &mut stream,
                    &mut machine,
                    |_, fb| {
                        frames_in_sink.fetch_add(1, Ordering::SeqCst);
                        if want_snapshot.swap(false, Ordering::SeqCst) {
                            *snapshot.lock().unwrap() = Some(fb.pixels().to_vec());
                        }
                    },
                    |c| cursor_events.push((hovering_in_sink.load(Ordering::SeqCst), c.clone())),
                    &mut rx,
                ),
            )
            .await;
            if let Ok(result) = ended {
                result.expect("session failed while input was in flight");
                panic!("server closed the session during the input exchange");
            }
            let (sent, run, after_app, hover) = driver.await.expect("input driver");

            // Visual dump, written before any assertion so a failing run leaves it behind:
            // Notepad with "aaa" typed into it.
            let fb = machine.framebuffer();
            let path = std::env::temp_dir().join("justrdp-slice7-input.ppm");
            let mut ppm = format!("P6\n{} {}\n255\n", fb.width(), fb.height()).into_bytes();
            for px in fb.pixels().as_chunks::<4>().0 {
                ppm.extend_from_slice(&px[..3]);
            }
            std::fs::write(&path, ppm).expect("write the visual dump");
            eprintln!("visual dump for confirmation: {}", path.display());

            // Pointer verification (#41): every decoded shape must be plausible — spec-capped
            // dimensions, hotspot inside the shape, RGBA sized exactly width × height × 4 — and
            // at least one must have arrived after the hovers started.
            let mut shapes = (0usize, 0usize);
            for (after_hover, event) in &cursor_events {
                if let justrdp::CursorEvent::Set(image) = event {
                    if *after_hover {
                        shapes.1 += 1;
                    } else {
                        shapes.0 += 1;
                    }
                    eprintln!(
                        "cursor shape: {}x{} hotspot ({}, {}), after the hovers started: \
                         {after_hover}",
                        image.width, image.height, image.hotspot_x, image.hotspot_y
                    );
                    assert!(image.width > 0 && image.width <= 96);
                    assert!(image.height > 0 && image.height <= 96);
                    assert!(image.hotspot_x < image.width && image.hotspot_y < image.height);
                    assert_eq!(
                        image.rgba.len(),
                        usize::from(image.width) * usize::from(image.height) * 4
                    );
                }
            }
            let after: Vec<_> = cursor_events
                .iter()
                .filter(|(h, _)| *h)
                .map(|(_, c)| c)
                .collect();
            eprintln!(
                "cursor events: {} total, {} SetCursor before the hovers, {} after",
                cursor_events.len(),
                shapes.0,
                shapes.1
            );
            assert!(
                shapes.1 >= 1,
                "expected a decoded pointer shape after hovering over Notepad's edit area at \
                 {hover:?}; the {} cursor events after the first hover were {after:?} ({} shapes \
                 arrived before it and do not count)",
                after.len(),
                shapes.0
            );

            eprintln!(
                "sent {sent} input events; frames: settled={} → after Start click={} → after \
             Start-search typing={} → after typing into Notepad={after_app}",
                run.idle, run.after_click, run.after_typing
            );
            // 10+ mixed events were sent and the session survived them (the timeout fired with
            // no protocol error)…
            assert!(sent >= 10, "expected to send 10+ events, sent {sent}");
            // …and the keystrokes reached the *launched application*, not merely the shell. This
            // is the one the driver cannot make for us, and it is a step finer than what this
            // test asserted before #198, which measured a single "after typing" count covering
            // the Start search and Notepad together — a green there could have been the search
            // box alone.
            assert!(
                after_app > run.after_typing,
                "no graphics followed the keystrokes sent to Notepad ({} → {after_app})",
                run.after_typing
            );
        })
        .await
    }

    /// Real-VM test for the slow-path input fallback: force `server.input_flags` to
    /// scancodes-only so the machine wraps the same events in slow-path Input Event PDUs
    /// (TS_INPUT_PDU_DATA over the share/MCS stack), and verify the live server accepts them —
    /// graphics follow the input and the session survives.
    #[tokio::test]
    #[ignore = "requires the live RDP test VM at 192.168.136.136:3389 and JUSTRDP_TEST_* env vars"]
    async fn slowpath_input_fallback_works_on_the_real_vm() {
        with_vm_session(|vm| async move {
            use std::sync::Arc;
            use std::sync::atomic::{AtomicUsize, Ordering};

            let config = legacy_graphics_config();
            let session_capabilities = config.capabilities.clone();
            let outcome = vm.connect(config).await;
            let mut session_config = session_config_from(&outcome, session_capabilities);
            // The fallback seam under test: pretend the server never advertised fast-path input.
            session_config.server.input_flags = justrdp_pdu::capability::INPUT_FLAG_SCANCODES;
            let mut machine = SessionStateMachine::new(session_config, outcome.activation.leftover)
                .expect("the test desktop size is within MAX_DESKTOP_DIM");
            let mut stream = outcome.stream;

            let frames = Arc::new(AtomicUsize::new(0));
            let frames_in_sink = frames.clone();
            let frames_in_driver = frames.clone();
            let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<InputEvent>>(16);
            let driver = tokio::spawn(async move {
                // Same settle-then-measure protocol as the fast-path test — and through the
                // same helper, which is what supplies the `> 0` half this copy was missing.
                let idle_frames = vm::await_desktop(&frames_in_driver, vm::DESKTOP_DEADLINE)
                    .await
                    .expect("the desktop should paint and settle");
                tx.send(vec![InputEvent::Sync { toggle_flags: 0 }])
                    .await
                    .expect("session loop alive");
                // Apps key (context menu) then Escape: a visible open/close round trip carried
                // entirely over slow-path Input Event PDUs.
                let apps = justrdp::input::scancode_from_windows_vk(0x5D).unwrap();
                tx.send(vec![apps.press(), apps.release()])
                    .await
                    .expect("session loop alive");
                tokio::time::sleep(Duration::from_secs(3)).await;
                tx.send(tap(0x1B)).await.expect("session loop alive"); // Escape closes it
                tokio::time::sleep(Duration::from_secs(2)).await;
                (idle_frames, frames_in_driver.load(Ordering::SeqCst))
            });

            let ended = tokio::time::timeout(
                Duration::from_secs(25),
                run_session_with_input(
                    &mut stream,
                    &mut machine,
                    |_, _fb| {
                        frames_in_sink.fetch_add(1, Ordering::SeqCst);
                    },
                    |_| {},
                    &mut rx,
                ),
            )
            .await;
            if let Ok(result) = ended {
                result.expect("session failed while slow-path input was in flight");
                panic!("server closed the session during slow-path input");
            }
            let (idle_frames, after_frames) = driver.await.expect("input driver");
            eprintln!("slow-path: frames before input {idle_frames}, after {after_frames}");
            assert!(
                after_frames > idle_frames,
                "the server did not respond to slow-path input ({idle_frames} → {after_frames})"
            );
        })
        .await
    }
}
