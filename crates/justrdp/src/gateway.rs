//! The RD Gateway client sequence over the HTTP transport (MS-TSGU 3.7.5.2 to 3.7.5.4), as a
//! sans-IO state machine: handshake, the PAA cookie asked of the host, tunnel create with it, the
//! host's answer to a consent message when the gateway sends one, tunnel authorize, channel
//! create, then the target's bytes inside data packets. Over a connection the gateway has already
//! authenticated, [`GatewayStateMachine::without_cookie`] runs it with no cookie.
//!
//! [`GatewayStateMachine::receive`] takes the bytes the gateway sent, in any split, and frames
//! them into packets by `packetLength`. [`GatewayStateMachine::send`] wraps bytes for the target.
//! The transport under it (TLS, the HTTP requests and framing) is the adapter's.

use justrdp_pdu::error::{DecodeError, EncodeError};
use justrdp_pdu::tsgu::{
    self, ChannelCreate, HandshakeRequest, Packet, PacketHeader, TunnelAuth, TunnelCreate,
    UnicodeString,
};
use zeroize::Zeroizing;

use crate::receive_buffer::ReceiveBuffer;

pub use justrdp_pdu::tsgu::PaaCookie;

/// The protocol version the handshake request sends and the handshake response has to name, as
/// (`verMajor`, `verMinor`).
const VERSION: (u8, u8) = (1, 0);

/// The `capsFlags` every tunnel create advertises (MS-TSGU 2.2.5.3.9): the idle timeout, consent
/// messaging and service messages. The idle timeout is the adapter's to carry out
/// ([`GatewayChannel::idle_timeout_minutes`]). `HTTP_CAPABILITY_REAUTH` joins them where the host
/// asks for it ([`GatewayConfig::takes_reauthentication`]).
pub const ADVERTISED_CAPS: u32 = tsgu::HTTP_CAPABILITY_IDLE_TIMEOUT
    | tsgu::HTTP_CAPABILITY_MESSAGING_CONSENT_SIGN
    | tsgu::HTTP_CAPABILITY_MESSAGING_SERVICE_MSG;

/// The longest packet the gateway may send: an `HTTP_TUNNEL_RESPONSE` whose `serverCert` and
/// `consentMsg` are both 65,535 bytes.
pub const MAX_PACKET_LEN: usize = 131_116;

/// The most bytes one data packet carries: `cbDataLen` is a `u16` (MS-TSGU 2.2.10.6).
pub const MAX_DATA_LEN: usize = 65_535;

/// The stage label while the handshake response is awaited.
pub const STAGE_HANDSHAKE: &str = "gateway-handshake";
/// The stage label while the host's PAA cookie, then the tunnel response, is awaited.
pub const STAGE_TUNNEL_CREATE: &str = "gateway-tunnel-create";
/// The stage label while the tunnel authorization response is awaited.
pub const STAGE_TUNNEL_AUTH: &str = "gateway-tunnel-auth";
/// The stage label while the channel response is awaited.
pub const STAGE_CHANNEL_CREATE: &str = "gateway-channel-create";
/// The stage label once the Gateway Channel is open.
pub const STAGE_CHANNEL_OPEN: &str = "gateway-channel-open";

/// What the gateway sequence needs from the host before it starts. The PAA cookie is not in it:
/// a sequence that needs one asks for it with [`GatewayAction::CookieRequested`].
#[derive(Debug, Clone)]
pub struct GatewayConfig {
    /// The target server's name, as the gateway resolves it. [`GatewayStateMachine::new`] refuses
    /// one holding U+0000 or another control character. After a server redirection it is one of
    /// [`crate::server_redirection::gateway_targets`].
    pub target_host: String,
    /// The target server's port.
    pub target_port: u16,
    /// The client's name, sent in the tunnel authorization. [`GatewayStateMachine::new`] refuses
    /// one holding U+0000.
    pub client_name: String,
    /// Whether the host answers a gateway that asks it to authenticate again while the session
    /// runs ([`GatewayAction::ReauthenticationRequested`]). `true` advertises
    /// `HTTP_CAPABILITY_REAUTH` in the tunnel create; `false` leaves it out. The request reaches the
    /// host either way: Windows Server 2019 also asks a client that did not advertise it, and closes
    /// the channel when it gets no answer.
    pub takes_reauthentication: bool,
}

/// Why [`GatewayStateMachine::new`] refused a [`GatewayConfig`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GatewayConfigError {
    /// A field does not fit its length prefix.
    Encode(justrdp_pdu::EncodeError),
    /// A [`GatewayConfig`] string holds U+0000, which the gateway reads as the string's end.
    Nul {
        /// The [`GatewayConfig`] field.
        field: &'static str,
    },
    /// A server name in the [`GatewayConfig`] holds a control character other than U+0000. No
    /// server's name does, and the name may come from a server ([`GatewayConfig::redirected`]).
    ControlCharacter {
        /// The [`GatewayConfig`] field.
        field: &'static str,
    },
}

impl core::fmt::Display for GatewayConfigError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Encode(e) => write!(f, "the gateway config cannot be sent: {e}"),
            Self::Nul { field } => write!(
                f,
                "the gateway config's {field} holds U+0000, which the gateway reads as the string's end"
            ),
            Self::ControlCharacter { field } => {
                write!(f, "the gateway config's {field} holds a control character")
            }
        }
    }
}

impl core::error::Error for GatewayConfigError {}

/// What the gateway granted with the Gateway Channel.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GatewayChannel {
    /// `tunnelId` of the tunnel response.
    pub tunnel_id: Option<u32>,
    /// `channelId` of the channel response.
    pub channel_id: Option<u32>,
    /// `capsFlags` of the tunnel response: the capabilities the gateway negotiated, as received,
    /// which can hold bits this client did not advertise.
    pub negotiated_caps: Option<u32>,
    /// `redirFlags` of the tunnel authorization response: the device redirections the gateway's
    /// policy allows, as `HTTP_TUNNEL_REDIR_*` flags (MS-TSGU 2.2.5.3.7).
    pub redir_flags: Option<u32>,
    /// `idleTimeout` of the tunnel authorization response, in minutes. `None` unless the gateway
    /// negotiated `HTTP_CAPABILITY_IDLE_TIMEOUT`; 0 when it has none configured. Ending a
    /// connection left idle for that long is the client's (MS-TSGU 3.5.2.1). This machine has no
    /// clock, so what drives it runs the timer and ends the channel with
    /// [`GatewayStateMachine::close`].
    pub idle_timeout_minutes: Option<u32>,
}

/// Why the gateway sequence failed, and the stage it was in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayError {
    /// The stage label, one of the `STAGE_*` constants.
    pub stage: &'static str,
    /// What went wrong.
    pub kind: GatewayErrorKind,
}

/// What went wrong in a gateway stage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GatewayErrorKind {
    /// The gateway answered the stage's request with a non-zero `errorCode` or `statusCode`.
    Refused {
        /// The code, an HRESULT.
        code: u32,
    },
    /// A packet declared a `packetLength` over [`MAX_PACKET_LEN`].
    PacketTooLong {
        /// The declared `packetLength`.
        packet_length: u32,
    },
    /// A packet arrived that the stage does not admit.
    UnexpectedPacket {
        /// Its `packetType`.
        packet_type: u16,
    },
    /// A packet did not decode.
    Decode(DecodeError),
    /// Bytes were handed to [`GatewayStateMachine::send`] while the Gateway Channel was not open.
    ChannelNotOpen,
    /// The host declined the gateway's consent message
    /// ([`GatewayStateMachine::decline_consent`]).
    ConsentDeclined,
    /// The host gave no PAA cookie ([`GatewayStateMachine::decline_cookie`]).
    CookieDeclined,
    /// The PAA cookie the host gave does not fit its length prefix, so it was not sent.
    Cookie(EncodeError),
    /// The handshake response named a version other than 1.0, the one this client sends.
    VersionMismatch {
        /// `verMajor` of the handshake response.
        major: u8,
        /// `verMinor` of the handshake response.
        minor: u8,
    },
    /// The handshake response's `ExtendedAuth` lacks `HTTP_EXTENDED_AUTH_PAA`, which a sequence
    /// that authenticates with a cookie asks for.
    PaaNotOffered {
        /// `ExtendedAuth` of the handshake response, `HTTP_EXTENDED_AUTH_*` flags.
        extended_auth: u16,
    },
}

impl core::fmt::Display for GatewayError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}: {}", self.stage, self.kind)
    }
}

impl core::fmt::Display for GatewayErrorKind {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            GatewayErrorKind::Refused { code } => {
                write!(f, "the gateway refused with code {code:#010x}")
            }
            GatewayErrorKind::PacketTooLong { packet_length } => write!(
                f,
                "a packet declares {packet_length} bytes, over the {MAX_PACKET_LEN}-byte limit"
            ),
            GatewayErrorKind::UnexpectedPacket { packet_type } => {
                write!(f, "unexpected packet type {packet_type:#x}")
            }
            GatewayErrorKind::Decode(e) => write!(f, "{e}"),
            GatewayErrorKind::ChannelNotOpen => f.write_str("the gateway channel is not open"),
            GatewayErrorKind::ConsentDeclined => {
                f.write_str("the gateway's consent message was declined")
            }
            GatewayErrorKind::CookieDeclined => f.write_str("the host gave no PAA cookie"),
            GatewayErrorKind::Cookie(e) => write!(f, "the PAA cookie cannot be sent: {e}"),
            GatewayErrorKind::VersionMismatch { major, minor } => write!(
                f,
                "the gateway answered version {major}.{minor}, not {}.{}",
                VERSION.0, VERSION.1
            ),
            GatewayErrorKind::PaaNotOffered { extended_auth } => write!(
                f,
                "the gateway's ExtendedAuth {extended_auth:#06x} does not offer PAA"
            ),
        }
    }
}

impl core::error::Error for GatewayError {}

/// What the adapter does next. Its `Debug` prints the length of bytes and of text, never their
/// content: the tunnel create among them carries the cookie.
#[derive(Clone, PartialEq, Eq)]
pub enum GatewayAction {
    /// Send these packets to the gateway. They are zeroed when dropped: the tunnel create among
    /// them carries the cookie.
    WriteBytes(Zeroizing<Vec<u8>>),
    /// The gateway offered PAA and the tunnel create needs the cookie. The sequence waits until
    /// the host answers with [`GatewayStateMachine::supply_cookie`] or
    /// [`GatewayStateMachine::decline_cookie`].
    CookieRequested,
    /// The gateway's tunnel response carried a consent message (MS-TSGU 2.2.10.21). The
    /// sequence waits until the host answers with [`GatewayStateMachine::accept_consent`] or
    /// [`GatewayStateMachine::decline_consent`].
    ConsentRequested {
        /// The message the gateway's administrator set: the `consentMsg` text up to its first
        /// NUL, with an unpaired surrogate as U+FFFD. It may be empty, and it is otherwise
        /// unchecked: control characters are kept.
        message: String,
    },
    /// The Gateway Channel is open: bytes for the target go through
    /// [`GatewayStateMachine::send`] from here on.
    ChannelOpen(GatewayChannel),
    /// Bytes the target sent.
    Data(Vec<u8>),
    /// The gateway sent its administrator's system message (MS-TSGU 2.2.10.13). It asks for no
    /// answer and changes nothing in the sequence or the channel. It can arrive in any stage, and
    /// the same message can come again.
    ServiceMessage {
        /// The text up to its first NUL, with an unpaired surrogate as U+FFFD and a trailing odd
        /// byte dropped. It may be empty, and it is otherwise unchecked: control characters are
        /// kept.
        message: String,
    },
    /// The gateway asks the client to authenticate again (MS-TSGU 2.2.10.12), as it does when its
    /// session timeout expires. The answer is a second connection to the gateway, run by a machine
    /// of its own ([`GatewayStateMachine::reauthenticating`]) up to its
    /// [`GatewayAction::ChannelOpen`]. This machine sends nothing and its channel carries on; a
    /// gateway that gets no answer closes it 1 to 3 minutes later (MS-TSGU 3.1.2.2).
    ///
    /// It can arrive in any stage, and from a gateway this client did not advertise
    /// `HTTP_CAPABILITY_REAUTH` to.
    ReauthenticationRequested {
        /// `reauthTunnelContext`: which tunnel the second connection authenticates again.
        tunnel_context: u64,
    },
    /// The Gateway Channel is closed. Nothing more arrives and nothing more may be sent.
    Closed {
        /// The `statusCode` of the gateway's close packet, an HRESULT.
        status_code: u32,
    },
    /// The sequence failed. Nothing more arrives and nothing more may be sent.
    FailWith(GatewayError),
}

impl core::fmt::Debug for GatewayAction {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            GatewayAction::WriteBytes(bytes) => f
                .debug_struct("WriteBytes")
                .field("len", &bytes.len())
                .finish(),
            GatewayAction::CookieRequested => f.write_str("CookieRequested"),
            GatewayAction::ConsentRequested { message } => f
                .debug_struct("ConsentRequested")
                .field("len", &message.len())
                .finish(),
            GatewayAction::ChannelOpen(channel) => {
                f.debug_tuple("ChannelOpen").field(channel).finish()
            }
            GatewayAction::Data(bytes) => {
                f.debug_struct("Data").field("len", &bytes.len()).finish()
            }
            GatewayAction::ServiceMessage { message } => f
                .debug_struct("ServiceMessage")
                .field("len", &message.len())
                .finish(),
            GatewayAction::ReauthenticationRequested { tunnel_context } => f
                .debug_struct("ReauthenticationRequested")
                .field("tunnel_context", tunnel_context)
                .finish(),
            GatewayAction::Closed { status_code } => f
                .debug_struct("Closed")
                .field("status_code", status_code)
                .finish(),
            GatewayAction::FailWith(error) => f.debug_tuple("FailWith").field(error).finish(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Handshake,
    Cookie,
    TunnelCreate,
    /// The tunnel response carried a consent message and the host has not answered it.
    Consent,
    TunnelAuth,
    ChannelCreate,
    Open,
    /// The client sent its close packet and awaits the gateway's response.
    Closing,
    Closed,
    Failed,
}

/// The RD Gateway client sequence. Its `Debug` prints the stage only.
pub struct GatewayStateMachine {
    state: State,
    stage: &'static str,
    extended_auth: u16,
    caps_flags: u32,
    reauth_tunnel_context: Option<u64>,
    tunnel_auth: Vec<u8>,
    channel_create: Vec<u8>,
    /// Received bytes that do not yet make a whole packet.
    inbox: ReceiveBuffer,
    channel: GatewayChannel,
    keep_alive_awaits_answer: bool,
}

impl core::fmt::Debug for GatewayStateMachine {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("GatewayStateMachine")
            .field("stage", &self.stage)
            .finish_non_exhaustive()
    }
}

impl GatewayStateMachine {
    /// A machine for `config` that authenticates with a PAA cookie, asked of the host with
    /// [`GatewayAction::CookieRequested`]. An error says why `config` cannot be sent: a field
    /// that does not fit its length prefix ([`GatewayConfigError::Encode`]), a `target_host`
    /// or `client_name` holding U+0000 ([`GatewayConfigError::Nul`]), or a `target_host` holding
    /// another control character ([`GatewayConfigError::ControlCharacter`]).
    pub fn new(config: GatewayConfig) -> Result<Self, GatewayConfigError> {
        Self::with_extended_auth(config, tsgu::HTTP_EXTENDED_AUTH_PAA)
    }

    /// A machine for `config` over a connection the gateway already authenticated, where the
    /// sequence carries no PAA cookie: the handshake request's `ExtendedAuth` is
    /// `HTTP_EXTENDED_AUTH_NONE`, any `ExtendedAuth` in the response is accepted, and the tunnel
    /// create follows it with no [`GatewayAction::CookieRequested`]. It fails as
    /// [`GatewayStateMachine::new`] does.
    pub fn without_cookie(config: GatewayConfig) -> Result<Self, GatewayConfigError> {
        Self::with_extended_auth(config, tsgu::HTTP_EXTENDED_AUTH_NONE)
    }

    fn with_extended_auth(
        config: GatewayConfig,
        extended_auth: u16,
    ) -> Result<Self, GatewayConfigError> {
        for (field, value) in [
            ("client_name", &config.client_name),
            ("target_host", &config.target_host),
        ] {
            if value.contains('\0') {
                return Err(GatewayConfigError::Nul { field });
            }
        }
        if config.target_host.contains(char::is_control) {
            return Err(GatewayConfigError::ControlCharacter {
                field: "target_host",
            });
        }
        let tunnel_auth = Packet::TunnelAuth(TunnelAuth {
            client_name: UnicodeString::from_str_nul(&config.client_name)
                .expect("the check above refused U+0000 in client_name and target_host"),
            statement_of_health: None,
        })
        .encode()
        .map_err(GatewayConfigError::Encode)?;
        let channel_create = Packet::ChannelCreate(ChannelCreate {
            resources: vec![
                UnicodeString::from_str_nul(&config.target_host)
                    .expect("the check above refused U+0000 in client_name and target_host"),
            ],
            alt_resources: Vec::new(),
            port: config.target_port,
            protocol: 3,
        })
        .encode()
        .map_err(GatewayConfigError::Encode)?;
        Ok(Self {
            state: State::Handshake,
            stage: STAGE_HANDSHAKE,
            extended_auth,
            caps_flags: if config.takes_reauthentication {
                ADVERTISED_CAPS | tsgu::HTTP_CAPABILITY_REAUTH
            } else {
                ADVERTISED_CAPS
            },
            reauth_tunnel_context: None,
            tunnel_auth,
            channel_create,
            inbox: ReceiveBuffer::default(),
            channel: GatewayChannel::default(),
            keep_alive_awaits_answer: false,
        })
    }

    /// This machine, for the second connection that answers a gateway's request to authenticate
    /// again: its tunnel create names `tunnel_context`, the one
    /// [`GatewayAction::ReauthenticationRequested`] carried (`HTTP_TUNNEL_PACKET_FIELD_REAUTH`,
    /// MS-TSGU 2.2.10.19). The sequence runs whole, for the same target, since the gateway counts the
    /// client as authenticated again only after the channel create (MS-TSGU 3.3.6.2), and where the
    /// channel opens [`GatewayStateMachine::close`] ends it: the session stays on the first
    /// connection. Windows Server 2019 ends the second one at the channel create instead, with no
    /// response, whether it authorized the target or not.
    ///
    /// Call it before the first [`GatewayStateMachine::receive`].
    pub fn reauthenticating(mut self, tunnel_context: u64) -> Self {
        self.reauth_tunnel_context = Some(tunnel_context);
        self
    }

    /// The current stage label. After a failure or a close it stays the stage that ended.
    pub fn stage(&self) -> &'static str {
        self.stage
    }

    /// Whether the Gateway Channel is open.
    pub fn is_open(&self) -> bool {
        self.state == State::Open
    }

    /// The handshake request that opens the sequence.
    pub fn start(&mut self) -> Vec<GatewayAction> {
        let request = Packet::HandshakeRequest(HandshakeRequest {
            ver_major: VERSION.0,
            ver_minor: VERSION.1,
            client_version: 0,
            extended_auth: self.extended_auth,
        });
        vec![write_bytes(encode_fixed(&request))]
    }

    /// Take bytes the gateway sent, in any split, and act on every whole packet in them.
    pub fn receive(&mut self, bytes: &[u8]) -> Vec<GatewayAction> {
        let mut actions = Vec::new();
        if self.is_finished() {
            return actions;
        }
        let opening = !matches!(self.state, State::Open | State::Closing);
        let mut inbox = core::mem::take(&mut self.inbox);
        inbox.append(bytes);
        let mut at = 0;
        while !self.is_finished() {
            let rest = &inbox[at..];
            if rest.len() < tsgu::HEADER_LEN {
                break;
            }
            let header = match PacketHeader::decode(rest) {
                Ok(header) => header,
                Err(e) => {
                    self.fail(GatewayErrorKind::Decode(e), &mut actions);
                    break;
                }
            };
            let Some(len) = usize::try_from(header.packet_length)
                .ok()
                .filter(|len| *len <= MAX_PACKET_LEN)
            else {
                self.fail(
                    GatewayErrorKind::PacketTooLong {
                        packet_length: header.packet_length,
                    },
                    &mut actions,
                );
                break;
            };
            if rest.len() < len {
                break;
            }
            match Packet::decode_with_unread(&rest[..len]) {
                Ok((packet, unread)) => {
                    if unread != 0 {
                        tracing::debug!(
                            target: "rdg_packet",
                            packet_type = packet.packet_type(),
                            unread,
                            "a gateway packet has body bytes after its last field"
                        );
                    }
                    self.on_packet(packet, &mut actions);
                }
                Err(e)
                    if matches!(
                        header.packet_type,
                        tsgu::PKT_TYPE_SERVICE_MESSAGE | tsgu::PKT_TYPE_REAUTH_MESSAGE
                    ) =>
                {
                    tracing::debug!(
                        target: "rdg_packet",
                        packet_type = header.packet_type,
                        error = %e,
                        "skipping a gateway message that does not decode"
                    );
                }
                Err(e) => self.fail(GatewayErrorKind::Decode(e), &mut actions),
            }
            at += len;
        }
        if !self.is_finished() {
            inbox.discard_front(at);
            if opening {
                inbox.zeroize_discarded();
            }
            self.inbox = inbox;
        }
        actions
    }

    /// Wrap `data` for the target in data packets of at most [`MAX_DATA_LEN`] bytes each.
    pub fn send(&self, data: &[u8]) -> Result<Vec<u8>, GatewayError> {
        if self.state != State::Open {
            return Err(GatewayError {
                stage: self.stage,
                kind: GatewayErrorKind::ChannelNotOpen,
            });
        }
        let mut out = Vec::with_capacity(data.len() + 10 * data.len().div_ceil(MAX_DATA_LEN));
        for chunk in data.chunks(MAX_DATA_LEN) {
            out.extend_from_slice(&encode_fixed(&Packet::Data(chunk)));
        }
        Ok(out)
    }

    /// Close the Gateway Channel from the client's side (MS-TSGU 3.7.5.4): the close packet to
    /// send, or nothing when the channel is not open. Data that arrives after it is discarded, until
    /// [`GatewayAction::Closed`] says the gateway responded, or closed the channel itself.
    pub fn close(&mut self) -> Vec<GatewayAction> {
        if self.state != State::Open {
            return Vec::new();
        }
        self.state = State::Closing;
        vec![write_bytes(encode_fixed(&Packet::CloseChannel {
            status_code: 0,
        }))]
    }

    /// The client's keep-alive timer expired (MS-TSGU 3.3.6.4): the keep-alive to send, or
    /// nothing when the channel is not open. The timer is the caller's.
    ///
    /// [`GatewayStateMachine::receive`] answers a keep-alive the gateway sends, except the next
    /// one after any the client sent: that one may be the gateway's answer, and answering it could
    /// go on without end.
    pub fn keep_alive(&mut self) -> Vec<GatewayAction> {
        if self.state != State::Open {
            return Vec::new();
        }
        vec![self.send_keep_alive()]
    }

    fn send_keep_alive(&mut self) -> GatewayAction {
        self.keep_alive_awaits_answer = true;
        write_bytes(encode_fixed(&Packet::KeepAlive))
    }

    /// The host gives the PAA cookie [`GatewayAction::CookieRequested`] asked for: the tunnel
    /// create that carries it (MS-TSGU 3.7.5.2 step 1), or nothing when no cookie is awaited. A
    /// cookie that does not fit its length prefix fails the tunnel create stage with
    /// [`GatewayErrorKind::Cookie`].
    pub fn supply_cookie(&mut self, cookie: PaaCookie) -> Vec<GatewayAction> {
        let mut actions = Vec::new();
        if self.state != State::Cookie {
            return actions;
        }
        match self.tunnel_create(Some(cookie)).encode() {
            Ok(request) => {
                self.state = State::TunnelCreate;
                actions.push(write_bytes(request));
            }
            Err(e) => self.fail(GatewayErrorKind::Cookie(e), &mut actions),
        }
        actions
    }

    /// The host gives no PAA cookie for [`GatewayAction::CookieRequested`]: the sequence fails in
    /// the tunnel create stage with [`GatewayErrorKind::CookieDeclined`], or nothing happens when
    /// no cookie is awaited. No packet is sent; the adapter closes the connection (MS-TSGU
    /// 3.7.5.4).
    pub fn decline_cookie(&mut self) -> Vec<GatewayAction> {
        let mut actions = Vec::new();
        if self.state == State::Cookie {
            self.fail(GatewayErrorKind::CookieDeclined, &mut actions);
        }
        actions
    }

    /// The host accepts the consent message [`GatewayAction::ConsentRequested`] handed it: the
    /// tunnel authorization to send (MS-TSGU 3.7.5.2 step 6), or nothing when no consent
    /// message awaits an answer.
    pub fn accept_consent(&mut self) -> Vec<GatewayAction> {
        if self.state != State::Consent {
            return Vec::new();
        }
        vec![self.authorize_tunnel()]
    }

    /// The host declines the consent message [`GatewayAction::ConsentRequested`] handed it: the
    /// sequence fails in the tunnel create stage with [`GatewayErrorKind::ConsentDeclined`], or
    /// nothing happens when no consent message awaits an answer. No Gateway Channel exists yet,
    /// so no packet is sent; the adapter closes the connection (MS-TSGU 3.7.5.4).
    pub fn decline_consent(&mut self) -> Vec<GatewayAction> {
        let mut actions = Vec::new();
        if self.state == State::Consent {
            self.fail(GatewayErrorKind::ConsentDeclined, &mut actions);
        }
        actions
    }

    /// Enter the tunnel authorization stage; the request to send.
    fn authorize_tunnel(&mut self) -> GatewayAction {
        self.enter(State::TunnelAuth, STAGE_TUNNEL_AUTH);
        write_bytes(core::mem::take(&mut self.tunnel_auth))
    }

    fn is_finished(&self) -> bool {
        matches!(self.state, State::Closed | State::Failed)
    }

    fn fail(&mut self, kind: GatewayErrorKind, actions: &mut Vec<GatewayAction>) {
        self.state = State::Failed;
        actions.push(GatewayAction::FailWith(GatewayError {
            stage: self.stage,
            kind,
        }));
    }

    fn enter(&mut self, state: State, stage: &'static str) {
        tracing::debug!(target: "rdg_stage", stage, "entering gateway stage");
        self.state = state;
        self.stage = stage;
    }

    fn on_packet(&mut self, packet: Packet<'_>, actions: &mut Vec<GatewayAction>) {
        match (self.state, packet) {
            (State::Open, Packet::KeepAlive) => {
                if !core::mem::take(&mut self.keep_alive_awaits_answer) {
                    let answer = self.send_keep_alive();
                    actions.push(answer);
                }
            }
            (_, Packet::KeepAlive) => {
                tracing::debug!(
                    target: "rdg_packet",
                    packet_type = tsgu::PKT_TYPE_KEEPALIVE,
                    "skipping a keep-alive while the gateway channel is not open"
                );
            }
            (_, Packet::Other { packet_type, body }) => {
                tracing::debug!(
                    target: "rdg_packet",
                    packet_type,
                    len = body.len(),
                    "skipping a gateway packet"
                );
            }
            (_, Packet::ServiceMessage(message)) => {
                actions.push(GatewayAction::ServiceMessage {
                    message: message.to_string_lossy(),
                });
            }
            (
                _,
                Packet::ReauthMessage {
                    reauth_tunnel_context,
                },
            ) => {
                actions.push(GatewayAction::ReauthenticationRequested {
                    tunnel_context: reauth_tunnel_context,
                });
            }
            (State::Handshake, Packet::HandshakeResponse(response)) => {
                if response.error_code != 0 {
                    return self.refuse(response.error_code, actions);
                }
                if (response.ver_major, response.ver_minor) != VERSION {
                    let (major, minor) = (response.ver_major, response.ver_minor);
                    return self.fail(GatewayErrorKind::VersionMismatch { major, minor }, actions);
                }
                let by_cookie = self.extended_auth == tsgu::HTTP_EXTENDED_AUTH_PAA;
                if by_cookie && response.extended_auth & tsgu::HTTP_EXTENDED_AUTH_PAA == 0 {
                    let extended_auth = response.extended_auth;
                    return self.fail(GatewayErrorKind::PaaNotOffered { extended_auth }, actions);
                }
                if response.server_version != 0 {
                    tracing::debug!(
                        target: "rdg_handshake",
                        server_version = response.server_version,
                        "accepting a handshake response with a non-zero serverVersion"
                    );
                }
                if by_cookie {
                    self.enter(State::Cookie, STAGE_TUNNEL_CREATE);
                    actions.push(GatewayAction::CookieRequested);
                } else {
                    self.enter(State::TunnelCreate, STAGE_TUNNEL_CREATE);
                    actions.push(write_bytes(encode_fixed(&self.tunnel_create(None))));
                }
            }
            (State::TunnelCreate, Packet::TunnelResponse(response)) => {
                if response.status_code != 0 {
                    return self.refuse(response.status_code, actions);
                }
                self.channel.tunnel_id = response.tunnel_id;
                self.channel.negotiated_caps = response.caps_flags;
                let unadvertised = response.caps_flags.unwrap_or(0) & !self.caps_flags;
                if unadvertised != 0 {
                    tracing::debug!(
                        target: "rdg_tunnel",
                        unadvertised,
                        negotiated = response.caps_flags,
                        "accepting negotiated capsFlags the client did not advertise"
                    );
                }
                match response.consent_msg {
                    Some(consent) => {
                        self.state = State::Consent;
                        actions.push(GatewayAction::ConsentRequested {
                            message: consent.to_string_lossy(),
                        });
                    }
                    None => {
                        let request = self.authorize_tunnel();
                        actions.push(request);
                    }
                }
            }
            (State::TunnelAuth, Packet::TunnelAuthResponse(response)) => {
                if response.error_code != 0 {
                    return self.refuse(response.error_code, actions);
                }
                self.channel.redir_flags = response.redir_flags;
                let idle_negotiated = self
                    .channel
                    .negotiated_caps
                    .is_some_and(|caps| caps & tsgu::HTTP_CAPABILITY_IDLE_TIMEOUT != 0);
                self.channel.idle_timeout_minutes =
                    response.idle_timeout.filter(|_| idle_negotiated);
                self.enter(State::ChannelCreate, STAGE_CHANNEL_CREATE);
                actions.push(write_bytes(core::mem::take(&mut self.channel_create)));
            }
            (State::ChannelCreate, Packet::ChannelResponse(response)) => {
                if response.error_code != 0 {
                    return self.refuse(response.error_code, actions);
                }
                self.channel.channel_id = response.channel_id;
                self.enter(State::Open, STAGE_CHANNEL_OPEN);
                actions.push(GatewayAction::ChannelOpen(self.channel.clone()));
            }
            (State::Open, Packet::Data(data)) => actions.push(GatewayAction::Data(data.to_vec())),
            (State::Open | State::Closing, Packet::CloseChannel { status_code }) => {
                actions.push(write_bytes(encode_fixed(&Packet::CloseChannelResponse {
                    status_code: 0,
                })));
                self.state = State::Closed;
                actions.push(GatewayAction::Closed { status_code });
            }
            (State::Closing, Packet::CloseChannelResponse { status_code }) => {
                self.state = State::Closed;
                actions.push(GatewayAction::Closed { status_code });
            }
            (State::Open | State::Closing, packet) => {
                tracing::debug!(
                    target: "rdg_packet",
                    packet_type = packet.packet_type(),
                    "skipping a gateway packet"
                );
            }
            (_, packet) => {
                let packet_type = packet.packet_type();
                self.fail(GatewayErrorKind::UnexpectedPacket { packet_type }, actions);
            }
        }
    }

    fn refuse(&mut self, code: u32, actions: &mut Vec<GatewayAction>) {
        self.fail(GatewayErrorKind::Refused { code }, actions);
    }

    fn tunnel_create(&self, paa_cookie: Option<PaaCookie>) -> Packet<'static> {
        Packet::TunnelCreate(TunnelCreate {
            caps_flags: self.caps_flags,
            reauth_tunnel_context: self.reauth_tunnel_context,
            paa_cookie,
        })
    }
}

/// Encode a packet whose fields all fit their length prefixes by construction.
fn encode_fixed(packet: &Packet<'_>) -> Vec<u8> {
    let encoded = packet.encode();
    encoded.expect("every field of this packet fits its length prefix")
}

fn write_bytes(packet: Vec<u8>) -> GatewayAction {
    GatewayAction::WriteBytes(packet.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::freed_blocks::freed_holding;
    use justrdp_pdu::tsgu::{
        ChannelResponse, HandshakeResponse, TunnelAuthResponse, TunnelResponse,
    };
    use proptest::prelude::*;

    const COOKIE: &str = "tok";

    fn config() -> GatewayConfig {
        GatewayConfig {
            target_host: "srv".to_string(),
            target_port: 3389,
            client_name: "pc".to_string(),
            takes_reauthentication: false,
        }
    }

    #[test]
    fn a_config_name_longer_than_its_length_prefix_is_refused() {
        let long = "x".repeat(40_000);
        let mut with_client = config();
        with_client.client_name = long.clone();
        let mut with_target = config();
        with_target.target_host = long;
        for (config, field) in [(with_client, "clientName"), (with_target, "pResource")] {
            let error = GatewayStateMachine::new(config).unwrap_err();
            assert!(matches!(error, GatewayConfigError::Encode(_)), "{error}");
            assert_eq!(
                error.to_string(),
                format!(
                    "the gateway config cannot be sent: {field} is 80002 long, and its field \
                     admits 65535"
                )
            );
        }
    }

    #[test]
    fn a_config_name_holding_u0000_is_refused() {
        for s in ["a\0b", "\0", "ab\0"] {
            let mut with_client = config();
            with_client.client_name = s.to_string();
            assert_eq!(
                GatewayStateMachine::new(with_client).unwrap_err(),
                GatewayConfigError::Nul {
                    field: "client_name"
                },
                "{s:?}"
            );
            let mut with_target = config();
            with_target.target_host = s.to_string();
            assert_eq!(
                GatewayStateMachine::new(with_target).unwrap_err(),
                GatewayConfigError::Nul {
                    field: "target_host"
                },
                "{s:?}"
            );
        }
        assert!(GatewayStateMachine::new(config()).is_ok());
    }

    #[test]
    fn a_target_host_holding_a_control_character_is_refused() {
        let new = |target_host: &str| {
            GatewayStateMachine::new(GatewayConfig {
                target_host: target_host.to_string(),
                ..config()
            })
        };
        for s in ["a\r\nb", "\n", "a\t", "\u{1B}a", "a\u{7F}", "a\u{85}b"] {
            let error = new(s).unwrap_err();
            assert_eq!(
                error,
                GatewayConfigError::ControlCharacter {
                    field: "target_host"
                },
                "{s:?}"
            );
            assert_eq!(
                error.to_string(),
                "the gateway config's target_host holds a control character"
            );
        }
        for s in ["host.example.test", "HOST", "10.0.0.1", "fe80::1", "서버"] {
            assert!(new(s).is_ok(), "{s:?}");
        }
    }

    /// The handshake request with the `extendedAuth` mstsc sends for PAA (#613).
    const HANDSHAKE_REQUEST: [u8; 14] = [
        0x01, 0x00, // packetType PKT_TYPE_HANDSHAKE_REQUEST
        0x00, 0x00, // reserved
        0x0E, 0x00, 0x00, 0x00, // packetLength 14
        0x01, // verMajor
        0x00, // verMinor
        0x00, 0x00, // clientVersion
        0x02, 0x00, // ExtendedAuth HTTP_EXTENDED_AUTH_PAA
    ];

    /// The tunnel create for the cookie "tok": what mstsc sends (#613) except `capsFlags`, which
    /// is [`ADVERTISED_CAPS`] where mstsc sends 0x3f. `fieldsPresent` 0x1,
    /// the cookie as UTF-16LE with a NUL.
    const TUNNEL_CREATE: [u8; 26] = [
        0x04, 0x00, // packetType PKT_TYPE_TUNNEL_CREATE
        0x00, 0x00, // reserved
        0x1A, 0x00, 0x00, 0x00, // packetLength 26
        0x0E, 0x00, 0x00,
        0x00, // capsFlags IDLE_TIMEOUT | MESSAGING_CONSENT_SIGN | _SERVICE_MSG
        0x01, 0x00, // fieldsPresent HTTP_TUNNEL_PACKET_FIELD_PAA_COOKIE
        0x00, 0x00, // reserved
        0x08, 0x00, // cbLen
        b't', 0x00, b'o', 0x00, b'k', 0x00, 0x00, 0x00, // "tok\0"
    ];

    /// MS-TSGU 2.2.10.14 for the client name "pc", without a statement of health.
    const TUNNEL_AUTH: [u8; 18] = [
        0x06, 0x00, // packetType PKT_TYPE_TUNNEL_AUTH
        0x00, 0x00, // reserved
        0x12, 0x00, 0x00, 0x00, // packetLength 18
        0x00, 0x00, // fieldsPresent
        0x06, 0x00, // cbClientName
        b'p', 0x00, b'c', 0x00, 0x00, 0x00, // "pc\0"
    ];

    /// MS-TSGU 2.2.10.2 for the target "srv" on port 3389.
    const CHANNEL_CREATE: [u8; 24] = [
        0x08, 0x00, // packetType PKT_TYPE_CHANNEL_CREATE
        0x00, 0x00, // reserved
        0x18, 0x00, 0x00, 0x00, // packetLength 24
        0x01, // numResources
        0x00, // numAltResources
        0x3D, 0x0D, // port 3389
        0x03, 0x00, // protocol
        0x08, 0x00, // cbLen
        b's', 0x00, b'r', 0x00, b'v', 0x00, 0x00, 0x00, // "srv\0"
    ];

    fn handshake_response(error_code: u32) -> Vec<u8> {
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

    fn handshake_response_answering(ver_major: u8, ver_minor: u8, extended_auth: u16) -> Vec<u8> {
        Packet::HandshakeResponse(HandshakeResponse {
            error_code: 0,
            ver_major,
            ver_minor,
            server_version: 0,
            extended_auth,
        })
        .encode()
        .unwrap()
    }

    fn tunnel_response(status_code: u32) -> Vec<u8> {
        Packet::TunnelResponse(TunnelResponse {
            server_version: 0,
            status_code,
            tunnel_id: Some(7),
            caps_flags: Some(tsgu::HTTP_CAPABILITY_IDLE_TIMEOUT),
            soh_request: None,
            consent_msg: None,
        })
        .encode()
        .unwrap()
    }

    fn tunnel_auth_response(error_code: u32) -> Vec<u8> {
        Packet::TunnelAuthResponse(TunnelAuthResponse {
            error_code,
            redir_flags: Some(tsgu::HTTP_TUNNEL_REDIR_DISABLE_DRIVE),
            idle_timeout: Some(30),
            soh_response: None,
        })
        .encode()
        .unwrap()
    }

    fn channel_response(error_code: u32) -> Vec<u8> {
        Packet::ChannelResponse(ChannelResponse {
            error_code,
            channel_id: Some(9),
            udp_port: None,
            authn_cookie: None,
        })
        .encode()
        .unwrap()
    }

    fn data_packet(data: &[u8]) -> Vec<u8> {
        Packet::Data(data).encode().unwrap()
    }

    fn write(bytes: &[u8]) -> GatewayAction {
        GatewayAction::WriteBytes(bytes.to_vec().into())
    }

    fn granted() -> GatewayChannel {
        GatewayChannel {
            tunnel_id: Some(7),
            channel_id: Some(9),
            negotiated_caps: Some(tsgu::HTTP_CAPABILITY_IDLE_TIMEOUT),
            redir_flags: Some(tsgu::HTTP_TUNNEL_REDIR_DISABLE_DRIVE),
            idle_timeout_minutes: Some(30),
        }
    }

    #[test]
    fn supplying_the_cookie_leaves_no_copy_in_freed_memory() {
        const TOKEN: &str = "a-token-longer-than-one-growth-step-of-a-buffer";
        let wire: Vec<u8> = TOKEN.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let mut machine = machine_awaiting_cookie();
        let supplied = PaaCookie::from_token(TOKEN).unwrap();
        let mut late = Some(PaaCookie::from_token(TOKEN).unwrap());
        let freed = freed_holding(&[&wire[..32]], || {
            let actions = machine.supply_cookie(supplied);
            assert!(matches!(actions.as_slice(), [GatewayAction::WriteBytes(_)]));
            drop(actions);
            assert_eq!(machine.supply_cookie(late.take().unwrap()), []);
            drop(machine);
        });
        assert_eq!(freed, 0);
    }

    #[test]
    fn the_cookie_a_channel_response_carries_is_left_in_no_buffer_the_machine_frees_or_keeps() {
        let authn_cookie: Vec<u8> = (0..200u32).map(|i| (i * i) as u8 ^ 0x5B).collect();
        let response = Packet::ChannelResponse(ChannelResponse {
            error_code: 0,
            channel_id: Some(9),
            udp_port: None,
            authn_cookie: Some(authn_cookie.clone().into()),
        })
        .encode()
        .unwrap();
        let refused = [&response[..], &[0xFF; 8]].concat();
        for (case, chunks) in [
            ("whole", vec![&response[..]]),
            ("split", vec![&response[..150], &response[150..]]),
            ("before a packet that ends the sequence", vec![&refused]),
        ] {
            let mut machine = machine_awaiting_tunnel_response();
            machine.receive(&tunnel_response(0));
            machine.receive(&tunnel_auth_response(0));
            let mut actions = Vec::new();
            let freed = freed_holding(&[&authn_cookie[..32]], || {
                for chunk in &chunks {
                    actions.extend(machine.receive(chunk));
                }
            });
            assert_eq!(actions[0], GatewayAction::ChannelOpen(granted()), "{case}");
            assert_eq!(freed, 0, "{case}");
            let inbox: Vec<u8> =
                core::mem::take(&mut *core::mem::take(&mut machine.inbox).into_bytes());
            assert_eq!(
                freed_holding(&[&authn_cookie[..32]], || drop(inbox)),
                0,
                "the receive buffer an open tunnel keeps, {case}"
            );
        }
    }

    fn cookie() -> PaaCookie {
        PaaCookie::from_token(COOKIE).unwrap()
    }

    fn machine_awaiting_cookie() -> GatewayStateMachine {
        let mut machine = GatewayStateMachine::new(config()).unwrap();
        machine.start();
        assert_eq!(
            machine.receive(&handshake_response(0)),
            [GatewayAction::CookieRequested]
        );
        machine
    }

    fn machine_awaiting_tunnel_response() -> GatewayStateMachine {
        let mut machine = machine_awaiting_cookie();
        assert_eq!(machine.supply_cookie(cookie()), [write(&TUNNEL_CREATE)]);
        machine
    }

    #[test]
    fn the_sequence_waits_for_the_cookie_and_sends_it_once() {
        let mut machine = machine_awaiting_cookie();
        assert_eq!(machine.stage(), STAGE_TUNNEL_CREATE);
        assert_eq!(machine.receive(&[]), [], "nothing is sent while it waits");

        assert_eq!(machine.supply_cookie(cookie()), [write(&TUNNEL_CREATE)]);
        assert_eq!(machine.stage(), STAGE_TUNNEL_CREATE);
        assert_eq!(machine.supply_cookie(cookie()), [], "it is taken once");
        assert_eq!(machine.decline_cookie(), []);
        assert_eq!(machine.receive(&tunnel_response(0)), [write(&TUNNEL_AUTH)]);
    }

    /// MS-TSGU 2.2.10.10 with `ExtendedAuth` `HTTP_EXTENDED_AUTH_NONE` (2.2.5.3.2).
    const HANDSHAKE_REQUEST_WITHOUT_COOKIE: [u8; 14] = [
        0x01, 0x00, // packetType PKT_TYPE_HANDSHAKE_REQUEST
        0x00, 0x00, // reserved
        0x0E, 0x00, 0x00, 0x00, // packetLength 14
        0x01, // verMajor
        0x00, // verMinor
        0x00, 0x00, // clientVersion
        0x00, 0x00, // ExtendedAuth HTTP_EXTENDED_AUTH_NONE
    ];

    /// MS-TSGU 2.2.10.18 with no optional field.
    const TUNNEL_CREATE_WITHOUT_COOKIE: [u8; 16] = [
        0x04, 0x00, // packetType PKT_TYPE_TUNNEL_CREATE
        0x00, 0x00, // reserved
        0x10, 0x00, 0x00, 0x00, // packetLength 16
        0x0E, 0x00, 0x00,
        0x00, // capsFlags IDLE_TIMEOUT | MESSAGING_CONSENT_SIGN | _SERVICE_MSG
        0x00, 0x00, // fieldsPresent
        0x00, 0x00, // reserved
    ];

    #[test]
    fn without_a_cookie_the_tunnel_create_follows_the_handshake_response_unasked() {
        for extended_auth in [
            tsgu::HTTP_EXTENDED_AUTH_NONE,
            tsgu::HTTP_EXTENDED_AUTH_PAA,
            tsgu::HTTP_EXTENDED_AUTH_SSPI_NTLM,
        ] {
            let mut machine = GatewayStateMachine::without_cookie(config()).unwrap();
            assert_eq!(machine.start(), [write(&HANDSHAKE_REQUEST_WITHOUT_COOKIE)]);
            assert_eq!(
                machine.receive(&handshake_response_answering(1, 0, extended_auth)),
                [write(&TUNNEL_CREATE_WITHOUT_COOKIE)],
                "ExtendedAuth {extended_auth:#06x}"
            );
            assert_eq!(machine.stage(), STAGE_TUNNEL_CREATE);
            assert_eq!(machine.supply_cookie(cookie()), [], "none was asked for");
            assert_eq!(machine.decline_cookie(), []);
            assert_eq!(machine.receive(&tunnel_response(0)), [write(&TUNNEL_AUTH)]);
            assert_eq!(
                machine.receive(&tunnel_auth_response(0)),
                [write(&CHANNEL_CREATE)]
            );
            assert_eq!(
                machine.receive(&channel_response(0)),
                [GatewayAction::ChannelOpen(granted())]
            );
        }
    }

    #[test]
    fn declining_the_cookie_fails_the_tunnel_create_and_sends_nothing() {
        let mut machine = machine_awaiting_cookie();
        let failed = machine.decline_cookie();
        assert_eq!(
            failed,
            [GatewayAction::FailWith(GatewayError {
                stage: STAGE_TUNNEL_CREATE,
                kind: GatewayErrorKind::CookieDeclined,
            })]
        );
        assert_eq!(machine.stage(), STAGE_TUNNEL_CREATE);
        assert_eq!(machine.supply_cookie(cookie()), [], "it stays ended");
        assert_eq!(machine.decline_cookie(), []);
        assert_eq!(machine.receive(&tunnel_response(0)), []);
    }

    #[test]
    fn a_cookie_nothing_asked_for_is_ignored() {
        let mut machine = GatewayStateMachine::new(config()).unwrap();
        machine.start();
        assert_eq!(machine.supply_cookie(cookie()), []);
        assert_eq!(machine.decline_cookie(), []);
        assert_eq!(machine.stage(), STAGE_HANDSHAKE);
        assert_eq!(
            machine.receive(&handshake_response(0)),
            [GatewayAction::CookieRequested],
            "the sequence carries on"
        );

        for mut machine in [machine_awaiting_consent(), open_machine()] {
            let stage = machine.stage();
            assert_eq!(machine.supply_cookie(cookie()), []);
            assert_eq!(machine.decline_cookie(), []);
            assert_eq!(machine.stage(), stage);
        }
    }

    #[test]
    fn a_keep_alive_is_skipped_while_the_cookie_is_awaited_and_a_response_is_not_admitted() {
        let keep_alive = Packet::KeepAlive.encode().unwrap();
        let mut machine = machine_awaiting_cookie();
        assert_eq!(machine.receive(&keep_alive), []);
        assert_eq!(
            machine.receive(&tunnel_response(0)),
            [GatewayAction::FailWith(GatewayError {
                stage: STAGE_TUNNEL_CREATE,
                kind: GatewayErrorKind::UnexpectedPacket {
                    packet_type: tsgu::PKT_TYPE_TUNNEL_RESPONSE,
                },
            })]
        );
        assert_eq!(machine.supply_cookie(cookie()), []);
    }

    /// A machine driven to an open Gateway Channel.
    fn open_machine() -> GatewayStateMachine {
        let mut machine = machine_awaiting_tunnel_response();
        machine.receive(&tunnel_response(0));
        machine.receive(&tunnel_auth_response(0));
        let actions = machine.receive(&channel_response(0));
        assert_eq!(actions, [GatewayAction::ChannelOpen(granted())]);
        machine
    }

    #[test]
    fn the_sequence_sends_each_request_after_the_response_before_it() {
        let mut machine = GatewayStateMachine::new(config()).unwrap();
        assert_eq!(machine.stage(), STAGE_HANDSHAKE);
        assert_eq!(machine.start(), [write(&HANDSHAKE_REQUEST)]);

        assert_eq!(
            machine.receive(&handshake_response(0)),
            [GatewayAction::CookieRequested]
        );
        assert_eq!(machine.stage(), STAGE_TUNNEL_CREATE);
        assert_eq!(machine.supply_cookie(cookie()), [write(&TUNNEL_CREATE)]);

        assert_eq!(machine.receive(&tunnel_response(0)), [write(&TUNNEL_AUTH)]);
        assert_eq!(machine.stage(), STAGE_TUNNEL_AUTH);

        assert_eq!(
            machine.receive(&tunnel_auth_response(0)),
            [write(&CHANNEL_CREATE)]
        );
        assert_eq!(machine.stage(), STAGE_CHANNEL_CREATE);
        assert!(!machine.is_open());

        assert_eq!(
            machine.receive(&channel_response(0)),
            [GatewayAction::ChannelOpen(granted())]
        );
        assert_eq!(machine.stage(), STAGE_CHANNEL_OPEN);
        assert!(machine.is_open());
    }

    /// ADR-0016: the tunnel create advertises what this client handles, not mstsc's 0x3f.
    #[test]
    fn the_idle_timeout_and_both_messages_are_the_capabilities_advertised() {
        assert_eq!(ADVERTISED_CAPS, 0x2 | 0x4 | 0x8);
    }

    /// ADR-0016: a gateway that asks for a second sign-in has to find a host that gives one, so the
    /// bit is the host's to set.
    #[test]
    fn reauthentication_is_advertised_only_where_the_host_takes_it() {
        let takes = |takes_reauthentication| GatewayConfig {
            takes_reauthentication,
            ..config()
        };
        for (takes_reauthentication, caps_flags) in [(false, 0x0E), (true, 0x1E)] {
            let mut by_cookie = GatewayStateMachine::new(takes(takes_reauthentication)).unwrap();
            by_cookie.start();
            by_cookie.receive(&handshake_response(0));
            let mut expected = TUNNEL_CREATE;
            expected[8] = caps_flags;
            assert_eq!(by_cookie.supply_cookie(cookie()), [write(&expected)]);

            let mut authenticated =
                GatewayStateMachine::without_cookie(takes(takes_reauthentication)).unwrap();
            authenticated.start();
            let mut expected = TUNNEL_CREATE_WITHOUT_COOKIE;
            expected[8] = caps_flags;
            assert_eq!(
                authenticated.receive(&handshake_response(0)),
                [write(&expected)]
            );
        }
    }

    #[test]
    #[tracing_test::traced_test]
    fn a_negotiated_reauthentication_is_unadvertised_only_where_the_host_does_not_take_it() {
        let negotiated = tunnel_response_with_caps(Some(tsgu::HTTP_CAPABILITY_REAUTH));
        let after_tunnel = |takes_reauthentication| {
            let mut machine = GatewayStateMachine::new(GatewayConfig {
                takes_reauthentication,
                ..config()
            })
            .unwrap();
            machine.start();
            machine.receive(&handshake_response(0));
            machine.supply_cookie(cookie());
            assert_eq!(machine.receive(&negotiated), [write(&TUNNEL_AUTH)]);
        };
        after_tunnel(true);
        assert!(!logs_contain("rdg_tunnel"));
        after_tunnel(false);
        assert!(logs_contain("unadvertised=16"));
    }

    /// A negotiated `capsFlags` bit outside `ADVERTISED_CAPS` is logged with the bits seen, and
    /// the sequence goes on to the tunnel authorization with the value stored as received; no
    /// field, zero and the advertised bits alone log nothing.
    #[test]
    #[tracing_test::traced_test]
    fn negotiated_caps_outside_the_advertised_ones_are_logged_and_not_refused() {
        let after_tunnel = |caps_flags| {
            let mut machine = machine_awaiting_tunnel_response();
            assert_eq!(
                machine.receive(&tunnel_response_with_caps(caps_flags)),
                [write(&TUNNEL_AUTH)]
            );
            assert_eq!(machine.stage(), STAGE_TUNNEL_AUTH);
            assert_eq!(machine.channel.negotiated_caps, caps_flags);
        };
        for quiet in [None, Some(0), Some(ADVERTISED_CAPS)] {
            after_tunnel(quiet);
        }
        assert!(!logs_contain("rdg_tunnel"));

        let unadvertised = tsgu::HTTP_CAPABILITY_REAUTH | tsgu::HTTP_CAPABILITY_UDP_TRANSPORT;
        after_tunnel(Some(ADVERTISED_CAPS | unadvertised));
        let expected = format!("unadvertised={unadvertised}");
        logs_assert(|lines: &[&str]| {
            match lines
                .iter()
                .filter(|l| l.contains("rdg_tunnel") && l.contains(&expected))
                .count()
            {
                1 => Ok(()),
                n => Err(format!("expected one rdg_tunnel record, found {n}")),
            }
        });
    }

    fn tunnel_response_with_caps(caps_flags: Option<u32>) -> Vec<u8> {
        Packet::TunnelResponse(TunnelResponse {
            server_version: 0,
            status_code: 0,
            tunnel_id: Some(7),
            caps_flags,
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
            caps_flags: Some(
                tsgu::HTTP_CAPABILITY_IDLE_TIMEOUT | tsgu::HTTP_CAPABILITY_MESSAGING_CONSENT_SIGN,
            ),
            soh_request: None,
            consent_msg: Some(UnicodeString::from_str_nul(text).unwrap()),
        })
        .encode()
        .unwrap()
    }

    /// A machine that received a consent message and awaits the host's answer.
    fn machine_awaiting_consent() -> GatewayStateMachine {
        let mut machine = machine_awaiting_tunnel_response();
        assert_eq!(
            machine.receive(&tunnel_response_with_consent("Agree?")),
            [GatewayAction::ConsentRequested {
                message: "Agree?".to_string(),
            }]
        );
        machine
    }

    /// MS-TSGU 3.7.5.2 step 5: the consent message goes to the host, and the tunnel
    /// authorization is not sent until the host accepts.
    #[test]
    fn a_consent_message_holds_the_sequence_until_the_host_accepts() {
        let mut machine = machine_awaiting_consent();
        assert_eq!(machine.stage(), STAGE_TUNNEL_CREATE);
        assert_eq!(machine.receive(&[]), [], "nothing is sent while it waits");

        assert_eq!(machine.accept_consent(), [write(&TUNNEL_AUTH)]);
        assert_eq!(machine.stage(), STAGE_TUNNEL_AUTH);
        assert_eq!(machine.accept_consent(), [], "the answer is taken once");
        assert_eq!(machine.decline_consent(), []);

        assert_eq!(
            machine.receive(&tunnel_auth_response(0)),
            [write(&CHANNEL_CREATE)]
        );
        assert_eq!(
            machine.receive(&channel_response(0)),
            [GatewayAction::ChannelOpen(GatewayChannel {
                negotiated_caps: Some(
                    tsgu::HTTP_CAPABILITY_IDLE_TIMEOUT
                        | tsgu::HTTP_CAPABILITY_MESSAGING_CONSENT_SIGN
                ),
                ..granted()
            })]
        );
    }

    #[test]
    fn declining_the_consent_message_fails_the_tunnel_create() {
        let mut machine = machine_awaiting_consent();
        assert_eq!(
            machine.decline_consent(),
            [GatewayAction::FailWith(GatewayError {
                stage: STAGE_TUNNEL_CREATE,
                kind: GatewayErrorKind::ConsentDeclined,
            })]
        );
        assert_eq!(machine.stage(), STAGE_TUNNEL_CREATE);
        assert_eq!(
            machine.accept_consent(),
            [],
            "a declined tunnel stays ended"
        );
        assert_eq!(machine.decline_consent(), []);
        assert_eq!(machine.receive(&tunnel_auth_response(0)), []);
    }

    /// An answer no consent message asked for does nothing, in every other state.
    #[test]
    fn a_consent_answer_nothing_asked_for_is_ignored() {
        let mut machine = GatewayStateMachine::new(config()).unwrap();
        machine.start();
        assert_eq!(machine.accept_consent(), []);
        assert_eq!(machine.decline_consent(), []);
        assert_eq!(machine.stage(), STAGE_HANDSHAKE);
        assert_eq!(
            machine.receive(&handshake_response(0)),
            [GatewayAction::CookieRequested],
            "the sequence carries on"
        );

        let mut machine = open_machine();
        assert_eq!(machine.accept_consent(), []);
        assert_eq!(machine.decline_consent(), []);
        assert!(machine.is_open());
    }

    #[test]
    fn a_keep_alive_is_skipped_while_consent_is_awaited_and_a_response_is_not_admitted() {
        let keep_alive = Packet::KeepAlive.encode().unwrap();
        let mut machine = machine_awaiting_consent();
        assert_eq!(machine.receive(&keep_alive), []);
        assert_eq!(
            machine.receive(&tunnel_auth_response(0)),
            [GatewayAction::FailWith(GatewayError {
                stage: STAGE_TUNNEL_CREATE,
                kind: GatewayErrorKind::UnexpectedPacket {
                    packet_type: tsgu::PKT_TYPE_TUNNEL_AUTH_RESPONSE,
                },
            })]
        );
        assert_eq!(machine.accept_consent(), []);
    }

    /// A consent message that is present and empty is still the host's to answer.
    #[test]
    fn an_empty_consent_message_is_still_handed_to_the_host() {
        let mut machine = machine_awaiting_tunnel_response();
        let empty = Packet::TunnelResponse(TunnelResponse {
            server_version: 0,
            status_code: 0,
            tunnel_id: Some(7),
            caps_flags: None,
            soh_request: None,
            consent_msg: Some(UnicodeString::from_bytes(Vec::new())),
        })
        .encode()
        .unwrap();
        assert_eq!(
            machine.receive(&empty),
            [GatewayAction::ConsentRequested {
                message: String::new(),
            }]
        );
    }

    /// A refused tunnel create has no consent message to answer, whatever its fields say.
    #[test]
    fn a_refused_tunnel_response_asks_for_no_consent() {
        let mut machine = machine_awaiting_tunnel_response();
        let refused = Packet::TunnelResponse(TunnelResponse {
            server_version: 0,
            status_code: 0x8007_59E9,
            tunnel_id: None,
            caps_flags: None,
            soh_request: None,
            consent_msg: Some(UnicodeString::from_str_nul("Agree?").unwrap()),
        })
        .encode()
        .unwrap();
        assert_eq!(
            machine.receive(&refused),
            [GatewayAction::FailWith(GatewayError {
                stage: STAGE_TUNNEL_CREATE,
                kind: GatewayErrorKind::Refused { code: 0x8007_59E9 },
            })]
        );
    }

    /// What the RD Gateway role of Windows Server 2019 sent a client whose tunnel create
    /// advertised no capability (#613): this handshake response with `ExtendedAuth` 0x7, then
    /// `WS2019_REFUSAL_OF_NO_CAPABILITY`.
    const WS2019_HANDSHAKE_RESPONSE: [u8; 18] = [
        0x02, 0x00, 0x00, 0x00, 0x12, 0x00, 0x00,
        0x00, // PKT_TYPE_HANDSHAKE_RESPONSE, 18 bytes
        0x00, 0x00, 0x00, 0x00, // errorCode
        0x01, 0x00, 0x00, 0x00, // version 1.0, serverVersion 0
        0x07, 0x00, // ExtendedAuth
    ];

    /// The tunnel response after `WS2019_HANDSHAKE_RESPONSE`: `statusCode`
    /// `E_PROXY_CAPABILITYMISMATCH` and no optional field.
    const WS2019_REFUSAL_OF_NO_CAPABILITY: [u8; 18] = [
        0x05, 0x00, 0x00, 0x00, 0x12, 0x00, 0x00, 0x00, // PKT_TYPE_TUNNEL_RESPONSE, 18 bytes
        0x00, 0x00, // serverVersion
        0xE9, 0x59, 0x07, 0x80, // statusCode 0x800759E9
        0x00, 0x00, // fieldsPresent
        0x00, 0x00, // reserved
    ];

    /// Each packet of the Windows Server 2019 refusal fills its `packetLength` exactly.
    #[test]
    fn the_windows_gateway_packets_leave_no_body_byte_unread() {
        for packet in [WS2019_HANDSHAKE_RESPONSE, WS2019_REFUSAL_OF_NO_CAPABILITY] {
            assert_eq!(Packet::decode_with_unread(&packet).unwrap().1, 0);
        }
    }

    /// Body bytes after a packet's last field are logged with the packet type and their count,
    /// and the packet is acted on as without them; exact packets, the Windows gateway's among
    /// them, log nothing.
    #[test]
    #[tracing_test::traced_test]
    fn trailing_body_bytes_are_logged_and_not_refused() {
        let padded = |bytes: &[u8], n: usize| {
            let mut out = bytes.to_vec();
            out.resize(bytes.len() + n, 0);
            out[4..8].copy_from_slice(&u32::try_from(bytes.len() + n).unwrap().to_le_bytes());
            out
        };
        let mut machine = GatewayStateMachine::new(config()).unwrap();
        machine.start();
        machine.receive(&WS2019_HANDSHAKE_RESPONSE);
        machine.supply_cookie(cookie());
        machine.receive(&WS2019_REFUSAL_OF_NO_CAPABILITY);
        let mut machine = open_machine();
        assert_eq!(
            machine.receive(&data_packet(b"x")),
            [GatewayAction::Data(b"x".to_vec())]
        );
        assert!(!logs_contain("unread="));

        let mut machine = GatewayStateMachine::new(config()).unwrap();
        machine.start();
        assert_eq!(
            machine.receive(&padded(&handshake_response(0), 3)),
            [GatewayAction::CookieRequested]
        );
        assert_eq!(machine.stage(), STAGE_TUNNEL_CREATE);
        let mut machine = open_machine();
        assert_eq!(
            machine.receive(&padded(&data_packet(b"x"), 2)),
            [GatewayAction::Data(b"x".to_vec())]
        );
        logs_assert(|lines: &[&str]| {
            let records: Vec<_> = lines
                .iter()
                .filter(|l| l.contains("rdg_packet") && l.contains("unread="))
                .collect();
            let expected = [
                format!("packet_type={} unread=3", tsgu::PKT_TYPE_HANDSHAKE_RESPONSE),
                format!("packet_type={} unread=2", tsgu::PKT_TYPE_DATA),
            ];
            match records.as_slice() {
                [first, second]
                    if first.contains(&expected[0]) && second.contains(&expected[1]) =>
                {
                    Ok(())
                }
                _ => Err(format!("expected {expected:?}, found {records:?}")),
            }
        });
    }

    #[test]
    fn the_refusal_a_windows_gateway_sent_names_the_tunnel_create_and_its_code() {
        let mut machine = GatewayStateMachine::new(config()).unwrap();
        machine.start();
        assert_eq!(
            machine.receive(&WS2019_HANDSHAKE_RESPONSE),
            [GatewayAction::CookieRequested]
        );
        assert_eq!(machine.supply_cookie(cookie()), [write(&TUNNEL_CREATE)]);
        assert_eq!(
            machine.receive(&WS2019_REFUSAL_OF_NO_CAPABILITY),
            [GatewayAction::FailWith(GatewayError {
                stage: STAGE_TUNNEL_CREATE,
                kind: GatewayErrorKind::Refused { code: 0x8007_59E9 },
            })]
        );
    }

    /// MS-TSGU 3.7.3: a gateway that answers another version gets no tunnel create, and so no
    /// cookie.
    #[test]
    fn a_handshake_response_with_another_version_fails_before_the_cookie_is_sent() {
        for (major, minor) in [(1, 1), (2, 0), (0, 0)] {
            let mut machine = GatewayStateMachine::new(config()).unwrap();
            machine.start();
            assert_eq!(
                machine.receive(&handshake_response_answering(
                    major,
                    minor,
                    tsgu::HTTP_EXTENDED_AUTH_PAA
                )),
                [GatewayAction::FailWith(GatewayError {
                    stage: STAGE_HANDSHAKE,
                    kind: GatewayErrorKind::VersionMismatch { major, minor },
                })],
                "version {major}.{minor}"
            );
            assert_eq!(machine.stage(), STAGE_HANDSHAKE);
            assert_eq!(machine.receive(&tunnel_response(0)), [], "nothing follows");
        }
    }

    /// The client asked for PAA alone; a gateway that does not offer it gets no cookie.
    #[test]
    fn a_handshake_response_without_paa_fails_before_the_cookie_is_sent() {
        let without_paa = [
            0,
            tsgu::HTTP_EXTENDED_AUTH_SC,
            tsgu::HTTP_EXTENDED_AUTH_SC | tsgu::HTTP_EXTENDED_AUTH_SSPI_NTLM,
            !tsgu::HTTP_EXTENDED_AUTH_PAA,
        ];
        for extended_auth in without_paa {
            let mut machine = GatewayStateMachine::new(config()).unwrap();
            machine.start();
            assert_eq!(
                machine.receive(&handshake_response_answering(1, 0, extended_auth)),
                [GatewayAction::FailWith(GatewayError {
                    stage: STAGE_HANDSHAKE,
                    kind: GatewayErrorKind::PaaNotOffered { extended_auth },
                })],
                "ExtendedAuth {extended_auth:#06x}"
            );
            assert_eq!(machine.stage(), STAGE_HANDSHAKE);
            assert_eq!(machine.receive(&tunnel_response(0)), [], "nothing follows");
        }
    }

    /// A refusal is reported as one whatever the version and `ExtendedAuth` beside it.
    #[test]
    fn a_refused_handshake_reports_its_code_before_any_mismatch() {
        let refused = Packet::HandshakeResponse(HandshakeResponse {
            error_code: 0x8007_59D8,
            ver_major: 0,
            ver_minor: 0,
            server_version: 0,
            extended_auth: 0,
        })
        .encode()
        .unwrap();
        let mut machine = GatewayStateMachine::new(config()).unwrap();
        machine.start();
        assert_eq!(
            machine.receive(&refused),
            [GatewayAction::FailWith(GatewayError {
                stage: STAGE_HANDSHAKE,
                kind: GatewayErrorKind::Refused { code: 0x8007_59D8 },
            })]
        );
    }

    /// A non-zero handshake `serverVersion` is logged with the value seen, and the sequence
    /// goes on to the tunnel create; a zero one logs nothing.
    #[test]
    #[tracing_test::traced_test]
    fn a_non_zero_handshake_server_version_is_logged_and_not_refused() {
        let response = |server_version| {
            Packet::HandshakeResponse(HandshakeResponse {
                error_code: 0,
                ver_major: 1,
                ver_minor: 0,
                server_version,
                extended_auth: tsgu::HTTP_EXTENDED_AUTH_PAA,
            })
            .encode()
            .unwrap()
        };
        let mut machine = GatewayStateMachine::new(config()).unwrap();
        machine.start();
        assert_eq!(
            machine.receive(&response(0)),
            [GatewayAction::CookieRequested]
        );
        assert!(!logs_contain("server_version="));

        let mut machine = GatewayStateMachine::new(config()).unwrap();
        machine.start();
        assert_eq!(
            machine.receive(&response(0x0102)),
            [GatewayAction::CookieRequested]
        );
        assert_eq!(machine.stage(), STAGE_TUNNEL_CREATE);
        logs_assert(|lines: &[&str]| {
            match lines
                .iter()
                .filter(|l| l.contains("rdg_handshake") && l.contains("server_version=258"))
                .count()
            {
                1 => Ok(()),
                n => Err(format!("expected one rdg_handshake record, found {n}")),
            }
        });
    }

    /// PAA among other offers is a match: the Windows gateway of #613 answered 0x7.
    #[test]
    fn a_handshake_response_offering_paa_among_others_asks_for_the_cookie() {
        let mut machine = GatewayStateMachine::new(config()).unwrap();
        machine.start();
        assert_eq!(
            machine.receive(&handshake_response_answering(1, 0, 0x7)),
            [GatewayAction::CookieRequested]
        );
    }

    #[test]
    fn a_handshake_mismatch_is_displayed_with_what_the_gateway_answered() {
        let version = GatewayError {
            stage: STAGE_HANDSHAKE,
            kind: GatewayErrorKind::VersionMismatch { major: 2, minor: 0 },
        };
        assert_eq!(
            version.to_string(),
            "gateway-handshake: the gateway answered version 2.0, not 1.0"
        );
        let paa = GatewayError {
            stage: STAGE_HANDSHAKE,
            kind: GatewayErrorKind::PaaNotOffered { extended_auth: 0x5 },
        };
        assert_eq!(
            paa.to_string(),
            "gateway-handshake: the gateway's ExtendedAuth 0x0005 does not offer PAA"
        );
    }

    #[test]
    fn responses_split_at_every_byte_drive_the_same_sequence() {
        let mut stream = Vec::new();
        stream.extend(tunnel_response(0));
        stream.extend(tunnel_auth_response(0));
        stream.extend(channel_response(0));
        stream.extend(data_packet(b"hello"));

        let mut machine = GatewayStateMachine::new(config()).unwrap();
        machine.start();
        let mut actions = Vec::new();
        for byte in handshake_response(0) {
            actions.extend(machine.receive(&[byte]));
        }
        assert_eq!(actions, [GatewayAction::CookieRequested]);
        actions.extend(machine.supply_cookie(cookie()));
        for byte in stream {
            actions.extend(machine.receive(&[byte]));
        }
        assert_eq!(
            actions[1..],
            [
                write(&TUNNEL_CREATE),
                write(&TUNNEL_AUTH),
                write(&CHANNEL_CREATE),
                GatewayAction::ChannelOpen(granted()),
                GatewayAction::Data(b"hello".to_vec()),
            ]
        );
    }

    #[test]
    fn several_packets_in_one_read_are_all_acted_on() {
        let mut machine = open_machine();
        let mut bytes = data_packet(b"one");
        bytes.extend(data_packet(b"two"));
        bytes.extend(&data_packet(b"three")[..5]);
        assert_eq!(
            machine.receive(&bytes),
            [
                GatewayAction::Data(b"one".to_vec()),
                GatewayAction::Data(b"two".to_vec()),
            ]
        );
        assert_eq!(
            machine.receive(&data_packet(b"three")[5..]),
            [GatewayAction::Data(b"three".to_vec())]
        );
    }

    /// Each stage's refusal names that stage and carries the gateway's code.
    #[test]
    fn a_refusal_names_the_stage_it_happened_in() {
        type Step = fn(u32) -> Vec<u8>;
        let steps: [(Step, &str); 4] = [
            (handshake_response, STAGE_HANDSHAKE),
            (tunnel_response, STAGE_TUNNEL_CREATE),
            (tunnel_auth_response, STAGE_TUNNEL_AUTH),
            (channel_response, STAGE_CHANNEL_CREATE),
        ];
        for refused_at in 0..steps.len() {
            let mut machine = GatewayStateMachine::new(config()).unwrap();
            machine.start();
            for (step, _) in &steps[..refused_at] {
                machine.receive(&step(0));
                machine.supply_cookie(cookie());
            }
            let (step, stage) = steps[refused_at];
            assert_eq!(
                machine.receive(&step(0x8007_59D8)),
                [GatewayAction::FailWith(GatewayError {
                    stage,
                    kind: GatewayErrorKind::Refused { code: 0x8007_59D8 },
                })]
            );
            assert_eq!(machine.stage(), stage);
            assert_eq!(machine.receive(&step(0)), [], "nothing follows a failure");
        }
    }

    #[test]
    fn a_response_out_of_order_fails_the_stage() {
        let mut machine = GatewayStateMachine::new(config()).unwrap();
        machine.start();
        assert_eq!(
            machine.receive(&tunnel_response(0)),
            [GatewayAction::FailWith(GatewayError {
                stage: STAGE_HANDSHAKE,
                kind: GatewayErrorKind::UnexpectedPacket {
                    packet_type: tsgu::PKT_TYPE_TUNNEL_RESPONSE,
                },
            })]
        );
    }

    /// The header alone refuses an over-long packet, so its body is never awaited.
    #[test]
    fn a_packet_length_over_the_limit_fails_on_its_header() {
        let mut machine = open_machine();
        let mut header = vec![0x0A, 0x00, 0x00, 0x00];
        header.extend((MAX_PACKET_LEN as u32 + 1).to_le_bytes());
        assert_eq!(
            machine.receive(&header),
            [GatewayAction::FailWith(GatewayError {
                stage: STAGE_CHANNEL_OPEN,
                kind: GatewayErrorKind::PacketTooLong {
                    packet_length: MAX_PACKET_LEN as u32 + 1,
                },
            })]
        );
    }

    /// The limit is the longest packet `tsgu` knows a layout for, and it is admitted.
    #[test]
    fn the_longest_tunnel_response_is_within_the_limit() {
        let longest = Packet::TunnelResponse(TunnelResponse {
            server_version: 0,
            status_code: 0,
            tunnel_id: Some(1),
            caps_flags: Some(0),
            soh_request: Some(tsgu::SohRequest {
                nonce: [0; 16],
                server_cert: UnicodeString::from_bytes(vec![0; 65_535]),
            }),
            consent_msg: Some(UnicodeString::from_bytes(vec![0; 65_535])),
        })
        .encode()
        .unwrap();
        assert_eq!(longest.len(), MAX_PACKET_LEN);

        let mut machine = machine_awaiting_tunnel_response();
        assert_eq!(
            machine.receive(&longest),
            [GatewayAction::ConsentRequested {
                message: String::new(),
            }]
        );
        assert_eq!(machine.accept_consent(), [write(&TUNNEL_AUTH)]);
    }

    #[test]
    fn a_packet_that_does_not_decode_fails_the_stage() {
        let mut machine = GatewayStateMachine::new(config()).unwrap();
        machine.start();
        // A handshake response whose packetLength covers the header alone.
        let truncated = [0x02, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00];
        let actions = machine.receive(&truncated);
        assert!(matches!(
            actions.as_slice(),
            [GatewayAction::FailWith(GatewayError {
                stage: STAGE_HANDSHAKE,
                kind: GatewayErrorKind::Decode(DecodeError::InvalidField { .. }),
            })]
        ));
    }

    #[test]
    fn a_keep_alive_is_answered_only_while_the_channel_is_open() {
        let keep_alive = Packet::KeepAlive.encode().unwrap();
        let mut machine = GatewayStateMachine::new(config()).unwrap();
        machine.start();
        assert_eq!(machine.receive(&keep_alive), []);
        machine.receive(&handshake_response(0));
        assert_eq!(machine.receive(&keep_alive), []);
        machine.supply_cookie(cookie());
        assert_eq!(machine.receive(&keep_alive), []);
        machine.receive(&tunnel_response(0));
        assert_eq!(machine.receive(&keep_alive), []);
        machine.receive(&tunnel_auth_response(0));
        assert_eq!(machine.receive(&keep_alive), []);
        machine.receive(&channel_response(0));
        assert!(machine.is_open());

        assert_eq!(machine.receive(&keep_alive), [write(&keep_alive)]);
        assert!(machine.is_open());

        machine.close();
        assert_eq!(machine.receive(&keep_alive), []);
    }

    #[test]
    fn a_keep_alive_is_originated_only_while_the_channel_is_open() {
        let keep_alive = Packet::KeepAlive.encode().unwrap();
        for mut machine in [
            GatewayStateMachine::new(config()).unwrap(),
            machine_awaiting_cookie(),
            machine_awaiting_consent(),
        ] {
            assert_eq!(machine.keep_alive(), []);
        }

        let mut machine = open_machine();
        assert_eq!(machine.keep_alive(), [write(&keep_alive)]);
        assert_eq!(
            machine.keep_alive(),
            [write(&keep_alive)],
            "the next one does not wait for an answer"
        );
        machine.close();
        assert_eq!(machine.keep_alive(), []);
    }

    #[test]
    fn a_gateway_that_answers_every_keep_alive_does_not_exchange_them_without_end() {
        let keep_alive = Packet::KeepAlive.encode().unwrap();
        for (by_client, by_gateway) in [(1, 0), (0, 1), (1, 1), (3, 0), (0, 3), (3, 3)] {
            let mut machine = open_machine();
            for _ in 0..by_client {
                machine.keep_alive();
            }
            let sent = by_client + by_gateway;
            let mut arriving = sent;
            let mut answered = 0;
            while arriving > 0 {
                arriving -= 1;
                let actions = machine.receive(&keep_alive);
                if !actions.is_empty() {
                    assert_eq!(actions, [write(&keep_alive)]);
                    answered += 1;
                    arriving += 1;
                    assert!(answered <= sent, "{by_client} and {by_gateway} do not end");
                }
            }
            if by_gateway == 0 && by_client == 1 {
                assert_eq!(answered, 0, "the answer to our own is not answered");
            }
            if by_client == 0 {
                assert_eq!(answered, by_gateway);
            }
        }
    }

    fn service_message_with_body(body: &[u8]) -> Vec<u8> {
        packet_with_body(tsgu::PKT_TYPE_SERVICE_MESSAGE, body)
    }

    fn packet_with_body(packet_type: u16, body: &[u8]) -> Vec<u8> {
        let mut bytes = packet_type.to_le_bytes().to_vec();
        bytes.extend_from_slice(&[0, 0]);
        bytes.extend_from_slice(&u32::try_from(8 + body.len()).unwrap().to_le_bytes());
        bytes.extend_from_slice(body);
        bytes
    }

    fn service_message(text: &str) -> Vec<u8> {
        Packet::ServiceMessage(UnicodeString::from_str_nul(text).unwrap())
            .encode()
            .unwrap()
    }

    fn told(message: &str) -> GatewayAction {
        GatewayAction::ServiceMessage {
            message: message.to_string(),
        }
    }

    #[test]
    fn a_service_message_reaches_the_host_and_the_channel_carries_on() {
        let mut machine = open_machine();
        let mut bytes = data_packet(b"before");
        bytes.extend(service_message("Maintenance at 18:00"));
        bytes.extend(service_message("Maintenance at 18:00"));
        bytes.extend(data_packet(b"after"));
        assert_eq!(
            machine.receive(&bytes),
            [
                GatewayAction::Data(b"before".to_vec()),
                told("Maintenance at 18:00"),
                told("Maintenance at 18:00"),
                GatewayAction::Data(b"after".to_vec()),
            ]
        );
        assert!(machine.is_open());

        machine.close();
        assert_eq!(machine.receive(&service_message("late")), [told("late")]);
        assert_eq!(
            machine.receive(
                &Packet::CloseChannelResponse { status_code: 0 }
                    .encode()
                    .unwrap()
            ),
            [GatewayAction::Closed { status_code: 0 }]
        );
    }

    #[test]
    fn a_service_message_in_any_opening_stage_does_not_disturb_the_sequence() {
        let mut machine = GatewayStateMachine::new(config()).unwrap();
        machine.start();
        assert_eq!(machine.receive(&service_message("1")), [told("1")]);
        assert_eq!(
            machine.receive(&handshake_response(0)),
            [GatewayAction::CookieRequested]
        );
        assert_eq!(machine.receive(&service_message("2")), [told("2")]);
        assert_eq!(machine.supply_cookie(cookie()), [write(&TUNNEL_CREATE)]);
        assert_eq!(machine.receive(&service_message("3")), [told("3")]);
        assert_eq!(
            machine.receive(&tunnel_response_with_consent("Agree?")),
            [GatewayAction::ConsentRequested {
                message: "Agree?".to_string(),
            }]
        );
        assert_eq!(machine.receive(&service_message("4")), [told("4")]);
        assert_eq!(machine.accept_consent(), [write(&TUNNEL_AUTH)]);
        assert_eq!(machine.receive(&service_message("5")), [told("5")]);
        assert_eq!(
            machine.receive(&tunnel_auth_response(0)),
            [write(&CHANNEL_CREATE)]
        );
        assert_eq!(machine.receive(&service_message("6")), [told("6")]);
        machine.receive(&channel_response(0));
        assert!(machine.is_open());
    }

    #[test]
    fn a_service_message_that_is_not_valid_utf16_is_still_handed_over() {
        let mut machine = open_machine();
        for (body, message) in [
            (&[0x04, 0x00, 0x00, 0xD8, 0x41, 0x00][..], "\u{FFFD}A"),
            (&[0x03, 0x00, 0x41, 0x00, 0x42], "A"),
            (&[0x06, 0x00, 0x41, 0x00, 0x00, 0x00, 0x42, 0x00], "A"),
            (&[0x00, 0x00], ""),
        ] {
            assert_eq!(
                machine.receive(&service_message_with_body(body)),
                [told(message)],
                "{body:02x?}"
            );
        }
    }

    #[test]
    #[tracing_test::traced_test]
    fn a_service_message_cut_short_is_logged_and_skipped() {
        let mut cut = service_message_with_body(&[0x06, 0x00, 0x41, 0x00]);
        cut.extend(service_message_with_body(&[0x06]));
        let mut machine = GatewayStateMachine::new(config()).unwrap();
        machine.start();
        assert_eq!(machine.receive(&cut), []);
        assert_eq!(
            machine.receive(&handshake_response(0)),
            [GatewayAction::CookieRequested]
        );

        let mut machine = open_machine();
        cut.extend(data_packet(b"after"));
        assert_eq!(
            machine.receive(&cut),
            [GatewayAction::Data(b"after".to_vec())]
        );
        assert!(machine.is_open());
        logs_assert(|lines: &[&str]| {
            match lines
                .iter()
                .filter(|l| l.contains("rdg_packet") && l.contains("packet_type=11"))
                .count()
            {
                4 => Ok(()),
                n => Err(format!("expected four rdg_packet records, found {n}")),
            }
        });
    }

    #[test]
    fn a_service_message_is_printed_by_its_length() {
        assert_eq!(format!("{:?}", told("Notice")), "ServiceMessage { len: 6 }");
    }

    fn reauth_message(reauth_tunnel_context: u64) -> Vec<u8> {
        Packet::ReauthMessage {
            reauth_tunnel_context,
        }
        .encode()
        .unwrap()
    }

    fn asked(tunnel_context: u64) -> GatewayAction {
        GatewayAction::ReauthenticationRequested { tunnel_context }
    }

    #[test]
    fn a_reauthentication_request_reaches_the_host_and_the_channel_carries_on() {
        let mut machine = open_machine();
        let mut bytes = data_packet(b"before");
        bytes.extend(reauth_message(0x0102_0304_0506_0708));
        bytes.extend(data_packet(b"after"));
        assert_eq!(
            machine.receive(&bytes),
            [
                GatewayAction::Data(b"before".to_vec()),
                asked(0x0102_0304_0506_0708),
                GatewayAction::Data(b"after".to_vec()),
            ]
        );
        assert!(machine.is_open());
    }

    #[test]
    fn a_reauthentication_request_in_any_opening_stage_does_not_disturb_the_sequence() {
        let mut machine = GatewayStateMachine::new(config()).unwrap();
        machine.start();
        assert_eq!(machine.receive(&reauth_message(1)), [asked(1)]);
        machine.receive(&handshake_response(0));
        assert_eq!(machine.receive(&reauth_message(2)), [asked(2)]);
        assert_eq!(machine.supply_cookie(cookie()), [write(&TUNNEL_CREATE)]);
        assert_eq!(machine.receive(&reauth_message(3)), [asked(3)]);
        assert_eq!(machine.receive(&tunnel_response(0)), [write(&TUNNEL_AUTH)]);
        machine.receive(&tunnel_auth_response(0));
        assert_eq!(machine.receive(&reauth_message(4)), [asked(4)]);
        machine.receive(&channel_response(0));
        assert!(machine.is_open());
    }

    #[test]
    #[tracing_test::traced_test]
    fn a_reauthentication_request_cut_short_is_logged_and_skipped() {
        let mut bytes = packet_with_body(tsgu::PKT_TYPE_REAUTH_MESSAGE, &[1; 7]);
        bytes.extend(data_packet(b"after"));
        let mut machine = open_machine();
        assert_eq!(
            machine.receive(&bytes),
            [GatewayAction::Data(b"after".to_vec())]
        );
        assert!(machine.is_open());
        assert!(logs_contain("packet_type=12"));
    }

    /// MS-TSGU 2.2.10.18 and 2.2.10.19 with both optional fields, the context first.
    #[test]
    fn a_reauthenticating_tunnel_create_names_the_context_and_the_sequence_runs_whole() {
        const WITH_COOKIE: [u8; 34] = [
            0x04, 0x00, 0x00, 0x00, 0x22, 0x00, 0x00, 0x00, // header, packetLength 34
            0x0E, 0x00, 0x00, 0x00, // capsFlags
            0x03, 0x00, // fieldsPresent PAA_COOKIE | REAUTH
            0x00, 0x00, // reserved
            0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01, // reauthTunnelContext
            0x08, 0x00, // cbLen
            b't', 0x00, b'o', 0x00, b'k', 0x00, 0x00, 0x00, // "tok\0"
        ];
        const WITHOUT_COOKIE: [u8; 24] = [
            0x04, 0x00, 0x00, 0x00, 0x18, 0x00, 0x00, 0x00, // header, packetLength 24
            0x0E, 0x00, 0x00, 0x00, // capsFlags
            0x02, 0x00, // fieldsPresent REAUTH
            0x00, 0x00, // reserved
            0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01, // reauthTunnelContext
        ];
        const CONTEXT: u64 = 0x0102_0304_0506_0708;

        let mut by_cookie = GatewayStateMachine::new(config())
            .unwrap()
            .reauthenticating(CONTEXT);
        assert_eq!(by_cookie.start(), [write(&HANDSHAKE_REQUEST)]);
        assert_eq!(
            by_cookie.receive(&handshake_response(0)),
            [GatewayAction::CookieRequested]
        );
        assert_eq!(by_cookie.supply_cookie(cookie()), [write(&WITH_COOKIE)]);

        let mut authenticated = GatewayStateMachine::without_cookie(config())
            .unwrap()
            .reauthenticating(CONTEXT);
        authenticated.start();
        assert_eq!(
            authenticated.receive(&handshake_response(0)),
            [write(&WITHOUT_COOKIE)]
        );

        for mut machine in [by_cookie, authenticated] {
            assert_eq!(machine.receive(&tunnel_response(0)), [write(&TUNNEL_AUTH)]);
            assert_eq!(
                machine.receive(&tunnel_auth_response(0)),
                [write(&CHANNEL_CREATE)]
            );
            assert_eq!(
                machine.receive(&channel_response(0)),
                [GatewayAction::ChannelOpen(granted())]
            );
        }
    }

    /// Extended auth was not asked for; one that arrives anyway is skipped and the channel carries
    /// on.
    #[test]
    fn a_packet_type_this_client_does_not_read_is_skipped() {
        let mut machine = open_machine();
        let mut bytes = Packet::Other {
            packet_type: tsgu::PKT_TYPE_EXTENDED_AUTH_MSG,
            body: &[1, 2, 3],
        }
        .encode()
        .unwrap();
        bytes.extend(data_packet(b"after"));
        assert_eq!(
            machine.receive(&bytes),
            [GatewayAction::Data(b"after".to_vec())]
        );
    }

    #[test]
    fn data_for_the_target_is_wrapped_in_data_packets_of_at_most_65535_bytes() {
        let machine = open_machine();
        assert_eq!(machine.send(b"hi").unwrap(), data_packet(b"hi"));

        let big = vec![0xAB; MAX_DATA_LEN + 1];
        let mut expected = data_packet(&big[..MAX_DATA_LEN]);
        expected.extend(data_packet(&big[MAX_DATA_LEN..]));
        assert_eq!(machine.send(&big).unwrap(), expected);
    }

    #[test]
    fn data_is_refused_while_the_channel_is_not_open() {
        let machine = GatewayStateMachine::new(config()).unwrap();
        assert_eq!(
            machine.send(b"hi"),
            Err(GatewayError {
                stage: STAGE_HANDSHAKE,
                kind: GatewayErrorKind::ChannelNotOpen,
            })
        );
    }

    /// MS-TSGU 3.7.5.4, server-initiated: the response goes out and the channel ends.
    #[test]
    fn a_close_from_the_gateway_is_answered_and_ends_the_channel() {
        let mut machine = open_machine();
        let mut bytes = Packet::CloseChannel {
            status_code: 0x8007_59F8,
        }
        .encode()
        .unwrap();
        bytes.extend(data_packet(b"late"));
        assert_eq!(
            machine.receive(&bytes),
            [
                write(
                    &Packet::CloseChannelResponse { status_code: 0 }
                        .encode()
                        .unwrap()
                ),
                GatewayAction::Closed {
                    status_code: 0x8007_59F8
                },
            ]
        );
        assert!(!machine.is_open());
        assert!(machine.send(b"x").is_err());
        assert_eq!(machine.receive(&data_packet(b"more")), []);
    }

    /// MS-TSGU 3.7.5.4, client-initiated: data after the close is discarded until the response.
    #[test]
    fn a_close_from_the_client_discards_data_until_the_gateway_responds() {
        let mut machine = open_machine();
        assert_eq!(
            machine.close(),
            [write(
                &Packet::CloseChannel { status_code: 0 }.encode().unwrap()
            )]
        );
        assert!(machine.send(b"x").is_err());
        assert_eq!(machine.close(), [], "the close packet is sent once");
        assert_eq!(machine.receive(&data_packet(b"late")), []);
        assert_eq!(
            machine.receive(
                &Packet::CloseChannelResponse { status_code: 0 }
                    .encode()
                    .unwrap()
            ),
            [GatewayAction::Closed { status_code: 0 }]
        );
    }

    #[test]
    fn a_close_from_the_gateway_that_crosses_the_clients_ends_the_channel() {
        let mut machine = open_machine();
        machine.close();
        let close = Packet::CloseChannel {
            status_code: 0x8007_59D8,
        };
        assert_eq!(
            machine.receive(&close.encode().unwrap()),
            [
                write(
                    &Packet::CloseChannelResponse { status_code: 0 }
                        .encode()
                        .unwrap()
                ),
                GatewayAction::Closed {
                    status_code: 0x8007_59D8
                },
            ]
        );
    }

    #[test]
    fn the_idle_timeout_is_reported_only_when_the_gateway_negotiated_it() {
        let mut machine = machine_awaiting_tunnel_response();
        let without_idle = Packet::TunnelResponse(TunnelResponse {
            server_version: 0,
            status_code: 0,
            tunnel_id: Some(7),
            caps_flags: Some(0),
            soh_request: None,
            consent_msg: None,
        })
        .encode()
        .unwrap();
        machine.receive(&without_idle);
        machine.receive(&tunnel_auth_response(0));
        let actions = machine.receive(&channel_response(0));
        assert_eq!(
            actions,
            [GatewayAction::ChannelOpen(GatewayChannel {
                negotiated_caps: Some(0),
                idle_timeout_minutes: None,
                ..granted()
            })]
        );
    }

    #[test]
    fn a_cookie_longer_than_its_length_prefix_fails_the_tunnel_create_and_is_not_sent() {
        let mut machine = machine_awaiting_cookie();
        let actions = machine.supply_cookie(PaaCookie::from_bytes(vec![0; 65_536]));
        let [GatewayAction::FailWith(error)] = actions.as_slice() else {
            panic!("a failure and nothing to write: {actions:?}");
        };
        assert_eq!(
            error.to_string(),
            "gateway-tunnel-create: the PAA cookie cannot be sent: PAACookie is 65536 long, and \
             its field admits 65535"
        );
        assert_eq!(machine.supply_cookie(cookie()), [], "it stays ended");
    }

    /// The cookie's text and its UTF-16LE bytes, in the forms `Debug` could print them.
    fn assert_cookie_absent(text: &str) {
        assert!(!text.contains("secret-cookie"), "{text}");
        assert!(!text.contains("115, 0, 101, 0"), "{text}");
    }

    #[test]
    fn the_cookie_is_in_no_debug_output() {
        let mut machine = machine_awaiting_cookie();
        let secret = PaaCookie::from_token("secret-cookie").unwrap();
        let tunnel_create = machine.supply_cookie(secret);
        assert_cookie_absent(&format!("{machine:?}"));
        let failed = machine.receive(&tunnel_response(5));
        assert_cookie_absent(&format!("{failed:?} {machine:?}"));

        let mut machine = machine_awaiting_cookie();
        let too_long = "secret-cookie".repeat(5000);
        let refused = machine.supply_cookie(PaaCookie::from_token(&too_long).unwrap());
        assert!(matches!(refused[..], [GatewayAction::FailWith(_)]));
        assert_cookie_absent(&format!("{refused:?} {machine:?}"));

        assert_eq!(
            format!("{tunnel_create:?}"),
            "[WriteBytes { len: 46 }]",
            "the request is printed by its length"
        );
    }

    #[test]
    fn a_consent_message_is_printed_by_its_length() {
        let action = GatewayAction::ConsentRequested {
            message: "Agree?".to_string(),
        };
        assert_eq!(format!("{action:?}"), "ConsentRequested { len: 6 }");
    }

    /// One server packet a stage can receive, well formed.
    fn server_packet() -> impl Strategy<Value = Vec<u8>> {
        prop_oneof![
            any::<u32>().prop_map(|code| handshake_response(code & 1)),
            (any::<u8>(), any::<u8>(), any::<u16>()).prop_map(|(major, minor, auth)| {
                handshake_response_answering(major & 1, minor & 1, auth & 0x7)
            }),
            any::<u32>().prop_map(|code| tunnel_response(code & 1)),
            "[a-z]{0,8}".prop_map(|text| tunnel_response_with_consent(&text)),
            any::<u32>().prop_map(|code| tunnel_auth_response(code & 1)),
            any::<u32>().prop_map(|code| channel_response(code & 1)),
            proptest::collection::vec(any::<u8>(), 0..=64).prop_map(|data| data_packet(&data)),
            proptest::collection::vec(any::<u8>(), 0..=8)
                .prop_map(|body| service_message_with_body(&body)),
            any::<u64>().prop_map(reauth_message),
            Just(Packet::KeepAlive.encode().unwrap()),
            any::<u32>()
                .prop_map(|status_code| { Packet::CloseChannel { status_code }.encode().unwrap() }),
            any::<u32>().prop_map(|status_code| {
                Packet::CloseChannelResponse { status_code }
                    .encode()
                    .unwrap()
            }),
        ]
    }

    /// What the gateway sends in one read: the four responses in order more often than not, then
    /// well-formed packets, some with a byte overwritten, some cut short, some arbitrary bytes.
    fn gateway_reads() -> impl Strategy<Value = Vec<Vec<u8>>> {
        let piece = prop_oneof![
            6 => server_packet(),
            2 => (server_packet(), any::<usize>(), any::<u8>()).prop_map(|(mut bytes, at, v)| {
                let at = at % bytes.len();
                bytes[at] = v;
                bytes
            }),
            1 => (server_packet(), any::<usize>()).prop_map(|(mut bytes, at)| {
                bytes.truncate(at % bytes.len());
                bytes
            }),
            1 => proptest::collection::vec(any::<u8>(), 0..=32),
        ];
        (
            any::<bool>(),
            proptest::collection::vec(piece, 0..=12),
            any::<bool>(),
        )
            .prop_map(|(opened, mut reads, split)| {
                if opened {
                    reads.splice(
                        0..0,
                        [
                            handshake_response(0),
                            tunnel_response(0),
                            tunnel_auth_response(0),
                            channel_response(0),
                        ],
                    );
                }
                if split {
                    reads = reads
                        .concat()
                        .chunks(3)
                        .map(<[u8]>::to_vec)
                        .collect::<Vec<_>>();
                }
                reads
            })
    }

    proptest! {
        // ADR-0008: every byte here is the gateway's, and so are packetLength and the order.
        #![proptest_config(ProptestConfig::with_cases(2048))]

        #[test]
        fn no_message_for_the_host_ends_an_open_channel(
            packet_type in proptest::sample::select(vec![
                tsgu::PKT_TYPE_SERVICE_MESSAGE,
                tsgu::PKT_TYPE_REAUTH_MESSAGE,
            ]),
            body in proptest::collection::vec(prop_oneof![0u8..=8, any::<u8>()], 0..=16),
        ) {
            let mut machine = open_machine();
            let mut bytes = packet_with_body(packet_type, &body);
            bytes.extend(data_packet(b"after"));
            let actions = machine.receive(&bytes);
            prop_assert_eq!(actions.last(), Some(&GatewayAction::Data(b"after".to_vec())));
            prop_assert!(machine.is_open());
        }

        /// The machine never panics, never holds more than one packet's worth of bytes, and
        /// says nothing after it failed or closed, and hands on no data after the client's close. A
        /// cookie answer and a consent answer are given after every read, asked for or not.
        #[test]
        fn receive_never_panics_and_never_buffers_past_the_limit(
            reads in gateway_reads(),
            cookie_given in proptest::bool::weighted(0.9),
            by_cookie in any::<bool>(),
            closes_at in 0..24usize,
        ) {
            let mut machine = if by_cookie {
                GatewayStateMachine::new(config())
            } else {
                GatewayStateMachine::without_cookie(config())
            }
            .unwrap();
            machine.start();
            let mut finished = false;
            let mut closing = false;
            for (index, read) in reads.into_iter().enumerate() {
                let mut actions = machine.receive(&read);
                let has_data = actions
                    .iter()
                    .any(|action| matches!(action, GatewayAction::Data(_)));
                prop_assert!(!closing || !has_data);
                prop_assert!(machine.inbox.len() < MAX_PACKET_LEN);
                let cookie_asked = actions.contains(&GatewayAction::CookieRequested);
                prop_assert!(by_cookie || !cookie_asked);
                let cookie_answer = if cookie_given {
                    machine.supply_cookie(cookie())
                } else {
                    machine.decline_cookie()
                };
                prop_assert!(cookie_asked || cookie_answer.is_empty());
                let asked = actions
                    .iter()
                    .any(|action| matches!(action, GatewayAction::ConsentRequested { .. }));
                let answer = if read.len() % 2 == 0 {
                    machine.accept_consent()
                } else {
                    machine.decline_consent()
                };
                prop_assert!(asked || answer.is_empty());
                actions.extend(cookie_answer);
                actions.extend(answer);
                actions.extend(machine.keep_alive());
                if finished {
                    prop_assert!(actions.is_empty());
                }
                finished |= actions.iter().any(|action| {
                    matches!(action, GatewayAction::FailWith(_) | GatewayAction::Closed { .. })
                });
                let _ = machine.send(&read);
                if index == closes_at {
                    closing = !machine.close().is_empty();
                    prop_assert!(!finished || !closing);
                }
            }
        }
    }
}
