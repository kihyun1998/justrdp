//! The sans-IO connection state machine (ADR-0001). It drives the RDP connect sequence by
//! consuming [`Event`]s (socket connected, bytes received) and emitting [`Action`]s (open the
//! socket, write bytes, fail) — never touching the socket itself. The full sequence:
//! `tcp-connect` → `x224-negotiate` → `tls-handshake` → `nla-credssp` → `capability-exchange`
//! (MCS/GCC, channel join, Client Info, licensing, Demand/Confirm Active) → `activation`
//! (Synchronize / Control / Font List ↔ Font Map) → `session-active`.

use crate::advertise::ConnectConfigError;
use crate::message_channel::{self, BandwidthMeter, MessageChannelError, Received};
use crate::receive_buffer::ReceiveBuffer;
use crate::server_redirection::{self, ServerRedirection};
use justrdp_pdu::capability::{self, CapabilitySet};
use justrdp_pdu::client_info;
use justrdp_pdu::cursor::ReadCursor;
use justrdp_pdu::gcc::{ClientGccBlocks, ClientNetworkData, ServerEarlyCapabilityFlags};
use justrdp_pdu::nego::{self, NegFailureCode, NegRequest, NegResponse, SecurityProtocol};
use justrdp_pdu::rdstls::{self, RdstlsResultCode};
use justrdp_pdu::server_redirection::has_enhanced_packet_flags;
use justrdp_pdu::{EncodeError, finalization, gcc, license, mcs, share, tpkt, x224};
use justrdp_security::license_crypto;
use justrdp_security::standard::{
    ClientRandom, EncryptionLevel, EncryptionMethod, StandardSecurity, StandardSecurityError,
    encrypt_client_random,
};
use zeroize::Zeroizing;

/// The Client Core Data a host gives the connect (`[MS-RDPBCGR]` 2.2.1.3.2): every field of
/// [`gcc::ClientCoreData`] but those the connect fills in. `desktopWidth`, `desktopHeight` and the
/// DPI tail come from [`ConnectConfig::monitor_layout`] (ADR-0016's 2026-12-21 amendment), and
/// `serverSelectedProtocol` echoes the protocol the server selected. Every field here reaches the
/// wire verbatim, as the [`gcc::ClientCoreData`] field of the same name says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientCoreConfig {
    /// `rdpVersion` (e.g. [`gcc::RDP_VERSION_10_12`]).
    pub version: u32,
    /// Active input locale identifier (e.g. 0x0409 en-US, 0x0412 ko-KR).
    pub keyboard_layout: u32,
    /// Client build number (informational).
    pub client_build: u32,
    /// Client machine name, at most [`crate::advertise::MAX_CLIENT_NAME_UNITS`] UTF-16 code units,
    /// since the New License Request sends it whole; it holds no U+0000.
    pub client_name: String,
    /// Keyboard type (e.g. [`gcc::KEYBOARD_TYPE_IBM_ENHANCED`]).
    pub keyboard_type: u32,
    /// Keyboard subtype (OEM-dependent).
    pub keyboard_subtype: u32,
    /// Number of function keys.
    pub keyboard_functional_keys_count: u32,
    /// IME file name (usually empty), at most [`gcc::MAX_CORE_STRING_UNITS`] UTF-16 code units,
    /// holding no U+0000.
    pub ime_file_name: String,
    /// `postBeta2ColorDepth`, within what [`crate::advertise`] honours.
    pub post_beta2_color_depth: u16,
    /// `clientProductId` (informational, typically 1).
    pub client_product_id: u16,
    /// `serialNumber` (informational, typically 0).
    pub serial_number: u32,
    /// `highColorDepth`, within what [`crate::advertise`] honours.
    pub high_color_depth: u16,
    /// `supportedColorDepths` bits (`SUPPORTED_COLOR_DEPTH_*`), within what [`crate::advertise`]
    /// honours.
    pub supported_color_depths: u16,
    /// `earlyCapabilityFlags`, the caller's verbatim (ADR-0016), within
    /// [`crate::advertise::HONOURED_EARLY_CAPABILITY_FLAGS`].
    pub early_capability_flags: gcc::ClientEarlyCapabilityFlags,
    /// `clientDigProductId` (informational, usually empty), at most
    /// [`gcc::MAX_CORE_STRING_UNITS`] UTF-16 code units, holding no U+0000.
    pub dig_product_id: String,
    /// `connectionType` (read only with
    /// [`gcc::ClientEarlyCapabilityFlags::VALID_CONNECTION_TYPE`]).
    /// [`gcc::CONNECTION_TYPE_AUTODETECT`] can cost [`ClientInfoConfig::performance_flags`] its
    /// effect.
    pub connection_type: u8,
}

impl Default for ClientCoreConfig {
    /// The fields of [`gcc::ClientCoreData::default`], which says what they advertise.
    fn default() -> Self {
        let gcc::ClientCoreData {
            version,
            keyboard_layout,
            client_build,
            client_name,
            keyboard_type,
            keyboard_subtype,
            keyboard_functional_keys_count,
            ime_file_name,
            post_beta2_color_depth,
            client_product_id,
            serial_number,
            high_color_depth,
            supported_color_depths,
            early_capability_flags,
            dig_product_id,
            connection_type,
            ..
        } = gcc::ClientCoreData::default();
        Self {
            version,
            keyboard_layout,
            client_build,
            client_name,
            keyboard_type,
            keyboard_subtype,
            keyboard_functional_keys_count,
            ime_file_name,
            post_beta2_color_depth,
            client_product_id,
            serial_number,
            high_color_depth,
            supported_color_depths,
            early_capability_flags,
            dig_product_id,
            connection_type,
        }
    }
}

impl ClientCoreConfig {
    fn core_data(
        &self,
        layout: &crate::monitor::ConnectLayout,
        selected: SecurityProtocol,
    ) -> gcc::ClientCoreData {
        gcc::ClientCoreData {
            version: self.version,
            desktop_width: layout.desktop_size.0,
            desktop_height: layout.desktop_size.1,
            keyboard_layout: self.keyboard_layout,
            client_build: self.client_build,
            client_name: self.client_name.clone(),
            keyboard_type: self.keyboard_type,
            keyboard_subtype: self.keyboard_subtype,
            keyboard_functional_keys_count: self.keyboard_functional_keys_count,
            ime_file_name: self.ime_file_name.clone(),
            post_beta2_color_depth: self.post_beta2_color_depth,
            client_product_id: self.client_product_id,
            serial_number: self.serial_number,
            high_color_depth: self.high_color_depth,
            supported_color_depths: self.supported_color_depths,
            early_capability_flags: self.early_capability_flags,
            dig_product_id: self.dig_product_id.clone(),
            connection_type: self.connection_type,
            server_selected_protocol: selected,
            dpi: layout.dpi,
        }
    }
}

/// Everything the connect sequence needs from the caller, fixed at construction. The GCC fields
/// — most critically `core.early_capability_flags`, the EGFX gate (ADR-0017) — reach the wire
/// **verbatim**; the Client Core Data's desktop size and DPI tail come from
/// [`Self::monitor_layout`] and its `serverSelectedProtocol` from the negotiation. What the core
/// cannot honour is refused, not sent: see [`crate::advertise`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectConfig {
    /// Protocols to advertise in the X.224 security negotiation. One outside
    /// [`crate::advertise::HONOURED_PROTOCOLS`] is refused by [`crate::advertise`].
    ///
    /// `RDSTLS` is for the target of a server redirection whose password is
    /// [`crate::RedirectionPassword::Rdstls`], beside `SSL` or alone
    /// ([`ConnectConfigError::RdstlsBesideAnotherSignIn`]). A server that then selects anything else
    /// fails the connect with [`ConnectError::RdstlsNotSelected`].
    pub requested: SecurityProtocol,
    /// The `correlationId` to send in the X.224 Connection Request's `RDP_NEG_CORRELATION_INFO`
    /// (`[MS-RDPBCGR]` 2.2.1.1.2), which a server or broker records for diagnostics. `None`
    /// sends none. The values 2.2.1.1.2 rules out are refused by [`crate::advertise`].
    pub correlation_id: Option<[u8; 16]>,
    /// The routing token to send in front of the `RDP_NEG_REQ` in the X.224 Connection Request
    /// (`[MS-RDPBCGR]` 2.2.1.1), by which a load balancer or broker picks the server: from a Server
    /// Redirection's `LoadBalanceInfo`, or from wherever the host has one for its first connection.
    /// `None` sends none.
    ///
    /// It goes out unchanged, and in clear text, with the CR LF it must end with added where it has
    /// none. One that does not fit the request, or that a CR LF would end early, is refused by
    /// [`crate::advertise`].
    pub routing_token: Option<Vec<u8>>,
    /// Restricted Admin mode: NLA authenticates the user as usual and then hands the server empty
    /// credentials, so the password does not reach it. `false` is the default.
    ///
    /// The Connection Request carries `RESTRICTED_ADMIN_MODE_REQUIRED` (`[MS-RDPBCGR]` 2.2.1.1.1).
    /// Unless the server answers `RESTRICTED_ADMIN_MODE_SUPPORTED` and selects `HYBRID` or
    /// `HYBRID_EX`, the connect fails before any credential is sent; it never falls back to sending
    /// the password. The adapter that runs CredSSP reads this field too, and sends the empty
    /// credentials.
    ///
    /// [`Self::requested`] must name `HYBRID` or `HYBRID_EX`: without either the config is refused
    /// before the connection starts ([`ConnectConfigError::RestrictedAdminWithoutNla`]).
    ///
    /// The error is [`ConnectError::RestrictedAdminUnsupported`] where the server selected a
    /// protocol the host requested, or Standard RDP Security. A server that refuses the
    /// negotiation, selects another protocol or sends no negotiation response fails the connect as
    /// it does without the mode: [`ConnectError::NegotiationFailed`],
    /// [`ConnectError::UnsupportedProtocol`] or [`ConnectError::Decode`].
    ///
    /// - The account must be an administrator of the server.
    /// - The server must allow the mode: the `REG_DWORD` value `DisableRestrictedAdmin` is 0 under
    ///   `HKLM\SYSTEM\CurrentControlSet\Control\Lsa`.
    /// - A server that answers "supported" can still refuse the logon. The session then becomes
    ///   active all the same, and the refusal shows only on the remote screen.
    /// - The session reaches other machines as the server computer, not as the user.
    /// - mstsc's `/restrictedAdmin` also asks for the administrative session. This field does not:
    ///   a host that wants it sets [`Self::cluster`].
    pub restricted_admin: bool,
    /// The Client Core Data fields the host chooses, sent as given.
    pub core: ClientCoreConfig,
    /// The host's Monitor Layout. It gives the Client Core Data its desktop size, the Virtual
    /// Desktop that encloses every monitor, and its DPI tail, the primary monitor's physical
    /// size, orientation and scale, left out when those are unknown, not rotated and 100 percent.
    /// With more than one monitor the connect also sends the Client Monitor Data and Client
    /// Monitor Extended Data (`[MS-RDPBCGR]` 2.2.1.3.6, 2.2.1.3.10), and fails with
    /// [`ConnectError::ExtendedClientDataUnsupported`] when the server's `RDP_NEG_RSP` does not
    /// take them; whether to connect again with one monitor is the host's. A layout whose primary
    /// is not at the origin is moved so it is; one the server would refuse, or one of several
    /// monitors past [`crate::framebuffer::MAX_DESKTOP_DIM`] a side, is refused by
    /// [`crate::advertise`] ([`crate::MonitorLayoutError`]).
    pub monitor_layout: crate::MonitorLayout,
    /// The Client Security Data: all-zero with TLS transport security, the methods to offer under
    /// [`Self::standard_security`].
    pub security: gcc::ClientSecurityData,
    /// The host's opt-in to Standard RDP Security (ADR-0020), with this connection's client random
    /// from a cryptographically safe source. `requested` must then be empty. `None` is the default,
    /// and a server that selects this protection is then refused.
    pub standard_security: Option<ClientRandom>,
    /// The Client Cluster Data (`[MS-RDPBCGR]` 2.2.1.3.5), sent verbatim right after the Core
    /// block; `None` sends none.
    ///
    /// A host that follows a Server Redirection ([`Action::Redirected`],
    /// [`crate::SessionOutput::Redirected`]) says so with
    /// [`gcc::ClusterFlags::REDIRECTION_SUPPORTED`] and a version, such as
    /// [`gcc::ClusterFlags::REDIRECTION_VERSION5`]. [`crate::advertise`] refuses a version without that
    /// flag, and [`gcc::ClusterFlags::REDIRECTED_SMARTCARD`].
    ///
    /// A host asks for the administrative session, as mstsc's `/admin` does, with
    /// [`gcc::ClusterFlags::REDIRECTED_SESSION_ID_FIELD_VALID`] and `redirected_session_id` 0: the one
    /// field in which mstsc's
    /// `/admin` Connect-Initial differs from its plain one (measured in
    /// `docs/map/territory/mcs-gcc-channel-setup.md`, where a server without the RD Session Host
    /// role is recorded giving a new session either way).
    pub cluster: Option<gcc::ClientClusterData>,
    /// Static virtual channels to request in the Client Network Data, in order, at most
    /// [`gcc::MAX_STATIC_CHANNELS`]. The server answers with one channel ID per
    /// entry.
    pub channels: Vec<gcc::ChannelDef>,
    /// The Client Info PDU settings (Secure Settings Exchange, MS-RDPBCGR 2.2.1.11) — sent on
    /// the I/O channel as soon as the channel join completes.
    pub client_info: ClientInfoConfig,
    /// The capability sets to send in Confirm Active, **verbatim** — the same anti-hardcode
    /// contract as `core.early_capability_flags` (ADR-0016). The machine touches exactly one
    /// thing: the Bitmap set's desktop size is overwritten with the server-negotiated size from
    /// Demand Active (a wire fact, like `serverSelectedProtocol`). Start from
    /// [`capability::default_client_capabilities`] and edit as needed, within what
    /// [`crate::advertise`] honours and a Confirm Active that fits a Send Data Request, with at most
    /// [`capability::MAX_BITMAP_CODECS`] codecs in a Bitmap Codecs set.
    pub capabilities: Vec<CapabilitySet>,
    /// Licensing parameters for the full MS-RDPELE negotiation (most servers short-circuit it
    /// with `STATUS_VALID_CLIENT` and never consume these).
    pub license: LicenseConfig,
    /// Bitmaps kept from earlier sessions ([`crate::SessionOutput::PersistentBitmap`]), whose
    /// keys the Persistent Key List PDU announces (`[MS-RDPBCGR]` 2.2.1.17). Per cache, the
    /// entries are `0..n` in list order: the key a PDU lists `i`-th for a cache names entry `i`.
    /// Sent only with `PERSISTENT_KEYS_EXPECTED_FLAG` in the Revision 2 set and to a server that
    /// advertised Bitmap Cache Host Support; [`ActivationResult::persistent_bitmaps`] carries
    /// the ones announced.
    pub persistent_bitmaps: Vec<crate::PersistentBitmap>,
}

/// Caller-supplied licensing parameters (MS-RDPELE). Reaches the wire verbatim.
///
/// The entropy below keys the licensing exchange of one connection. It is not a user credential.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LicenseConfig {
    /// Fresh per-connection randomness for the licensing key exchange. Generate with a real
    /// RNG at the adapter boundary (the sans-IO machine cannot produce randomness itself).
    pub entropy: LicenseEntropy,
    /// `PlatformId` for the New License Request (client OS / ISV identification, e.g.
    /// [`license::PLATFORM_ID_NT_POST_52_MICROSOFT`]).
    pub platform_id: u32,
    /// `ClientHardwareId` for the Platform Challenge Response — four caller-chosen words
    /// identifying this device to the license server (MS-RDPELE 2.2.2.5.1).
    pub hardware_id: [u32; 4],
}

/// Per-connection randomness for licensing: the client random and the premaster secret the
/// session keys derive from (MS-RDPELE 5.1.1–5.1.2). Its `Debug` prints the client random and never
/// the premaster secret.
#[derive(Clone, PartialEq, Eq)]
pub struct LicenseEntropy {
    /// `ClientRandom` (sent in the clear in the New License Request).
    pub client_random: [u8; license::RANDOM_SIZE],
    /// The premaster secret (sent RSA-encrypted to the server certificate's key). Zeroed when
    /// dropped, and boxed so that moving this struct leaves no copy behind.
    pub premaster_secret: Box<Zeroizing<[u8; license::PREMASTER_SECRET_SIZE]>>,
}

impl core::fmt::Debug for LicenseEntropy {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LicenseEntropy")
            .field("client_random", &self.client_random)
            .finish_non_exhaustive()
    }
}

/// Caller-supplied fields of the Client Info PDU. Every field reaches the wire verbatim, and no
/// string holds U+0000, which the server reads as the string's end ([`crate::advertise::check`]
/// refuses one).
///
/// There is deliberately **no password field**: a user's password never enters the sans-IO machine
/// (ADR-0002; `docs/map/territory/nla-credssp.md`). Under NLA the session logs on with the
/// CredSSP-delegated credentials, so the wire's password field is sent empty; a future
/// autologon-over-plain-SSL feature would have to thread a password at the adapter boundary
/// instead. With [`ConnectConfig::restricted_admin`] the delegated credentials are empty, and the
/// domain and user name here are still sent. The one secret here is `reconnect_cookie`'s random,
/// which is zeroed when dropped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientInfoConfig {
    /// `INFO_*` flags (e.g. AUTOLOGON, MOUSE, LOGON_NOTIFY) — caller policy, within
    /// [`crate::advertise::HONOURED_CLIENT_INFO_FLAGS`]. The PDU encoder adds only
    /// `INFO_UNICODE`, which must match the UTF-16 strings it writes.
    pub flags: client_info::ClientInfoFlags,
    /// Logon domain (may be empty), at most [`crate::advertise::MAX_CLIENT_INFO_STRING_UNITS`]
    /// UTF-16 code units.
    pub domain: String,
    /// Logon user name (may be empty; under NLA the delegated identity wins, and with
    /// [`ConnectConfig::restricted_admin`] there is none), at most
    /// [`crate::advertise::MAX_CLIENT_INFO_STRING_UNITS`] UTF-16 code units.
    pub username: String,
    /// Program to run instead of the shell (usually empty), at most
    /// [`crate::advertise::MAX_CLIENT_INFO_STRING_UNITS`] UTF-16 code units.
    pub alternate_shell: String,
    /// Working directory for the alternate shell, at most
    /// [`crate::advertise::MAX_CLIENT_INFO_STRING_UNITS`] UTF-16 code units.
    pub work_dir: String,
    /// `clientAddressFamily` (see [`client_info::ADDRESS_FAMILY_INET`]).
    pub address_family: u16,
    /// The client's own address as text (informational), at most
    /// [`crate::advertise::MAX_CLIENT_ADDRESS_UNITS`] UTF-16 code units.
    pub client_address: String,
    /// The client software directory (informational), at most
    /// [`crate::advertise::MAX_CLIENT_INFO_STRING_UNITS`] UTF-16 code units.
    pub client_dir: String,
    /// The client time zone, whose names are at most
    /// [`client_info::MAX_TIME_ZONE_NAME_UNITS`] UTF-16 code units each.
    pub timezone: client_info::TimezoneInfo,
    /// `clientSessionId` — 2.2.1.11.1.1.1: ignored by the server, SHOULD be zero.
    pub session_id: u32,
    /// `performanceFlags` (`PERF_*` bits). With [`gcc::CONNECTION_TYPE_AUTODETECT`] in
    /// [`ClientCoreConfig::connection_type`], a server that can determine the connection type SHOULD
    /// ignore them (`[MS-RDPBCGR]` 2.2.1.3.2).
    pub performance_flags: u32,
    /// The auto-reconnect cookie a previous session's Save Session Info carried (issue #306),
    /// as the server sent it. The Client Info PDU carries the verifier derived from it
    /// (`[MS-RDPBCGR]` 5.5), never these bytes. `None` sends no cookie.
    pub reconnect_cookie: Option<justrdp_pdu::session_info::ServerAutoReconnect>,
}

/// A static virtual channel the server granted: the requested name paired with the MCS channel
/// ID that now carries it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaticChannel {
    /// The channel name as requested (e.g. `"cliprdr"`).
    pub name: String,
    /// The server-assigned MCS channel ID.
    pub id: u16,
    /// The `CHANNEL_OPTION_*` bits it was requested with.
    pub options: u32,
}

/// The outcome of a completed MCS connect: everything downstream slices (Client Info,
/// licensing, capability exchange) need to address Share Data PDUs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McsConnectResult {
    /// The transport security protocol the server selected at X.224.
    pub selected: SecurityProtocol,
    /// The user channel ID from Attach User Confirm — the `initiator` for all later requests.
    pub user_channel_id: u16,
    /// The I/O (global) channel ID from the Server Network Data (conventionally 1003).
    pub io_channel_id: u16,
    /// The granted static channels (refused channels — ID 0 — are omitted).
    pub static_channels: Vec<StaticChannel>,
    /// The MCS message channel, for [`crate::SessionConfig::message_channel_id`]: `Some` when
    /// [`ConnectConfig::core`] asked for network characteristics detection
    /// (`SUPPORT_NET_CHAR_AUTODETECT`) or the heartbeat (`SUPPORT_HEART_BEAT_PDU`) and the server
    /// opened one.
    pub message_channel_id: Option<u16>,
    /// The desktop size requested at GCC. The *final* size is settled at capability exchange
    /// (Demand Active, slice-5); until then this is the client's request.
    pub desktop_size: (u16, u16),
    /// True if the channel join sequence was skipped because both sides advertised
    /// skip-channel-join support.
    pub channel_join_skipped: bool,
}

/// A side effect the host adapter must perform on the machine's behalf. The machine is pure;
/// these are its only outputs. Its `Debug` prints the length of the bytes to write, never the bytes.
#[derive(Clone, PartialEq, Eq)]
pub enum Action {
    /// Open the byte stream to the server: a TCP socket, or a tunnel through an RD Gateway.
    Connect,
    /// Write these bytes to the socket (the plaintext socket before [`Action::StartTls`], the
    /// TLS stream after). They are zeroed when dropped: the Client Info PDU among them carries the
    /// auto-reconnect verifier.
    WriteBytes(Zeroizing<Vec<u8>>),
    /// Under Standard RDP Security, the server's certificate as it sent it, ahead of anything else
    /// the client sends after the MCS Connect-Response. It authenticates nothing by itself; trust
    /// is the host's (ADR-0005, ADR-0020), and a host that refuses stops driving the machine.
    ServerCertificate {
        /// The `serverCertificate` bytes (`license::ServerCertificate::decode`).
        certificate: Vec<u8>,
    },
    /// The X.224 negotiation selected `selected`; the adapter must now upgrade the socket to TLS
    /// (rustls handshake) and hand the server's leaf certificate back via
    /// [`Event::TlsEstablished`]. Under `SSL` the machine answers that with the MCS
    /// Connect-Initial; under `HYBRID` and `HYBRID_EX`, with [`Action::StartNla`]; under `RDSTLS` it
    /// waits for the server's first message, and then answers [`Action::SendRdstlsRequest`]. The TLS
    /// records themselves never enter this machine (ADR-0002 — the handshake runs in the adapter,
    /// outside the connect state machine).
    StartTls { selected: SecurityProtocol },
    /// The TLS upgrade is complete and the server's `subjectPublicKey` has been extracted; the
    /// adapter must now run the CredSSP token exchange (NLA), binding `pubKeyAuth` to
    /// `server_public_key`, and signal completion via [`Event::NlaComplete`]. The CredSSP
    /// records (`TSRequest`s) never enter this machine — `sspi` owns CredSSP and the adapter
    /// drives the loop (ADR-0002), exactly as the TLS handshake stays in the adapter. Where
    /// [`ConnectConfig::restricted_admin`] is set, the credentials it delegates must be empty.
    StartNla {
        /// The protocol the server chose in the X.224 Connection Confirm.
        selected: SecurityProtocol,
        /// The server's `subjectPublicKey` for CredSSP to bind to — the inner BIT STRING
        /// contents of the `SubjectPublicKeyInfo` (for RSA, the DER `RSAPublicKey`), **not**
        /// the whole SPKI (see `tls::extract_subject_public_key`).
        server_public_key: Vec<u8>,
    },
    /// HYBRID_EX only: the CredSSP exchange finished and the server will now send the 4-byte
    /// Early User Authorization Result PDU. The adapter must read it and deliver it via
    /// [`Event::EarlyUserAuthResult`]. (Failing to consume it desyncs capability exchange;
    /// see `docs/map/territory/nla-credssp.md`.)
    AwaitEarlyUserAuth,
    /// The server selected RDSTLS and takes the version the client speaks: the adapter must now write
    /// its RDSTLS Authentication Request (`[MS-RDPBCGR]` 2.2.17.2,
    /// [`justrdp_pdu::rdstls::PasswordRequest`]) to the TLS stream, and then go on delivering what
    /// arrives as [`Event::Received`]. The request holds the password blob of the Server
    /// Redirection, so the adapter keeps it and it never enters this machine (ADR-0002).
    ///
    /// The adapter must have ended the connect before this where the server's certificate is not
    /// byte for byte the one in the Server Redirection (5.4.5.3.1).
    SendRdstlsRequest,
    /// The MCS connect sequence completed: GCC settings exchanged, user attached, channels
    /// joined (or the join legitimately skipped). A **milestone, not the end**: the machine
    /// continues through licensing, capability exchange, and activation — keep feeding it
    /// [`Event::Received`] until [`Action::SessionActive`] or [`Action::FailWith`].
    McsConnected {
        /// The negotiated MCS/GCC results.
        result: McsConnectResult,
    },
    /// Terminal: the Font Map PDU arrived — the session is active and ready for live I/O.
    /// The connect machine is done; hand `result` (and the socket) to the session loop.
    SessionActive {
        /// The activation results the session loop starts from.
        result: ActivationResult,
    },
    /// The server started a bandwidth measurement (`[MS-RDPBCGR]` 3.2.5.14), or started one over:
    /// the time [`Event::BandwidthElapsed`] takes runs from the read that brought the bytes. Only a
    /// connect with a [`McsConnectResult::message_channel_id`] gets it.
    BandwidthMeasureStarted,
    /// That measurement stopped, and the adapter must answer with [`Event::BandwidthElapsed`],
    /// ahead of any further [`Event::Received`].
    BandwidthMeasureStopped,
    /// Terminal: the server redirected the client to another server (`[MS-RDPBCGR]` 2.2.13) before
    /// the session was active. The connect is over without a failure: close the socket, and
    /// connect to the target or not, as the host decides
    /// ([`RedirectionChain`](crate::server_redirection::RedirectionChain)).
    Redirected {
        /// What the server sent. A password in it is zeroed when dropped.
        redirection: Box<ServerRedirection>,
    },
    /// The connect attempt failed; surface this error and tear down.
    FailWith(ConnectError),
}

impl core::fmt::Debug for Action {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Connect => f.write_str("Connect"),
            Self::WriteBytes(bytes) => f
                .debug_struct("WriteBytes")
                .field("len", &bytes.len())
                .finish(),
            Self::ServerCertificate { certificate } => f
                .debug_struct("ServerCertificate")
                .field("certificate", certificate)
                .finish(),
            Self::StartTls { selected } => f
                .debug_struct("StartTls")
                .field("selected", selected)
                .finish(),
            Self::StartNla {
                selected,
                server_public_key,
            } => f
                .debug_struct("StartNla")
                .field("selected", selected)
                .field("server_public_key", server_public_key)
                .finish(),
            Self::AwaitEarlyUserAuth => f.write_str("AwaitEarlyUserAuth"),
            Self::SendRdstlsRequest => f.write_str("SendRdstlsRequest"),
            Self::McsConnected { result } => f
                .debug_struct("McsConnected")
                .field("result", result)
                .finish(),
            Self::SessionActive { result } => f
                .debug_struct("SessionActive")
                .field("result", result)
                .finish(),
            Self::BandwidthMeasureStarted => f.write_str("BandwidthMeasureStarted"),
            Self::BandwidthMeasureStopped => f.write_str("BandwidthMeasureStopped"),
            Self::Redirected { redirection } => f
                .debug_struct("Redirected")
                .field("redirection", redirection)
                .finish(),
            Self::FailWith(error) => f.debug_tuple("FailWith").field(error).finish(),
        }
    }
}

/// What capability exchange + activation settled — everything the session loop needs beyond
/// the earlier [`McsConnectResult`]. Its `Debug` prints the length of [`Self::leftover`], never the bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct ActivationResult {
    /// The server-assigned `shareID`, echoed in every Share Control PDU from here on.
    pub share_id: u32,
    /// The **negotiated** desktop size from the server's Bitmap capability set — allocate the
    /// framebuffer from this, not from the size requested at GCC.
    pub desktop_size: (u16, u16),
    /// The server's capability sets from Demand Active, verbatim (the session loop reads
    /// order/codec support from these).
    pub server_capabilities: Vec<CapabilitySet>,
    /// Socket bytes that arrived after the Font Map in the same read — already consumed from
    /// the transport, so the session loop must process these **before** reading the socket
    /// (servers start streaming graphics immediately). They may hold an auto-reconnect cookie, and
    /// are zeroed when dropped.
    pub leftover: Zeroizing<Vec<u8>>,
    /// Every Save Session Info (`[MS-RDPBCGR]` 2.2.10.1) the server sent before the Font Map,
    /// in arrival order (issue #304).
    ///
    /// A `Vec` and not an `Option` because nothing bounds the count: 3.2.5.10.1 phrases the
    /// logon notification and the auto-reconnect cookie as separate cases, and FreeRDP fills
    /// `logon_info` and `logon_info_ex` from separate PDUs into separate settings. One of the
    /// two silently overwriting the other is the defect this field exists to end.
    ///
    /// **Usually empty.** The connect machine stops at the Font Map, so a server that sends
    /// this PDU after activation delivers it to the session loop as
    /// [`crate::SessionOutput::SaveSessionInfo`] instead. Both legs, one PDU: read whichever
    /// arrives.
    pub save_session_info: Vec<justrdp_pdu::session_info::SaveSessionInfo>,
    /// The Monitor Layout the server sent before the Font Map (`[MS-RDPBCGR]` 2.2.12.1), for
    /// [`Self::desktop_size`]. `None` when it sent none, which it must not when the host left
    /// `SUPPORT_MONITOR_LAYOUT_PDU` out of [`ClientCoreConfig::early_capability_flags`], or one
    /// that does not fit the desktop. A later one is [`crate::SessionOutput::MonitorLayout`].
    pub monitor_layout: Option<crate::ServerMonitorLayout>,
    /// The [`ConnectConfig::persistent_bitmaps`] whose keys the Persistent Key List PDU
    /// announced, for [`crate::SessionConfig::persistent_bitmaps`]: empty when none was sent.
    pub persistent_bitmaps: Vec<crate::PersistentBitmap>,
    /// A bandwidth measurement of the session started during the connect and has not stopped, for
    /// [`crate::SessionConfig::bandwidth_measuring`].
    pub bandwidth_measuring: bool,
    /// Every Network Characteristics Result (`[MS-RDPBCGR]` 2.2.14.1.5) the server sent before the
    /// Font Map, in arrival order: the RTT and bandwidth it states for the connection. One need not
    /// carry the fields another did. A later one is [`crate::SessionOutput::NetworkCharacteristics`].
    /// Always empty without a [`McsConnectResult::message_channel_id`].
    pub network_characteristics: Vec<crate::NetworkCharacteristicsResult>,
    /// The last Heartbeat PDU (`[MS-RDPBCGR]` 2.2.16.1) the server sent before the Font Map, each of
    /// which holds every value. A later one is [`crate::SessionOutput::Heartbeat`]. `None` when none
    /// came: WS2019 and Windows 11 sent their first as the session began (#773).
    pub heartbeat: Option<crate::Heartbeat>,
}

impl core::fmt::Debug for ActivationResult {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let Self {
            share_id,
            desktop_size,
            server_capabilities,
            leftover,
            save_session_info,
            monitor_layout,
            persistent_bitmaps,
            bandwidth_measuring,
            network_characteristics,
            heartbeat,
        } = self;
        f.debug_struct("ActivationResult")
            .field("share_id", share_id)
            .field("desktop_size", desktop_size)
            .field("server_capabilities", server_capabilities)
            .field("leftover", &format_args!("len: {}", leftover.len()))
            .field("save_session_info", save_session_info)
            .field("monitor_layout", monitor_layout)
            .field("persistent_bitmaps", persistent_bitmaps)
            .field("bandwidth_measuring", bandwidth_measuring)
            .field("network_characteristics", network_characteristics)
            .field("heartbeat", heartbeat)
            .finish()
    }
}

/// An input handed to the machine by the host adapter.
///
/// Events are ordered: each one is valid only in the stage that requested it (e.g.
/// [`Event::TlsEstablished`] answers [`Action::StartTls`], [`Event::NlaComplete`] answers
/// [`Action::StartNla`]). Feeding an event the current stage does not expect is never undefined
/// behavior and never panics — the machine fails the connect with
/// [`ConnectError::UnexpectedEvent`], naming the stage and the offending event kind. This is the
/// contract third-party adapters (blocking, wasm, …) are held to; `justrdp-tokio` upholds it by
/// construction.
///
/// [`Event::Received`] chunks need no framing by the adapter: the machine buffers partial TPKT
/// frames internally and processes as many complete frames as a chunk completes.
#[derive(Debug, Clone, Copy)]
pub enum Event<'a> {
    /// The TCP socket finished connecting.
    Connected,
    /// Bytes arrived from the socket (raw, unframed — any split is fine).
    Received(&'a [u8]),
    /// The TLS handshake the adapter ran (after [`Action::StartTls`]) completed; carries the
    /// server's leaf certificate (DER) so the machine can extract its `subjectPublicKey`.
    TlsEstablished(&'a [u8]),
    /// The CredSSP token exchange the adapter ran (after [`Action::StartNla`]) completed
    /// successfully. For HYBRID_EX, the Early User Authorization Result PDU still follows on
    /// the wire (delivered next via [`Event::EarlyUserAuthResult`]).
    NlaComplete,
    /// HYBRID_EX only: the 4-byte Early User Authorization Result PDU the adapter read (after
    /// [`Action::AwaitEarlyUserAuth`]). Little-endian; the machine decodes grant/deny.
    EarlyUserAuthResult(&'a [u8]),
    /// How long a bandwidth measurement took, after [`Action::BandwidthMeasureStopped`]. The
    /// machine sends the results, and goes on with the bytes it holds.
    BandwidthElapsed {
        /// The milliseconds since the last [`Action::BandwidthMeasureStarted`], from the read that
        /// brought the one to the read that brought the other. Less than one goes out as one, since
        /// the server divides by it (`[MS-RDPBCGR]` 3.3.5.14).
        elapsed_ms: u32,
    },
}

impl Event<'_> {
    /// The payload-free discriminant of this event, for [`ConnectError::UnexpectedEvent`].
    pub fn kind(&self) -> EventKind {
        match self {
            Event::Connected => EventKind::Connected,
            Event::Received(_) => EventKind::Received,
            Event::TlsEstablished(_) => EventKind::TlsEstablished,
            Event::NlaComplete => EventKind::NlaComplete,
            Event::EarlyUserAuthResult(_) => EventKind::EarlyUserAuthResult,
            Event::BandwidthElapsed { .. } => EventKind::BandwidthElapsed,
        }
    }
}

/// The kind of an [`Event`], without its payload (which may borrow from the adapter's buffers).
/// Carried by [`ConnectError::UnexpectedEvent`] to name the event that violated the ordering
/// contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventKind {
    /// [`Event::Connected`].
    Connected,
    /// [`Event::Received`].
    Received,
    /// [`Event::TlsEstablished`].
    TlsEstablished,
    /// [`Event::NlaComplete`].
    NlaComplete,
    /// [`Event::EarlyUserAuthResult`].
    EarlyUserAuthResult,
    /// [`Event::BandwidthElapsed`].
    BandwidthElapsed,
}

/// Why a connect attempt failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectError {
    /// The server refused every advertised protocol (`RDP_NEG_FAILURE`).
    NegotiationFailed(NegFailureCode),
    /// The server selected a protocol the client never advertised.
    UnsupportedProtocol(SecurityProtocol),
    /// A malformed PDU arrived from the server.
    Decode(justrdp_pdu::DecodeError),
    /// The TLS upgrade failed: the server's certificate could not be parsed or its public key
    /// extracted. (Handshake-level failures surface at the adapter boundary.)
    TlsHandshake(crate::tls::TlsCertError),
    /// HYBRID_EX only: the server's Early User Authorization Result PDU denied access
    /// (`AUTHZ_ACCESS_DENIED`) — user authorization failed, so the connection must be dropped.
    EarlyUserAuthDenied,
    /// The client requested RDSTLS and the server selected something else, so the password blob it
    /// holds has no use there. Nothing past the Connection Request was sent.
    RdstlsNotSelected {
        /// The `selectedProtocol` the server sent.
        selected: SecurityProtocol,
    },
    /// The server takes no RDSTLS version the client speaks. The password blob was not sent.
    RdstlsVersionUnsupported {
        /// The `SupportedVersions` the server sent.
        supported_versions: u16,
    },
    /// The server refused the RDSTLS sign-in.
    RdstlsRefused {
        /// The `ResultCode` the server sent.
        result: RdstlsResultCode,
    },
    /// Standard RDP Security refused: a method or level it does not implement, a malformed
    /// security header, or a wrong MAC (ADR-0020).
    StandardSecurity(StandardSecurityError),
    /// The server selected an `encryptionMethod` the client did not offer.
    UnadvertisedEncryptionMethod(u32),
    /// The server's Core Data echoed a `requestedProtocols` other than the one the client sent
    /// (`[MS-RDPBCGR]` 3.2.5.3.4): the X.224 request was altered on the way. An absent echo is
    /// `PROTOCOL_RDP` (0).
    RequestedProtocolsMismatch {
        /// What the client sent.
        requested: SecurityProtocol,
        /// What the server says it received.
        echoed: SecurityProtocol,
    },
    /// The MCS Connect-Response carried a non-successful `result` code.
    McsConnectFailed {
        /// The T.125 `Result` value (1..=15; 0 is rt-successful).
        result: u8,
    },
    /// The Attach User Confirm carried a non-successful `result` code.
    AttachUserFailed {
        /// The T.125 `Result` value.
        result: u8,
    },
    /// A Channel Join Confirm refused a channel.
    ChannelJoinFailed {
        /// The channel that failed to join.
        channel_id: u16,
        /// The T.125 `Result` value.
        result: u8,
    },
    /// The server ended the connect: an MCS Disconnect Provider Ultimatum (T.125) arrived in a
    /// stage whose frames carry MCS, from the Connect-Response wait through finalization.
    ProviderUltimatum {
        /// The T.125 `reason` (`RN_*`), as the server sent it; values outside the enumeration
        /// are kept.
        reason: u8,
    },
    /// The server ended the connect at the transport layer: an X.224 Disconnect Request TPDU
    /// (X.224 13.5) arrived in place of the Connection Confirm, where X.224 6.6.3 defines it as
    /// the responder refusing the connection, or in a stage whose frames carry MCS, from the
    /// Connect-Response wait through finalization.
    DisconnectRequest {
        /// The X.224 `REASON` octet, as the server sent it; values outside the enumeration are
        /// kept.
        reason: u8,
    },
    /// The server ended licensing with a License Error PDU whose code is not
    /// `STATUS_VALID_CLIENT` — no license, no session (MS-RDPBCGR 2.2.1.12.1.3).
    LicensingFailed {
        /// The `dwErrorCode` the server reported.
        error_code: u32,
    },
    /// A licensing message failed its MAC check — the decrypted content does not match the
    /// server's integrity data (MS-RDPELE 5.1.5).
    LicenseMacMismatch,
    /// The Monitor Layout has more than one monitor and the server's `RDP_NEG_RSP` did not set
    /// `EXTENDED_CLIENT_DATA_SUPPORTED`, without which `[MS-RDPBCGR]` 2.2.1.3.6 forbids sending
    /// the Client Monitor Data. Nothing past the Connection Request was sent.
    ExtendedClientDataUnsupported,
    /// [`ConnectConfig::restricted_admin`] is set and the server's `RDP_NEG_RSP` did not set
    /// `RESTRICTED_ADMIN_MODE_SUPPORTED`, or selected something other than `HYBRID` or
    /// `HYBRID_EX`. Nothing past the Connection Request was sent.
    RestrictedAdminUnsupported {
        /// The `selectedProtocol` the server sent.
        selected: SecurityProtocol,
        /// The `RDP_NEG_RSP` flags the server sent.
        flags: u8,
    },
    /// The adapter fed the machine an [`Event`] the current stage does not expect (the ordering
    /// contract on [`Event`]). Carries the stage label and the offending event kind. This is an
    /// adapter bug, not a server behavior — but it surfaces as a typed failure, never a panic.
    UnexpectedEvent {
        /// The connect-stage label the machine was in (as reported by
        /// [`ConnectStateMachine::stage`]).
        stage: &'static str,
        /// The kind of event that arrived.
        event: EventKind,
    },
}

impl From<MessageChannelError> for ConnectError {
    fn from(error: MessageChannelError) -> Self {
        match error {
            MessageChannelError::Decode(e) => ConnectError::Decode(e),
            MessageChannelError::StandardSecurity(e) => ConnectError::StandardSecurity(e),
        }
    }
}

/// The labeled connect sub-step the machine is in (GLOSSARY.md "Connect Stage"). Stages that
/// follow the X.224 confirm carry the server-selected protocol, so a stage being reachable
/// proves the data it needs exists — no `Option` to unwrap, no panic path.
///
/// The three MCS sub-states all report the glossary's `capability-exchange` label: GCC *is* the
/// first half of capability negotiation ("client/server advertise and negotiate feature flags
/// and desktop size" — GLOSSARY.md), with Demand/Confirm Active (slice-5) as the second half.
/// GLOSSARY.md's seven stages remain the complete observable set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    /// Before the socket is up — the machine has asked the adapter to `Connect`.
    TcpConnect,
    /// Socket is up; the X.224 security negotiation request has been sent, awaiting the confirm.
    X224Negotiate,
    /// X.224 selected a TLS-based protocol; the adapter is running the rustls handshake, after
    /// which it hands back the server certificate via [`Event::TlsEstablished`]. Under `SSL` the
    /// MCS phase follows; under `HYBRID` and `HYBRID_EX`, NLA; under `RDSTLS`, its three messages.
    TlsHandshake { selected: SecurityProtocol },
    /// TLS is up and the server's public key extracted; the adapter is running the CredSSP
    /// token exchange, completion signalled via [`Event::NlaComplete`].
    NlaCredssp { selected: SecurityProtocol },
    /// HYBRID_EX only: CredSSP finished and the adapter is reading the 4-byte Early User
    /// Authorization Result PDU. Still the `nla-credssp` stage to observers.
    EarlyUserAuth { selected: SecurityProtocol },
    /// RDSTLS only: TLS is up, awaiting the server's RDSTLS Capabilities. Still the `nla-credssp`
    /// stage to observers, as the sign-in that takes NLA's place.
    RdstlsCapabilities,
    /// RDSTLS only: the adapter is sending the Authentication Request, awaiting the server's
    /// Authentication Response.
    RdstlsResponse,
    /// The MCS Connect-Initial is on the wire, awaiting the Connect-Response with the server's
    /// GCC blocks.
    GccExchange { selected: SecurityProtocol },
    /// Erect Domain + Attach User are on the wire, awaiting the Attach User Confirm.
    McsAttach { selected: SecurityProtocol },
    /// Channel Join Requests are on the wire, awaiting the remaining confirms.
    ChannelJoin { selected: SecurityProtocol },
    /// The Client Info PDU is on the wire; awaiting the server's first licensing message
    /// (MS-RDPELE). Still `capability-exchange` to observers: licensing is a gatekeeping
    /// sub-step between the two halves of capability negotiation, and GLOSSARY.md's seven
    /// stages remain the complete observable set (the same ruling as Client Info, gate #40).
    Licensing { selected: SecurityProtocol },
    /// Licensing completed; awaiting the server's Demand Active (tolerating DeactivateAll
    /// and stray data PDUs). Still `capability-exchange` — this is its second half.
    CapabilityExchange { selected: SecurityProtocol },
    /// Confirm Active + the finalization batch are on the wire; awaiting the server's
    /// **Font Map**, which is the session-active gate on its own. The Synchronize and Control
    /// replies that precede it are checked when they arrive but not tracked: #252 measured the
    /// real VM sending all four in order on every activation, and decided against a
    /// completeness gate because the one reference that shipped a rejecting form
    /// (FreeRDP `ff2509bbc`) reverted it within a day when a real server broke on it.
    /// Label: `activation`.
    Finalization { selected: SecurityProtocol },
    /// Terminal: the machine emitted [`Action::SessionActive`] or [`Action::FailWith`] and will
    /// accept no further events (each yields [`ConnectError::UnexpectedEvent`]). Internal only —
    /// `last` is the label of the stage where the connect ended, and [`Stage::label`] keeps
    /// reporting it: GLOSSARY.md's seven Connect Stages stay the complete observable set (no
    /// extra label leaks to the host's `on_stage`), and after a failure `stage()` still names
    /// the stage that failed, preserving error attribution.
    Done { last: &'static str },
}

impl Stage {
    fn label(self) -> &'static str {
        match self {
            Stage::TcpConnect => "tcp-connect",
            Stage::X224Negotiate => "x224-negotiate",
            Stage::TlsHandshake { .. } => "tls-handshake",
            Stage::NlaCredssp { .. }
            | Stage::EarlyUserAuth { .. }
            | Stage::RdstlsCapabilities
            | Stage::RdstlsResponse => "nla-credssp",
            Stage::GccExchange { .. }
            | Stage::McsAttach { .. }
            | Stage::ChannelJoin { .. }
            | Stage::Licensing { .. }
            | Stage::CapabilityExchange { .. } => "capability-exchange",
            Stage::Finalization { .. } => "activation",
            Stage::Done { last } => last,
        }
    }

    /// The terminal state, remembering this stage's label as the last observable one.
    fn done(self) -> Stage {
        Stage::Done { last: self.label() }
    }

    /// True for the stages that consume raw socket bytes ([`Event::Received`]).
    fn accepts_received(self) -> bool {
        matches!(
            self,
            Stage::X224Negotiate | Stage::RdstlsCapabilities | Stage::RdstlsResponse
        ) || self.reads_mcs()
    }

    /// The length of the frame at the front of `inbox`: an RDSTLS PDU has one size and no TPKT
    /// header to state it.
    fn frame_len(self, inbox: &[u8]) -> Result<usize, justrdp_pdu::DecodeError> {
        match self {
            Stage::RdstlsCapabilities => Ok(rdstls::CAPABILITIES_LEN),
            Stage::RdstlsResponse => Ok(rdstls::AUTHENTICATION_RESPONSE_LEN),
            _ => tpkt::frame_len(inbox),
        }
    }

    /// True for the stages whose frames are X.224 Data TPDUs carrying an MCS PDU.
    fn reads_mcs(self) -> bool {
        matches!(
            self,
            Stage::GccExchange { .. }
                | Stage::McsAttach { .. }
                | Stage::ChannelJoin { .. }
                | Stage::Licensing { .. }
                | Stage::CapabilityExchange { .. }
                | Stage::Finalization { .. }
        )
    }

    /// The stages that read an X.224 Disconnect Request as the server ending the connect: X.224
    /// negotiation, where it stands in place of the Connection Confirm, and every stage that
    /// reads MCS.
    fn reads_disconnect_request(self) -> bool {
        matches!(self, Stage::X224Negotiate) || self.reads_mcs()
    }
}

/// The server PDUs the connect does not read on the I/O channel: they are neither licensing nor
/// share data, whether or not they arrive encrypted. An Auto-Detect Request is answered on the
/// message channel.
const NOT_FOR_THE_CONNECT_SEQUENCE: u16 =
    client_info::SEC_AUTODETECT_REQ | client_info::SEC_TRANSPORT_REQ | client_info::SEC_HEARTBEAT;

/// What the security layer made of one inbound PDU.
enum Inbound {
    /// No security layer is in force; the PDU's bytes are the data.
    Clear,
    /// The data after the security header, decrypted.
    Decrypted(Zeroizing<Vec<u8>>),
    /// A PDU the connect sequence does not read.
    Ignored,
    Redirection(Box<ServerRedirection>),
}

/// The sans-IO RDP connect state machine. Construct it with [`ConnectStateMachine::new`], kick
/// it off with [`ConnectStateMachine::start`], then feed it [`Event`]s; each call returns the
/// [`Action`]s the adapter must perform.
#[derive(Debug)]
pub struct ConnectStateMachine {
    config: ConnectConfig,
    stage: Stage,
    /// Unprocessed socket bytes: TPKT frames are assembled here, so the adapter can deliver
    /// reads in arbitrary chunks.
    inbox: ReceiveBuffer,
    /// MCS results accumulated across the exchange (valid per the stage that filled them).
    user_channel_id: u16,
    io_channel_id: u16,
    static_channels: Vec<StaticChannel>,
    skip_channel_join: bool,
    pending_joins: Vec<u16>,
    /// Licensing session keys, present only after a full negotiation ran (the
    /// `STATUS_VALID_CLIENT` short-circuit never derives them).
    license_keys: Option<license_crypto::LicenseKeys>,
    /// Standard RDP Security's state, from the MCS Connect-Response on.
    security: Option<StandardSecurity>,
    /// The Security Exchange PDU's encrypted client random, until it is sent.
    encrypted_client_random: Option<Vec<u8>>,
    /// Capability-exchange results (valid from Demand Active onward).
    share_id: u32,
    negotiated_size: (u16, u16),
    server_capabilities: Vec<CapabilitySet>,
    /// Save Session Info PDUs seen before the Font Map, handed over in [`ActivationResult`].
    save_session_info: Vec<justrdp_pdu::session_info::SaveSessionInfo>,
    monitor_layout: Option<crate::ServerMonitorLayout>,
    /// The persistent bitmaps a Persistent Key List PDU announced, handed over in
    /// [`ActivationResult`].
    announced_bitmaps: Vec<crate::PersistentBitmap>,
    /// A Persistent Key List PDU was sent; a later Demand Active sends none (2.2.1.17).
    key_list_sent: bool,
    layout: crate::monitor::ConnectLayout,
    /// The Connect-Initial asks for the message channel.
    asks_for_message_channel: bool,
    /// The Connect-Initial asks for network characteristics detection.
    asks_for_detection: bool,
    message_channel_id: Option<u16>,
    bandwidth: BandwidthMeter,
    network_characteristics: Vec<crate::NetworkCharacteristicsResult>,
    heartbeat: Option<crate::Heartbeat>,
}

const SOURCE_DESCRIPTOR: &[u8] = b"justrdp\0";

pub(crate) fn confirm_active_pdu_len(capabilities: &[CapabilitySet]) -> Result<usize, EncodeError> {
    Ok(share::ShareControlHeader::ENCODED_LEN
        + capability::confirm_active_len(SOURCE_DESCRIPTOR, capabilities)?)
}

pub(crate) fn confirm_active_pdu(
    user_channel_id: u16,
    share_id: u32,
    pdu_source: u16,
    capabilities: &[CapabilitySet],
    (desktop_width, desktop_height): (u16, u16),
) -> Result<Vec<u8>, EncodeError> {
    let mut caps = capabilities.to_vec();
    for set in &mut caps {
        if let CapabilitySet::Bitmap(bitmap) = set {
            bitmap.desktop_width = desktop_width;
            bitmap.desktop_height = desktop_height;
        }
    }
    share::encode_share_control(
        share::PDU_TYPE_CONFIRM_ACTIVE,
        user_channel_id,
        share_id,
        &capability::encode_confirm_active(pdu_source, SOURCE_DESCRIPTOR, &caps)?,
    )
}

impl ConnectStateMachine {
    /// Create a machine that will drive the connect sequence with `config`. The GCC fields are
    /// used verbatim when the MCS Connect-Initial is built; the Client Core Data's desktop size
    /// and DPI tail come from [`ConnectConfig::monitor_layout`] and its `serverSelectedProtocol`
    /// from the negotiation ([`ClientCoreConfig`]).
    ///
    /// Refused, before anything is sent, when `config` advertises something the core cannot
    /// honour or holds a value longer than the wire carries ([`crate::advertise`], ADR-0016
    /// Decision 3).
    pub fn new(config: ConnectConfig) -> Result<Self, ConnectConfigError> {
        crate::advertise::check(&config)?;
        let layout = config
            .monitor_layout
            .for_connect()
            .map_err(ConnectConfigError::MonitorLayout)?;
        Ok(Self {
            config,
            stage: Stage::TcpConnect,
            inbox: ReceiveBuffer::default(),
            security: None,
            encrypted_client_random: None,
            user_channel_id: 0,
            io_channel_id: 0,
            static_channels: Vec::new(),
            skip_channel_join: false,
            pending_joins: Vec::new(),
            license_keys: None,
            share_id: 0,
            negotiated_size: (0, 0),
            server_capabilities: Vec::new(),
            save_session_info: Vec::new(),
            monitor_layout: None,
            announced_bitmaps: Vec::new(),
            key_list_sent: false,
            layout,
            asks_for_message_channel: false,
            asks_for_detection: false,
            message_channel_id: None,
            bandwidth: BandwidthMeter::default(),
            network_characteristics: Vec::new(),
            heartbeat: None,
        })
    }

    /// The persistent bitmaps whose keys this Demand Active's finalization announces: all of
    /// [`ConnectConfig::persistent_bitmaps`], once, when the Revision 2 set promises a key list
    /// and the server advertised Bitmap Cache Host Support (`[MS-RDPBCGR]` 2.2.1.17).
    fn key_list_to_send(&mut self) -> Option<Vec<crate::PersistentBitmap>> {
        let promised = self.config.capabilities.iter().any(|set| {
            matches!(set, CapabilitySet::BitmapCacheRev2(c)
                if c.cache_flags & capability::PERSISTENT_KEYS_EXPECTED_FLAG != 0)
        });
        let host_support = self.server_capabilities.iter().any(|set| {
            matches!(set, CapabilitySet::Unknown { set_type, .. }
                if *set_type == capability::CAPSET_BITMAP_CACHE_HOST_SUPPORT)
        });
        if !promised || !host_support || self.key_list_sent {
            return None;
        }
        self.key_list_sent = true;
        Some(std::mem::take(&mut self.config.persistent_bitmaps))
    }

    /// The current connect stage label, for diagnostics / progress UI.
    pub fn stage(&self) -> &'static str {
        self.stage.label()
    }

    /// Begin the connect sequence: ask the adapter to open the socket.
    pub fn start(&mut self) -> Vec<Action> {
        vec![Action::Connect]
    }

    /// Advance the machine with an input event, returning the actions to perform.
    ///
    /// Dispatch is on the (stage, event) pair: each stage accepts exactly the event it asked
    /// the adapter for, and every other combination fails the connect with
    /// [`ConnectError::UnexpectedEvent`] — see the ordering contract on [`Event`].
    pub fn process(&mut self, event: Event) -> Vec<Action> {
        match (self.stage, event) {
            (Stage::TcpConnect, Event::Connected) => {
                self.stage = Stage::X224Negotiate;
                tracing::debug!(
                    target: "rdp_x224",
                    step = "request",
                    requested = format_args!("{:#x}", self.config.requested.bits()),
                    correlation_id = self.config.correlation_id.is_some(),
                    routing_token = self.config.routing_token.is_some(),
                    "X.224 Connection Request sent"
                );
                let flags = if self.config.restricted_admin {
                    nego::RESTRICTED_ADMIN_MODE_REQUIRED
                } else {
                    0
                };
                let routing_token = self.config.routing_token.as_deref().unwrap_or_default();
                let variable = NegRequest {
                    flags,
                    correlation_id: self.config.correlation_id,
                    ..NegRequest::new(self.config.requested)
                }
                .encode_after_routing_token(routing_token);
                let frame = x224::encode_connection_request(&variable)
                    .and_then(|tpdu| tpkt::encode(&tpdu))
                    .expect(
                        "advertise::check holds the routing token to the room the RDP_NEG_REQ and \
                         the correlation info leave",
                    );
                vec![write_bytes(frame)]
            }
            (stage, Event::Received(bytes))
                if stage.accepts_received() && !self.bandwidth.awaits_elapsed() =>
            {
                self.inbox.append(bytes);
                self.drain_frames()
            }
            (stage, Event::BandwidthElapsed { elapsed_ms })
                if stage.accepts_received() && self.bandwidth.awaits_elapsed() =>
            {
                let answer = self.message_channel_id.and_then(|channel_id| {
                    message_channel::bandwidth_answer(
                        &mut self.bandwidth,
                        elapsed_ms,
                        self.user_channel_id,
                        channel_id,
                        self.security.as_mut(),
                    )
                });
                let mut actions: Vec<Action> = answer.into_iter().map(write_bytes).collect();
                actions.extend(self.drain_frames());
                actions
            }
            (Stage::TlsHandshake { selected }, Event::TlsEstablished(_))
                if selected == SecurityProtocol::SSL =>
            {
                // TLS-only security: the handshake was the whole security exchange.
                self.start_mcs(selected)
            }
            (Stage::TlsHandshake { selected }, Event::TlsEstablished(_))
                if selected == SecurityProtocol::RDSTLS =>
            {
                self.stage = Stage::RdstlsCapabilities;
                Vec::new()
            }
            (Stage::TlsHandshake { selected }, Event::TlsEstablished(cert_der)) => {
                match crate::tls::extract_subject_public_key(cert_der) {
                    Ok(server_public_key) => {
                        // TLS is up: hand off into NLA. The adapter runs the CredSSP token
                        // exchange (binding to this key); the machine advances to `nla-credssp`
                        // and waits for the adapter to report completion.
                        self.stage = Stage::NlaCredssp { selected };
                        vec![Action::StartNla {
                            selected,
                            server_public_key,
                        }]
                    }
                    Err(e) => self.fail(ConnectError::TlsHandshake(e)),
                }
            }
            (Stage::NlaCredssp { selected }, Event::NlaComplete) => {
                // HYBRID_EX appends a 4-byte Early User Authorization Result PDU after CredSSP;
                // the machine must consume it before MCS. Plain HYBRID proceeds directly.
                if selected.contains(SecurityProtocol::HYBRID_EX) {
                    self.stage = Stage::EarlyUserAuth { selected };
                    vec![Action::AwaitEarlyUserAuth]
                } else {
                    self.start_mcs(selected)
                }
            }
            (Stage::EarlyUserAuth { selected }, Event::EarlyUserAuthResult(bytes)) => {
                // 4 bytes little-endian (MS-RDPBCGR 2.2.10.2). Only AUTHZ_SUCCESS grants access;
                // any other value — or a truncated buffer — is a malformed PDU.
                match bytes
                    .get(..4)
                    .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
                {
                    Some(AUTHZ_SUCCESS) => self.start_mcs(selected),
                    Some(AUTHZ_ACCESS_DENIED) => self.fail(ConnectError::EarlyUserAuthDenied),
                    _ => self.fail(ConnectError::Decode(
                        justrdp_pdu::DecodeError::InvalidField {
                            field: "authorizationResult",
                            reason: "unrecognized or truncated Early User Authorization Result PDU",
                        },
                    )),
                }
            }
            // Every other (stage, event) combination violates the ordering contract on `Event`:
            // an adapter bug, surfaced as a typed failure — never a panic, never silent.
            (stage, event) => self.fail(ConnectError::UnexpectedEvent {
                stage: stage.label(),
                event: event.kind(),
            }),
        }
    }

    /// The security exchange finished (TLS alone, or TLS and NLA): enter the MCS/GCC half of
    /// capability exchange. Builds the Connect-Initial from the caller's config — the machine
    /// touches `serverSelectedProtocol`, which echoes the negotiated protocol (a wire fact), and
    /// the fields the Monitor Layout gives. Every `earlyCapabilityFlags` bit is the caller's,
    /// verbatim (ADR-0016).
    fn start_mcs(&mut self, selected: SecurityProtocol) -> Vec<Action> {
        self.stage = Stage::GccExchange { selected };
        let (monitor, monitor_extended) = self.layout.blocks.clone().unzip();
        let blocks = ClientGccBlocks {
            core: self.config.core.core_data(&self.layout, selected),
            cluster: self.config.cluster,
            security: self.config.security,
            network: ClientNetworkData {
                channels: self.config.channels.clone(),
            },
            monitor,
            message_channel: self.asks_for_message_channel,
            // WS2019 and Windows 11 send no RTT Measure Request to a client without this block.
            multi_transport_flags: self.asks_for_detection.then_some(0),
            monitor_extended,
        };
        let frame = mcs::encode_connect_initial(&blocks)
            .and_then(|body| tpkt::encode(&x224::encode_data(&body)))
            .expect(
                "advertise::check holds the static channels to 31 with no channel name read \
                 shorter or left without its terminator, the Client Core Data strings to their fields with no U+0000, and the Monitor Layout to 16 monitors, and the rest of the GCC blocks is fixed-size, \
                 within which the Conference Create Request fits 0x7FFF bytes",
            );
        vec![write_bytes(frame)]
    }

    /// Process as many complete frames as the inbox holds. Stops on the first failure or
    /// terminal action, and at a bandwidth measurement whose time the adapter owes; any unconsumed
    /// bytes stay buffered.
    fn drain_frames(&mut self) -> Vec<Action> {
        let mut actions = Vec::new();
        loop {
            if matches!(self.stage, Stage::Done { .. }) || self.bandwidth.awaits_elapsed() {
                break;
            }
            let frame_len = match self.stage.frame_len(&self.inbox) {
                Ok(n) => n,
                // The 4-byte header is still incomplete: wait for more bytes.
                Err(justrdp_pdu::DecodeError::NotEnoughBytes { .. }) => break,
                Err(e) => {
                    actions.extend(self.fail(ConnectError::Decode(e)));
                    break;
                }
            };
            if self.inbox.len() < frame_len {
                break; // partial frame: wait for more bytes
            }
            let frame = self.inbox.take_front(frame_len);
            actions.extend(self.on_frame(&frame));
        }
        actions
    }

    /// Handle one complete frame according to the current stage. The frame is complete, so
    /// any decode shortfall inside it is a malformed PDU, not a partial read.
    fn on_frame(&mut self, frame: &[u8]) -> Vec<Action> {
        if self.stage.reads_disconnect_request()
            && let Ok(tpdu) = tpkt::decode(frame)
            && x224::DisconnectRequest::matches(tpdu)
        {
            return match x224::DisconnectRequest::decode(tpdu) {
                Ok(request) => self.fail(ConnectError::DisconnectRequest {
                    reason: request.reason,
                }),
                Err(e) => self.fail(ConnectError::Decode(e)),
            };
        }
        if self.stage.reads_mcs()
            && let Ok(body) = decode_mcs_frame(frame)
            && mcs::DisconnectProviderUltimatum::matches(body)
        {
            return match mcs::DisconnectProviderUltimatum::decode(body) {
                Ok(ultimatum) => self.fail(ConnectError::ProviderUltimatum {
                    reason: ultimatum.reason,
                }),
                Err(e) => self.fail(ConnectError::Decode(e)),
            };
        }
        match self.stage {
            Stage::X224Negotiate => match decode_confirm(frame) {
                Ok(NegResponse::Selected {
                    protocol: selected, ..
                }) if self.config.requested.contains(SecurityProtocol::RDSTLS)
                    && selected != SecurityProtocol::RDSTLS =>
                {
                    self.fail(ConnectError::RdstlsNotSelected { selected })
                }
                Ok(NegResponse::Selected {
                    protocol: selected,
                    flags,
                }) if self.config.restricted_admin
                    && (flags & nego::RESTRICTED_ADMIN_MODE_SUPPORTED == 0
                        || !matches!(
                            selected,
                            SecurityProtocol::HYBRID | SecurityProtocol::HYBRID_EX
                        )) =>
                {
                    self.fail(ConnectError::RestrictedAdminUnsupported { selected, flags })
                }
                Ok(NegResponse::Selected { flags, .. })
                    if self.layout.blocks.is_some()
                        && flags & nego::EXTENDED_CLIENT_DATA_SUPPORTED == 0 =>
                {
                    self.fail(ConnectError::ExtendedClientDataUnsupported)
                }
                // PROTOCOL_RDP is the empty set, so it is matched by value: only a host that
                // asked for it reaches the arm, and every other host's refusal is below.
                Ok(NegResponse::Selected {
                    protocol: selected,
                    flags,
                }) if selected.bits() == 0 && self.config.standard_security.is_some() => {
                    tracing::debug!(
                        target: "rdp_x224",
                        step = "selected",
                        selected = format_args!("{:#x}", selected.bits()),
                        "X.224 Connection Confirm"
                    );
                    self.settle_message_channel(flags);
                    self.start_mcs(selected)
                }
                Ok(NegResponse::Selected {
                    protocol: selected,
                    flags,
                }) if selected.bits() != 0 && self.config.requested.contains(selected) => {
                    // The server picked a TLS-based protocol we advertised: remember it and ask
                    // the adapter to upgrade the socket.
                    tracing::debug!(
                        target: "rdp_x224",
                        step = "selected",
                        selected = format_args!("{:#x}", selected.bits()),
                        "X.224 Connection Confirm"
                    );
                    self.settle_message_channel(flags);
                    self.stage = Stage::TlsHandshake { selected };
                    vec![Action::StartTls { selected }]
                }
                Ok(NegResponse::Selected {
                    protocol: selected, ..
                }) => self.fail(ConnectError::UnsupportedProtocol(selected)),
                Ok(NegResponse::Failure(code)) => self.fail(ConnectError::NegotiationFailed(code)),
                Err(e) => self.fail(ConnectError::Decode(e)),
            },
            Stage::RdstlsCapabilities => match rdstls::Capabilities::decode(frame) {
                Ok(rdstls::Capabilities { supported_versions })
                    if supported_versions & rdstls::VERSION_1 == 0 =>
                {
                    self.fail(ConnectError::RdstlsVersionUnsupported { supported_versions })
                }
                Ok(rdstls::Capabilities { supported_versions }) => {
                    tracing::debug!(
                        target: "rdp_rdstls",
                        step = "capabilities",
                        supported_versions = format_args!("{supported_versions:#x}"),
                        "RDSTLS Capabilities"
                    );
                    self.stage = Stage::RdstlsResponse;
                    vec![Action::SendRdstlsRequest]
                }
                Err(e) => self.fail(ConnectError::Decode(e)),
            },
            Stage::RdstlsResponse => match rdstls::AuthenticationResponse::decode(frame) {
                Ok(rdstls::AuthenticationResponse { result }) => {
                    tracing::debug!(
                        target: "rdp_rdstls",
                        step = "response",
                        %result,
                        "RDSTLS Authentication Response"
                    );
                    if result == RdstlsResultCode::SUCCESS {
                        self.start_mcs(SecurityProtocol::RDSTLS)
                    } else {
                        self.fail(ConnectError::RdstlsRefused { result })
                    }
                }
                Err(e) => self.fail(ConnectError::Decode(e)),
            },
            Stage::GccExchange { selected } => {
                match decode_mcs_frame(frame).and_then(mcs::decode_connect_response) {
                    Ok(response) => self.on_connect_response(selected, response),
                    Err(e) => self.fail(ConnectError::Decode(e)),
                }
            }
            Stage::McsAttach { selected } => {
                match decode_mcs_frame(frame).and_then(mcs::AttachUserConfirm::decode) {
                    Ok(confirm) => self.on_attach_user_confirm(selected, confirm),
                    Err(e) => self.fail(ConnectError::Decode(e)),
                }
            }
            Stage::ChannelJoin { selected } => {
                match decode_mcs_frame(frame).and_then(mcs::ChannelJoinConfirm::decode) {
                    Ok(confirm) => self.on_channel_join_confirm(selected, confirm),
                    Err(e) => self.fail(ConnectError::Decode(e)),
                }
            }
            Stage::Licensing { selected } => {
                self.on_send_data(frame, true, |sm, data| sm.license_step(selected, data))
            }
            Stage::CapabilityExchange { selected } => {
                self.on_send_data(frame, false, |sm, data| sm.capability_step(selected, data))
            }
            Stage::Finalization { selected } => self.on_send_data(frame, false, |sm, data| {
                sm.finalization_step(selected, data)
            }),
            // drain_frames only runs in receiving stages; anything else is unreachable by
            // construction, but fail typed rather than panic if that invariant ever breaks.
            stage => self.fail(ConnectError::UnexpectedEvent {
                stage: stage.label(),
                event: EventKind::Received,
            }),
        }
    }

    /// A Send Data Indication, all that arrives after the Client Info PDU: a message channel PDU is
    /// answered here, and any other goes to the stage's `step`, past the security layer.
    fn on_send_data(
        &mut self,
        frame: &[u8],
        keep_header: bool,
        step: impl FnOnce(&mut Self, &[u8]) -> Result<Vec<Action>, ConnectError>,
    ) -> Vec<Action> {
        self.try_send_data(frame, keep_header, step)
            .unwrap_or_else(|e| self.fail(e))
    }

    fn try_send_data(
        &mut self,
        frame: &[u8],
        keep_header: bool,
        step: impl FnOnce(&mut Self, &[u8]) -> Result<Vec<Action>, ConnectError>,
    ) -> Result<Vec<Action>, ConnectError> {
        let ind = decode_mcs_frame(frame)
            .and_then(mcs::SendDataIndication::decode)
            .map_err(ConnectError::Decode)?;
        if self.message_channel_id == Some(ind.channel_id) {
            let received = message_channel::receive(
                ind.user_data,
                self.user_channel_id,
                ind.channel_id,
                self.security.as_mut(),
                &mut self.bandwidth,
            )?;
            return Ok(match received {
                Received::Nothing => Vec::new(),
                Received::Answer(frame) => vec![write_bytes(frame)],
                Received::BandwidthMeasureStarted => vec![Action::BandwidthMeasureStarted],
                Received::BandwidthMeasureStopped => vec![Action::BandwidthMeasureStopped],
                Received::NetworkCharacteristics(result) => {
                    self.network_characteristics.push(result);
                    Vec::new()
                }
                Received::Heartbeat(heartbeat) => {
                    self.heartbeat = Some(heartbeat);
                    Vec::new()
                }
            });
        }
        match self.unprotect(ind.user_data, keep_header, frame.len())? {
            Inbound::Ignored => Ok(Vec::new()),
            Inbound::Clear => step(self, ind.user_data),
            Inbound::Decrypted(data) => step(self, &data),
            Inbound::Redirection(redirection) => {
                if !server_redirection::redirects(&redirection) {
                    return Ok(Vec::new());
                }
                self.stage = self.stage.done();
                Ok(vec![Action::Redirected { redirection }])
            }
        }
    }

    /// Settle whether the Connect-Initial asks for the message channel, which detection and the
    /// heartbeat ride on, and for detection. The blocks that ask are Extended Client Data Blocks,
    /// which go only to a server whose Connection Confirm takes them (`[MS-RDPBCGR]` 2.2.1.3).
    fn settle_message_channel(&mut self, confirm_flags: u8) {
        let flags = self.config.core.early_capability_flags;
        let detection =
            flags.contains(gcc::ClientEarlyCapabilityFlags::SUPPORT_NET_CHAR_AUTODETECT);
        let heartbeat = flags.contains(gcc::ClientEarlyCapabilityFlags::SUPPORT_HEART_BEAT_PDU);
        if !detection && !heartbeat {
            return;
        }
        if confirm_flags & nego::EXTENDED_CLIENT_DATA_SUPPORTED == 0 {
            tracing::debug!(
                target: "rdp_message_channel",
                detection,
                heartbeat,
                "the server takes no Extended Client Data Block: no message channel"
            );
            return;
        }
        self.asks_for_message_channel = true;
        self.asks_for_detection = detection;
    }

    /// The server's Connect-Response arrived: validate it, record the channel topology, and
    /// move on to Erect Domain + Attach User.
    fn on_connect_response(
        &mut self,
        selected: SecurityProtocol,
        response: mcs::ConnectResponse,
    ) -> Vec<Action> {
        if response.result != 0 {
            return self.fail(ConnectError::McsConnectFailed {
                result: response.result,
            });
        }
        let blocks = &response.conference.blocks;
        let mut certificate_action = None;
        if let Some(client_random) = self.config.standard_security.clone() {
            match self.begin_standard_security(&blocks.security, &client_random) {
                Ok(action) => certificate_action = Some(action),
                Err(e) => return self.fail(e),
            }
        }
        let echoed = blocks
            .core
            .client_requested_protocols
            .unwrap_or(SecurityProtocol::from_bits(0));
        if echoed != self.config.requested {
            return self.fail(ConnectError::RequestedProtocolsMismatch {
                requested: self.config.requested,
                echoed,
            });
        }

        // One server channel ID answers each requested channel, in order (ID 0 = refused).
        if blocks.network.channel_ids.len() != self.config.channels.len() {
            return self.fail(ConnectError::Decode(
                justrdp_pdu::DecodeError::InvalidField {
                    field: "channelIdArray",
                    reason: "server did not answer every requested static channel",
                },
            ));
        }
        self.io_channel_id = blocks.network.io_channel;
        self.static_channels = self
            .config
            .channels
            .iter()
            .zip(&blocks.network.channel_ids)
            .filter(|&(_, &id)| id != 0)
            .map(|(def, &id)| StaticChannel {
                name: def.name_str().to_string(),
                id,
                options: def.options,
            })
            .collect();

        self.message_channel_id = blocks
            .message_channel_id
            .filter(|&id| self.asks_for_message_channel && id != 0);

        // The join sequence is skipped only when *both* sides advertised it: the server in its
        // Core Data flags, the client in its caller-supplied earlyCapabilityFlags.
        let server_skips = blocks
            .core
            .early_capability_flags
            .is_some_and(|f| f.contains(ServerEarlyCapabilityFlags::SKIP_CHANNELJOIN_SUPPORTED));
        let client_skips = self
            .config
            .core
            .early_capability_flags
            .contains(gcc::ClientEarlyCapabilityFlags::SUPPORT_SKIP_CHANNELJOIN);
        self.skip_channel_join = server_skips && client_skips;
        tracing::debug!(
            target: "rdp_mcs",
            step = "connect-response",
            io_channel_id = self.io_channel_id,
            static_channels = self.static_channels.len(),
            message_channel_id = self.message_channel_id,
            skip_channel_join = self.skip_channel_join,
            "MCS Connect-Response; Erect Domain + Attach User sent"
        );

        self.stage = Stage::McsAttach { selected };
        certificate_action
            .into_iter()
            .chain([
                write_bytes(
                    tpkt::encode(&x224::encode_data(&mcs::encode_erect_domain_request()))
                        .expect("an Erect Domain Request is fixed-size"),
                ),
                write_bytes(
                    tpkt::encode(&x224::encode_data(&mcs::encode_attach_user_request()))
                        .expect("an Attach User Request is fixed-size"),
                ),
            ])
            .collect()
    }

    /// Check what the server selected, derive the session keys and encrypt the client random.
    fn begin_standard_security(
        &mut self,
        data: &gcc::ServerSecurityData,
        client_random: &ClientRandom,
    ) -> Result<Action, ConnectError> {
        let standard = ConnectError::StandardSecurity;
        let method = EncryptionMethod::from_wire(data.encryption_method).map_err(standard)?;
        if self.config.security.encryption_methods & data.encryption_method == 0 {
            return Err(ConnectError::UnadvertisedEncryptionMethod(
                data.encryption_method,
            ));
        }
        let level = EncryptionLevel::from_wire(data.encryption_level).map_err(standard)?;
        let certificate = license::ServerCertificate::decode(&data.server_certificate)
            .map_err(ConnectError::Decode)?;
        let key = self.server_license_key(Some(&certificate))?;
        self.encrypted_client_random =
            Some(encrypt_client_random(client_random, &key).map_err(standard)?);
        self.security = Some(
            StandardSecurity::new(method, level, client_random, &data.server_random)
                .map_err(standard)?,
        );
        tracing::debug!(
            target: "rdp_standard_security",
            method = data.encryption_method,
            level = data.encryption_level,
            "Standard RDP Security selected"
        );
        Ok(Action::ServerCertificate {
            certificate: data.server_certificate.clone(),
        })
    }

    /// The security header's work on one inbound PDU. With `keep_header`, the data handed back
    /// starts with a basic security header carrying the PDU's flags, as licensing reads it.
    ///
    /// A bandwidth measurement counts the PDU here: past its security header where it has one, and
    /// otherwise the `frame_len` bytes of its frame.
    fn unprotect(
        &mut self,
        data: &[u8],
        keep_header: bool,
        frame_len: usize,
    ) -> Result<Inbound, ConnectError> {
        let Some(security) = self.security.as_mut() else {
            self.bandwidth.received(if keep_header {
                data.len()
                    .saturating_sub(client_info::BASIC_SECURITY_HEADER_LEN)
            } else {
                frame_len
            });
            if (!keep_header || has_enhanced_packet_flags(data))
                && let Some(redirection) =
                    server_redirection::read("connect", 0, data).map_err(ConnectError::Decode)?
            {
                return Ok(Inbound::Redirection(redirection));
            }
            return Ok(Inbound::Clear);
        };
        let pdu = security
            .unprotect_slow_path(data)
            .map_err(ConnectError::StandardSecurity)?;
        self.bandwidth.received(pdu.payload.len());
        if pdu.flags & NOT_FOR_THE_CONNECT_SEQUENCE != 0 {
            tracing::debug!(
                target: "rdp_standard_security",
                flags = pdu.flags,
                "PDU outside the connect sequence ignored"
            );
            return Ok(Inbound::Ignored);
        }
        // Licensing may stay in the clear, and only while licensing runs: past it, those bytes
        // carry no MAC and must not read as share data.
        if !keep_header && pdu.flags & client_info::SEC_LICENSE_PKT != 0 {
            tracing::debug!(
                target: "rdp_standard_security",
                flags = pdu.flags,
                "licensing PDU after licensing ignored"
            );
            return Ok(Inbound::Ignored);
        }
        let payload = Zeroizing::new(pdu.payload);
        if pdu.flags & client_info::SEC_LICENSE_PKT == 0
            && let Some(redirection) = server_redirection::read("connect", pdu.flags, &payload)
                .map_err(ConnectError::Decode)?
        {
            return Ok(Inbound::Redirection(redirection));
        }
        if keep_header {
            let mut out =
                Vec::with_capacity(client_info::BASIC_SECURITY_HEADER_LEN + payload.len());
            client_info::encode_basic_security_header(&mut out, pdu.flags);
            out.extend_from_slice(&payload);
            return Ok(Inbound::Decrypted(out.into()));
        }
        Ok(Inbound::Decrypted(payload))
    }

    /// Whether the machine asked for Standard RDP Security and is waiting for the server's choice
    /// of method and level. A server that cannot make one closes the connection here
    /// (`[MS-RDPBCGR]` 5.3.2.1), so a close at this point is its refusal.
    pub fn awaiting_standard_security_selection(&self) -> bool {
        self.config.standard_security.is_some() && matches!(self.stage, Stage::GccExchange { .. })
    }

    /// Hand Standard RDP Security's state to the session (the
    /// [`SessionStateMachine`](crate::SessionStateMachine) continues its ciphers), once the
    /// machine has reached session-active. `None` under TLS.
    pub fn take_standard_security(&mut self) -> Option<StandardSecurity> {
        self.security.take()
    }

    /// The Attach User Confirm arrived: record the user channel and either join channels or
    /// finish (skip-channel-join).
    fn on_attach_user_confirm(
        &mut self,
        selected: SecurityProtocol,
        confirm: mcs::AttachUserConfirm,
    ) -> Vec<Action> {
        if confirm.result != 0 {
            return self.fail(ConnectError::AttachUserFailed {
                result: confirm.result,
            });
        }
        self.user_channel_id = confirm.initiator_id;
        tracing::debug!(
            target: "rdp_mcs",
            step = "attach-user",
            user_channel_id = self.user_channel_id,
            skip_channel_join = self.skip_channel_join,
            "MCS Attach User Confirm"
        );

        if self.skip_channel_join {
            return self.finish(selected);
        }

        // Join the user channel, the I/O channel, the message channel and every granted static
        // channel. All requests go out in one batch (RDP 8.1+ behavior); confirms may arrive in
        // any order.
        self.pending_joins = std::iter::once(self.user_channel_id)
            .chain(std::iter::once(self.io_channel_id))
            .chain(self.message_channel_id)
            .chain(self.static_channels.iter().map(|c| c.id))
            .collect();
        let actions = self
            .pending_joins
            .iter()
            .map(|&channel_id| {
                write_bytes(
                    mcs::encode_channel_join_request(self.user_channel_id, channel_id)
                        .and_then(|request| tpkt::encode(&x224::encode_data(&request)))
                        .expect(
                            "the user channel id was decoded at or above the 1001 base, and a \
                             Channel Join Request is fixed-size",
                        ),
                )
            })
            .collect();
        self.stage = Stage::ChannelJoin { selected };
        actions
    }

    /// A Channel Join Confirm arrived: check it off; the exchange completes when every
    /// requested channel is confirmed.
    fn on_channel_join_confirm(
        &mut self,
        selected: SecurityProtocol,
        confirm: mcs::ChannelJoinConfirm,
    ) -> Vec<Action> {
        if confirm.result != 0 {
            return self.fail(ConnectError::ChannelJoinFailed {
                channel_id: confirm.requested_channel_id,
                result: confirm.result,
            });
        }
        let Some(pos) = self
            .pending_joins
            .iter()
            .position(|&id| id == confirm.requested_channel_id)
        else {
            return self.fail(ConnectError::Decode(
                justrdp_pdu::DecodeError::InvalidField {
                    field: "ChannelJoinConfirm.requested",
                    reason: "confirm for a channel that was never requested (or already confirmed)",
                },
            ));
        };
        self.pending_joins.swap_remove(pos);
        tracing::debug!(
            target: "rdp_channel_join",
            channel_id = confirm.requested_channel_id,
            remaining = self.pending_joins.len(),
            "MCS Channel Join Confirm"
        );
        if self.pending_joins.is_empty() {
            self.finish(selected)
        } else {
            Vec::new()
        }
    }

    /// The MCS connect is complete: send the Client Info PDU, report the milestone, and enter
    /// the licensing wait.
    ///
    /// The Client Info write is the Secure Settings Exchange (MS-RDPBCGR 2.2.1.11) — the server
    /// does not begin licensing until it arrives, so the connect machine owns the send rather
    /// than leaving a silent gap for the host to discover. It happens at the tail of the
    /// `capability-exchange` stage; per GLOSSARY.md's seven-stage glossary no separate label
    /// exists for it (it is a single fire-and-forget write with no response of its own — the
    /// next inbound PDU is licensing).
    fn finish(&mut self, selected: SecurityProtocol) -> Vec<Action> {
        let info =
            client_info::ClientInfo {
                code_page: 0,
                flags: self.config.client_info.flags,
                domain: self.config.client_info.domain.clone(),
                username: self.config.client_info.username.clone(),
                password: Zeroizing::default(),
                alternate_shell: self.config.client_info.alternate_shell.clone(),
                work_dir: self.config.client_info.work_dir.clone(),
                extra: client_info::ExtendedClientInfo {
                    address_family: self.config.client_info.address_family,
                    address: self.config.client_info.client_address.clone(),
                    dir: self.config.client_info.client_dir.clone(),
                    timezone: self.config.client_info.timezone.clone(),
                    session_id: self.config.client_info.session_id,
                    performance_flags: self.config.client_info.performance_flags,
                    reconnect_cookie: self.config.client_info.reconnect_cookie.as_ref().map(
                        |cookie| {
                            let random = self.config.standard_security.as_ref();
                            crate::auto_reconnect::client_cookie(
                                cookie,
                                random.map(ClientRandom::as_bytes),
                            )
                        },
                    ),
                },
            };
        let mut actions = Vec::new();
        if self.security.is_some()
            && let Some(encrypted) = self.encrypted_client_random.take()
        {
            actions.push(
                client_info::encode_security_exchange(&encrypted)
                    .and_then(|exchange| self.send_clear(&exchange))
                    .expect("the encrypted client random is at most a 512-byte modulus plus 8"),
            );
        }
        let payload = if let Some(security) = self.security.as_mut() {
            let mut body = Zeroizing::default();
            info.encode_body_into(&mut body).map(|()| {
                Zeroizing::new(security.protect_slow_path(client_info::SEC_INFO_PKT, &body))
            })
        } else {
            info.encode()
        };
        actions.push(payload.and_then(|payload| self.send_clear(&payload)).expect(
            "advertise::check holds the Client Info strings to their MS-RDPBCGR 2.2.1.11.1.1 \
             maxima and free of U+0000, within which each fits its field and the PDU fits \
             0x7FFF bytes",
        ));

        self.stage = Stage::Licensing { selected };
        actions.extend([Action::McsConnected {
            result: McsConnectResult {
                selected,
                user_channel_id: self.user_channel_id,
                io_channel_id: self.io_channel_id,
                static_channels: std::mem::take(&mut self.static_channels),
                message_channel_id: self.message_channel_id,
                desktop_size: self.layout.desktop_size,
                channel_join_skipped: self.skip_channel_join,
            },
        }]);
        actions
    }

    /// Wrap an I/O-channel payload (security header / share PDU and inward) into a complete
    /// outbound frame: MCS Send Data Request → X.224 Data → TPKT.
    fn send_io(&mut self, payload: Result<Vec<u8>, EncodeError>) -> Action {
        payload
            .and_then(|payload| match self.security.as_mut() {
                Some(security) => {
                    let protected = security.protect_slow_path(0, &payload);
                    self.send_clear(&protected)
                }
                None => self.send_clear(&payload),
            })
            .expect(
                "the connect's I/O PDUs fit 0x7FFF bytes: advertise::check measured the Confirm \
                 Active with the security header counted, the finalization PDUs are fixed-size \
                 and a persistent key list PDU holds at most 169 keys",
            )
    }

    /// [`Self::send_io`] without the security layer. A licensing PDU carries its own basic
    /// security header, and its encryption is optional (`[MS-RDPBCGR]` 5.3.6).
    fn send_clear(&self, payload: &[u8]) -> Result<Action, EncodeError> {
        mcs::encode_send_data_request_frame(self.user_channel_id, self.io_channel_id, payload)
            .map(write_bytes)
    }

    /// One licensing message arrived (MS-RDPELE 3.2.5). Advances to capability exchange on
    /// `STATUS_VALID_CLIENT` (the common short-circuit) or a MAC-verified New/Upgrade License;
    /// answers License Request / Platform Challenge on the full path; stays in `Licensing`
    /// otherwise.
    fn license_step(
        &mut self,
        selected: SecurityProtocol,
        user_data: &[u8],
    ) -> Result<Vec<Action>, ConnectError> {
        let mut cur = ReadCursor::new(user_data, "licensing message");
        let flags =
            client_info::decode_basic_security_header(&mut cur).map_err(ConnectError::Decode)?;
        if flags & client_info::SEC_LICENSE_PKT == 0 {
            // Licensing is mandatory after Client Info (MS-RDPBCGR 1.3.1.1); anything else
            // here means the sequence desynced.
            return Err(ConnectError::Decode(
                justrdp_pdu::DecodeError::InvalidField {
                    field: "securityHeader.flags",
                    reason: "expected SEC_LICENSE_PKT while awaiting licensing",
                },
            ));
        }
        let preamble = license::LicensePreamble::decode(&mut cur).map_err(ConnectError::Decode)?;
        match preamble.msg_type {
            license::MSG_ERROR_ALERT => {
                let alert =
                    license::LicenseError::decode(&mut cur).map_err(ConnectError::Decode)?;
                // `dwStateTransition` pins the client's reaction (MS-RDPBCGR 2.2.1.12.1.3), not the
                // error code alone: ST_NO_TRANSITION means the licensing exchange is over and
                // the connect proceeds — true for the STATUS_VALID_CLIENT short-circuit (the
                // path most real servers take) and equally for a grace-period server that
                // reports an error code yet continues to Demand Active (FreeRDP-compatible).
                // Everything else (ST_TOTAL_ABORT, or the RESET/RESEND transitions this slice
                // does not negotiate) ends the connect with a typed failure.
                if alert.error_code == license::STATUS_VALID_CLIENT
                    || alert.state_transition == license::ST_NO_TRANSITION
                {
                    tracing::debug!(
                        target: "rdp_licensing",
                        branch = if alert.error_code == license::STATUS_VALID_CLIENT {
                            "valid-client"
                        } else {
                            "no-transition"
                        },
                        error_code = format_args!("{:#x}", alert.error_code),
                        "licensing complete: server Error Alert"
                    );
                    self.stage = Stage::CapabilityExchange { selected };
                    Ok(Vec::new())
                } else {
                    Err(ConnectError::LicensingFailed {
                        error_code: alert.error_code,
                    })
                }
            }
            license::MSG_LICENSE_REQUEST => {
                let request = license::ServerLicenseRequest::decode(&mut cur)
                    .map_err(ConnectError::Decode)?;
                let key = self.server_license_key(request.certificate.as_ref())?;
                let entropy = &self.config.license.entropy;
                self.license_keys = Some(license_crypto::derive_license_keys(
                    &entropy.premaster_secret[..],
                    &entropy.client_random,
                    &request.server_random,
                ));
                let encrypted_premaster = license_crypto::encrypt_premaster_secret(
                    &entropy.premaster_secret[..],
                    &key.modulus,
                    key.exponent,
                )
                .ok_or(ConnectError::Decode(
                    justrdp_pdu::DecodeError::InvalidField {
                        field: "ServerCertificate.modulus",
                        reason: "zero, or longer than 512 bytes",
                    },
                ))?;
                let msg = license::encode_new_license_request(
                    self.config.license.platform_id,
                    &entropy.client_random,
                    &encrypted_premaster,
                    &self.config.client_info.username,
                    &self.config.core.client_name,
                );
                tracing::debug!(
                    target: "rdp_licensing",
                    branch = "license-request",
                    "server License Request; New License Request sent"
                );
                Ok(vec![msg.and_then(|msg| self.send_clear(&msg)).expect(
                    "advertise::check holds the user and client names to their maxima and free \
                     of U+0000, within which the New License Request fits 0x7FFF bytes",
                )])
            }
            license::MSG_PLATFORM_CHALLENGE => {
                let challenge =
                    license::PlatformChallenge::decode(&mut cur).map_err(ConnectError::Decode)?;
                let keys = self.license_keys.as_ref().ok_or(ConnectError::Decode(
                    justrdp_pdu::DecodeError::InvalidField {
                        field: "PLATFORM_CHALLENGE",
                        reason: "platform challenge before a license request derived keys",
                    },
                ))?;
                let plain =
                    license_crypto::rc4(&keys.license_key[..], &challenge.encrypted_challenge);
                if license_crypto::mac_data(&keys.mac_salt, &plain) != challenge.mac {
                    return Err(ConnectError::LicenseMacMismatch);
                }
                // PLATFORM_CHALLENGE_RESPONSE_DATA (MS-RDPELE 2.2.2.5.1): version 1.0, client
                // type "other", detail level "detail", then the decrypted challenge echoed.
                let mut response = Vec::with_capacity(8 + plain.len());
                response.extend_from_slice(&0x0100u16.to_le_bytes());
                response.extend_from_slice(&0xFF00u16.to_le_bytes());
                response.extend_from_slice(&0x0003u16.to_le_bytes());
                #[expect(
                    clippy::cast_possible_truncation,
                    reason = "as long as the challenge, whose wBlobLen is 16 bits"
                )]
                response.extend_from_slice(&(plain.len() as u16).to_le_bytes());
                response.extend_from_slice(&plain);
                // CLIENT_HARDWARE_ID (2.2.2.3.1): PlatformId + the caller's four words.
                let mut hwid = Vec::with_capacity(20);
                hwid.extend_from_slice(&self.config.license.platform_id.to_le_bytes());
                for word in self.config.license.hardware_id {
                    hwid.extend_from_slice(&word.to_le_bytes());
                }
                let mac =
                    license_crypto::mac_data(&keys.mac_salt, &[&response[..], &hwid].concat());
                let msg = license::encode_platform_challenge_response(
                    &license_crypto::rc4(&keys.license_key[..], &response),
                    &license_crypto::rc4(&keys.license_key[..], &hwid),
                    &mac,
                );
                let answer = msg.and_then(|msg| self.send_clear(&msg)).map_err(|_| {
                    ConnectError::Decode(justrdp_pdu::DecodeError::InvalidField {
                        field: "PLATFORM_CHALLENGE.EncryptedPlatformChallenge",
                        reason: "too long for its response to fit a Send Data Request",
                    })
                })?;
                tracing::debug!(
                    target: "rdp_licensing",
                    branch = "platform-challenge",
                    "server Platform Challenge; Platform Challenge Response sent"
                );
                Ok(vec![answer])
            }
            license::MSG_NEW_LICENSE | license::MSG_UPGRADE_LICENSE => {
                let new_license =
                    license::NewLicense::decode(&mut cur).map_err(ConnectError::Decode)?;
                let keys = self.license_keys.as_ref().ok_or(ConnectError::Decode(
                    justrdp_pdu::DecodeError::InvalidField {
                        field: "NEW_LICENSE",
                        reason: "license grant before a license request derived keys",
                    },
                ))?;
                let plain =
                    license_crypto::rc4(&keys.license_key[..], &new_license.encrypted_license_info);
                if license_crypto::mac_data(&keys.mac_salt, &plain) != new_license.mac {
                    return Err(ConnectError::LicenseMacMismatch);
                }
                // Persistent license caching is optional (MS-RDPELE) and not built
                // (`docs/map/territory/licensing.md`): the grant is integrity-verified and
                // discarded.
                tracing::debug!(
                    target: "rdp_licensing",
                    branch = if preamble.msg_type == license::MSG_NEW_LICENSE {
                        "new-license"
                    } else {
                        "upgrade-license"
                    },
                    "licensing complete: server license grant verified"
                );
                self.stage = Stage::CapabilityExchange { selected };
                Ok(Vec::new())
            }
            _ => Err(ConnectError::Decode(
                justrdp_pdu::DecodeError::InvalidField {
                    field: "preamble.bMsgType",
                    reason: "unknown licensing message type",
                },
            )),
        }
    }

    /// Resolve the RSA key the premaster secret is encrypted to, from whichever certificate
    /// format the server sent.
    fn server_license_key(
        &self,
        certificate: Option<&license::ServerCertificate>,
    ) -> Result<license::RsaPublicKey, ConnectError> {
        match certificate {
            // A server may omit the certificate when it expects a cached license (LICENSE_INFO);
            // this client holds none (caching is backlog), so the exchange cannot proceed.
            None => Err(ConnectError::Decode(
                justrdp_pdu::DecodeError::InvalidField {
                    field: "ServerCertificate",
                    reason: "server sent no licensing certificate and no license is cached",
                },
            )),
            Some(license::ServerCertificate::Proprietary(key)) => Ok(key.clone()),
            Some(license::ServerCertificate::X509Chain(chain)) => {
                // The leaf (last) certificate carries the licensing key. `x509-cert` extracts
                // the inner subjectPublicKey — the DER RSAPublicKey — exactly as the TLS
                // binding path does (ADR-0002 leaf dependency).
                let leaf = chain.last().expect("decode guarantees a non-empty chain");
                let inner = crate::tls::extract_subject_public_key(leaf).map_err(|_| {
                    ConnectError::Decode(justrdp_pdu::DecodeError::InvalidField {
                        field: "ServerCertificate.X509",
                        reason: "licensing X.509 leaf certificate could not be parsed",
                    })
                })?;
                license::RsaPublicKey::from_pkcs1_der(&inner).map_err(ConnectError::Decode)
            }
        }
    }

    /// One Share Control PDU arrived while awaiting Demand Active. DeactivateAll and stray
    /// data PDUs are decoded and discarded (MS-RDPBCGR 3.2.5.3.13: the server may reset);
    /// Demand Active triggers Confirm Active plus the pipelined finalization batch.
    fn capability_step(
        &mut self,
        selected: SecurityProtocol,
        user_data: &[u8],
    ) -> Result<Vec<Action>, ConnectError> {
        let mut cur = ReadCursor::new(user_data, "share control pdu");
        let header = share::ShareControlHeader::decode(&mut cur).map_err(ConnectError::Decode)?;
        match header.pdu_type {
            // The server is resetting the session: discard and keep waiting for the next
            // Demand Active.
            share::PDU_TYPE_DEACTIVATE_ALL => Ok(Vec::new()),
            // A data PDU before Demand Active (e.g. an early Set Error Info): skip, per the
            // robustness policy (ADR-0009 — unknown-but-well-formed input never kills the
            // connect; malformed input does).
            share::PDU_TYPE_DATA => Ok(Vec::new()),
            share::PDU_TYPE_DEMAND_ACTIVE => {
                let demand =
                    capability::DemandActive::decode(&mut cur).map_err(ConnectError::Decode)?;
                self.share_id = header.share_id;
                // The negotiated desktop size lives in the server's Bitmap set; a server that
                // omits it accepts the client's requested size.
                self.negotiated_size = demand
                    .bitmap()
                    .map(|b| (b.desktop_width, b.desktop_height))
                    .unwrap_or(self.layout.desktop_size);
                self.monitor_layout = None;
                self.server_capabilities = demand.capability_sets;
                if let Some(security) = self.security.as_mut() {
                    let salted = |sets: &[CapabilitySet]| {
                        sets.iter().any(|set| {
                            matches!(set, CapabilitySet::General(g)
                                if g.extra_flags & capability::GENERAL_ENC_SALTED_CHECKSUM != 0)
                        })
                    };
                    security.set_salted_mac(
                        salted(&self.server_capabilities) && salted(&self.config.capabilities),
                    );
                }

                // Echo the negotiated size into our Bitmap set — the one wire fact the machine
                // writes into the caller's capability list (like `serverSelectedProtocol`).
                let confirm = confirm_active_pdu(
                    self.user_channel_id,
                    header.share_id,
                    header.pdu_source,
                    &self.config.capabilities,
                    self.negotiated_size,
                );

                // Pipeline the whole finalization batch with the confirm (MS-RDPBCGR
                // 1.3.1.1 allows it; one round trip instead of four).
                let mut batch = vec![
                    (
                        share::PDU_TYPE2_SYNCHRONIZE,
                        finalization::Synchronize {
                            target_user: header.pdu_source,
                        }
                        .encode(),
                    ),
                    (
                        share::PDU_TYPE2_CONTROL,
                        finalization::Control::new(finalization::CTRLACTION_COOPERATE).encode(),
                    ),
                    (
                        share::PDU_TYPE2_CONTROL,
                        finalization::Control::new(finalization::CTRLACTION_REQUEST_CONTROL)
                            .encode(),
                    ),
                ];
                if let Some(bitmaps) = self.key_list_to_send() {
                    let mut keys: Vec<Vec<u64>> = vec![Vec::new(); 5];
                    for bitmap in &bitmaps {
                        keys[usize::from(bitmap.cache_id)].push(bitmap.key);
                    }
                    let keys: Vec<&[u64]> = keys.iter().map(Vec::as_slice).collect();
                    let bodies = finalization::encode_persistent_key_lists(&keys).expect(
                        "five caches, and advertise::check_persistent_bitmaps held each to the \
                         65535 keys its totalEntriesCache field states and to its entries, which \
                         advertise::check holds to BITMAP_CACHE_REV2_MAX_ENTRIES: 72,879 keys at \
                         most, inside the 262,144 of the five together",
                    );
                    for body in bodies {
                        batch.push((share::PDU_TYPE2_BITMAPCACHE_PERSISTENT_LIST, body));
                    }
                    tracing::debug!(
                        target: "rdp_demand_active",
                        keys = bitmaps.len(),
                        "persistent key list sent"
                    );
                    self.announced_bitmaps = bitmaps;
                }
                batch.push((share::PDU_TYPE2_FONT_LIST, finalization::encode_font_list()));
                let mut actions = vec![self.send_io(confirm)];
                for (pdu_type2, body) in batch {
                    let pdu = share::encode_share_data(
                        self.user_channel_id,
                        header.share_id,
                        share::STREAM_MED,
                        pdu_type2,
                        &body,
                    );
                    actions.push(self.send_io(pdu));
                }
                tracing::debug!(
                    target: "rdp_demand_active",
                    width = self.negotiated_size.0,
                    height = self.negotiated_size.1,
                    capsets = self.server_capabilities.len(),
                    "Demand Active received (connect); Confirm Active + finalization batch sent"
                );
                self.stage = Stage::Finalization { selected };
                Ok(actions)
            }
            // 2.2.8.1.1.1.1: a T.128 Flow PDU MUST be ignored (#309). Its own arm, ahead of a
            // catch-all that stays strict for a pduType that is genuinely unknown.
            share::PDU_TYPE_FLOW_CONTROL => Ok(Vec::new()),
            _ => Err(ConnectError::Decode(
                justrdp_pdu::DecodeError::InvalidField {
                    field: "ShareControlHeader.pduType",
                    reason: "unexpected share control pdu during capability exchange",
                },
            )),
        }
    }

    /// One Share PDU arrived during finalization. The Font Map is the session-active gate; the
    /// server's Synchronize / Control replies are decoded and their fields checked, then
    /// discarded — **their arrival is not recorded**, so the Font Map alone reaches
    /// `session-active` (#252 decided that deliberately; see the `Stage::Finalization` note).
    /// Everything else is skipped. A DeactivateAll (or a fresh Demand Active) re-runs
    /// capability exchange.
    fn finalization_step(
        &mut self,
        selected: SecurityProtocol,
        user_data: &[u8],
    ) -> Result<Vec<Action>, ConnectError> {
        let mut cur = ReadCursor::new(user_data, "finalization pdu");
        let header = share::ShareControlHeader::decode(&mut cur).map_err(ConnectError::Decode)?;
        match header.pdu_type {
            share::PDU_TYPE_DATA => {
                let data =
                    share::ShareDataHeader::decode(&mut cur).map_err(ConnectError::Decode)?;
                // The bulk decompression context lives in the session; a finalization reply
                // has no history to decompress against.
                if data.compressed_type & share::PACKET_COMPRESSED != 0 {
                    return Err(ConnectError::Decode(
                        justrdp_pdu::DecodeError::InvalidField {
                            field: "TS_SHAREDATAHEADER.compressedType",
                            reason: "bulk-compressed Share Data PDU before the session",
                        },
                    ));
                }
                match data.pdu_type2 {
                    share::PDU_TYPE2_FONT_MAP => {
                        let map = finalization::FontMap::decode(&mut cur)
                            .map_err(ConnectError::Decode)?;
                        tracing::debug!(
                            target: "rdp_finalization",
                            leg = "connect",
                            reply = "font-map",
                            map_flags = format_args!("{:#06x}", map.map_flags),
                            "server Font Map"
                        );
                        // Session-active: the terminal stage keeps the glossary label so the
                        // host observes the `session-active` transition (GLOSSARY.md stage 7).
                        tracing::debug!(
                            target: "rdp_session_active",
                            width = self.negotiated_size.0,
                            height = self.negotiated_size.1,
                            leftover = self.inbox.len(),
                            "session-active"
                        );
                        self.stage = Stage::Done {
                            last: "session-active",
                        };
                        Ok(vec![Action::SessionActive {
                            result: ActivationResult {
                                share_id: self.share_id,
                                desktop_size: self.negotiated_size,
                                server_capabilities: std::mem::take(&mut self.server_capabilities),
                                leftover: std::mem::take(&mut self.inbox).into_bytes(),
                                save_session_info: std::mem::take(&mut self.save_session_info),
                                monitor_layout: self.monitor_layout.take(),
                                persistent_bitmaps: std::mem::take(&mut self.announced_bitmaps),
                                bandwidth_measuring: self.bandwidth.is_measuring(),
                                network_characteristics: std::mem::take(
                                    &mut self.network_characteristics,
                                ),
                                heartbeat: self.heartbeat,
                            },
                        }])
                    }
                    share::PDU_TYPE2_SYNCHRONIZE => {
                        finalization::Synchronize::decode(&mut cur)
                            .map_err(ConnectError::Decode)?;
                        tracing::debug!(
                            target: "rdp_finalization",
                            leg = "connect",
                            reply = "synchronize",
                            "server Synchronize"
                        );
                        Ok(Vec::new())
                    }
                    share::PDU_TYPE2_CONTROL => {
                        let control = finalization::Control::decode(&mut cur)
                            .map_err(ConnectError::Decode)?;
                        control
                            .check_server_action()
                            .map_err(ConnectError::Decode)?;
                        // `action` is the whole content of this reply and #252 is why it is
                        // logged rather than only checked: it distinguishes Cooperate from
                        // Granted Control, and until a watcher can see which arrived, "the
                        // server sent all four in order" is an assertion nobody can test.
                        tracing::debug!(
                            target: "rdp_finalization",
                            leg = "connect",
                            reply = "control",
                            action = format_args!("{:#06x}", control.action),
                            grant_id = control.grant_id,
                            control_id = control.control_id,
                            "server Control"
                        );
                        Ok(Vec::new())
                    }
                    share::PDU_TYPE2_SAVE_SESSION_INFO => {
                        // The logon notification, which this server may interleave with the
                        // finalization replies (issue #304). It is not a finalization reply and
                        // reaches no stage: it is accumulated and handed to the session loop in
                        // `ActivationResult`, because the connect machine's actions are
                        // instructions to the adapter and the host sees none of them.
                        let info = justrdp_pdu::session_info::SaveSessionInfo::decode(&mut cur)
                            .map_err(ConnectError::Decode)?;
                        crate::session::log_save_session_info("connect", &info);
                        self.save_session_info.push(info);
                        Ok(Vec::new())
                    }
                    share::PDU_TYPE2_MONITOR_LAYOUT => {
                        let pdu = justrdp_pdu::monitor_layout::MonitorLayoutPdu::decode(&mut cur)
                            .map_err(ConnectError::Decode)?;
                        self.monitor_layout = crate::ServerMonitorLayout::place(
                            "connect",
                            &pdu.monitors,
                            self.negotiated_size,
                        );
                        Ok(Vec::new())
                    }
                    // Anything else the server interleaves here is skipped. Set Error Info and
                    // Set Keyboard Indicators (#305) are handled on the session leg only.
                    _ => Ok(Vec::new()),
                }
            }
            // The server reset mid-finalization: go back to waiting for Demand Active.
            share::PDU_TYPE_DEACTIVATE_ALL => {
                self.stage = Stage::CapabilityExchange { selected };
                Ok(Vec::new())
            }
            // A fresh Demand Active without an explicit deactivate: re-run the exchange.
            share::PDU_TYPE_DEMAND_ACTIVE => self.capability_step(selected, user_data),
            // As in capability exchange: ignored per 2.2.8.1.1.1.1 (#309), and only this type.
            share::PDU_TYPE_FLOW_CONTROL => Ok(Vec::new()),
            _ => Err(ConnectError::Decode(
                justrdp_pdu::DecodeError::InvalidField {
                    field: "ShareControlHeader.pduType",
                    reason: "unexpected share control pdu during finalization",
                },
            )),
        }
    }

    /// Fail the connect: emit [`Action::FailWith`] and move to the terminal [`Stage::Done`],
    /// where every further event is itself an [`ConnectError::UnexpectedEvent`]. The label of
    /// the stage that failed is kept, so `stage()` still attributes the error to it.
    fn fail(&mut self, e: ConnectError) -> Vec<Action> {
        self.stage = self.stage.done();
        vec![Action::FailWith(e)]
    }
}

/// `AUTHZ_SUCCESS` — the HYBRID_EX Early User Authorization Result PDU value that grants the
/// user access (MS-RDPBCGR 2.2.10.2). Any other `authorizationResult` denies or is malformed.
const AUTHZ_SUCCESS: u32 = 0x0000_0000;
/// `AUTHZ_ACCESS_DENIED` — the Early User Authorization Result PDU value that denies access;
/// the client must drop the connection (MS-RDPBCGR 2.2.10.2).
const AUTHZ_ACCESS_DENIED: u32 = 0x0000_0005;

/// Decode a server Connection Confirm frame into its RDP negotiation response, peeling TPKT →
/// X.224 CC → `RDP_NEG_RSP`/`RDP_NEG_FAILURE`.
fn decode_confirm(bytes: &[u8]) -> Result<NegResponse, justrdp_pdu::DecodeError> {
    let tpdu = tpkt::decode(bytes)?;
    let variable = x224::decode_connection_confirm(tpdu)?;
    NegResponse::decode(variable)
}

/// Peel TPKT → X.224 Data from a complete frame, returning the MCS payload.
fn decode_mcs_frame(frame: &[u8]) -> Result<&[u8], justrdp_pdu::DecodeError> {
    let tpdu = tpkt::decode(frame)?;
    x224::decode_data(tpdu)
}

fn write_bytes(frame: Vec<u8>) -> Action {
    Action::WriteBytes(Zeroizing::new(frame))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::freed_blocks::freed_holding;
    use crate::logon_extended_body::{RANDOM_BITS, extended_body};
    use crate::monitor::tests::{at, wire_monitor};
    use crate::redirection_packet::{
        LOAD_BALANCE_INFO, PASSWORD, USERNAME, enhanced, packet, utf16,
    };
    use justrdp_pdu::gcc::{
        CHANNEL_OPTION_INITIALIZED, COLOR_DEPTH_8BPP, CONNECTION_TYPE_LAN, ChannelDef,
        ClientEarlyCapabilityFlags, HIGH_COLOR_DEPTH_24BPP, KEYBOARD_TYPE_IBM_ENHANCED,
        RDP_VERSION_10_12, SUPPORTED_COLOR_DEPTH_24BPP, SUPPORTED_COLOR_DEPTH_32BPP,
    };

    use ironrdp_pdu::encode_vec as iron_encode_vec;
    use ironrdp_pdu::gcc as iron_gcc;
    use ironrdp_pdu::mcs as iron_mcs;
    use ironrdp_pdu::nego::SecurityProtocol as IronProtocol;
    use ironrdp_pdu::x224::X224 as IronX224;

    fn requested() -> SecurityProtocol {
        SecurityProtocol::SSL | SecurityProtocol::HYBRID | SecurityProtocol::HYBRID_EX
    }

    /// A full caller-supplied config: two static channels, explicit early-capability flags.
    fn config_with_flags(flags: ClientEarlyCapabilityFlags) -> ConnectConfig {
        ConnectConfig {
            requested: requested(),
            standard_security: None,
            correlation_id: None,
            routing_token: None,
            restricted_admin: false,
            core: ClientCoreConfig {
                version: RDP_VERSION_10_12,
                keyboard_layout: 0x0409,
                client_build: 1,
                client_name: "sm-test".to_string(),
                keyboard_type: KEYBOARD_TYPE_IBM_ENHANCED,
                keyboard_subtype: 0,
                keyboard_functional_keys_count: 12,
                ime_file_name: String::new(),
                post_beta2_color_depth: COLOR_DEPTH_8BPP,
                client_product_id: 1,
                serial_number: 0,
                high_color_depth: HIGH_COLOR_DEPTH_24BPP,
                supported_color_depths: SUPPORTED_COLOR_DEPTH_24BPP | SUPPORTED_COLOR_DEPTH_32BPP,
                early_capability_flags: flags,
                dig_product_id: String::new(),
                connection_type: CONNECTION_TYPE_LAN,
            },
            monitor_layout: crate::MonitorLayout::single(1280, 800),
            security: justrdp_pdu::gcc::ClientSecurityData::default(),
            cluster: None,
            channels: vec![
                ChannelDef::new("cliprdr", CHANNEL_OPTION_INITIALIZED).unwrap(),
                ChannelDef::new("drdynvc", CHANNEL_OPTION_INITIALIZED).unwrap(),
            ],
            client_info: ClientInfoConfig {
                flags: client_info::ClientInfoFlags::MOUSE
                    | client_info::ClientInfoFlags::AUTOLOGON
                    | client_info::ClientInfoFlags::LOGON_NOTIFY,
                domain: "WORKGROUP".to_string(),
                username: "sm-user".to_string(),
                alternate_shell: String::new(),
                work_dir: String::new(),
                address_family: client_info::ADDRESS_FAMILY_INET,
                client_address: "10.0.0.2".to_string(),
                client_dir: String::new(),
                timezone: client_info::TimezoneInfo {
                    bias: -540,
                    standard_name: "Korea Standard Time".to_string(),
                    standard_bias: 0,
                    daylight_name: String::new(),
                    daylight_bias: 0,
                },
                session_id: 0,
                performance_flags: 0x7,
                reconnect_cookie: None,
            },
            capabilities: capability::default_client_capabilities(&core_for_caps()),
            license: LicenseConfig {
                entropy: LicenseEntropy {
                    client_random: [0x11; license::RANDOM_SIZE],
                    premaster_secret: Box::new([0x22; license::PREMASTER_SECRET_SIZE].into()),
                },
                platform_id: license::PLATFORM_ID_NT_POST_52_MICROSOFT,
                hardware_id: [1, 2, 3, 4],
            },
            persistent_bitmaps: Vec::new(),
        }
    }

    /// The same core data `config_with_flags` builds, for deriving default capabilities.
    fn core_for_caps() -> justrdp_pdu::gcc::ClientCoreData {
        justrdp_pdu::gcc::ClientCoreData {
            version: RDP_VERSION_10_12,
            desktop_width: 1280,
            desktop_height: 800,
            keyboard_layout: 0x0409,
            client_build: 1,
            client_name: "sm-test".to_string(),
            keyboard_type: KEYBOARD_TYPE_IBM_ENHANCED,
            keyboard_subtype: 0,
            keyboard_functional_keys_count: 12,
            ime_file_name: String::new(),
            post_beta2_color_depth: COLOR_DEPTH_8BPP,
            client_product_id: 1,
            serial_number: 0,
            high_color_depth: HIGH_COLOR_DEPTH_24BPP,
            supported_color_depths: SUPPORTED_COLOR_DEPTH_24BPP | SUPPORTED_COLOR_DEPTH_32BPP,
            early_capability_flags: ClientEarlyCapabilityFlags::empty(),
            dig_product_id: String::new(),
            connection_type: CONNECTION_TYPE_LAN,
            server_selected_protocol: SecurityProtocol::from_bits(0),
            dpi: None,
        }
    }

    pub(crate) fn config() -> ConnectConfig {
        config_with_flags(
            ClientEarlyCapabilityFlags::SUPPORT_ERR_INFO_PDU
                | ClientEarlyCapabilityFlags::SUPPORT_DYN_VC_GFX_PROTOCOL,
        )
    }

    #[test]
    fn start_emits_connect_in_tcp_connect_stage() {
        let mut sm = ConnectStateMachine::new(config()).unwrap();
        let actions = sm.start();
        assert_eq!(actions, vec![Action::Connect]);
        assert_eq!(sm.stage(), "tcp-connect");
    }

    #[test]
    fn connected_writes_connection_request_and_enters_x224_stage() {
        let mut sm = ConnectStateMachine::new(config()).unwrap();
        sm.start();
        let actions = sm.process(Event::Connected);
        // The machine writes exactly one frame: TPKT( X.224 CR( RDP_NEG_REQ ) ) advertising
        // SSL|HYBRID|HYBRID_EX (0x0B). The wire format is fixed by MS-RDPBCGR, so the exact
        // bytes are the observable contract.
        assert_eq!(
            actions,
            vec![write_bytes(vec![
                0x03, 0x00, 0x00, 0x13, // TPKT: version, reserved, length = 19
                0x0E, 0xE0, 0x00, 0x00, 0x00, 0x00,
                0x00, // X.224 CR: LI=14, code, refs, class
                0x01, 0x00, 0x08, 0x00, 0x0B, 0x00, 0x00,
                0x00, // RDP_NEG_REQ: SSL|HYBRID|HYBRID_EX
            ])]
        );
        assert_eq!(sm.stage(), "x224-negotiate");
    }

    /// A configured correlation id rides the Connection Request: `CORRELATION_INFO_PRESENT`
    /// in the request's flags and the 36-byte `RDP_NEG_CORRELATION_INFO` after it, both counted
    /// in the X.224 length indicator and the TPKT length.
    #[test]
    fn a_correlation_id_rides_the_connection_request() {
        let id = [
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE,
            0xF0, 0x01,
        ];
        let mut sm = ConnectStateMachine::new(ConnectConfig {
            correlation_id: Some(id),
            ..config()
        })
        .unwrap();
        sm.start();
        let mut expected = vec![
            0x03, 0x00, 0x00, 0x37, // TPKT: length = 19 + 36 = 55
            0x32, 0xE0, 0x00, 0x00, 0x00, 0x00, 0x00, // X.224 CR: LI = 14 + 36 = 50
            0x01, 0x08, 0x08, 0x00, 0x0B, 0x00, 0x00,
            0x00, // RDP_NEG_REQ, CORRELATION_INFO_PRESENT
            0x06, 0x00, 0x24, 0x00, // RDP_NEG_CORRELATION_INFO: type, flags, length = 36
        ];
        expected.extend_from_slice(&id);
        expected.extend_from_slice(&[0; 16]);
        assert_eq!(sm.process(Event::Connected), vec![write_bytes(expected)]);
    }

    /// Restricted Admin mode sets `RESTRICTED_ADMIN_MODE_REQUIRED` (0x01) in the `RDP_NEG_REQ`
    /// flags (`[MS-RDPBCGR]` 2.2.1.1.1) and changes nothing else in the Connection Request.
    #[test]
    fn restricted_admin_mode_sets_its_flag_in_the_connection_request() {
        let mut sm = ConnectStateMachine::new(restricted_admin_config()).unwrap();
        sm.start();
        assert_eq!(
            sm.process(Event::Connected),
            vec![write_bytes(vec![
                0x03, 0x00, 0x00, 0x13, // TPKT: length = 19
                0x0E, 0xE0, 0x00, 0x00, 0x00, 0x00, 0x00, // X.224 CR: LI = 14
                0x01, 0x01, 0x08, 0x00, 0x0B, 0x00, 0x00, 0x00, // RDP_NEG_REQ, flags = 0x01
            ])]
        );
    }

    #[test]
    fn a_routing_token_rides_the_connection_request_unchanged() {
        let sent_for = |routing_token: &[u8]| {
            let mut sm = ConnectStateMachine::new(ConnectConfig {
                routing_token: Some(routing_token.to_vec()),
                ..config()
            })
            .unwrap();
            sm.start();
            sm.process(Event::Connected)
        };
        assert_eq!(
            sent_for(b"tsv://a\r\n"),
            vec![write_bytes(vec![
                0x03, 0x00, 0x00, 0x1C, 0x17, 0xE0, 0x00, 0x00, 0x00, 0x00, 0x00, b't', b's', b'v',
                b':', b'/', b'/', b'a', b'\r', b'\n', 0x01, 0x00, 0x08, 0x00, 0x0B, 0x00, 0x00,
                0x00,
            ])]
        );
        let longest = [&[b'a'; 238][..], b"\r\n"].concat();
        let sent = sent_for(&longest);
        let [Action::WriteBytes(frame)] = sent.as_slice() else {
            panic!("{sent:?}");
        };
        assert_eq!(frame[4], 254);
        assert_eq!(frame[11..251], longest[..]);
    }

    fn restricted_admin_config() -> ConnectConfig {
        ConnectConfig {
            restricted_admin: true,
            ..config()
        }
    }

    /// Wrap an 8-byte RDP negotiation structure in an X.224 Connection Confirm + TPKT, as a
    /// server would on the wire.
    fn wrap_confirm(nego: [u8; 8]) -> Vec<u8> {
        let mut cc = vec![0x0E, 0xD0, 0x00, 0x00, 0x00, 0x00, 0x00];
        cc.extend_from_slice(&nego);
        justrdp_pdu::tpkt::encode(&cc).unwrap()
    }

    /// A Connection Confirm carrying an `RDP_NEG_RSP` selecting `selected`, with the flags the
    /// WS2019 test VM sends (0x1F, `EXTENDED_CLIENT_DATA_SUPPORTED` among them).
    fn connection_confirm(selected: SecurityProtocol) -> Vec<u8> {
        connection_confirm_with_flags(selected, 0x1f)
    }

    /// A Connection Confirm carrying an `RDP_NEG_RSP` selecting `selected` with `flags`.
    fn connection_confirm_with_flags(selected: SecurityProtocol, flags: u8) -> Vec<u8> {
        let [s0, s1, s2, s3] = selected.bits().to_le_bytes();
        wrap_confirm([0x02, flags, 0x08, 0x00, s0, s1, s2, s3])
    }

    /// A Connection Confirm carrying an `RDP_NEG_FAILURE` with `code`.
    fn connection_failure(code: NegFailureCode) -> Vec<u8> {
        let [c0, c1, c2, c3] = code.0.to_le_bytes();
        wrap_confirm([0x03, 0x00, 0x08, 0x00, c0, c1, c2, c3])
    }

    /// A machine driven to the `x224-negotiate` stage, ready to receive a confirm.
    fn negotiating() -> ConnectStateMachine {
        negotiating_with(config())
    }

    fn negotiating_with(config: ConnectConfig) -> ConnectStateMachine {
        let mut sm = ConnectStateMachine::new(config).unwrap();
        sm.start();
        sm.process(Event::Connected);
        sm
    }

    #[test]
    fn received_confirm_emits_start_tls_and_enters_tls_handshake_stage() {
        let mut sm = negotiating();
        let confirm = connection_confirm(SecurityProtocol::HYBRID);
        let actions = sm.process(Event::Received(&confirm));
        assert_eq!(
            actions,
            vec![Action::StartTls {
                selected: SecurityProtocol::HYBRID
            }]
        );
        assert_eq!(sm.stage(), "tls-handshake");
    }

    /// Drive a machine through the X.224 confirm into the `tls-handshake` stage.
    fn awaiting_tls(selected: SecurityProtocol) -> ConnectStateMachine {
        awaiting_tls_with(config(), selected)
    }

    fn awaiting_tls_with(config: ConnectConfig, selected: SecurityProtocol) -> ConnectStateMachine {
        let mut sm = negotiating_with(config);
        sm.process(Event::Received(&connection_confirm(selected)));
        sm
    }

    /// Drive a machine through the TLS handshake into the `nla-credssp` stage. The certificate
    /// is a throwaway self-signed cert — only the stage transition matters here.
    fn awaiting_nla(selected: SecurityProtocol) -> ConnectStateMachine {
        awaiting_nla_with(config(), selected)
    }

    fn awaiting_nla_with(config: ConnectConfig, selected: SecurityProtocol) -> ConnectStateMachine {
        past_tls(awaiting_tls_with(config, selected))
    }

    fn past_tls(mut sm: ConnectStateMachine) -> ConnectStateMachine {
        let key = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        sm.process(Event::TlsEstablished(key.cert.der().as_ref()));
        sm
    }

    #[test]
    fn tls_established_emits_start_nla_and_enters_nla_credssp_stage() {
        let mut sm = awaiting_tls(SecurityProtocol::HYBRID);
        let key = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_der = key.cert.der();

        let actions = sm.process(Event::TlsEstablished(cert_der.as_ref()));

        let expected_key = crate::tls::extract_subject_public_key(cert_der.as_ref()).unwrap();
        assert_eq!(
            actions,
            vec![Action::StartNla {
                selected: SecurityProtocol::HYBRID,
                server_public_key: expected_key,
            }]
        );
        assert_eq!(sm.stage(), "nla-credssp");
    }

    /// TLS-only security (#474): with `SSL` selected the TLS handshake is the whole of the
    /// security exchange, so the machine writes the Connect-Initial at once, echoing `SSL`, and
    /// never asks for NLA. The certificate is not parsed: only CredSSP binds to its key.
    #[test]
    fn tls_established_under_ssl_writes_connect_initial_without_nla() {
        let mut sm = awaiting_tls(SecurityProtocol::SSL);
        let actions = sm.process(Event::TlsEstablished(&[0xDE, 0xAD, 0xBE, 0xEF]));
        let [Action::WriteBytes(frame)] = actions.as_slice() else {
            panic!("expected only the Connect-Initial write, got {actions:?}");
        };
        let parsed: iron_mcs::ConnectInitial =
            ironrdp_pdu::decode(decode_mcs_frame(frame).unwrap()).unwrap();
        assert_eq!(
            parsed
                .conference_create_request
                .gcc_blocks()
                .core
                .optional_data
                .server_selected_protocol
                .unwrap()
                .bits(),
            SecurityProtocol::SSL.bits()
        );
        assert_eq!(sm.stage(), "capability-exchange");
        let late = sm.process(Event::NlaComplete);
        assert!(
            matches!(
                late[..],
                [Action::FailWith(ConnectError::UnexpectedEvent { .. })]
            ),
            "no NLA stage to complete: {late:?}"
        );
    }

    /// HYBRID_EX, like HYBRID, follows the TLS handshake with NLA (#474's other side).
    #[test]
    fn tls_established_under_hybrid_ex_emits_start_nla() {
        let mut sm = awaiting_tls(SecurityProtocol::HYBRID_EX);
        let key = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let actions = sm.process(Event::TlsEstablished(key.cert.der().as_ref()));
        assert!(
            matches!(
                actions[..],
                [Action::StartNla {
                    selected: SecurityProtocol::HYBRID_EX,
                    ..
                }]
            ),
            "{actions:?}"
        );
        assert_eq!(sm.stage(), "nla-credssp");
    }

    #[test]
    fn nla_complete_without_hybrid_ex_writes_connect_initial() {
        // On a plain HYBRID connection, NLA completion flows straight into MCS: the machine
        // writes the Connect-Initial and enters the capability-exchange stage (the GCC half).
        let mut sm = awaiting_nla(SecurityProtocol::HYBRID);
        let actions = sm.process(Event::NlaComplete);
        assert_eq!(actions.len(), 1);
        assert!(matches!(actions[0], Action::WriteBytes(_)));
        assert_eq!(sm.stage(), "capability-exchange");
    }

    /// Drive a HYBRID_EX machine to the point where it awaits the Early User Authorization
    /// Result PDU.
    fn awaiting_early_user_auth() -> ConnectStateMachine {
        let mut sm = awaiting_nla(SecurityProtocol::HYBRID_EX);
        sm.process(Event::NlaComplete);
        sm
    }

    #[test]
    fn early_user_auth_granted_writes_connect_initial() {
        let mut sm = awaiting_early_user_auth();
        let actions = sm.process(Event::EarlyUserAuthResult(&[0x00, 0x00, 0x00, 0x00]));
        assert_eq!(actions.len(), 1);
        assert!(matches!(actions[0], Action::WriteBytes(_)));
        assert_eq!(sm.stage(), "capability-exchange");
    }

    #[test]
    fn early_user_auth_denied_fails_with_early_user_auth_denied() {
        let mut sm = awaiting_early_user_auth();
        let actions = sm.process(Event::EarlyUserAuthResult(&[0x05, 0x00, 0x00, 0x00]));
        assert_eq!(
            actions,
            vec![Action::FailWith(ConnectError::EarlyUserAuthDenied)]
        );
    }

    #[test]
    fn early_user_auth_unrecognized_code_fails_with_decode() {
        let mut sm = awaiting_early_user_auth();
        let actions = sm.process(Event::EarlyUserAuthResult(&[0x99, 0x00, 0x00, 0x00]));
        assert!(matches!(
            actions.as_slice(),
            [Action::FailWith(ConnectError::Decode(_))]
        ));
    }

    #[test]
    fn nla_complete_with_hybrid_ex_awaits_early_user_auth() {
        let mut sm = awaiting_nla(SecurityProtocol::HYBRID_EX);
        let actions = sm.process(Event::NlaComplete);
        assert_eq!(actions, vec![Action::AwaitEarlyUserAuth]);
        assert_eq!(sm.stage(), "nla-credssp");
    }

    #[test]
    fn tls_established_with_malformed_cert_fails_with_tls_handshake() {
        let mut sm = awaiting_tls(SecurityProtocol::HYBRID);
        let actions = sm.process(Event::TlsEstablished(&[0xDE, 0xAD, 0xBE, 0xEF]));
        assert_eq!(
            actions,
            vec![Action::FailWith(ConnectError::TlsHandshake(
                crate::tls::TlsCertError::MalformedCertificate
            ))]
        );
    }

    #[test]
    fn received_confirm_selecting_unadvertised_protocol_fails() {
        let mut sm = negotiating();
        // RDSTLS (0x04) was never in our advertised SSL|HYBRID|HYBRID_EX set.
        let rdstls = SecurityProtocol::from_bits(0x04);
        let confirm = connection_confirm(rdstls);
        let actions = sm.process(Event::Received(&confirm));
        assert_eq!(
            actions,
            vec![Action::FailWith(ConnectError::UnsupportedProtocol(rdstls))]
        );
    }

    fn rdstls_config() -> ConnectConfig {
        ConnectConfig {
            requested: SecurityProtocol::SSL | SecurityProtocol::RDSTLS,
            ..config()
        }
    }

    const RDSTLS_CAPABILITIES: [u8; 8] = [1, 0, 1, 0, 1, 0, 3, 0];

    fn awaiting_rdstls_capabilities() -> ConnectStateMachine {
        past_tls(awaiting_tls_with(rdstls_config(), SecurityProtocol::RDSTLS))
    }

    fn awaiting_rdstls_response() -> ConnectStateMachine {
        let mut sm = awaiting_rdstls_capabilities();
        sm.process(Event::Received(&RDSTLS_CAPABILITIES));
        sm
    }

    fn rdstls_response(code: u32) -> Vec<u8> {
        [&[1, 0, 4, 0, 1, 0][..], &code.to_le_bytes()].concat()
    }

    #[test]
    fn rdstls_sends_the_request_after_the_capabilities_and_goes_on_after_the_answer() {
        let mut sm = awaiting_tls_with(rdstls_config(), SecurityProtocol::RDSTLS);
        assert_eq!(sm.stage(), "tls-handshake");
        assert_eq!(sm.process(Event::TlsEstablished(b"no DER")), []);
        assert_eq!(sm.stage(), "nla-credssp");
        assert_eq!(sm.process(Event::Received(&RDSTLS_CAPABILITIES[..7])), []);
        assert_eq!(
            sm.process(Event::Received(&RDSTLS_CAPABILITIES[7..])),
            [Action::SendRdstlsRequest]
        );
        assert_eq!(sm.stage(), "nla-credssp");
        let answer = rdstls_response(0);
        assert_eq!(sm.process(Event::Received(&answer[..9])), []);
        let actions = sm.process(Event::Received(&answer[9..]));
        assert_eq!(sm.stage(), "capability-exchange");
        let [Action::WriteBytes(frame)] = actions.as_slice() else {
            panic!("expected only the Connect-Initial write, got {actions:?}");
        };
        let blocks = mcs::decode_connect_initial(decode_mcs_frame(frame).unwrap()).unwrap();
        assert_eq!(
            blocks.core.server_selected_protocol,
            SecurityProtocol::RDSTLS
        );
    }

    #[test]
    fn a_refused_rdstls_sign_in_fails_with_the_servers_code() {
        for code in [0x52E, 5, 0x8009_030C] {
            assert_eq!(
                awaiting_rdstls_response().process(Event::Received(&rdstls_response(code))),
                [Action::FailWith(ConnectError::RdstlsRefused {
                    result: RdstlsResultCode(code)
                })]
            );
        }
    }

    #[test]
    fn a_server_without_rdstls_version_1_is_not_asked() {
        let mut sm = awaiting_rdstls_capabilities();
        assert_eq!(
            sm.process(Event::Received(&[1, 0, 1, 0, 1, 0, 2, 0])),
            [Action::FailWith(ConnectError::RdstlsVersionUnsupported {
                supported_versions: 2
            })]
        );
    }

    #[test]
    fn an_rdstls_pdu_out_of_order_fails_with_decode() {
        type Make = fn() -> ConnectStateMachine;
        let cases: [(Make, Vec<u8>); 2] = [
            (awaiting_rdstls_capabilities, rdstls_response(0)),
            (
                awaiting_rdstls_response,
                [&RDSTLS_CAPABILITIES[..], &[0, 0]].concat(),
            ),
        ];
        for (make, sent) in cases {
            let actions = make().process(Event::Received(&sent));
            assert!(
                matches!(
                    actions[..],
                    [Action::FailWith(ConnectError::Decode(
                        justrdp_pdu::DecodeError::InvalidField {
                            field: "RDSTLS PduType",
                            ..
                        }
                    ))]
                ),
                "{actions:?}"
            );
        }
    }

    #[test]
    fn a_confirm_that_selects_anything_but_the_requested_rdstls_fails() {
        for selected in [0, 1, 2, 5, 8].map(SecurityProtocol::from_bits) {
            let mut sm = negotiating_with(rdstls_config());
            assert_eq!(
                sm.process(Event::Received(&connection_confirm(selected))),
                [Action::FailWith(ConnectError::RdstlsNotSelected {
                    selected
                })]
            );
        }
    }

    /// A host that asked only for NLA is not downgraded to TLS-only (#474): `SSL` is honoured
    /// only when it was requested.
    #[test]
    fn received_confirm_selecting_unrequested_ssl_fails() {
        let mut sm = negotiating_with(ConnectConfig {
            requested: SecurityProtocol::HYBRID | SecurityProtocol::HYBRID_EX,
            ..config()
        });
        let actions = sm.process(Event::Received(&connection_confirm(SecurityProtocol::SSL)));
        assert_eq!(
            actions,
            vec![Action::FailWith(ConnectError::UnsupportedProtocol(
                SecurityProtocol::SSL
            ))]
        );
    }

    #[test]
    fn received_confirm_selecting_standard_security_is_rejected() {
        let mut sm = negotiating();
        // PROTOCOL_RDP (0x00) = legacy RC4 Standard Security. It is a (trivial) subset of any
        // advertised set, so it must be rejected explicitly for a host that did not opt in.
        let standard = SecurityProtocol::from_bits(0x00);
        let confirm = connection_confirm(standard);
        let actions = sm.process(Event::Received(&confirm));
        assert_eq!(
            actions,
            vec![Action::FailWith(ConnectError::UnsupportedProtocol(
                standard
            ))]
        );
    }

    #[test]
    fn received_partial_frame_waits_for_more_bytes() {
        let mut sm = negotiating();
        let confirm = connection_confirm(SecurityProtocol::HYBRID);
        // Only the first 5 of 19 bytes have arrived — the machine buffers and waits...
        let actions = sm.process(Event::Received(&confirm[..5]));
        assert!(actions.is_empty());
        assert_eq!(sm.stage(), "x224-negotiate");
        // ...and completes once the rest arrives (the machine owns frame reassembly).
        let actions = sm.process(Event::Received(&confirm[5..]));
        assert_eq!(
            actions,
            vec![Action::StartTls {
                selected: SecurityProtocol::HYBRID
            }]
        );
    }

    #[test]
    fn received_malformed_confirm_emits_failwith_decode() {
        let mut sm = negotiating();
        // A complete TPKT frame, but the X.224 code is a Connection *Request* (0xE0), not a
        // Confirm — a malformed response, distinct from a partial read.
        let mut cc = vec![0x0E, 0xE0, 0x00, 0x00, 0x00, 0x00, 0x00];
        cc.extend_from_slice(&[0x02, 0x00, 0x08, 0x00, 0x02, 0x00, 0x00, 0x00]);
        let frame = justrdp_pdu::tpkt::encode(&cc).unwrap();
        let actions = sm.process(Event::Received(&frame));
        assert!(matches!(
            actions.as_slice(),
            [Action::FailWith(ConnectError::Decode(_))]
        ));
    }

    #[test]
    fn received_failure_emits_failwith_negotiation_failed() {
        let mut sm = negotiating();
        let failure = connection_failure(NegFailureCode::HYBRID_REQUIRED_BY_SERVER);
        let actions = sm.process(Event::Received(&failure));
        assert_eq!(
            actions,
            vec![Action::FailWith(ConnectError::NegotiationFailed(
                NegFailureCode::HYBRID_REQUIRED_BY_SERVER
            ))]
        );
    }

    fn frame_mcs(body: &[u8]) -> Vec<u8> {
        justrdp_pdu::tpkt::encode(&justrdp_pdu::x224::encode_data(body)).unwrap()
    }

    fn connect_response(skip_join: bool, channel_ids: Vec<u16>) -> Vec<u8> {
        connect_response_echoing(Some(requested()), skip_join, channel_ids)
    }

    fn connect_response_echoing(
        echoed: Option<SecurityProtocol>,
        skip_join: bool,
        channel_ids: Vec<u16>,
    ) -> Vec<u8> {
        connect_response_with(0, server_blocks(echoed, skip_join, channel_ids))
    }

    fn server_blocks(
        echoed: Option<SecurityProtocol>,
        skip_join: bool,
        channel_ids: Vec<u16>,
    ) -> gcc::ServerGccBlocks {
        let flags = if skip_join {
            ServerEarlyCapabilityFlags::SKIP_CHANNELJOIN_SUPPORTED
        } else {
            ServerEarlyCapabilityFlags::empty()
        };
        gcc::ServerGccBlocks {
            core: gcc::ServerCoreData {
                version: RDP_VERSION_10_12,
                client_requested_protocols: echoed,
                early_capability_flags: echoed.map(|_| flags),
            },
            network: gcc::ServerNetworkData {
                io_channel: 1003,
                channel_ids,
            },
            security: gcc::ServerSecurityData::default(),
            message_channel_id: None,
            multi_transport_flags: None,
        }
    }

    fn connect_response_with(result: u8, blocks: gcc::ServerGccBlocks) -> Vec<u8> {
        frame_mcs(
            &mcs::encode_connect_response(&mcs::ConnectResponse {
                result,
                called_connect_id: 0,
                domain_parameters: mcs::DomainParameters::target(),
                conference: gcc::ConferenceCreateResponse {
                    node_id: 1002,
                    blocks,
                },
            })
            .unwrap(),
        )
    }

    fn attach_user_confirm(initiator_id: u16) -> Vec<u8> {
        frame_mcs(
            &mcs::AttachUserConfirm {
                result: 0,
                initiator_id,
            }
            .encode()
            .unwrap(),
        )
    }

    fn channel_join_confirm(initiator_id: u16, channel_id: u16, result: u8) -> Vec<u8> {
        frame_mcs(
            &mcs::ChannelJoinConfirm {
                result,
                initiator_id,
                requested_channel_id: channel_id,
                channel_id,
            }
            .encode()
            .unwrap(),
        )
    }

    fn iron_connect_response_frame(
        echoed: Option<SecurityProtocol>,
        flags: Option<iron_gcc::ServerEarlyCapabilityFlags>,
        channel_ids: Vec<u16>,
        security: iron_gcc::ServerSecurityData,
    ) -> Vec<u8> {
        let blocks = iron_gcc::ServerGccBlocks {
            core: iron_gcc::ServerCoreData {
                version: iron_gcc::RdpVersion::V10_12,
                optional_data: iron_gcc::ServerCoreOptionalData {
                    client_requested_protocols: echoed
                        .map(|p| IronProtocol::from_bits_truncate(p.bits())),
                    early_capability_flags: flags,
                },
            },
            network: iron_gcc::ServerNetworkData {
                io_channel: 1003,
                channel_ids,
            },
            security,
            message_channel: None,
            multi_transport_channel: None,
        };
        let response = iron_mcs::ConnectResponse {
            conference_create_response: iron_gcc::ConferenceCreateResponse::new(1002, blocks)
                .unwrap(),
            called_connect_id: 0,
            domain_parameters: iron_mcs::DomainParameters::target(),
        };
        frame_mcs(&iron_encode_vec(&response).unwrap())
    }

    #[test]
    fn connect_response_writes_ironrdps_bytes() {
        for (echoed, skip_join, channel_ids) in [
            (Some(requested()), false, vec![1004, 1005]),
            (Some(requested()), true, vec![1004]),
            (Some(SecurityProtocol::SSL), false, vec![]),
            (None, false, vec![1004, 1005, 1006]),
        ] {
            let flags = echoed.map(|_| {
                if skip_join {
                    iron_gcc::ServerEarlyCapabilityFlags::SKIP_CHANNELJOIN_SUPPORTED
                } else {
                    iron_gcc::ServerEarlyCapabilityFlags::empty()
                }
            });
            assert_eq!(
                connect_response_echoing(echoed, skip_join, channel_ids.clone()),
                iron_connect_response_frame(
                    echoed,
                    flags,
                    channel_ids.clone(),
                    iron_gcc::ServerSecurityData::no_security()
                ),
                "echo {echoed:?}, skip join {skip_join}, channels {channel_ids:?}"
            );
        }
    }

    #[test]
    fn the_confirm_helpers_write_ironrdps_bytes() {
        for initiator_id in [1001, 1007, u16::MAX] {
            assert_eq!(
                attach_user_confirm(initiator_id),
                iron_encode_vec(&IronX224(iron_mcs::AttachUserConfirm {
                    result: 0,
                    initiator_id,
                }))
                .unwrap()
            );
            for (channel_id, result) in [(1003, 0), (1004, 3), (0, 0)] {
                assert_eq!(
                    channel_join_confirm(initiator_id, channel_id, result),
                    iron_encode_vec(&IronX224(iron_mcs::ChannelJoinConfirm {
                        result,
                        initiator_id,
                        requested_channel_id: channel_id,
                        channel_id,
                    }))
                    .unwrap()
                );
            }
        }
    }

    /// Drive a machine to the GccExchange stage (Connect-Initial written).
    fn awaiting_connect_response(config: ConnectConfig) -> ConnectStateMachine {
        let mut sm = awaiting_nla_with(config, SecurityProtocol::HYBRID);
        let actions = sm.process(Event::NlaComplete);
        assert!(matches!(actions.as_slice(), [Action::WriteBytes(_)]));
        sm
    }

    /// Drive a machine through the Connect-Response + Attach User Confirm into ChannelJoin.
    fn joining_channels() -> ConnectStateMachine {
        let mut sm = awaiting_connect_response(config());
        sm.process(Event::Received(&connect_response(false, vec![1004, 1005])));
        let actions = sm.process(Event::Received(&attach_user_confirm(1007)));
        assert_eq!(actions.len(), 4, "user + io + 2 static channel joins");
        sm
    }

    /// `[MS-RDPBCGR]` 3.2.5.3.4: the Server Core Data echoes the request the server received, and
    /// the connect ends when it differs from the one sent (#474). A request stripped in transit,
    /// here to `SSL` alone, is how a plaintext Connection Request is downgraded; an absent echo
    /// counts as `PROTOCOL_RDP`.
    #[test]
    fn a_connect_response_echoing_another_request_fails() {
        for (echoed, as_seen) in [
            (Some(SecurityProtocol::SSL), SecurityProtocol::SSL),
            (None, SecurityProtocol::from_bits(0)),
        ] {
            let mut sm = awaiting_connect_response(config());
            let actions = sm.process(Event::Received(&connect_response_echoing(
                echoed,
                false,
                vec![1004, 1005],
            )));
            assert_eq!(
                actions,
                vec![Action::FailWith(ConnectError::RequestedProtocolsMismatch {
                    requested: requested(),
                    echoed: as_seen,
                })],
                "echo {echoed:?}"
            );
        }
    }

    #[test]
    fn full_mcs_flow_reaches_mcs_connected_with_channel_topology() {
        let mut sm = awaiting_connect_response(config());

        // Connect-Response → Erect Domain + Attach User, both as complete TPKT frames.
        let actions = sm.process(Event::Received(&connect_response(false, vec![1004, 1005])));
        assert_eq!(
            actions,
            vec![
                write_bytes(frame_mcs(&mcs::encode_erect_domain_request())),
                write_bytes(frame_mcs(&mcs::encode_attach_user_request())),
            ]
        );
        assert_eq!(sm.stage(), "capability-exchange");

        // Attach User Confirm → batched join requests for user(1007), io(1003), 1004, 1005.
        let actions = sm.process(Event::Received(&attach_user_confirm(1007)));
        let expected_joins: Vec<Action> = [1007u16, 1003, 1004, 1005]
            .iter()
            .map(|&id| {
                write_bytes(frame_mcs(
                    &mcs::encode_channel_join_request(1007, id).unwrap(),
                ))
            })
            .collect();
        assert_eq!(actions, expected_joins);

        // All four confirms arrive in ONE Received chunk (out of order) — the machine's frame
        // loop must process every TPKT frame in the buffer.
        let mut batch = Vec::new();
        for id in [1003u16, 1007, 1005, 1004] {
            batch.extend_from_slice(&channel_join_confirm(1007, id, 0));
        }
        let actions = sm.process(Event::Received(&batch));
        // The machine closes the exchange by sending the Client Info PDU (Secure Settings
        // Exchange) before reporting completion — the server will not start licensing without
        // it (#40). Its content is verified field-by-field in
        // client_info_pdu_is_sent_on_the_io_channel_with_caller_fields.
        assert_eq!(actions.len(), 2);
        assert!(matches!(actions[0], Action::WriteBytes(_)));
        assert_eq!(
            actions[1],
            Action::McsConnected {
                result: McsConnectResult {
                    selected: SecurityProtocol::HYBRID,
                    user_channel_id: 1007,
                    io_channel_id: 1003,
                    static_channels: vec![
                        StaticChannel {
                            name: "cliprdr".to_string(),
                            id: 1004,
                            options: CHANNEL_OPTION_INITIALIZED,
                        },
                        StaticChannel {
                            name: "drdynvc".to_string(),
                            id: 1005,
                            options: CHANNEL_OPTION_INITIALIZED,
                        },
                    ],
                    message_channel_id: None,
                    desktop_size: (1280, 800),
                    channel_join_skipped: false,
                }
            }
        );
        assert_eq!(sm.stage(), "capability-exchange");
    }

    #[test]
    #[tracing_test::traced_test]
    fn skip_channel_join_bypasses_joins_when_both_sides_advertise_it() {
        // Client advertises SUPPORT_SKIP_CHANNELJOIN, server answers SKIP_CHANNELJOIN_SUPPORTED:
        // after Attach User Confirm the machine finishes without a single join request.
        let cfg = config_with_flags(
            ClientEarlyCapabilityFlags::SUPPORT_ERR_INFO_PDU
                | ClientEarlyCapabilityFlags::SUPPORT_SKIP_CHANNELJOIN,
        );
        let mut sm = awaiting_connect_response(cfg);
        sm.process(Event::Received(&connect_response(true, vec![1004, 1005])));
        let actions = sm.process(Event::Received(&attach_user_confirm(1009)));
        match actions.as_slice() {
            // Even on the skip path the Client Info PDU precedes completion.
            [Action::WriteBytes(_), Action::McsConnected { result }] => {
                assert!(result.channel_join_skipped);
                assert_eq!(result.user_channel_id, 1009);
                assert_eq!(result.io_channel_id, 1003);
                assert_eq!(result.static_channels.len(), 2);
            }
            other => panic!("expected immediate McsConnected, got {other:?}"),
        }
        // The skip is visible in the record, and no join is recorded.
        assert!(logs_contain(
            "step=\"attach-user\" user_channel_id=1009 skip_channel_join=true"
        ));
        assert!(!logs_contain("rdp_channel_join:"));
    }

    #[test]
    fn skip_channel_join_requires_the_client_flag_too() {
        // The server offers the skip but the caller did NOT advertise SUPPORT_SKIP_CHANNELJOIN:
        // the machine must join normally — honoring the caller's flags, never its own policy.
        let cfg = config_with_flags(ClientEarlyCapabilityFlags::SUPPORT_ERR_INFO_PDU);
        let mut sm = awaiting_connect_response(cfg);
        sm.process(Event::Received(&connect_response(true, vec![1004, 1005])));
        let actions = sm.process(Event::Received(&attach_user_confirm(1009)));
        assert_eq!(actions.len(), 4, "must send all join requests");
        assert!(actions.iter().all(|a| matches!(a, Action::WriteBytes(_))));
    }

    #[test]
    fn refused_channels_are_omitted_from_the_result_and_joins() {
        // The server refuses "drdynvc" (ID 0): it must not be joined nor reported as granted.
        let mut sm = awaiting_connect_response(config());
        sm.process(Event::Received(&connect_response(false, vec![1004, 0])));
        let actions = sm.process(Event::Received(&attach_user_confirm(1007)));
        assert_eq!(actions.len(), 3, "user + io + 1 granted static channel");

        let mut batch = Vec::new();
        for id in [1007u16, 1003, 1004] {
            batch.extend_from_slice(&channel_join_confirm(1007, id, 0));
        }
        let actions = sm.process(Event::Received(&batch));
        match actions.as_slice() {
            [Action::WriteBytes(_), Action::McsConnected { result }] => {
                assert_eq!(
                    result.static_channels,
                    vec![StaticChannel {
                        name: "cliprdr".to_string(),
                        id: 1004,
                        options: CHANNEL_OPTION_INITIALIZED,
                    }]
                );
            }
            other => panic!("expected McsConnected, got {other:?}"),
        }
    }

    const RT_NO_SUCH_CHANNEL: u8 = 3;
    const RT_UNSPECIFIED_FAILURE: u8 = 14;

    #[test]
    fn mcs_connect_failure_result_is_typed() {
        let mut sm = awaiting_connect_response(config());
        let blocks = server_blocks(Some(requested()), false, vec![1004, 1005]);
        let frame = connect_response_with(RT_UNSPECIFIED_FAILURE, blocks);
        let actions = sm.process(Event::Received(&frame));
        assert_eq!(
            actions,
            vec![Action::FailWith(ConnectError::McsConnectFailed {
                result: RT_UNSPECIFIED_FAILURE
            })]
        );
    }

    #[test]
    fn channel_join_failure_is_typed() {
        let mut sm = joining_channels();
        let frame = channel_join_confirm(1007, 1004, RT_NO_SUCH_CHANNEL);
        let actions = sm.process(Event::Received(&frame));
        assert_eq!(
            actions,
            vec![Action::FailWith(ConnectError::ChannelJoinFailed {
                channel_id: 1004,
                result: RT_NO_SUCH_CHANNEL,
            })]
        );
    }

    #[test]
    fn unsolicited_channel_join_confirm_is_rejected() {
        let mut sm = joining_channels();
        // 1999 was never requested.
        let frame = channel_join_confirm(1007, 1999, 0);
        let actions = sm.process(Event::Received(&frame));
        assert!(matches!(
            actions.as_slice(),
            [Action::FailWith(ConnectError::Decode(_))]
        ));
    }

    #[test]
    fn client_info_pdu_is_sent_on_the_io_channel_with_caller_fields() {
        // The Secure Settings Exchange write that closes the MCS stage: a SendDataRequest from
        // the user channel on the I/O channel, carrying SEC_INFO_PKT + the caller's Client Info
        // fields — parsed back by ironrdp, the independent reference.
        let mut sm = joining_channels();
        let mut batch = Vec::new();
        for id in [1007u16, 1003, 1004, 1005] {
            batch.extend_from_slice(&channel_join_confirm(1007, id, 0));
        }
        let actions = sm.process(Event::Received(&batch));
        let Action::WriteBytes(frame) = &actions[0] else {
            panic!("expected the Client Info write, got {actions:?}");
        };

        let parsed: IronX224<iron_mcs::McsMessage<'_>> = ironrdp_pdu::decode(frame).unwrap();
        let iron_mcs::McsMessage::SendDataRequest(req) = parsed.0 else {
            panic!("expected a SendDataRequest");
        };
        assert_eq!(req.initiator_id, 1007, "sent as the attached user");
        assert_eq!(req.channel_id, 1003, "sent on the I/O channel");

        let pdu: ironrdp_pdu::rdp::ClientInfoPdu =
            ironrdp_pdu::decode(req.user_data.as_ref()).unwrap();
        let info = &pdu.client_info;
        assert_eq!(info.credentials.username, "sm-user");
        assert_eq!(info.credentials.domain.as_deref(), Some("WORKGROUP"));
        assert_eq!(
            info.credentials.password, "",
            "no user password enters the sans-IO machine (ADR-0002)"
        );
        assert!(
            info.password_cookie.is_none(),
            "the Password field is empty, not opaque bytes"
        );
        assert_eq!(
            info.flags.bits() & !ironrdp_pdu::rdp::client_info::ClientInfoFlags::all().bits(),
            0,
            "a flag bit ironrdp-pdu does not define"
        );
        let tz = info
            .extra_info
            .optional_data
            .timezone()
            .expect("timezone present");
        assert_eq!(tz.bias, -540);
        assert_eq!(
            info.extra_info
                .optional_data
                .performance_flags()
                .map(|f| f.bits()),
            Some(0x7)
        );
        assert_eq!(info.extra_info.optional_data.session_id(), Some(0));
        assert_eq!(
            info.extra_info.optional_data.reconnect_cookie(),
            None,
            "no cookie configured, none sent"
        );
    }

    pub(crate) fn save_session_info_with_a_cookie() -> Vec<u8> {
        extended_body(Some((1, 48, RANDOM_BITS)), None)
    }

    pub(crate) fn carries_the_cookie(info: &justrdp_pdu::session_info::SaveSessionInfo) -> bool {
        matches!(
            info,
            justrdp_pdu::session_info::SaveSessionInfo::Extended(extended)
                if extended.auto_reconnect.as_ref().is_some_and(|c| c.random_bits[..] == RANDOM_BITS)
        )
    }

    fn with_a_server_cookie(mut config: ConnectConfig) -> ConnectConfig {
        config.client_info.reconnect_cookie =
            Some(justrdp_pdu::session_info::ServerAutoReconnect {
                version: 1,
                logon_id: 48,
                random_bits: Box::new(RANDOM_BITS.into()),
            });
        config
    }

    #[test]
    fn a_client_info_with_a_reconnect_cookie_leaves_no_secret_in_freed_memory() {
        let verifier = |client_random: Option<&ClientRandom>| {
            crate::auto_reconnect::client_cookie(
                with_a_server_cookie(config())
                    .client_info
                    .reconnect_cookie
                    .as_ref()
                    .unwrap(),
                client_random.map(ClientRandom::as_bytes),
            )
            .security_verifier
        };

        let mut sm = awaiting_connect_response(with_a_server_cookie(config()));
        sm.process(Event::Received(&connect_response(false, vec![1004, 1005])));
        sm.process(Event::Received(&attach_user_confirm(1007)));
        let mut batch = Vec::new();
        for id in [1007u16, 1003, 1004, 1005] {
            batch.extend_from_slice(&channel_join_confirm(1007, id, 0));
        }
        let enhanced = verifier(None);
        let needles: [&[u8]; 2] = [&RANDOM_BITS, &enhanced[..]];
        let freed = freed_holding(&needles, || {
            let actions = sm.process(Event::Received(&batch));
            assert_eq!(actions.len(), 2);
            drop(actions);
            drop(sm);
        });
        assert_eq!(freed, 0, "under Enhanced RDP Security");

        let random = ClientRandom::new(core::array::from_fn(|i| (i * i * 3) as u8 ^ 0xA7));
        let mut config = with_a_server_cookie(standard_config());
        config.standard_security = Some(random.clone());
        let standard = verifier(Some(&random));
        let needles: [&[u8]; 3] = [&RANDOM_BITS, random.as_bytes(), &standard[..]];
        let freed = freed_holding(&needles, || {
            let (sm, actions) = standard_joined_with(config);
            assert_eq!(actions.len(), 3);
            drop(actions);
            drop(sm);
        });
        assert_eq!(freed, 0, "under Standard RDP Security");
    }

    #[test]
    fn licensing_leaves_no_secret_in_freed_memory() {
        let premaster: [u8; 48] = core::array::from_fn(|i| (i * i) as u8 ^ 0x5B);
        let mut config = config();
        config.license.entropy.premaster_secret = Box::new(premaster.into());
        let keys = license_crypto::derive_license_keys(
            &premaster,
            &config.license.entropy.client_random,
            &SERVER_RANDOM,
        );
        let printed = format!("{config:?}");
        assert!(
            !printed.contains(&format!("{premaster:?}")[1..40]),
            "{printed}"
        );

        let needles: [&[u8]; 3] = [&premaster, &keys.license_key[..], &keys.mac_salt[..]];
        let freed = freed_holding(&needles, || {
            let mut sm = awaiting_connect_response(config);
            sm.process(Event::Received(&connect_response(false, vec![1004, 1005])));
            sm.process(Event::Received(&attach_user_confirm(1007)));
            for id in [1007u16, 1003, 1004, 1005] {
                sm.process(Event::Received(&channel_join_confirm(1007, id, 0)));
            }
            let actions = sm.process(Event::Received(&server_io_frame(&server_license_request())));
            assert!(
                matches!(actions.as_slice(), [Action::WriteBytes(_)]),
                "{actions:?}"
            );
            drop(*Box::new(sm));
        });
        assert_eq!(freed, 0);
    }

    #[test]
    fn a_cookie_that_arrives_before_the_font_map_is_left_in_no_freed_memory() {
        let info = server_io_frame(&server_share_data(
            share::PDU_TYPE2_SAVE_SESSION_INFO,
            &save_session_info_with_a_cookie(),
        ));
        let split = info.len() - 300;
        for chunks in [vec![&info[..]], vec![&info[..split], &info[split..]]] {
            let mut sm = finalizing();
            let freed = freed_holding(&[&RANDOM_BITS], || {
                for chunk in &chunks {
                    assert_eq!(sm.process(Event::Received(chunk)), []);
                }
                assert!(sm.save_session_info.iter().all(carries_the_cookie));
                assert_eq!(sm.save_session_info.len(), 1);
                drop(sm);
            });
            assert_eq!(freed, 0, "{} chunks", chunks.len());
        }
    }

    #[test]
    fn an_encrypted_cookie_that_arrives_before_the_font_map_is_left_in_no_freed_memory() {
        let (mut sm, _) = standard_joined();
        let mut peer = standard_peer();
        let alert = license_alert(license::STATUS_VALID_CLIENT);
        for pdu in [
            peer.protect_slow_path(client_info::SEC_LICENSE_PKT, &alert[4..]),
            peer.protect_slow_path(0, &server_demand_active(1920, 1080)),
        ] {
            sm.process(Event::Received(&server_io_frame(&pdu)));
        }
        let info = server_io_frame(&peer.protect_slow_path(
            0,
            &server_share_data(
                share::PDU_TYPE2_SAVE_SESSION_INFO,
                &save_session_info_with_a_cookie(),
            ),
        ));
        let freed = freed_holding(&[&RANDOM_BITS], || {
            assert_eq!(sm.process(Event::Received(&info)), []);
            assert_eq!(sm.save_session_info.len(), 1);
            assert!(carries_the_cookie(&sm.save_session_info[0]));
            drop(sm);
        });
        assert_eq!(freed, 0);
    }

    #[test]
    fn debug_prints_no_received_or_written_bytes() {
        let cookie = format!("{RANDOM_BITS:?}");
        let cookie = &cookie[1..cookie.len() - 1];
        let mut sm = finalizing();
        assert_eq!(
            sm.process(Event::Received(&[&[3, 0, 9, 9][..], &RANDOM_BITS].concat())),
            []
        );
        let mut received = session_active().1;
        received.leftover = sm.inbox.to_vec().into();
        for printed in [
            format!("{sm:?}"),
            format!("{:?}", write_bytes(RANDOM_BITS.to_vec())),
            format!("{:?}", Action::SessionActive { result: received }),
        ] {
            assert!(!printed.contains(cookie), "{printed}");
            assert!(printed.contains("len: "), "{printed}");
        }
    }

    #[test]
    fn a_cookie_left_over_after_the_font_map_is_zeroed_with_the_leftover() {
        let info = server_io_frame(&server_share_data(
            share::PDU_TYPE2_SAVE_SESSION_INFO,
            &save_session_info_with_a_cookie(),
        ));
        let mut sm = finalizing();
        sm.inbox.append(&info);
        let leftover = core::mem::take(&mut sm.inbox).into_bytes();
        assert_eq!(freed_holding(&[&RANDOM_BITS], || drop(leftover)), 0);
    }

    pub(crate) fn a_redirection() -> Vec<u8> {
        packet(
            7,
            0,
            &[
                (LOAD_BALANCE_INFO, b"Cookie: msts=1.2.3\r\n".to_vec()),
                (USERNAME, utf16("alice")),
                (PASSWORD, utf16(REDIRECTED_PASSWORD)),
            ],
        )
    }

    pub(crate) const NOREDIRECT: u32 = 0x0000_0080;
    pub(crate) const REDIRECTED_PASSWORD: &str = "correct horse battery staple";

    fn assert_redirected(sm: &mut ConnectStateMachine, frame: &[u8], stage: &str) {
        let actions = sm.process(Event::Received(&[frame, frame].concat()));
        let [Action::Redirected { redirection }] = actions.as_slice() else {
            panic!("{stage}: {actions:?}");
        };
        assert_eq!(
            **redirection,
            ServerRedirection::decode(&a_redirection()).unwrap()
        );
        assert!(!format!("{actions:?}").contains("horse"), "{actions:?}");
        assert_eq!(sm.stage(), stage);
        assert!(
            matches!(
                sm.process(Event::Received(frame)).as_slice(),
                [Action::FailWith(ConnectError::UnexpectedEvent { .. })]
            ),
            "{stage}: the connect is over"
        );
    }

    #[test]
    fn a_redirection_ends_the_connect_in_every_stage_past_the_client_info() {
        for mut sm in [licensing(), capability_waiting(), finalizing()] {
            let stage = sm.stage();
            assert_redirected(
                &mut sm,
                &server_io_frame(&enhanced(&a_redirection())),
                stage,
            );
        }
    }

    #[test]
    fn a_redirection_under_standard_security_ends_the_connect_in_both_forms() {
        for (flags, pdu) in [
            (client_info::SEC_REDIRECTION_PKT, a_redirection()),
            (0, enhanced(&a_redirection())),
        ] {
            for past_licensing in [false, true] {
                let (mut sm, _) = standard_joined();
                let mut peer = standard_peer();
                if past_licensing {
                    let alert = license_alert(license::STATUS_VALID_CLIENT);
                    let alert = peer.protect_slow_path(client_info::SEC_LICENSE_PKT, &alert[4..]);
                    sm.process(Event::Received(&server_io_frame(&alert)));
                }
                let stage = sm.stage();
                let pdu = server_io_frame(&peer.protect_slow_path(flags, &pdu));
                assert_redirected(&mut sm, &pdu, stage);
            }
        }
    }

    #[test]
    fn a_redirection_that_redirects_nothing_does_not_end_the_connect() {
        let pdu = server_io_frame(&enhanced(&packet(0, NOREDIRECT, &[])));
        let mut sm = licensing();
        assert_eq!(sm.process(Event::Received(&pdu)), []);
        let alert = server_io_frame(&license_alert(license::STATUS_VALID_CLIENT));
        assert_eq!(sm.process(Event::Received(&alert)), []);
        assert_eq!(sm.process(Event::Received(&pdu)), []);
        let demand = server_io_frame(&server_demand_active(1920, 1080));
        assert_eq!(
            sm.process(Event::Received(&demand)),
            expected_confirm_and_batch(1920, 1080)
        );
        assert_eq!(sm.process(Event::Received(&pdu)), []);
        finish_activation(sm);
    }

    #[test]
    fn a_malformed_redirection_fails_the_connect() {
        let whole = a_redirection();
        let cut = enhanced(&whole[..whole.len() - 40]);
        for mut sm in [licensing(), capability_waiting(), finalizing()] {
            let actions = sm.process(Event::Received(&server_io_frame(&cut)));
            assert!(
                matches!(
                    actions.as_slice(),
                    [Action::FailWith(ConnectError::Decode(
                        justrdp_pdu::DecodeError::NotEnoughBytes { .. }
                    ))]
                ),
                "{actions:?}"
            );
        }
    }

    #[test]
    fn a_licensing_pdu_shaped_like_a_redirection_header_is_still_licensing() {
        let mut alert = license_alert(license::STATUS_VALID_CLIENT);
        alert[2] = 0x1A;
        let mut sm = licensing();
        assert_eq!(sm.process(Event::Received(&server_io_frame(&alert))), []);
        assert_eq!(sm.stage(), capability_waiting().stage());

        let body = [
            &license_alert(license::STATUS_VALID_CLIENT)[8..],
            &[0; 10][..],
        ]
        .concat();
        let padded = license_message(license::MSG_ERROR_ALERT, &body);
        assert_eq!(padded[6], 0x1A, "wMsgSize where a pduType would be");
        let pdu = standard_peer().protect_slow_path(client_info::SEC_LICENSE_PKT, &padded[4..]);
        let (mut sm, _) = standard_joined();
        assert_eq!(sm.process(Event::Received(&server_io_frame(&pdu))), []);
        assert_eq!(sm.stage(), capability_waiting().stage());
    }

    #[test]
    fn a_redirected_password_is_left_in_no_freed_memory() {
        let password = utf16(REDIRECTED_PASSWORD);
        let needles: [&[u8]; 2] = [&password, REDIRECTED_PASSWORD.as_bytes()];
        let pdu = server_io_frame(&enhanced(&a_redirection()));
        let split = pdu.len() - 20;
        for chunks in [vec![&pdu[..]], vec![&pdu[..split], &pdu[split..]]] {
            let mut sm = finalizing();
            let freed = freed_holding(&needles, || {
                let actions: Vec<_> = chunks
                    .iter()
                    .flat_map(|chunk| sm.process(Event::Received(chunk)))
                    .collect();
                assert!(matches!(actions.as_slice(), [Action::Redirected { .. }]));
                drop(actions);
                drop(sm);
            });
            assert_eq!(freed, 0, "{} chunks", chunks.len());
        }

        let (mut sm, _) = standard_joined();
        let pdu =
            standard_peer().protect_slow_path(client_info::SEC_REDIRECTION_PKT, &a_redirection());
        let pdu = server_io_frame(&pdu);
        let freed = freed_holding(&needles, || {
            let actions = sm.process(Event::Received(&pdu));
            assert!(matches!(actions.as_slice(), [Action::Redirected { .. }]));
            drop(actions);
            drop(sm);
        });
        assert_eq!(freed, 0, "under Standard RDP Security");
    }

    /// The `autoReconnectCookie` the machine writes for `config`, read back by ironrdp.
    fn sent_reconnect_cookie(config: ConnectConfig) -> Option<[u8; 28]> {
        let mut sm = awaiting_connect_response(config);
        sm.process(Event::Received(&connect_response(false, vec![1004, 1005])));
        sm.process(Event::Received(&attach_user_confirm(1007)));
        let mut batch = Vec::new();
        for id in [1007u16, 1003, 1004, 1005] {
            batch.extend_from_slice(&channel_join_confirm(1007, id, 0));
        }
        let actions = sm.process(Event::Received(&batch));
        let Action::WriteBytes(frame) = &actions[0] else {
            panic!("expected the Client Info write, got {actions:?}");
        };
        let parsed: IronX224<iron_mcs::McsMessage<'_>> = ironrdp_pdu::decode(frame).unwrap();
        let iron_mcs::McsMessage::SendDataRequest(req) = parsed.0 else {
            panic!("expected a SendDataRequest");
        };
        let pdu: ironrdp_pdu::rdp::ClientInfoPdu =
            ironrdp_pdu::decode(req.user_data.as_ref()).unwrap();
        pdu.client_info
            .extra_info
            .optional_data
            .reconnect_cookie()
            .copied()
    }

    /// Issue #306: a configured server cookie goes out as `ARC_CS_PRIVATE_PACKET` — the
    /// server's `Version` and `LogonId`, and `HMAC-MD5(ArcRandomBits, 32 × 0x00)` in place of
    /// the random itself (`[MS-RDPBCGR]` 5.5). The verifier is Python's
    /// `hmac.new(b"¥" * 16, bytes(32), hashlib.md5)`.
    #[test]
    fn a_configured_cookie_is_sent_as_its_derived_verifier() {
        let mut config = config();
        config.client_info.reconnect_cookie =
            Some(justrdp_pdu::session_info::ServerAutoReconnect {
                version: 1,
                logon_id: 48,
                random_bits: Box::new([0xA5; 16].into()),
            });
        let cookie = sent_reconnect_cookie(config).expect("a cookie is sent");
        assert_eq!(&cookie[..4], &28u32.to_le_bytes(), "cbLen");
        assert_eq!(&cookie[4..8], &1u32.to_le_bytes(), "Version, echoed");
        assert_eq!(&cookie[8..12], &48u32.to_le_bytes(), "LogonId, echoed");
        assert_eq!(
            &cookie[12..],
            &[
                0x94, 0x99, 0x40, 0xad, 0x86, 0xc0, 0x0c, 0x6a, 0x4f, 0x4c, 0x1e, 0x5a, 0x67, 0x35,
                0x74, 0xbb
            ],
            "SecurityVerifier"
        );
        assert_ne!(
            &cookie[12..],
            &[0xA5; 16],
            "the random itself never goes out"
        );
    }

    #[test]
    fn no_configured_cookie_sends_none() {
        assert_eq!(sent_reconnect_cookie(config()), None);
    }

    /// The host's Client Cluster Data reaches the Connect-Initial verbatim, read back the same by
    /// ironrdp, and none is sent without one (ADR-0016 §3).
    #[test]
    fn the_hosts_cluster_block_reaches_the_connect_initial_verbatim() {
        use justrdp_pdu::gcc::{ClientClusterData, ClusterFlags};
        let asked = [
            None,
            Some(ClientClusterData {
                flags: ClusterFlags::REDIRECTED_SESSION_ID_FIELD_VALID,
                redirected_session_id: 0,
            }),
            Some(ClientClusterData {
                flags: ClusterFlags::REDIRECTED_SESSION_ID_FIELD_VALID,
                redirected_session_id: 0x0102_0304,
            }),
        ];
        for cluster in asked {
            let mut sm = awaiting_nla_with(
                ConnectConfig {
                    cluster,
                    ..config()
                },
                SecurityProtocol::HYBRID,
            );
            let actions = sm.process(Event::NlaComplete);
            let Action::WriteBytes(frame) = &actions[0] else {
                panic!("expected the Connect-Initial write");
            };
            let body = decode_mcs_frame(frame).unwrap();
            let ours = mcs::decode_connect_initial(body).unwrap();
            assert_eq!(ours.cluster, cluster);
            let parsed: iron_mcs::ConnectInitial = ironrdp_pdu::decode(body).unwrap();
            let theirs = parsed
                .conference_create_request
                .gcc_blocks()
                .cluster
                .clone();
            match cluster {
                Some(sent) => {
                    let theirs = theirs.expect("ironrdp reads the Cluster block");
                    assert_eq!(
                        theirs.flags,
                        ironrdp_pdu::gcc::RedirectionFlags::REDIRECTED_SESSION_FIELD_VALID
                    );
                    assert_eq!(theirs.redirected_session_id, sent.redirected_session_id);
                }
                None => assert!(theirs.is_none(), "ironrdp finds no Cluster block either"),
            }
        }
    }

    #[test]
    fn early_capability_flags_reach_the_connect_initial_verbatim() {
        // The anti-hardcode invariant, end to end through the machine: an arbitrary flag
        // pattern set by the caller appears bit-for-bit in the Connect-Initial the machine
        // writes — decoded back by ironrdp, the independent reference.
        let all = crate::advertise::HONOURED_EARLY_CAPABILITY_FLAGS.bits();
        for bits in [0x0000u16, all, 0x0123] {
            let cfg = config_with_flags(ClientEarlyCapabilityFlags::from_bits(bits));
            let mut sm = awaiting_nla_with(cfg, SecurityProtocol::HYBRID);
            let actions = sm.process(Event::NlaComplete);
            let Action::WriteBytes(frame) = &actions[0] else {
                panic!("expected the Connect-Initial write");
            };
            let body = decode_mcs_frame(frame).unwrap();
            let parsed: iron_mcs::ConnectInitial = ironrdp_pdu::decode(body).unwrap();
            let decoded_bits = parsed
                .conference_create_request
                .gcc_blocks()
                .core
                .optional_data
                .early_capability_flags
                .unwrap()
                .bits();
            assert_eq!(decoded_bits, bits, "flags must pass through unmodified");
            assert!(
                parsed
                    .conference_create_request
                    .gcc_blocks()
                    .network
                    .is_some(),
                "the Network block arrives typed as one"
            );
            // And the machine echoed the negotiated protocol, not a hardcoded one.
            assert_eq!(
                parsed
                    .conference_create_request
                    .gcc_blocks()
                    .core
                    .optional_data
                    .server_selected_protocol
                    .unwrap()
                    .bits(),
                SecurityProtocol::HYBRID.bits()
            );
        }
    }

    /// The Connect-Initial the machine writes for `config` once the security exchange is done,
    /// as justrdp's own decoder reads it.
    fn connect_initial_of(config: ConnectConfig) -> (Vec<u8>, gcc::ClientGccBlocks) {
        connect_initial_from(&mut awaiting_nla_with(config, SecurityProtocol::HYBRID))
    }

    fn connect_initial_from(sm: &mut ConnectStateMachine) -> (Vec<u8>, gcc::ClientGccBlocks) {
        let actions = sm.process(Event::NlaComplete);
        let Action::WriteBytes(frame) = &actions[0] else {
            panic!("expected the Connect-Initial write, got {actions:?}");
        };
        let blocks = mcs::decode_connect_initial(decode_mcs_frame(frame).unwrap()).unwrap();
        (frame.to_vec(), blocks)
    }

    /// #764: a layout of one monitor writes the Connect-Initial written before the Monitor
    /// Layout existed: the Core block with that desktop size and no DPI tail, and no monitor
    /// block. 397 bytes is `config()`'s frame as measured before (mcs-gcc-channel-setup.md).
    #[test]
    fn a_one_monitor_layout_writes_the_connect_initial_it_wrote_before() {
        let (frame, blocks) = connect_initial_of(config());
        assert_eq!(frame.len(), 397);
        let core = gcc::ClientCoreData {
            early_capability_flags: config().core.early_capability_flags,
            server_selected_protocol: SecurityProtocol::HYBRID,
            ..core_for_caps()
        };
        let expected = gcc::ClientGccBlocks {
            core,
            cluster: None,
            security: gcc::ClientSecurityData::default(),
            network: ClientNetworkData {
                channels: config().channels,
            },
            monitor: None,
            message_channel: false,
            multi_transport_flags: None,
            monitor_extended: None,
        };
        assert_eq!(blocks, expected);
        let body = mcs::encode_connect_initial(&expected).unwrap();
        assert_eq!(frame, tpkt::encode(&x224::encode_data(&body)).unwrap());
    }

    /// #764 (#738 before it): a one-monitor layout's scale, orientation and physical size reach
    /// the Core Data's DPI tail, whole, and a layout at 100 percent, not rotated and of unknown
    /// size sends none. What the host writes in `core` for the three derived fields is not sent.
    #[test]
    fn a_one_monitor_layout_gives_the_core_data_its_size_and_dpi_tail() {
        use crate::{Monitor, MonitorLayout, Orientation};
        let monitor = Monitor::new(0, 0, 1600, 900).as_primary();
        for (layout, expected) in [
            (monitor, None),
            (
                monitor.with_scale(150, crate::DeviceScaleFactor::Percent100),
                Some((0, 0, 0, 150, 100)),
            ),
            (
                monitor
                    .with_physical_size(600, 340)
                    .with_orientation(Orientation::Portrait)
                    .with_scale(150, crate::DeviceScaleFactor::Percent180),
                Some((600, 340, 90, 150, 180)),
            ),
            (
                monitor.with_physical_size(600, 340),
                Some((600, 340, 0, 100, 100)),
            ),
            (
                monitor.with_orientation(Orientation::LandscapeFlipped),
                Some((0, 0, 180, 100, 100)),
            ),
            (
                monitor.with_scale(100, crate::DeviceScaleFactor::Percent140),
                Some((0, 0, 0, 100, 140)),
            ),
        ] {
            let mut cfg = config();
            cfg.monitor_layout = MonitorLayout::new(vec![layout]);
            let (frame, blocks) = connect_initial_of(cfg);
            assert_eq!(
                (blocks.core.desktop_width, blocks.core.desktop_height),
                (1600, 900)
            );
            let tail = blocks.core.dpi.map(|dpi| {
                let orientation = dpi.orientation.expect("the whole tail");
                let scale = orientation.scale.expect("the whole tail");
                (
                    dpi.physical_width,
                    dpi.physical_height,
                    orientation.degrees,
                    scale.desktop_scale_factor,
                    scale.device_scale_factor,
                )
            });
            assert_eq!(tail, expected, "{layout:?}");
            assert_eq!((blocks.monitor, blocks.monitor_extended), (None, None));
            let parsed: iron_mcs::ConnectInitial =
                ironrdp_pdu::decode(decode_mcs_frame(&frame).unwrap()).unwrap();
            let optional = &parsed
                .conference_create_request
                .gcc_blocks()
                .core
                .optional_data;
            assert_eq!(
                optional.desktop_scale_factor,
                expected.map(|(_, _, _, desktop, _)| desktop)
            );
        }
    }

    /// #764: a layout of two monitors, its primary not at the host's origin, gives the Core Data
    /// the Virtual Desktop that encloses both and the primary's DPI tail, and the Monitor and
    /// Monitor Extended blocks with every monitor moved so the primary is at (0, 0), right and
    /// bottom inclusive (`[MS-RDPBCGR]` 2.2.1.3.6.1), in the host's order.
    #[test]
    fn a_two_monitor_layout_writes_both_blocks_and_the_virtual_desktop() {
        use crate::{DeviceScaleFactor, Monitor, MonitorLayout, Orientation};
        let mut cfg = config();
        cfg.monitor_layout = MonitorLayout::new(vec![
            Monitor::new(0, 86, 1280, 1024).with_orientation(Orientation::Portrait),
            Monitor::new(1920, 30, 1920, 1080)
                .as_primary()
                .with_physical_size(527, 296)
                .with_scale(150, DeviceScaleFactor::Percent140),
        ]);
        let (frame, blocks) = connect_initial_of(cfg);
        assert_eq!(
            (blocks.core.desktop_width, blocks.core.desktop_height),
            (3840, 1080),
            "from the second monitor's left edge to the primary's right, gap included"
        );
        assert_eq!(
            blocks.core.dpi,
            Some(gcc::DesktopDpi {
                physical_width: 527,
                physical_height: 296,
                orientation: Some(gcc::DesktopOrientation {
                    degrees: 0,
                    scale: Some(gcc::DesktopScale {
                        desktop_scale_factor: 150,
                        device_scale_factor: 140,
                    }),
                }),
            })
        );
        assert_eq!(
            blocks.monitor,
            Some(gcc::ClientMonitorData {
                monitors: vec![
                    gcc::MonitorDef {
                        left: -1920,
                        top: 56,
                        right: -641,
                        bottom: 1079,
                        flags: gcc::MonitorFlags::empty(),
                    },
                    gcc::MonitorDef {
                        left: 0,
                        top: 0,
                        right: 1919,
                        bottom: 1079,
                        flags: gcc::MonitorFlags::PRIMARY,
                    },
                ],
            })
        );
        assert_eq!(
            blocks.monitor_extended,
            Some(gcc::ClientMonitorExtendedData {
                attributes: vec![
                    gcc::MonitorAttributes {
                        physical_width: 0,
                        physical_height: 0,
                        orientation: 90,
                        desktop_scale_factor: 100,
                        device_scale_factor: 100,
                    },
                    gcc::MonitorAttributes {
                        physical_width: 527,
                        physical_height: 296,
                        orientation: 0,
                        desktop_scale_factor: 150,
                        device_scale_factor: 140,
                    },
                ],
            })
        );
        let parsed: iron_mcs::ConnectInitial =
            ironrdp_pdu::decode(decode_mcs_frame(&frame).unwrap()).unwrap();
        let theirs = parsed.conference_create_request.gcc_blocks();
        assert_eq!(theirs.monitor.as_ref().map(|m| m.monitors.len()), Some(2));
        assert_eq!(
            theirs
                .monitor_extended
                .as_ref()
                .map(|m| m.extended_monitors_info.len()),
            Some(2)
        );
        assert_eq!(theirs.core.desktop_width, 3840);
    }

    /// #764: `[MS-RDPBCGR]` 2.2.1.3.6 forbids the monitor blocks to a server whose `RDP_NEG_RSP`
    /// lacks `EXTENDED_CLIENT_DATA_SUPPORTED`, so a layout of more than one monitor fails the
    /// connect at the confirm, before the TLS upgrade; a layout of one goes on.
    #[test]
    fn a_several_monitor_layout_fails_at_a_confirm_without_extended_client_data() {
        use crate::{Monitor, MonitorLayout};
        let two = ConnectConfig {
            monitor_layout: MonitorLayout::new(vec![
                Monitor::new(0, 0, 1280, 800).as_primary(),
                Monitor::new(1280, 0, 1280, 800),
            ]),
            ..config()
        };
        let mut sm = negotiating_with(two.clone());
        let confirm = connection_confirm_with_flags(SecurityProtocol::HYBRID, 0x1e);
        assert_eq!(
            sm.process(Event::Received(&confirm)),
            vec![Action::FailWith(
                ConnectError::ExtendedClientDataUnsupported
            )]
        );
        let mut sm = negotiating_with(two);
        let confirm = connection_confirm_with_flags(SecurityProtocol::HYBRID, 0x01);
        assert_eq!(
            sm.process(Event::Received(&confirm)),
            vec![Action::StartTls {
                selected: SecurityProtocol::HYBRID
            }]
        );
        let mut sm = negotiating_with(config());
        let confirm = connection_confirm_with_flags(SecurityProtocol::HYBRID, 0x00);
        assert_eq!(
            sm.process(Event::Received(&confirm)),
            vec![Action::StartTls {
                selected: SecurityProtocol::HYBRID
            }],
            "one monitor needs no Extended Client Data Block"
        );
    }

    // ---- Restricted Admin mode (#798) ----

    /// `RESTRICTED_ADMIN_MODE_SUPPORTED` is 0x08 (`[MS-RDPBCGR]` 2.2.1.2.1).
    #[test]
    fn restricted_admin_mode_goes_on_with_a_server_that_supports_it_and_selects_nla() {
        for selected in [SecurityProtocol::HYBRID, SecurityProtocol::HYBRID_EX] {
            for flags in [0x08, 0x1f] {
                let mut sm = negotiating_with(restricted_admin_config());
                let confirm = connection_confirm_with_flags(selected, flags);
                assert_eq!(
                    sm.process(Event::Received(&confirm)),
                    vec![Action::StartTls { selected }],
                    "{selected:?}, flags {flags:#04x}"
                );
            }
        }
    }

    #[test]
    fn restricted_admin_mode_fails_at_a_confirm_without_the_supported_flag() {
        for selected in [SecurityProtocol::HYBRID, SecurityProtocol::HYBRID_EX] {
            for flags in [0x00, 0x17] {
                let mut sm = negotiating_with(restricted_admin_config());
                let confirm = connection_confirm_with_flags(selected, flags);
                assert_eq!(
                    sm.process(Event::Received(&confirm)),
                    vec![Action::FailWith(ConnectError::RestrictedAdminUnsupported {
                        selected,
                        flags
                    })]
                );
                assert_eq!(sm.stage(), "x224-negotiate");
            }
        }
    }

    /// A server that supports the mode and selects a protocol without NLA: TLS, Standard RDP
    /// Security, or a value naming two protocols.
    #[test]
    fn restricted_admin_mode_fails_at_a_confirm_that_selects_no_nla() {
        for selected in [0x00, 0x01, 0x03].map(SecurityProtocol::from_bits) {
            let mut sm = negotiating_with(restricted_admin_config());
            let confirm = connection_confirm_with_flags(selected, 0x1f);
            assert_eq!(
                sm.process(Event::Received(&confirm)),
                vec![Action::FailWith(ConnectError::RestrictedAdminUnsupported {
                    selected,
                    flags: 0x1f
                })]
            );
        }
    }

    #[test]
    fn restricted_admin_mode_refuses_standard_security_a_host_opted_in_to() {
        let refused = ConnectStateMachine::new(ConnectConfig {
            restricted_admin: true,
            ..standard_config()
        });
        assert_eq!(
            refused.err(),
            Some(ConnectConfigError::RestrictedAdminWithoutNla {
                requested: SecurityProtocol::from_bits(0)
            })
        );
    }

    /// `HYBRID_EX` was not requested: the refusal of a protocol the host did not ask for stays.
    #[test]
    fn restricted_admin_mode_keeps_the_refusal_of_an_unrequested_protocol() {
        let mut sm = negotiating_with(ConnectConfig {
            requested: SecurityProtocol::HYBRID,
            ..restricted_admin_config()
        });
        let confirm = connection_confirm_with_flags(SecurityProtocol::HYBRID_EX, 0x1f);
        assert_eq!(
            sm.process(Event::Received(&confirm)),
            vec![Action::FailWith(ConnectError::UnsupportedProtocol(
                SecurityProtocol::HYBRID_EX
            ))]
        );
    }

    // ---- network characteristics detection (#770) ----

    /// `config` with `asked` added to its early capability flags.
    fn asking(mut config: ConnectConfig, asked: ClientEarlyCapabilityFlags) -> ConnectConfig {
        let flags = &mut config.core.early_capability_flags;
        *flags = *flags | asked;
        config
    }

    /// `config`'s machine asking for detection, its Connection Request out.
    fn negotiating_with_detection(config: ConnectConfig) -> ConnectStateMachine {
        negotiating_with(asking(
            config,
            ClientEarlyCapabilityFlags::SUPPORT_NET_CHAR_AUTODETECT,
        ))
    }

    /// The machine of a connect with `asked` set, past a Connection Confirm with `confirm_flags`, and
    /// the blocks of its Connect-Initial.
    fn past_confirm(
        asked: ClientEarlyCapabilityFlags,
        confirm_flags: u8,
    ) -> (ConnectStateMachine, gcc::ClientGccBlocks) {
        let mut sm = negotiating_with(asking(config(), asked));
        let confirm = connection_confirm_with_flags(SecurityProtocol::HYBRID, confirm_flags);
        sm.process(Event::Received(&confirm));
        let mut sm = past_tls(sm);
        let (_, blocks) = connect_initial_from(&mut sm);
        (sm, blocks)
    }

    /// [`past_confirm`] asking for detection.
    fn detecting(confirm_flags: u8) -> (ConnectStateMachine, gcc::ClientGccBlocks) {
        past_confirm(
            ClientEarlyCapabilityFlags::SUPPORT_NET_CHAR_AUTODETECT,
            confirm_flags,
        )
    }

    /// Detection adds the Message Channel block and the Multitransport block with no transport named,
    /// the heartbeat the Message Channel block alone, since the other brings RTT requests to a client
    /// with EGFX whatever its detection flag says (#773). Each adds its own flag and nothing else. A
    /// server without `EXTENDED_CLIENT_DATA_SUPPORTED` gets neither block (`[MS-RDPBCGR]` 2.2.1.3) and
    /// the connect goes on.
    #[test]
    fn detection_and_the_heartbeat_each_send_the_blocks_they_need() {
        let (_, plain) = connect_initial_of(config());
        assert!(!plain.message_channel);
        assert_eq!(plain.multi_transport_flags, None);
        let detection = ClientEarlyCapabilityFlags::SUPPORT_NET_CHAR_AUTODETECT;
        let heartbeat = ClientEarlyCapabilityFlags::SUPPORT_HEART_BEAT_PDU;
        for (asked, confirm_flags, message_channel, multi_transport_flags) in [
            (detection, 0x01, true, Some(0)),
            (detection, 0x1f, true, Some(0)),
            (detection, 0x1e, false, None),
            (heartbeat, 0x01, true, None),
            (heartbeat, 0x1f, true, None),
            (heartbeat, 0x1e, false, None),
            (detection | heartbeat, 0x1f, true, Some(0)),
            (detection | heartbeat, 0x1e, false, None),
        ] {
            let mut expected = gcc::ClientGccBlocks {
                message_channel,
                multi_transport_flags,
                ..plain.clone()
            };
            expected.core.early_capability_flags = expected.core.early_capability_flags | asked;
            let (sm, blocks) = past_confirm(asked, confirm_flags);
            assert_eq!(
                blocks, expected,
                "{asked:?}, confirm flags {confirm_flags:#x}"
            );
            assert_eq!(sm.stage(), "capability-exchange");
        }
    }

    fn connect_response_naming(message_channel_id: Option<u16>, skip_join: bool) -> Vec<u8> {
        connect_response_with(
            0,
            gcc::ServerGccBlocks {
                message_channel_id,
                ..server_blocks(Some(requested()), skip_join, vec![1004, 1005])
            },
        )
    }

    /// [`detecting`]'s machine and the Connect-Response of a server that names `message_channel_id`.
    fn detecting_connect_response(
        message_channel_id: Option<u16>,
        skip_join: bool,
    ) -> (ConnectStateMachine, Vec<u8>) {
        (
            detecting(0x1f).0,
            connect_response_naming(message_channel_id, skip_join),
        )
    }

    fn join_requests(channel_ids: &[u16]) -> Vec<Action> {
        channel_ids
            .iter()
            .map(|&id| {
                write_bytes(frame_mcs(
                    &mcs::encode_channel_join_request(1007, id).unwrap(),
                ))
            })
            .collect()
    }

    fn mcs_result(actions: &[Action]) -> &McsConnectResult {
        match actions {
            [Action::WriteBytes(_), Action::McsConnected { result }] => result,
            other => panic!("expected McsConnected, got {other:?}"),
        }
    }

    /// 2.2.1.4.5: a nonzero `MCSChannelID` is joined and handed on, and zero is not joined.
    #[test]
    fn the_message_channel_is_joined_and_reported() {
        for (named, joined) in [(Some(1006), Some(1006)), (Some(0), None), (None, None)] {
            let (mut sm, response) = detecting_connect_response(named, false);
            sm.process(Event::Received(&response));
            let actions = sm.process(Event::Received(&attach_user_confirm(1007)));
            let ids: Vec<u16> = [1007, 1003]
                .into_iter()
                .chain(joined)
                .chain([1004, 1005])
                .collect();
            assert_eq!(actions, join_requests(&ids), "server named {named:?}");

            let confirms: Vec<u8> = ids
                .iter()
                .flat_map(|&id| channel_join_confirm(1007, id, 0))
                .collect();
            let actions = sm.process(Event::Received(&confirms));
            assert_eq!(mcs_result(&actions).message_channel_id, joined);
        }
    }

    /// Windows 11 skips the channel join and still uses the message channel (#770).
    #[test]
    fn a_skipped_channel_join_still_reports_the_message_channel() {
        let (mut sm, response) = detecting_connect_response(Some(1006), true);
        let flags = &mut sm.config.core.early_capability_flags;
        *flags = *flags | ClientEarlyCapabilityFlags::SUPPORT_SKIP_CHANNELJOIN;
        sm.process(Event::Received(&response));
        let actions = sm.process(Event::Received(&attach_user_confirm(1007)));
        let result = mcs_result(&actions);
        assert!(result.channel_join_skipped);
        assert_eq!(result.message_channel_id, Some(1006));
    }

    /// A connect that does not ask joins what it joined before, whatever the server names.
    #[test]
    fn a_message_channel_nobody_asked_for_is_not_joined() {
        let mut sm = awaiting_connect_response(config());
        let response = connect_response_naming(Some(1006), false);
        sm.process(Event::Received(&response));
        let actions = sm.process(Event::Received(&attach_user_confirm(1007)));
        assert_eq!(actions, join_requests(&[1007, 1003, 1004, 1005]));
    }

    const MESSAGE_CHANNEL: u16 = 1006;

    /// A machine that joined the message channel and sent its Client Info.
    fn licensing_with_detection() -> ConnectStateMachine {
        licensing_with(ClientEarlyCapabilityFlags::SUPPORT_NET_CHAR_AUTODETECT)
    }

    /// [`licensing_with_detection`]'s machine for a connect with `asked` set.
    fn licensing_with(asked: ClientEarlyCapabilityFlags) -> ConnectStateMachine {
        let (mut sm, _) = past_confirm(asked, 0x1f);
        let response = connect_response_naming(Some(MESSAGE_CHANNEL), false);
        sm.process(Event::Received(&response));
        sm.process(Event::Received(&attach_user_confirm(1007)));
        for id in [1007, 1003, MESSAGE_CHANNEL, 1004, 1005] {
            sm.process(Event::Received(&channel_join_confirm(1007, id, 0)));
        }
        sm
    }

    fn server_message_frame(user_data: &[u8]) -> Vec<u8> {
        frame_mcs(&mcs::encode_send_data_indication(1002, MESSAGE_CHANNEL, user_data).unwrap())
    }

    fn rtt_request(sequence_number: u8, request_type: [u8; 2]) -> Vec<u8> {
        server_message_frame(&message_channel::rtt_request(sequence_number, request_type))
    }

    fn rtt_answer(sequence_number: u8) -> Action {
        write_bytes(message_channel::rtt_answer_frame(
            1007,
            MESSAGE_CHANNEL,
            sequence_number,
        ))
    }

    /// 3.2.5.14: each request is answered at once with its own sequence number, from Client Info
    /// to the Font Map, and the connect goes on around it.
    #[test]
    fn rtt_requests_are_answered_through_the_connect_and_it_still_completes() {
        const CONNECT_TIME: [u8; 2] = [0x01, 0x10];
        const AFTER_CONNECT: [u8; 2] = [0x01, 0x00];
        let mut sm = licensing_with_detection();
        for sequence_number in [0, 1, 7] {
            assert_eq!(
                sm.process(Event::Received(&rtt_request(sequence_number, CONNECT_TIME))),
                [rtt_answer(sequence_number)]
            );
        }
        let license = server_io_frame(&license_alert(license::STATUS_VALID_CLIENT));
        assert_eq!(sm.process(Event::Received(&license)), []);

        assert_eq!(
            sm.process(Event::Received(&rtt_request(8, CONNECT_TIME))),
            [rtt_answer(8)]
        );
        let demand = server_io_frame(&server_demand_active(1920, 1080));
        assert_eq!(
            sm.process(Event::Received(&demand)),
            expected_confirm_and_batch(1920, 1080)
        );

        assert_eq!(
            sm.process(Event::Received(&rtt_request(9, AFTER_CONNECT))),
            [rtt_answer(9)]
        );
        finish_activation(sm);
    }

    /// A server can send auto-detect requests to a client that asked only for the heartbeat, and
    /// WS2019 and Windows 11 stop painting an EGFX desktop when the RTT requests go unanswered (#773).
    #[test]
    fn detection_requests_are_answered_for_a_connect_that_asked_only_for_the_heartbeat() {
        let mut sm = licensing_with(ClientEarlyCapabilityFlags::SUPPORT_HEART_BEAT_PDU);
        assert_eq!(
            sm.process(Event::Received(&rtt_request(3, [0x01, 0x00]))),
            [rtt_answer(3)]
        );
        assert_eq!(
            sm.process(Event::Received(&bandwidth_start(SESSION_START))),
            [Action::BandwidthMeasureStarted]
        );
        let stop = server_message_frame(&message_channel::bandwidth_stop(0));
        assert_eq!(
            sm.process(Event::Received(&stop)),
            [Action::BandwidthMeasureStopped]
        );
        assert_eq!(
            sm.process(Event::BandwidthElapsed { elapsed_ms: 40 }),
            [bandwidth_answer(0, 0x0B, 40, 0)]
        );
    }

    /// Detection starts after the Client Info PDU (1.3.1.1), so a request before the channel join
    /// ends is no message channel PDU but a frame the stage does not expect.
    #[test]
    fn an_rtt_request_before_client_info_fails_the_connect() {
        for confirm_the_user in [false, true] {
            let (mut sm, response) = detecting_connect_response(Some(MESSAGE_CHANNEL), false);
            sm.process(Event::Received(&response));
            if confirm_the_user {
                sm.process(Event::Received(&attach_user_confirm(1007)));
            }
            let actions = sm.process(Event::Received(&rtt_request(0, [0x01, 0x10])));
            assert!(
                matches!(
                    actions.as_slice(),
                    [Action::FailWith(ConnectError::Decode(_))]
                ),
                "{actions:?}"
            );
        }
    }

    /// Each form reaches the host with the fields it carries, in the order they came, from licensing
    /// to the Font Map, and nothing is sent back.
    #[test]
    fn the_network_characteristics_of_the_connect_ride_out_in_the_activation_result() {
        let [base_rtt, bandwidth, both] = message_channel::characteristics_results();
        let mut sm = licensing_with_detection();
        let license = server_io_frame(&license_alert(license::STATUS_VALID_CLIENT));
        let demand = server_io_frame(&server_demand_active(1920, 1080));
        for ((result, _), next) in [(&both, license), (&base_rtt, demand)] {
            let frame = server_message_frame(result);
            assert_eq!(sm.process(Event::Received(&frame)), []);
            sm.process(Event::Received(&next));
        }
        let frame = server_message_frame(&bandwidth.0);
        assert_eq!(sm.process(Event::Received(&frame)), []);
        let (_, result) = finish_activation(sm);
        assert_eq!(
            result.network_characteristics,
            [both.1, base_rtt.1, bandwidth.1]
        );
    }

    /// A heartbeat holds all its values, so the last one before the Font Map says what the earlier
    /// ones did, and nothing is sent back.
    #[test]
    fn the_last_heartbeat_of_the_connect_rides_out_in_the_activation_result() {
        let heartbeat = |reconnect_count| {
            server_message_frame(&message_channel::heartbeat(1, 8, reconnect_count))
        };
        let license = server_io_frame(&license_alert(license::STATUS_VALID_CLIENT));
        let demand = server_io_frame(&server_demand_active(1920, 1080));
        for sent in [&[][..], &[8], &[8, 12]] {
            let mut sm = licensing_with(ClientEarlyCapabilityFlags::SUPPORT_HEART_BEAT_PDU);
            for (&count, next) in sent.iter().zip([&license, &demand]) {
                assert_eq!(sm.process(Event::Received(&heartbeat(count))), []);
                sm.process(Event::Received(next));
            }
            for next in [&license, &demand].into_iter().skip(sent.len()) {
                sm.process(Event::Received(next));
            }
            let (_, result) = finish_activation(sm);
            assert_eq!(
                result.heartbeat,
                sent.last().map(|&reconnect_count| crate::Heartbeat {
                    period_secs: 1,
                    warning_count: 8,
                    reconnect_count,
                }),
                "{sent:?}"
            );
        }
    }

    fn bandwidth_start(request_type: [u8; 2]) -> Vec<u8> {
        server_message_frame(&message_channel::bandwidth_start(request_type))
    }

    const CONNECT_TIME_START: [u8; 2] = [0x14, 0x10];
    const SESSION_START: [u8; 2] = [0x14, 0x00];

    fn bandwidth_answer(
        sequence_number: u8,
        response_type: u8,
        elapsed_ms: u32,
        byte_count: u32,
    ) -> Action {
        write_bytes(message_channel::bandwidth_results_frame(
            1007,
            MESSAGE_CHANNEL,
            message_channel::bandwidth_results(
                sequence_number,
                response_type,
                elapsed_ms,
                byte_count,
            ),
        ))
    }

    /// 3.2.5.14: each Payload's and the Stop's `payloadLength` and 8 bytes of header, and nothing
    /// else that arrives; a second Start starts over. The connect goes on around it.
    #[test]
    fn a_connect_time_bandwidth_measurement_counts_its_payloads_and_its_stop() {
        let payload = |len| server_message_frame(&message_channel::bandwidth_payload(len));
        let stop = |sequence| {
            server_message_frame(&message_channel::bandwidth_stop_connect_time(sequence))
        };
        let mut sm = licensing_with_detection();
        assert_eq!(sm.process(Event::Received(&payload(200))), []);
        for _ in 0..2 {
            assert_eq!(
                sm.process(Event::Received(&bandwidth_start(CONNECT_TIME_START))),
                [Action::BandwidthMeasureStarted]
            );
            assert_eq!(sm.process(Event::Received(&payload(100))), []);
        }
        assert_eq!(
            sm.process(Event::Received(&rtt_request(8, [0x01, 0x10]))),
            [rtt_answer(8)]
        );
        let license = server_io_frame(&license_alert(license::STATUS_VALID_CLIENT));
        assert_eq!(sm.process(Event::Received(&license)), []);
        assert_eq!(sm.process(Event::Received(&payload(3))), []);
        assert_eq!(
            sm.process(Event::Received(&stop(5))),
            [Action::BandwidthMeasureStopped]
        );
        let counted = (100 + 8) + (3 + 8) + (2 + 8);
        assert_eq!(
            sm.process(Event::BandwidthElapsed { elapsed_ms: 250 }),
            [bandwidth_answer(5, 0x03, 250, counted)]
        );

        assert_eq!(
            sm.process(Event::Received(&stop(6))),
            [bandwidth_answer(6, 0x03, 1, 2 + 8)],
            "a Stop without a Start is answered at once"
        );
        let demand = server_io_frame(&server_demand_active(1920, 1080));
        sm.process(Event::Received(&demand));
        finish_activation(sm);
    }

    /// A WS2022 with RDS licensing starts the session's own measurement in the middle of licensing
    /// (IronRDP 905c28b3), and that one counts every byte, a licensing PDU without its security
    /// header.
    #[test]
    fn a_bandwidth_measurement_of_the_session_is_answered_during_the_connect() {
        let mut sm = licensing_with_detection();
        assert_eq!(
            sm.process(Event::Received(&bandwidth_start(SESSION_START))),
            [Action::BandwidthMeasureStarted]
        );
        let license = license_alert(license::STATUS_VALID_CLIENT);
        sm.process(Event::Received(&server_io_frame(&license)));
        sm.process(Event::Received(&rtt_request(1, [0x01, 0x00])));
        let demand = server_io_frame(&server_demand_active(1920, 1080));
        sm.process(Event::Received(&demand));
        let stop = server_message_frame(&message_channel::bandwidth_stop(0));
        assert_eq!(
            sm.process(Event::Received(&stop)),
            [Action::BandwidthMeasureStopped]
        );
        let counted = (license.len() - 4) + 6 + demand.len();
        assert_eq!(
            sm.process(Event::BandwidthElapsed { elapsed_ms: 40 }),
            [bandwidth_answer(0, 0x0B, 40, counted as u32)]
        );
        finish_activation(sm);
    }

    fn font_map() -> Vec<u8> {
        server_io_frame(
            &share::encode_share_data(
                1002,
                SHARE_ID,
                share::STREAM_LOW,
                share::PDU_TYPE2_FONT_MAP,
                &[0, 0, 0, 0, 3, 0, 4, 0],
            )
            .unwrap(),
        )
    }

    /// The results wait for the time only the adapter can give, and the frames that came with the
    /// Stop, the Font Map's session-active among them, wait for the results.
    #[test]
    fn what_follows_a_bandwidth_stop_waits_for_its_results() {
        let mut sm = licensing_with_detection();
        let license = server_io_frame(&license_alert(license::STATUS_VALID_CLIENT));
        let demand = server_io_frame(&server_demand_active(1920, 1080));
        sm.process(Event::Received(&license));
        sm.process(Event::Received(&demand));
        let burst = [
            bandwidth_start(SESSION_START),
            server_message_frame(&message_channel::bandwidth_stop(2)),
            font_map(),
        ]
        .concat();
        assert_eq!(
            sm.process(Event::Received(&burst)),
            [
                Action::BandwidthMeasureStarted,
                Action::BandwidthMeasureStopped
            ]
        );
        let actions = sm.process(Event::BandwidthElapsed { elapsed_ms: 0 });
        let [answer, Action::SessionActive { .. }] = actions.as_slice() else {
            panic!("{actions:?}");
        };
        assert_eq!(*answer, bandwidth_answer(2, 0x0B, 1, 0));
    }

    /// A machine waiting for the time a stopped bandwidth measurement took.
    fn bandwidth_stopped() -> ConnectStateMachine {
        let mut sm = licensing_with_detection();
        sm.process(Event::Received(&bandwidth_start(SESSION_START)));
        let stop = server_message_frame(&message_channel::bandwidth_stop(0));
        assert_eq!(
            sm.process(Event::Received(&stop)),
            [Action::BandwidthMeasureStopped]
        );
        sm
    }

    /// A connect that failed over a stopped measurement has no results left to send.
    #[test]
    fn a_failed_connect_answers_no_stopped_measurement() {
        let mut sm = bandwidth_stopped();
        sm.process(Event::Connected);
        assert_eq!(
            sm.process(Event::BandwidthElapsed { elapsed_ms: 1 }),
            [Action::FailWith(ConnectError::UnexpectedEvent {
                stage: "capability-exchange",
                event: EventKind::BandwidthElapsed,
            })]
        );
    }

    /// The connect ends with a measurement of the session still open: the session goes on with it.
    /// One that stopped, and a connect-time one, are not handed on.
    #[test]
    fn an_open_bandwidth_measurement_is_handed_to_the_session() {
        let stop = server_message_frame(&message_channel::bandwidth_stop(0));
        for (measurement, open) in [
            (vec![], false),
            (bandwidth_start(SESSION_START), true),
            (bandwidth_start(CONNECT_TIME_START), false),
            ([bandwidth_start(SESSION_START), stop].concat(), false),
        ] {
            let mut sm = licensing_with_detection();
            let license = server_io_frame(&license_alert(license::STATUS_VALID_CLIENT));
            sm.process(Event::Received(&[license, measurement].concat()));
            if sm.bandwidth.awaits_elapsed() {
                sm.process(Event::BandwidthElapsed { elapsed_ms: 1 });
            }
            let demand = server_io_frame(&server_demand_active(1920, 1080));
            sm.process(Event::Received(&demand));
            let actions = sm.process(Event::Received(&font_map()));
            let [Action::SessionActive { result }] = actions.as_slice() else {
                panic!("{actions:?}");
            };
            assert_eq!(result.bandwidth_measuring, open);
        }
    }

    /// Under Standard RDP Security the results go out encrypted, and only what follows a security
    /// header is counted.
    #[test]
    fn a_bandwidth_measurement_under_standard_security_is_counted_and_answered_encrypted() {
        let (mut sm, last) = standard_joined_from(
            negotiating_with_detection(standard_config()),
            Some(MESSAGE_CHANNEL),
        );
        let [_, Action::WriteBytes(info), Action::McsConnected { .. }] = last.as_slice() else {
            panic!("{last:?}");
        };
        let mut peer = standard_peer();
        peer.unprotect_slow_path(&client_user_data(info)).unwrap();
        let request = |peer: &mut StandardSecurity, pdu: &[u8]| {
            server_message_frame(&peer.protect_slow_path(client_info::SEC_AUTODETECT_REQ, pdu))
        };

        sm.process(Event::Received(&request(&mut peer, &[6, 0, 0, 0, 0x14, 0])));
        let license = license_alert(license::STATUS_VALID_CLIENT);
        let license = peer.protect_slow_path(client_info::SEC_LICENSE_PKT, &license[4..]);
        assert_eq!(sm.process(Event::Received(&server_io_frame(&license))), []);
        let demand = server_demand_active(1920, 1080);
        let protected = server_io_frame(&peer.protect_slow_path(0, &demand));
        for action in sm.process(Event::Received(&protected)) {
            let Action::WriteBytes(frame) = action else {
                panic!("{action:?}");
            };
            peer.unprotect_slow_path(&client_user_data(&frame)).unwrap();
        }
        assert_eq!(
            sm.process(Event::Received(&request(&mut peer, &[6, 0, 3, 0, 0x29, 4]))),
            [Action::BandwidthMeasureStopped]
        );
        let actions = sm.process(Event::BandwidthElapsed { elapsed_ms: 15 });
        let [Action::WriteBytes(answer)] = actions.as_slice() else {
            panic!("{actions:?}");
        };
        let pdu = peer.unprotect_slow_path(&client_user_data(answer)).unwrap();
        assert_eq!(
            pdu.flags,
            client_info::SEC_AUTODETECT_RSP | client_info::SEC_ENCRYPT
        );
        let counted = license_alert(license::STATUS_VALID_CLIENT).len() - 4 + demand.len();
        assert_eq!(
            pdu.payload,
            message_channel::bandwidth_results(3, 0x0B, 15, counted as u32)
        );
    }

    /// What else arrives on the message channel needs no answer and stops nothing: an Initiate
    /// Multitransport Request, seen from WS2019 when a client asks for it (#770).
    #[test]
    fn another_message_channel_pdu_is_ignored_in_the_connect() {
        let mut sm = licensing_with_detection();
        let other = server_message_frame(&message_channel::multitransport_request());
        assert_eq!(sm.process(Event::Received(&other)), []);
        let license = server_io_frame(&license_alert(license::STATUS_VALID_CLIENT));
        assert_eq!(sm.process(Event::Received(&license)), []);
        assert_eq!(sm.process(Event::Received(&other)), []);
        let demand = server_io_frame(&server_demand_active(1920, 1080));
        sm.process(Event::Received(&demand));
        assert_eq!(sm.process(Event::Received(&other)), []);
        finish_activation(sm);
    }

    /// ADR-0009: malformed input ends the connect.
    #[test]
    fn a_malformed_message_channel_pdu_fails_the_connect() {
        for (user_data, error) in message_channel::malformed_pdus() {
            let mut sm = licensing_with_detection();
            assert_eq!(
                sm.process(Event::Received(&server_message_frame(user_data))),
                [Action::FailWith(ConnectError::Decode(error))]
            );
        }
    }

    /// Under Standard RDP Security the request arrives encrypted or in the clear (2.2.14.3), and
    /// the answer goes out encrypted, in step with the connect's own PDUs.
    #[test]
    fn an_rtt_request_under_standard_security_gets_an_encrypted_answer() {
        let (mut sm, last) = standard_joined_from(
            negotiating_with_detection(standard_config()),
            Some(MESSAGE_CHANNEL),
        );
        let [_, Action::WriteBytes(info), Action::McsConnected { .. }] = last.as_slice() else {
            panic!("{last:?}");
        };
        let mut peer = standard_peer();
        peer.unprotect_slow_path(&client_user_data(info)).unwrap();

        const REQUEST: [u8; 6] = [0x06, 0x00, 0x05, 0x00, 0x01, 0x10];
        let clear = [&[0x00u8, 0x10, 0, 0][..], &REQUEST].concat();
        let encrypted = peer.protect_slow_path(client_info::SEC_AUTODETECT_REQ, &REQUEST);
        for user_data in [clear, encrypted] {
            let actions = sm.process(Event::Received(&server_message_frame(&user_data)));
            let [Action::WriteBytes(answer)] = actions.as_slice() else {
                panic!("{actions:?}");
            };
            let pdu = peer.unprotect_slow_path(&client_user_data(answer)).unwrap();
            assert_eq!(
                pdu.flags,
                client_info::SEC_AUTODETECT_RSP | client_info::SEC_ENCRYPT
            );
            assert_eq!(pdu.payload, [0x06, 0x01, 0x05, 0x00, 0x00, 0x00]);
        }

        let mut tampered = peer.protect_slow_path(client_info::SEC_AUTODETECT_REQ, &REQUEST);
        *tampered.last_mut().unwrap() ^= 1;
        assert_eq!(
            sm.process(Event::Received(&server_message_frame(&tampered))),
            [Action::FailWith(ConnectError::StandardSecurity(
                StandardSecurityError::MacMismatch
            ))]
        );
    }

    // ---- ordering-contract (stage × event) tests ----

    /// All event kinds, for the stage × event mismatch matrix.
    const ALL_EVENT_KINDS: [EventKind; 6] = [
        EventKind::Connected,
        EventKind::Received,
        EventKind::TlsEstablished,
        EventKind::NlaComplete,
        EventKind::EarlyUserAuthResult,
        EventKind::BandwidthElapsed,
    ];

    /// A representative event of `kind`. Payloads are minimal — for a mismatched (stage, event)
    /// pair the machine must reject on the pairing alone, before looking at any payload.
    fn sample_event(kind: EventKind) -> Event<'static> {
        match kind {
            EventKind::Connected => Event::Connected,
            EventKind::Received => Event::Received(&[]),
            EventKind::TlsEstablished => Event::TlsEstablished(&[]),
            EventKind::NlaComplete => Event::NlaComplete,
            EventKind::EarlyUserAuthResult => Event::EarlyUserAuthResult(&[0, 0, 0, 0]),
            EventKind::BandwidthElapsed => Event::BandwidthElapsed { elapsed_ms: 1 },
        }
    }

    /// A machine driven through the MCS connect (McsConnected emitted) into the licensing
    /// wait — no longer terminal since slice-5 continues to session-active.
    fn licensing() -> ConnectStateMachine {
        let mut sm = joining_channels();
        let mut batch = Vec::new();
        for id in [1007u16, 1003, 1004, 1005] {
            batch.extend_from_slice(&channel_join_confirm(1007, id, 0));
        }
        let actions = sm.process(Event::Received(&batch));
        assert!(matches!(
            actions.as_slice(),
            [Action::WriteBytes(_), Action::McsConnected { .. }]
        ));
        sm
    }

    /// A machine driven to the terminal stage via the failure path (FailWith emitted).
    fn done_failed() -> ConnectStateMachine {
        let mut sm = negotiating();
        sm.process(Event::Received(&connection_failure(
            NegFailureCode::HYBRID_REQUIRED_BY_SERVER,
        )));
        sm
    }

    #[test]
    fn stage_mismatched_events_fail_with_unexpected_event() {
        // The full ordering-contract matrix: for every stage, every event the stage does not
        // expect yields FailWith(UnexpectedEvent { stage, event }) — never a panic, never a
        // silent misparse.
        type Make = fn() -> ConnectStateMachine;
        let stages: [(Make, &str, &[EventKind]); 15] = [
            (
                || ConnectStateMachine::new(config()).unwrap(),
                "tcp-connect",
                &[EventKind::Connected],
            ),
            (negotiating, "x224-negotiate", &[EventKind::Received]),
            (
                || awaiting_tls(SecurityProtocol::HYBRID),
                "tls-handshake",
                &[EventKind::TlsEstablished],
            ),
            (
                || awaiting_nla(SecurityProtocol::HYBRID),
                "nla-credssp",
                &[EventKind::NlaComplete],
            ),
            (
                awaiting_early_user_auth,
                "nla-credssp",
                &[EventKind::EarlyUserAuthResult],
            ),
            (
                awaiting_rdstls_capabilities,
                "nla-credssp",
                &[EventKind::Received],
            ),
            (
                awaiting_rdstls_response,
                "nla-credssp",
                &[EventKind::Received],
            ),
            (
                || awaiting_connect_response(config()),
                "capability-exchange",
                &[EventKind::Received],
            ),
            (
                || {
                    let mut sm = awaiting_connect_response(config());
                    sm.process(Event::Received(&connect_response(false, vec![1004, 1005])));
                    sm
                },
                "capability-exchange",
                &[EventKind::Received],
            ),
            (
                joining_channels,
                "capability-exchange",
                &[EventKind::Received],
            ),
            // Licensing and the Demand Active wait keep consuming socket bytes under the
            // capability-exchange label; finalization does so under activation.
            (licensing, "capability-exchange", &[EventKind::Received]),
            (
                capability_waiting,
                "capability-exchange",
                &[EventKind::Received],
            ),
            (finalizing, "activation", &[EventKind::Received]),
            (
                bandwidth_stopped,
                "capability-exchange",
                &[EventKind::BandwidthElapsed],
            ),
            // Terminal machines keep reporting the label of the stage where the connect ended.
            (done_failed, "x224-negotiate", &[]),
        ];

        for (make, label, expected) in stages {
            for kind in ALL_EVENT_KINDS {
                if expected.contains(&kind) {
                    continue;
                }
                let mut sm = make();
                assert_eq!(
                    sm.stage(),
                    label,
                    "stage constructor drove to the wrong stage"
                );
                let actions = sm.process(sample_event(kind));
                assert_eq!(
                    actions,
                    vec![Action::FailWith(ConnectError::UnexpectedEvent {
                        stage: label,
                        event: kind,
                    })],
                    "stage {label} fed {kind:?} must fail with UnexpectedEvent"
                );
                // The violation is terminal — but the label stays attributed to the stage where
                // the connect ended...
                assert_eq!(sm.stage(), label);
                // ...and any further event fails typed too.
                let replay = sm.process(sample_event(kind));
                assert_eq!(
                    replay,
                    vec![Action::FailWith(ConnectError::UnexpectedEvent {
                        stage: label,
                        event: kind,
                    })],
                    "terminal machine in {label} fed {kind:?} again must stay failed"
                );
            }
        }
    }

    #[test]
    fn nla_complete_in_early_user_auth_substage_is_unexpected() {
        // Regression pin: a duplicate NlaComplete while awaiting the early-auth PDU used to
        // re-emit AwaitEarlyUserAuth (double read). Covered by the matrix; documented here.
        let mut sm = awaiting_early_user_auth();
        let actions = sm.process(Event::NlaComplete);
        assert_eq!(
            actions,
            vec![Action::FailWith(ConnectError::UnexpectedEvent {
                stage: "nla-credssp",
                event: EventKind::NlaComplete,
            })]
        );
    }

    #[test]
    fn replay_after_completion_is_unexpected() {
        // The terminal state accepts nothing: replaying an event after SessionActive must
        // fail typed, attributed to the stage where the connect ended (session-active).
        let mut sm = session_active().0;
        let actions = sm.process(Event::NlaComplete);
        assert_eq!(
            actions,
            vec![Action::FailWith(ConnectError::UnexpectedEvent {
                stage: "session-active",
                event: EventKind::NlaComplete,
            })]
        );
    }

    #[test]
    fn terminal_machine_keeps_the_last_canonical_stage_label() {
        // Termination is internal: stage() keeps attributing to the stage where the connect
        // ended. No non-glossary label is ever observable, so a host's on_stage sees only
        // GLOSSARY.md's seven Connect Stage labels and error attribution survives.
        assert_eq!(done_failed().stage(), "x224-negotiate");
        assert_eq!(licensing().stage(), "capability-exchange");
        assert_eq!(session_active().0.stage(), "session-active");
    }

    // ───────────────────────── slice-5: licensing → capability → activation ──────────────────

    /// The server random every synthetic licensing exchange uses.
    const SERVER_RANDOM: [u8; 32] = [0x5A; 32];
    /// The 512-bit modulus of the synthetic proprietary licensing certificate (top bit set).
    const TEST_MODULUS: [u8; 64] = [0xC3; 64];
    /// The share ID the synthetic Demand Active assigns.
    const SHARE_ID: u32 = 0x0001_03EA;

    fn server_io_frame(user_data: &[u8]) -> Vec<u8> {
        frame_mcs(&justrdp_pdu::mcs::encode_send_data_indication(1002, 1003, user_data).unwrap())
    }

    #[test]
    fn server_io_frame_writes_ironrdps_send_data_indication_bytes() {
        for len in [0usize, 1, 0x7F, 0x80, 0x1234, 0x7FFF] {
            let user_data: Vec<u8> = (0..len).map(|i| i as u8).collect();
            let theirs = iron_encode_vec(&IronX224(iron_mcs::SendDataIndication {
                initiator_id: 1002,
                channel_id: 1003,
                user_data: std::borrow::Cow::Borrowed(&user_data),
            }))
            .unwrap();
            assert_eq!(
                server_io_frame(&user_data),
                theirs,
                "{len} bytes of user data"
            );
        }
    }

    /// Security header + preamble + body, as the server frames licensing messages.
    fn license_message(msg_type: u8, body: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        client_info::encode_basic_security_header(&mut out, client_info::SEC_LICENSE_PKT);
        out.push(msg_type);
        out.push(0x03); // version 3.0
        out.extend_from_slice(&((4 + body.len()) as u16).to_le_bytes());
        out.extend_from_slice(body);
        out
    }

    /// A License Error (ERROR_ALERT) message with the given code and state transition.
    fn license_alert_with(error_code: u32, state_transition: u32) -> Vec<u8> {
        license::LicenseError {
            error_code,
            state_transition,
        }
        .encode()
    }

    /// A License Error (ERROR_ALERT) message ending the exchange (`ST_NO_TRANSITION`).
    fn license_alert(error_code: u32) -> Vec<u8> {
        license_alert_with(error_code, license::ST_NO_TRANSITION)
    }

    /// A proprietary (CERT_CHAIN_VERSION_1) server certificate around [`TEST_MODULUS`].
    fn proprietary_cert() -> Vec<u8> {
        let keylen = TEST_MODULUS.len() + 8;
        let mut key = Vec::new();
        key.extend_from_slice(&0x3141_5352u32.to_le_bytes()); // "RSA1"
        key.extend_from_slice(&(keylen as u32).to_le_bytes());
        key.extend_from_slice(&((TEST_MODULUS.len() * 8) as u32).to_le_bytes());
        key.extend_from_slice(&((TEST_MODULUS.len() - 1) as u32).to_le_bytes());
        key.extend_from_slice(&65537u32.to_le_bytes());
        let mut le = TEST_MODULUS.to_vec();
        le.reverse();
        key.extend_from_slice(&le);
        key.extend_from_slice(&[0u8; 8]);

        let mut cert = Vec::new();
        cert.extend_from_slice(&1u32.to_le_bytes());
        cert.extend_from_slice(&1u32.to_le_bytes());
        cert.extend_from_slice(&1u32.to_le_bytes());
        cert.extend_from_slice(&0x0006u16.to_le_bytes());
        cert.extend_from_slice(&(key.len() as u16).to_le_bytes());
        cert.extend_from_slice(&key);
        cert
    }

    /// A Server License Request opening the full negotiation.
    fn server_license_request() -> Vec<u8> {
        server_license_request_with(&proprietary_cert())
    }

    /// A Server License Request carrying `cert`.
    fn server_license_request_with(cert: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&SERVER_RANDOM);
        body.extend_from_slice(&0x0006_0000u32.to_le_bytes()); // ProductInfo.dwVersion
        body.extend_from_slice(&4u32.to_le_bytes());
        body.extend_from_slice(b"M\0S\0");
        body.extend_from_slice(&2u32.to_le_bytes());
        body.extend_from_slice(b"A\0");
        body.extend_from_slice(&0x000Du16.to_le_bytes()); // KeyExchangeList blob
        body.extend_from_slice(&4u16.to_le_bytes());
        body.extend_from_slice(&1u32.to_le_bytes());
        body.extend_from_slice(&0x0003u16.to_le_bytes()); // certificate blob
        body.extend_from_slice(&(cert.len() as u16).to_le_bytes());
        body.extend_from_slice(cert);
        body.extend_from_slice(&0u32.to_le_bytes()); // ScopeCount 0
        license_message(license::MSG_LICENSE_REQUEST, &body)
    }

    /// A CERT_CHAIN_VERSION_2 server certificate holding `chain`, root first.
    fn x509_chain_cert(chain: &[&[u8]]) -> Vec<u8> {
        let mut cert = Vec::new();
        cert.extend_from_slice(&2u32.to_le_bytes());
        cert.extend_from_slice(&(chain.len() as u32).to_le_bytes());
        for blob in chain {
            cert.extend_from_slice(&(blob.len() as u32).to_le_bytes());
            cert.extend_from_slice(blob);
        }
        cert
    }

    /// The keys both sides derive in the synthetic full negotiation (the test plays server).
    fn test_license_keys() -> license_crypto::LicenseKeys {
        license_crypto::derive_license_keys(&[0x22; 48], &[0x11; 32], &SERVER_RANDOM)
    }

    /// A synthetic Demand Active: General + Bitmap (carrying `width`×`height`) + Input.
    fn server_demand_active(width: u16, height: u16) -> Vec<u8> {
        server_demand_active_with(width, height, Vec::new())
    }

    /// [`server_demand_active`] with `extra` sets appended.
    fn server_demand_active_with(width: u16, height: u16, extra: Vec<CapabilitySet>) -> Vec<u8> {
        let mut sets = vec![
            CapabilitySet::General(capability::GeneralCapabilitySet {
                os_major_type: 1,
                os_minor_type: 3,
                extra_flags: capability::GENERAL_FASTPATH_OUTPUT_SUPPORTED,
                refresh_rect_support: 1,
                suppress_output_support: 1,
            }),
            CapabilitySet::Bitmap(capability::BitmapCapabilitySet {
                preferred_bits_per_pixel: 32,
                desktop_width: width,
                desktop_height: height,
                desktop_resize_flag: 1,
                drawing_flags: 0,
            }),
            CapabilitySet::Input(capability::InputCapabilitySet {
                input_flags: capability::INPUT_FLAG_SCANCODES,
                keyboard_layout: 0,
                keyboard_type: 4,
                keyboard_subtype: 0,
                keyboard_function_key: 12,
            }),
        ];
        sets.extend(extra);
        let mut caps = Vec::new();
        for set in &sets {
            set.encode(&mut caps).unwrap();
        }
        let mut body = Vec::new();
        body.extend_from_slice(&4u16.to_le_bytes());
        body.extend_from_slice(&((caps.len() + 4) as u16).to_le_bytes());
        body.extend_from_slice(b"RDP\0");
        body.extend_from_slice(&(sets.len() as u16).to_le_bytes());
        body.extend_from_slice(&0u16.to_le_bytes());
        body.extend_from_slice(&caps);
        body.extend_from_slice(&0u32.to_le_bytes()); // sessionId
        share::encode_share_control(share::PDU_TYPE_DEMAND_ACTIVE, 1002, SHARE_ID, &body).unwrap()
    }

    /// The five outbound frames the machine must emit in response to Demand Active:
    /// Confirm Active (with the negotiated size echoed) + the pipelined finalization batch.
    fn expected_confirm_and_batch(width: u16, height: u16) -> Vec<Action> {
        let mut caps = config().capabilities;
        for set in &mut caps {
            if let CapabilitySet::Bitmap(bitmap) = set {
                bitmap.desktop_width = width;
                bitmap.desktop_height = height;
            }
        }
        let confirm = share::encode_share_control(
            share::PDU_TYPE_CONFIRM_ACTIVE,
            1007,
            SHARE_ID,
            &capability::encode_confirm_active(1002, b"justrdp\0", &caps).unwrap(),
        )
        .unwrap();
        let mut expected = vec![write_bytes(frame_io(&confirm))];
        let batch = [
            (
                share::PDU_TYPE2_SYNCHRONIZE,
                finalization::Synchronize { target_user: 1002 }.encode(),
            ),
            (
                share::PDU_TYPE2_CONTROL,
                finalization::Control::new(finalization::CTRLACTION_COOPERATE).encode(),
            ),
            (
                share::PDU_TYPE2_CONTROL,
                finalization::Control::new(finalization::CTRLACTION_REQUEST_CONTROL).encode(),
            ),
            (share::PDU_TYPE2_FONT_LIST, finalization::encode_font_list()),
        ];
        for (pdu_type2, body) in batch {
            expected.push(write_bytes(frame_io(
                &share::encode_share_data(1007, SHARE_ID, share::STREAM_MED, pdu_type2, &body)
                    .unwrap(),
            )));
        }
        expected
    }

    /// Frame a client I/O payload the way the machine does (user 1007, I/O channel 1003).
    fn frame_io(payload: &[u8]) -> Vec<u8> {
        tpkt::encode(&x224::encode_data(
            &mcs::encode_send_data_request(1007, 1003, payload).unwrap(),
        ))
        .unwrap()
    }

    /// A server Share Data PDU on the synthetic share.
    fn server_share_data(pdu_type2: u8, body: &[u8]) -> Vec<u8> {
        share::encode_share_data(1002, SHARE_ID, share::STREAM_MED, pdu_type2, body).unwrap()
    }

    /// Past licensing (short-circuit), awaiting Demand Active.
    fn capability_waiting() -> ConnectStateMachine {
        let mut sm = licensing();
        let actions = sm.process(Event::Received(&server_io_frame(&license_alert(
            license::STATUS_VALID_CLIENT,
        ))));
        assert!(actions.is_empty(), "the short-circuit produces no output");
        sm
    }

    /// Past Demand Active: Confirm Active + finalization batch sent, awaiting Font Map.
    fn finalizing() -> ConnectStateMachine {
        let mut sm = capability_waiting();
        let actions = sm.process(Event::Received(&server_io_frame(&server_demand_active(
            1920, 1080,
        ))));
        assert_eq!(actions, expected_confirm_and_batch(1920, 1080));
        sm
    }

    /// Through the Font Map into session-active; returns the machine and the result.
    fn session_active() -> (ConnectStateMachine, ActivationResult) {
        finish_activation(finalizing())
    }

    /// Issue #571: with the key list promised and Bitmap Cache Host Support advertised, the
    /// batch sends the Persistent Key List PDU between Request Control and Font List, and the
    /// result hands the announced bitmaps on. A server without Host Support gets none, and the
    /// result hands none on.
    #[test]
    fn a_promised_key_list_goes_between_request_control_and_font_list() {
        let bitmap = crate::PersistentBitmap {
            cache_id: 0,
            cache_index: 0,
            key: 0x1122_3344_5566_7788,
            width: 1,
            height: 1,
            rgba: vec![1, 2, 3, 255],
        };
        let data = |pdu_type2: u8, body: &[u8]| {
            write_bytes(frame_io(
                &share::encode_share_data(1007, SHARE_ID, share::STREAM_MED, pdu_type2, body)
                    .unwrap(),
            ))
        };
        let request_control = data(
            share::PDU_TYPE2_CONTROL,
            &finalization::Control::new(finalization::CTRLACTION_REQUEST_CONTROL).encode(),
        );
        let key_list = data(
            share::PDU_TYPE2_BITMAPCACHE_PERSISTENT_LIST,
            &finalization::encode_persistent_key_lists(&[&[bitmap.key]]).unwrap()[0],
        );
        let font_list = data(
            share::PDU_TYPE2_FONT_LIST,
            &finalization::encode_font_list(),
        );
        for host_support in [true, false] {
            let mut sm = capability_waiting();
            sm.config.capabilities.push(CapabilitySet::BitmapCacheRev2(
                capability::BitmapCacheRev2CapabilitySet {
                    cache_flags: capability::PERSISTENT_KEYS_EXPECTED_FLAG,
                    cells: vec![capability::BitmapCacheCellInfo {
                        entries: 1,
                        persistent: true,
                    }],
                },
            ));
            sm.config.persistent_bitmaps = vec![bitmap.clone()];
            let extra = if host_support {
                vec![CapabilitySet::Unknown {
                    set_type: capability::CAPSET_BITMAP_CACHE_HOST_SUPPORT,
                    data: vec![1, 0, 0, 0, 0, 0, 0, 0],
                }]
            } else {
                Vec::new()
            };
            let actions = sm.process(Event::Received(&server_io_frame(
                &server_demand_active_with(1920, 1080, extra),
            )));
            let expected_tail = if host_support {
                vec![request_control.clone(), key_list.clone(), font_list.clone()]
            } else {
                vec![request_control.clone(), font_list.clone()]
            };
            assert_eq!(actions[3..], expected_tail, "host support {host_support}");
            let (_, result) = finish_activation(sm);
            let announced = if host_support {
                vec![bitmap.clone()]
            } else {
                Vec::new()
            };
            assert_eq!(result.persistent_bitmaps, announced);
        }
    }

    /// Drive `sm`, finalizing, through the server's replies and the Font Map.
    fn finish_activation(mut sm: ConnectStateMachine) -> (ConnectStateMachine, ActivationResult) {
        // The server's own finalization replies, in the usual order.
        for (pdu_type2, body) in [
            (
                share::PDU_TYPE2_SYNCHRONIZE,
                finalization::Synchronize { target_user: 1007 }.encode(),
            ),
            (
                share::PDU_TYPE2_CONTROL,
                finalization::Control {
                    action: finalization::CTRLACTION_COOPERATE,
                    grant_id: 0,
                    control_id: 0,
                }
                .encode(),
            ),
            (
                share::PDU_TYPE2_CONTROL,
                finalization::Control {
                    action: finalization::CTRLACTION_GRANTED_CONTROL,
                    grant_id: 1007,
                    control_id: 1002,
                }
                .encode(),
            ),
        ] {
            let actions = sm.process(Event::Received(&server_io_frame(&server_share_data(
                pdu_type2, &body,
            ))));
            assert!(
                actions.is_empty(),
                "server finalization replies produce no output"
            );
        }
        let actions = sm.process(Event::Received(&server_io_frame(&server_share_data(
            share::PDU_TYPE2_FONT_MAP,
            &[0, 0, 0, 0, 3, 0, 4, 0],
        ))));
        match actions.as_slice() {
            [Action::SessionActive { result }] => (sm, result.clone()),
            other => panic!("expected SessionActive after Font Map, got {other:?}"),
        }
    }

    /// Checks that `expected` occurs in `lines` in order: each entry matches a later line than
    /// the one before it, by its target and every one of its fields as written
    /// (`reply="control"`, never the bare word). Returns the miss as `Err`, for `logs_assert`.
    pub(crate) fn records_in_order(
        lines: &[&str],
        expected: &[(&str, &[&str])],
    ) -> Result<(), String> {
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

    /// A missing record fails the test outside tracing-test's buffer lock, so the buffer is not
    /// poisoned for every later log-asserting test (#535).
    #[test]
    #[tracing_test::traced_test]
    fn a_missing_record_leaves_the_log_buffer_unpoisoned() {
        let failed = std::panic::catch_unwind(|| {
            logs_assert(|lines: &[&str]| records_in_order(lines, &[("rdp_never_emitted", &[])]))
        });
        assert!(failed.is_err(), "a missing record fails the check");
        assert!(!tracing_test::internal::global_buf().is_poisoned());
    }

    /// Every connect milestone is recorded, in wire order, from the X.224 request to
    /// session-active (#429; #252 covered Demand Active onwards).
    #[test]
    #[tracing_test::traced_test]
    fn the_connect_sequence_records_every_milestone_in_wire_order() {
        let _ = session_active();
        logs_assert(|lines: &[&str]| {
            records_in_order(
                lines,
                &[
                    ("rdp_x224", &["step=\"request\""]),
                    ("rdp_x224", &["step=\"selected\""]),
                    ("rdp_mcs", &["step=\"connect-response\""]),
                    ("rdp_mcs", &["step=\"attach-user\"", "user_channel_id=1007"]),
                    ("rdp_channel_join", &["channel_id=1007"]),
                    ("rdp_channel_join", &["channel_id=1003"]),
                    ("rdp_channel_join", &["channel_id=1004"]),
                    ("rdp_channel_join", &["channel_id=1005", "remaining=0"]),
                    ("rdp_licensing", &["branch=\"valid-client\""]),
                    ("rdp_demand_active", &[]),
                    (
                        "rdp_finalization",
                        &["leg=\"connect\"", "reply=\"synchronize\""],
                    ),
                    (
                        "rdp_finalization",
                        &["leg=\"connect\"", "reply=\"control\""],
                    ),
                    (
                        "rdp_finalization",
                        &["leg=\"connect\"", "reply=\"control\""],
                    ),
                    (
                        "rdp_finalization",
                        &["leg=\"connect\"", "reply=\"font-map\""],
                    ),
                    ("rdp_session_active", &[]),
                ],
            )
        });
    }

    #[test]
    fn licensing_error_with_total_abort_fails_typed() {
        let mut sm = licensing();
        // ERR_NO_LICENSE (0x02) + ST_TOTAL_ABORT: the server refuses and aborts the exchange
        // (MS-RDPBCGR 2.2.1.12.1.3) — no license, no session.
        let actions = sm.process(Event::Received(&server_io_frame(&license_alert_with(
            0x02,
            license::ST_TOTAL_ABORT,
        ))));
        assert_eq!(
            actions,
            vec![Action::FailWith(ConnectError::LicensingFailed {
                error_code: 0x02
            })]
        );
    }

    #[test]
    #[tracing_test::traced_test]
    fn licensing_error_with_no_transition_advances_like_a_grace_period_server() {
        // A grace-period server reports an error code yet declares the exchange over
        // (ST_NO_TRANSITION) and proceeds to Demand Active — the client must advance, not
        // fail (the spec's "terminal License Error" clause; FreeRDP-compatible).
        let mut sm = licensing();
        let actions = sm.process(Event::Received(&server_io_frame(&license_alert_with(
            0x02,
            license::ST_NO_TRANSITION,
        ))));
        assert!(
            actions.is_empty(),
            "exchange-ending alert produces no output"
        );
        // The branch is named apart from the valid-client short-circuit it shares an arm with.
        assert!(logs_contain("branch=\"no-transition\" error_code=0x2"));

        let actions = sm.process(Event::Received(&server_io_frame(&server_demand_active(
            1920, 1080,
        ))));
        assert_eq!(actions, expected_confirm_and_batch(1920, 1080));
    }

    #[test]
    fn licensing_requires_the_license_security_flag() {
        let mut sm = licensing();
        // A well-formed share PDU where a licensing message must be: sequence desync.
        let actions = sm.process(Event::Received(&server_io_frame(&server_demand_active(
            800, 600,
        ))));
        assert!(
            matches!(
                actions.as_slice(),
                [Action::FailWith(ConnectError::Decode(_))]
            ),
            "got {actions:?}"
        );
    }

    #[test]
    fn a_license_request_with_an_x509_chain_encrypts_to_the_key_of_its_last_certificate() {
        const LICENSE_SERVER: &[u8] =
            include_bytes!("../tests/fixtures/x509_chain/license_server.der");
        const SERVER: &[u8] = include_bytes!("../tests/fixtures/x509_chain/server.der");
        const SERVER_PUBLIC_KEY: &[u8] =
            include_bytes!("../tests/fixtures/x509_chain/server_public_key.der");

        let mut sm = licensing();
        let actions = sm.process(Event::Received(&server_io_frame(
            &server_license_request_with(&x509_chain_cert(&[LICENSE_SERVER, SERVER])),
        )));

        let modulus_in_der = &SERVER_PUBLIC_KEY[9..265];
        let encrypted_premaster =
            license_crypto::encrypt_premaster_secret(&[0x22; 48], modulus_in_der, 65537).unwrap();
        let expected = license::encode_new_license_request(
            license::PLATFORM_ID_NT_POST_52_MICROSOFT,
            &[0x11; 32],
            &encrypted_premaster,
            "sm-user",
            "sm-test",
        )
        .unwrap();
        assert_eq!(actions, vec![write_bytes(frame_io(&expected))]);
    }

    #[test]
    #[tracing_test::traced_test]
    fn full_license_negotiation_answers_request_challenge_and_accepts_grant() {
        let mut sm = licensing();

        // 1. Server License Request → the machine answers with a New License Request built
        //    from the caller's entropy and the certificate's RSA key — byte-exact.
        let actions = sm.process(Event::Received(&server_io_frame(&server_license_request())));
        let encrypted_premaster =
            license_crypto::encrypt_premaster_secret(&[0x22; 48], &TEST_MODULUS, 65537).unwrap();
        let expected = license::encode_new_license_request(
            license::PLATFORM_ID_NT_POST_52_MICROSOFT,
            &[0x11; 32],
            &encrypted_premaster,
            "sm-user",
            "sm-test",
        )
        .unwrap();
        assert_eq!(actions, vec![write_bytes(frame_io(&expected))]);

        // 2. Platform Challenge (RC4 + MAC under the derived keys) → byte-exact response.
        let keys = test_license_keys();
        let challenge_plain = b"TEST-CHALLENGE\0";
        let mut challenge_body = Vec::new();
        challenge_body.extend_from_slice(&0u32.to_le_bytes()); // ConnectFlags
        let encrypted = license_crypto::rc4(&keys.license_key[..], challenge_plain);
        challenge_body.extend_from_slice(&0x0009u16.to_le_bytes());
        challenge_body.extend_from_slice(&(encrypted.len() as u16).to_le_bytes());
        challenge_body.extend_from_slice(&encrypted);
        challenge_body
            .extend_from_slice(&license_crypto::mac_data(&keys.mac_salt, challenge_plain));
        let actions = sm.process(Event::Received(&server_io_frame(&license_message(
            license::MSG_PLATFORM_CHALLENGE,
            &challenge_body,
        ))));

        let mut response = Vec::new();
        response.extend_from_slice(&0x0100u16.to_le_bytes());
        response.extend_from_slice(&0xFF00u16.to_le_bytes());
        response.extend_from_slice(&0x0003u16.to_le_bytes());
        response.extend_from_slice(&(challenge_plain.len() as u16).to_le_bytes());
        response.extend_from_slice(challenge_plain);
        let mut hwid = Vec::new();
        hwid.extend_from_slice(&license::PLATFORM_ID_NT_POST_52_MICROSOFT.to_le_bytes());
        for word in [1u32, 2, 3, 4] {
            hwid.extend_from_slice(&word.to_le_bytes());
        }
        let expected = license::encode_platform_challenge_response(
            &license_crypto::rc4(&keys.license_key[..], &response),
            &license_crypto::rc4(&keys.license_key[..], &hwid),
            &license_crypto::mac_data(&keys.mac_salt, &[&response[..], &hwid].concat()),
        )
        .unwrap();
        assert_eq!(actions, vec![write_bytes(frame_io(&expected))]);

        // 3. New License (MAC-verified) ends the exchange; the machine is now waiting for
        //    Demand Active and handles it normally.
        let license_plain = b"LICENSE-BLOB";
        let mut grant = Vec::new();
        let encrypted = license_crypto::rc4(&keys.license_key[..], license_plain);
        grant.extend_from_slice(&0x0009u16.to_le_bytes());
        grant.extend_from_slice(&(encrypted.len() as u16).to_le_bytes());
        grant.extend_from_slice(&encrypted);
        grant.extend_from_slice(&license_crypto::mac_data(&keys.mac_salt, license_plain));
        let actions = sm.process(Event::Received(&server_io_frame(&license_message(
            license::MSG_NEW_LICENSE,
            &grant,
        ))));
        assert!(actions.is_empty());
        logs_assert(|lines: &[&str]| {
            records_in_order(
                lines,
                &[
                    ("rdp_licensing", &["branch=\"license-request\""]),
                    ("rdp_licensing", &["branch=\"platform-challenge\""]),
                    ("rdp_licensing", &["branch=\"new-license\""]),
                ],
            )
        });

        let actions = sm.process(Event::Received(&server_io_frame(&server_demand_active(
            1920, 1080,
        ))));
        assert_eq!(actions, expected_confirm_and_batch(1920, 1080));
    }

    #[test]
    fn platform_challenge_with_a_bad_mac_fails_typed() {
        let mut sm = licensing();
        sm.process(Event::Received(&server_io_frame(&server_license_request())));

        let keys = test_license_keys();
        let mut challenge_body = Vec::new();
        challenge_body.extend_from_slice(&0u32.to_le_bytes());
        let encrypted = license_crypto::rc4(&keys.license_key[..], b"TEST-CHALLENGE\0");
        challenge_body.extend_from_slice(&0x0009u16.to_le_bytes());
        challenge_body.extend_from_slice(&(encrypted.len() as u16).to_le_bytes());
        challenge_body.extend_from_slice(&encrypted);
        challenge_body.extend_from_slice(&[0xAA; 16]); // wrong MAC
        let actions = sm.process(Event::Received(&server_io_frame(&license_message(
            license::MSG_PLATFORM_CHALLENGE,
            &challenge_body,
        ))));
        assert_eq!(
            actions,
            vec![Action::FailWith(ConnectError::LicenseMacMismatch)]
        );
    }

    #[test]
    fn a_platform_challenge_too_long_to_answer_fails_typed() {
        let mut sm = licensing();
        sm.process(Event::Received(&server_io_frame(&server_license_request())));

        let keys = test_license_keys();
        let challenge_plain = vec![0x5A; 32_730];
        let encrypted = license_crypto::rc4(&keys.license_key[..], &challenge_plain);
        let mut challenge_body = Vec::new();
        challenge_body.extend_from_slice(&0u32.to_le_bytes());
        challenge_body.extend_from_slice(&0x0009u16.to_le_bytes());
        challenge_body.extend_from_slice(&(encrypted.len() as u16).to_le_bytes());
        challenge_body.extend_from_slice(&encrypted);
        challenge_body
            .extend_from_slice(&license_crypto::mac_data(&keys.mac_salt, &challenge_plain));
        let message = license_message(license::MSG_PLATFORM_CHALLENGE, &challenge_body);
        assert!(message.len() <= 0x7FFF, "the challenge itself fits");
        let response = license::encode_platform_challenge_response(
            &vec![0; 8 + challenge_plain.len()],
            &[0; 20],
            &[0; 16],
        )
        .unwrap();
        assert!(response.len() > 0x7FFF, "its response does not");

        let actions = sm.process(Event::Received(&server_io_frame(&message)));
        assert_eq!(
            actions,
            vec![Action::FailWith(ConnectError::Decode(
                justrdp_pdu::DecodeError::InvalidField {
                    field: "PLATFORM_CHALLENGE.EncryptedPlatformChallenge",
                    reason: "too long for its response to fit a Send Data Request",
                }
            ))]
        );
    }

    #[test]
    fn deactivate_all_before_demand_active_is_discarded() {
        let mut sm = capability_waiting();
        let deactivate =
            share::encode_share_control(share::PDU_TYPE_DEACTIVATE_ALL, 1002, SHARE_ID, &[])
                .unwrap();
        let actions = sm.process(Event::Received(&server_io_frame(&deactivate)));
        assert!(actions.is_empty(), "DeactivateAll is decoded and discarded");
        assert_eq!(sm.stage(), "capability-exchange");

        // The next Demand Active proceeds normally.
        let actions = sm.process(Event::Received(&server_io_frame(&server_demand_active(
            1024, 768,
        ))));
        assert_eq!(actions, expected_confirm_and_batch(1024, 768));
    }

    #[test]
    fn demand_active_enters_the_activation_stage() {
        let sm = finalizing();
        assert_eq!(sm.stage(), "activation");
    }

    #[test]
    fn font_map_gates_session_active_with_negotiated_results() {
        let (sm, result) = session_active();
        assert_eq!(sm.stage(), "session-active");
        assert_eq!(result.share_id, SHARE_ID);
        // The negotiated size came from the server's Bitmap set, not the 1280×800 request.
        assert_eq!(result.desktop_size, (1920, 1080));
        assert_eq!(result.server_capabilities.len(), 3);
        assert!(result.leftover.is_empty());
        // This server sent no logon notification before the Font Map; #304's field is empty
        // rather than absent, which is what lets the session leg be the other half.
        assert!(result.save_session_info.is_empty());
    }

    #[test]
    fn bytes_after_the_font_map_are_returned_as_leftover() {
        let mut sm = finalizing();
        let mut chunk = server_io_frame(&server_share_data(
            share::PDU_TYPE2_FONT_MAP,
            &[0, 0, 0, 0, 3, 0, 4, 0],
        ));
        // The server's first graphics bytes ride in the same read.
        let trailing = [0x03, 0x00, 0x00, 0x20, 0xDE, 0xAD];
        chunk.extend_from_slice(&trailing);
        let actions = sm.process(Event::Received(&chunk));
        match actions.as_slice() {
            [Action::SessionActive { result }] => assert_eq!(result.leftover[..], trailing),
            other => panic!("expected SessionActive, got {other:?}"),
        }
    }

    /// Issue #253, on the connect leg: the bulk history lives in the session (#454), so a
    /// compressed Font Map fails the connect instead of reaching session-active. The body is a
    /// valid Font Map, so without the check it would.
    #[test]
    fn a_compressed_finalization_reply_is_a_typed_error() {
        let mut sm = finalizing();
        let mut user_data = server_share_data(share::PDU_TYPE2_FONT_MAP, &[0, 0, 0, 0, 3, 0, 4, 0]);
        // shareControlHeader (6) + shareId (4) + pad, streamId, uncompressedLength (4) +
        // pduType2 (1) puts compressedType at 15.
        assert_eq!(
            (user_data[14], user_data[15]),
            (share::PDU_TYPE2_FONT_MAP, 0)
        );
        user_data[15] = share::PACKET_COMPRESSED;
        let actions = sm.process(Event::Received(&server_io_frame(&user_data)));
        assert!(
            matches!(
                actions.as_slice(),
                [Action::FailWith(ConnectError::Decode(
                    justrdp_pdu::DecodeError::InvalidField {
                        field: "TS_SHAREDATAHEADER.compressedType",
                        ..
                    }
                ))]
            ),
            "a compressed Font Map should be a typed error, got {actions:?}"
        );
    }

    #[test]
    fn unknown_data_pdus_during_finalization_are_skipped() {
        let mut sm = finalizing();
        // Set Keyboard Indicators is handled on the session leg only and skipped here (#305).
        let actions = sm.process(Event::Received(&server_io_frame(&server_share_data(
            share::PDU_TYPE2_SET_KEYBOARD_INDICATORS,
            &[0u8; 12],
        ))));
        assert!(actions.is_empty());
        assert_eq!(sm.stage(), "activation");
    }

    /// Issue #309 on the connect leg, which the session-leg fix did not reach. Here the
    /// catch-all is **strict** — an unknown `pduType` during connect is a typed error, and
    /// deliberately so — so a Flow PDU that the header decoder now reports as
    /// `PDU_TYPE_FLOW_CONTROL` still failed the connect until it got its own arm.
    /// 2.2.8.1.1.1.1's "MUST be ignored" does not distinguish legs. All three T.128 flow types,
    /// for the reason the session-leg test gives: `0x41` masks to `PDUTYPE_DEMANDACTIVEPDU`.
    #[test]
    fn a_flow_control_pdu_is_ignored_in_both_connect_stages() {
        for flow_type in [0x41u8, 0x42, 0x43] {
            let flow = [0x00, 0x80, flow_type, 0x00, 0x01, 0x02, 0xEA, 0x03];

            // Capability exchange: ignored, and the Demand Active after it still proceeds.
            let mut sm = capability_waiting();
            let actions = sm.process(Event::Received(&server_io_frame(&flow)));
            assert!(
                actions.is_empty(),
                "{flow_type:#04x} before Demand Active must be ignored, got {actions:?}"
            );
            assert_eq!(sm.stage(), "capability-exchange");
            let actions = sm.process(Event::Received(&server_io_frame(&server_demand_active(
                1920, 1080,
            ))));
            assert_eq!(actions, expected_confirm_and_batch(1920, 1080));

            // Finalization: ignored, and the Font Map after it still reaches session-active.
            let mut sm = finalizing();
            let actions = sm.process(Event::Received(&server_io_frame(&flow)));
            assert!(
                actions.is_empty(),
                "{flow_type:#04x} during finalization must be ignored, got {actions:?}"
            );
            assert_eq!(sm.stage(), "activation");
            let actions = sm.process(Event::Received(&server_io_frame(&server_share_data(
                share::PDU_TYPE2_FONT_MAP,
                &[0, 0, 0, 0, 3, 0, 4, 0],
            ))));
            assert!(
                matches!(actions.as_slice(), [Action::SessionActive { .. }]),
                "{flow_type:#04x}: the Font Map after it must still activate, got {actions:?}"
            );
        }
    }

    /// The side condition that makes the arm above mean anything: the strict catch-all still
    /// fires for a `pduType` that is genuinely unknown. Adding a Flow Control arm must not have
    /// been done by loosening the catch-all.
    #[test]
    fn an_unknown_share_control_type_still_fails_the_connect() {
        let mut ud = 10u16.to_le_bytes().to_vec();
        ud.extend_from_slice(&(0x000Bu16 | 0x0010).to_le_bytes()); // 0xB: no such pduType
        ud.extend_from_slice(&1002u16.to_le_bytes());
        ud.extend_from_slice(&SHARE_ID.to_le_bytes());
        for mut sm in [capability_waiting(), finalizing()] {
            let actions = sm.process(Event::Received(&server_io_frame(&ud)));
            assert!(
                matches!(
                    actions.as_slice(),
                    [Action::FailWith(ConnectError::Decode(
                        justrdp_pdu::DecodeError::InvalidField {
                            field: "ShareControlHeader.pduType",
                            ..
                        }
                    ))]
                ),
                "an unknown pduType must stay fatal on the connect leg, got {actions:?}"
            );
        }
    }

    /// A Save Session Info body carrying a Plain Notify, plus one carrying a Logon Info V1.
    fn plain_notify_body() -> Vec<u8> {
        let mut body = justrdp_pdu::session_info::INFOTYPE_LOGON_PLAINNOTIFY
            .to_le_bytes()
            .to_vec();
        body.extend_from_slice(&[0u8; 576]);
        body
    }

    fn logon_v1_body(domain: &str, user: &str, session_id: u32) -> Vec<u8> {
        fn utf16z(s: &str) -> Vec<u8> {
            let mut out: Vec<u8> = s.encode_utf16().flat_map(u16::to_le_bytes).collect();
            out.extend_from_slice(&[0, 0]);
            out
        }
        let (d, u) = (utf16z(domain), utf16z(user));
        let mut body = justrdp_pdu::session_info::INFOTYPE_LOGON
            .to_le_bytes()
            .to_vec();
        body.extend_from_slice(&(d.len() as u32).to_le_bytes());
        let mut f = d.clone();
        f.resize(52, 0);
        body.extend_from_slice(&f);
        body.extend_from_slice(&(u.len() as u32).to_le_bytes());
        let mut f = u.clone();
        f.resize(512, 0);
        body.extend_from_slice(&f);
        body.extend_from_slice(&session_id.to_le_bytes());
        body
    }

    /// Issue #304 on the connect leg. Save Session Info is not a finalization reply: it reaches
    /// no stage and produces no [`Action`], because the connect machine's actions are
    /// instructions to the adapter and the host sees none of them. It rides out in
    /// [`ActivationResult`] instead, which is already the connect→session handover.
    ///
    /// **Two of them, and both survive.** Nothing bounds the count — 3.2.5.10.1 phrases the
    /// logon notification and the auto-reconnect cookie as separate cases — so an `Option` here
    /// would drop one silently, which is the defect this slice exists to end rather than to
    /// relocate.
    #[test]
    fn save_session_info_during_finalization_rides_out_in_the_activation_result() {
        let mut sm = finalizing();
        for body in [logon_v1_body("CONTOSO", "rdptest", 3), plain_notify_body()] {
            let actions = sm.process(Event::Received(&server_io_frame(&server_share_data(
                share::PDU_TYPE2_SAVE_SESSION_INFO,
                &body,
            ))));
            assert!(
                actions.is_empty(),
                "a logon notification is not a connect action, got {actions:?}"
            );
            assert_eq!(sm.stage(), "activation", "and it advances no stage");
        }
        let actions = sm.process(Event::Received(&server_io_frame(&server_share_data(
            share::PDU_TYPE2_FONT_MAP,
            &[0, 0, 0, 0, 3, 0, 4, 0],
        ))));
        let [Action::SessionActive { result }] = actions.as_slice() else {
            panic!("expected SessionActive, got {actions:?}");
        };
        assert_eq!(
            result.save_session_info,
            vec![
                justrdp_pdu::session_info::SaveSessionInfo::Logon(
                    justrdp_pdu::session_info::LogonInfo {
                        domain: "CONTOSO".to_string(),
                        user: "rdptest".to_string(),
                        session_id: 3,
                    }
                ),
                justrdp_pdu::session_info::SaveSessionInfo::PlainNotify,
            ]
        );
    }

    /// A malformed one fails the connect rather than being skipped, the way every other body
    /// this leg decodes does. Before #304 it could not: the arm never decoded anything.
    #[test]
    fn a_malformed_save_session_info_fails_the_connect() {
        let mut sm = finalizing();
        let actions = sm.process(Event::Received(&server_io_frame(&server_share_data(
            share::PDU_TYPE2_SAVE_SESSION_INFO,
            &justrdp_pdu::session_info::INFOTYPE_LOGON_PLAINNOTIFY.to_le_bytes(),
        ))));
        assert!(
            matches!(
                actions.as_slice(),
                [Action::FailWith(ConnectError::Decode(
                    justrdp_pdu::DecodeError::NotEnoughBytes { .. }
                ))]
            ),
            "a Plain Notify missing its 576-byte pad should be typed, got {actions:?}"
        );
    }

    pub(crate) fn monitor_layout_body(monitors: &[gcc::MonitorDef]) -> Vec<u8> {
        let mut body = (monitors.len() as u32).to_le_bytes().to_vec();
        for m in monitors {
            for edge in [m.left, m.top, m.right, m.bottom] {
                body.extend_from_slice(&edge.to_le_bytes());
            }
            body.extend_from_slice(&m.flags.bits().to_le_bytes());
        }
        body
    }

    fn feed_monitor_layout(
        sm: &mut ConnectStateMachine,
        monitors: &[gcc::MonitorDef],
    ) -> Vec<Action> {
        sm.process(Event::Received(&server_io_frame(&server_share_data(
            share::PDU_TYPE2_MONITOR_LAYOUT,
            &monitor_layout_body(monitors),
        ))))
    }

    #[test]
    fn the_servers_monitor_layout_rides_out_in_the_activation_result() {
        let mut sm = capability_waiting();
        sm.process(Event::Received(&server_io_frame(&server_demand_active(
            2080, 1024,
        ))));
        let layout = [
            wire_monitor([-800, 200, -1, 799], gcc::MonitorFlags::empty()),
            wire_monitor([0, 0, 1279, 1023], gcc::MonitorFlags::PRIMARY),
        ];
        assert_eq!(feed_monitor_layout(&mut sm, &layout), []);
        assert_eq!(sm.stage(), "activation", "it advances no stage");
        let (_, result) = finish_activation(sm);
        assert_eq!(
            result.monitor_layout,
            Some(crate::ServerMonitorLayout {
                monitors: vec![at(0, 200, 800, 600, false), at(800, 0, 1280, 1024, true),],
            })
        );
    }

    #[test]
    fn a_new_demand_active_drops_the_monitor_layout_of_the_one_before() {
        let mut sm = capability_waiting();
        let demand_active = server_io_frame(&server_demand_active(800, 600));
        sm.process(Event::Received(&demand_active));
        let whole = wire_monitor([0, 0, 799, 599], gcc::MonitorFlags::PRIMARY);
        feed_monitor_layout(&mut sm, &[whole]);
        assert!(sm.monitor_layout.is_some(), "the first layout was kept");
        sm.process(Event::Received(&demand_active));
        let (_, result) = finish_activation(sm);
        assert_eq!(result.monitor_layout, None);
    }

    #[test]
    fn a_malformed_monitor_layout_fails_the_connect() {
        let mut sm = finalizing();
        let whole = wire_monitor([0, 0, 1279, 799], gcc::MonitorFlags::PRIMARY);
        let mut body = monitor_layout_body(&[whole]);
        body.pop();
        let actions = sm.process(Event::Received(&server_io_frame(&server_share_data(
            share::PDU_TYPE2_MONITOR_LAYOUT,
            &body,
        ))));
        assert!(
            matches!(
                actions.as_slice(),
                [Action::FailWith(ConnectError::Decode(
                    justrdp_pdu::DecodeError::NotEnoughBytes { .. }
                ))]
            ),
            "{actions:?}"
        );
    }

    /// Issue #252. `[MS-RDPBCGR]` 2.2.1.20/2.2.1.21 fix what a *server* may put in `action`:
    /// `CTRLACTION_COOPERATE` or `CTRLACTION_GRANTED_CONTROL`, nothing else. Both references
    /// treat anything else as fatal -- FreeRDP `activation.c:167-173` (`default:` →
    /// `return FALSE`), IronRDP `connection_finalization.rs` (`_ => return Err(...)`) -- and
    /// justrdp was alone in decoding the field and dropping it, which made a server
    /// `Control(Detach)` indistinguishable from `Control(GrantedControl)`.
    ///
    /// Not a completeness gate: #252 decided against tracking *arrival* of the finalization
    /// replies. This is the orthogonal half -- the values the spec already mandates for the
    /// replies that do arrive. Measured on the real VM (#252): 4/4 activations sent exactly
    /// Cooperate then GrantedControl, the latter with `grantId` = our user channel and
    /// `controlId` = 0x03EA, so this guard costs the proven server nothing.
    #[test]
    fn a_server_control_action_outside_the_two_the_spec_allows_is_a_typed_error() {
        for (action, what) in [
            (finalization::CTRLACTION_DETACH, "Detach"),
            (finalization::CTRLACTION_REQUEST_CONTROL, "Request Control"),
            (0x0000u16, "zero"),
            (0xFFFFu16, "out of range"),
        ] {
            let mut sm = finalizing();
            let body = finalization::Control {
                action,
                grant_id: 0,
                control_id: 0,
            }
            .encode();
            let actions = sm.process(Event::Received(&server_io_frame(&server_share_data(
                share::PDU_TYPE2_CONTROL,
                &body,
            ))));
            assert!(
                matches!(
                    actions.as_slice(),
                    [Action::FailWith(ConnectError::Decode(_))]
                ),
                "a server Control({what}) should be a typed error, got {actions:?}"
            );
        }

        // The two the spec does allow still pass, and still reach session-active — the guard
        // rejects values, it does not add an ordering or arrival requirement.
        let (sm, _) = session_active();
        assert_eq!(sm.stage(), "session-active");
    }

    #[test]
    fn deactivate_during_finalization_reruns_capability_exchange() {
        let mut sm = finalizing();
        let deactivate =
            share::encode_share_control(share::PDU_TYPE_DEACTIVATE_ALL, 1002, SHARE_ID, &[])
                .unwrap();
        let actions = sm.process(Event::Received(&server_io_frame(&deactivate)));
        assert!(actions.is_empty());
        assert_eq!(sm.stage(), "capability-exchange");

        let actions = sm.process(Event::Received(&server_io_frame(&server_demand_active(
            800, 600,
        ))));
        assert_eq!(actions, expected_confirm_and_batch(800, 600));
    }

    #[test]
    fn malformed_demand_active_fails_typed_not_panics() {
        let mut sm = capability_waiting();
        // A Demand Active whose capability count points past the buffer.
        let mut body = Vec::new();
        body.extend_from_slice(&4u16.to_le_bytes());
        body.extend_from_slice(&8u16.to_le_bytes());
        body.extend_from_slice(b"RDP\0");
        body.extend_from_slice(&9u16.to_le_bytes()); // 9 capsets, none present
        body.extend_from_slice(&0u16.to_le_bytes());
        let frame =
            share::encode_share_control(share::PDU_TYPE_DEMAND_ACTIVE, 1002, SHARE_ID, &body)
                .unwrap();
        let actions = sm.process(Event::Received(&server_io_frame(&frame)));
        assert!(
            matches!(
                actions.as_slice(),
                [Action::FailWith(ConnectError::Decode(_))]
            ),
            "got {actions:?}"
        );
    }

    #[test]
    fn malformed_license_message_fails_typed_not_panics() {
        let mut sm = licensing();
        // Truncated License Request: the server random is cut short.
        let truncated = license_message(license::MSG_LICENSE_REQUEST, &[0x5A; 10]);
        let actions = sm.process(Event::Received(&server_io_frame(&truncated)));
        assert!(
            matches!(
                actions.as_slice(),
                [Action::FailWith(ConnectError::Decode(_))]
            ),
            "got {actions:?}"
        );
    }

    // ---- A server's Disconnect Provider Ultimatum during the connect (#607)

    /// The frame #607 captured from xrdp: TPKT + X.224 DT + an ultimatum with `reason` 3
    /// (`RN_USER_REQUESTED`).
    const ULTIMATUM_FRAME: [u8; 9] = [0x03, 0x00, 0x00, 0x09, 0x02, 0xF0, 0x80, 0x21, 0x80];

    /// A machine waiting in each of the six stages whose frames carry MCS, with the label
    /// `stage()` reports there.
    fn each_mcs_stage() -> Vec<(&'static str, ConnectStateMachine)> {
        let attaching = {
            let mut sm = awaiting_connect_response(config());
            let actions = sm.process(Event::Received(&connect_response(false, vec![1004, 1005])));
            assert!(
                matches!(
                    actions.as_slice(),
                    [Action::WriteBytes(_), Action::WriteBytes(_)]
                ),
                "Erect Domain + Attach User: {actions:?}"
            );
            sm
        };
        vec![
            ("capability-exchange", awaiting_connect_response(config())),
            ("capability-exchange", attaching),
            ("capability-exchange", joining_channels()),
            ("capability-exchange", licensing()),
            ("capability-exchange", capability_waiting()),
            ("activation", finalizing()),
        ]
    }

    #[test]
    fn an_ultimatum_in_each_mcs_stage_ends_the_connect_with_its_reason() {
        for (i, (label, mut sm)) in each_mcs_stage().into_iter().enumerate() {
            assert_eq!(sm.stage(), label, "stage #{i} is live before the frame");
            let actions = sm.process(Event::Received(&ULTIMATUM_FRAME));
            assert_eq!(
                actions,
                vec![Action::FailWith(ConnectError::ProviderUltimatum {
                    reason: 3
                })],
                "stage #{i}"
            );
            assert_eq!(
                sm.stage(),
                label,
                "stage #{i} keeps naming the failing stage"
            );
            assert_eq!(
                sm.process(Event::Received(&ULTIMATUM_FRAME)),
                vec![Action::FailWith(ConnectError::UnexpectedEvent {
                    stage: label,
                    event: EventKind::Received,
                })],
                "stage #{i} is terminal"
            );
        }
    }

    #[test]
    fn the_ultimatum_reason_is_read_from_the_frame() {
        // reason 4 (RN_CHANNEL_PURGED) = 0b100: CHOICE byte 0x20 | 0b10, next byte's MSB 0.
        let frame = [0x03, 0x00, 0x00, 0x09, 0x02, 0xF0, 0x80, 0x22, 0x00];
        for (i, (_, mut sm)) in each_mcs_stage().into_iter().enumerate() {
            assert_eq!(
                sm.process(Event::Received(&frame)),
                vec![Action::FailWith(ConnectError::ProviderUltimatum {
                    reason: 4
                })],
                "stage #{i}"
            );
        }
    }

    #[test]
    fn a_truncated_ultimatum_stays_a_decode_error() {
        // The ultimatum CHOICE with the byte carrying the reason's low bit cut off.
        let frame = frame_mcs(&[0x21]);
        for (i, (_, mut sm)) in each_mcs_stage().into_iter().enumerate() {
            let actions = sm.process(Event::Received(&frame));
            assert!(
                matches!(
                    actions.as_slice(),
                    [Action::FailWith(ConnectError::Decode(_))]
                ),
                "stage #{i}: {actions:?}"
            );
        }
    }

    #[test]
    fn a_frame_that_is_neither_the_ultimatum_nor_the_expected_pdu_stays_a_decode_error() {
        // DomainMCSPDU CHOICE 0 (plumbDomainIndication): no stage expects it.
        let frame = frame_mcs(&[0x00, 0x00, 0x00]);
        for (i, (_, mut sm)) in each_mcs_stage().into_iter().enumerate() {
            let actions = sm.process(Event::Received(&frame));
            assert!(
                matches!(
                    actions.as_slice(),
                    [Action::FailWith(ConnectError::Decode(_))]
                ),
                "stage #{i}: {actions:?}"
            );
        }
    }

    #[test]
    fn an_ultimatum_during_x224_negotiation_stays_a_decode_error() {
        // That stage reads a Connection Confirm, not MCS.
        let mut sm = negotiating();
        let actions = sm.process(Event::Received(&ULTIMATUM_FRAME));
        assert!(
            matches!(
                actions.as_slice(),
                [Action::FailWith(ConnectError::Decode(_))]
            ),
            "{actions:?}"
        );
        assert_eq!(sm.stage(), "x224-negotiate");
    }

    // ---- A server's X.224 Disconnect Request during the connect (#631)

    /// TPKT + an X.224 Disconnect Request TPDU (X.224 13.5) with `reason` and no variable part.
    fn disconnect_request_frame(reason: u8) -> Vec<u8> {
        tpkt::encode(&[0x06, 0x80, 0x00, 0x00, 0x00, 0x00, reason]).unwrap()
    }

    #[test]
    fn a_disconnect_request_in_each_mcs_stage_ends_the_connect_with_its_reason() {
        // 0x80 is a class 1-4 reason ("normal disconnect initiated by session entity"), 0x01 a
        // reason for all classes ("congestion at TSAP"); both are kept raw.
        for reason in [0x80, 0x01] {
            let frame = disconnect_request_frame(reason);
            for (i, (label, mut sm)) in each_mcs_stage().into_iter().enumerate() {
                assert_eq!(sm.stage(), label, "stage #{i} is live before the frame");
                assert_eq!(
                    sm.process(Event::Received(&frame)),
                    vec![Action::FailWith(ConnectError::DisconnectRequest { reason })],
                    "stage #{i}, reason {reason:#x}"
                );
                assert_eq!(
                    sm.stage(),
                    label,
                    "stage #{i} keeps naming the failing stage"
                );
                assert_eq!(
                    sm.process(Event::Received(&frame)),
                    vec![Action::FailWith(ConnectError::UnexpectedEvent {
                        stage: label,
                        event: EventKind::Received,
                    })],
                    "stage #{i} is terminal"
                );
            }
        }
    }

    #[test]
    fn a_disconnect_request_with_a_variable_part_still_ends_the_connect() {
        // Additional-information parameter (X.224 13.5.4 a) in the variable part.
        let frame = tpkt::encode(&[
            0x0A, 0x80, 0x00, 0x00, 0x00, 0x00, 0x85, 0xE0, 0x02, 0xAA, 0xBB,
        ])
        .unwrap();
        for (i, (_, mut sm)) in each_mcs_stage().into_iter().enumerate() {
            assert_eq!(
                sm.process(Event::Received(&frame)),
                vec![Action::FailWith(ConnectError::DisconnectRequest {
                    reason: 0x85
                })],
                "stage #{i}"
            );
        }
    }

    #[test]
    fn a_truncated_disconnect_request_stays_a_decode_error() {
        // LI declares six header bytes; the reason octet is missing.
        let frame = tpkt::encode(&[0x06, 0x80, 0x00, 0x00, 0x00, 0x00]).unwrap();
        for (i, (_, mut sm)) in each_mcs_stage().into_iter().enumerate() {
            let actions = sm.process(Event::Received(&frame));
            assert!(
                matches!(
                    actions.as_slice(),
                    [Action::FailWith(ConnectError::Decode(_))]
                ),
                "stage #{i}: {actions:?}"
            );
        }
    }

    #[test]
    fn other_non_data_tpdus_stay_a_decode_error() {
        // Disconnect Confirm (0xC0) and Connection Confirm (0xD0): neither is a Data TPDU.
        for tpdu in [
            [0x06, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x80],
            [0x06, 0xD0, 0x00, 0x00, 0x00, 0x00, 0x00],
        ] {
            let frame = tpkt::encode(&tpdu).unwrap();
            for (i, (_, mut sm)) in each_mcs_stage().into_iter().enumerate() {
                let actions = sm.process(Event::Received(&frame));
                assert!(
                    matches!(
                        actions.as_slice(),
                        [Action::FailWith(ConnectError::Decode(_))]
                    ),
                    "stage #{i}, code {:#x}: {actions:?}",
                    tpdu[1]
                );
            }
        }
    }

    #[test]
    fn a_disconnect_request_in_place_of_the_connection_confirm_ends_the_connect() {
        // X.224 6.6.3: a responder refusing the connection answers the CR-TPDU with a DR-TPDU.
        // Two of the reasons X.224 13.5.3 d) gives for all classes: 0x02 "session entity not
        // attached to TSAP" and 0x01 "congestion at TSAP"; both are kept raw.
        for reason in [0x02, 0x01] {
            let frame = disconnect_request_frame(reason);
            let mut sm = negotiating();
            assert_eq!(sm.stage(), "x224-negotiate");
            assert_eq!(
                sm.process(Event::Received(&frame)),
                vec![Action::FailWith(ConnectError::DisconnectRequest { reason })],
                "reason {reason:#x}"
            );
            assert_eq!(sm.stage(), "x224-negotiate");
            assert_eq!(
                sm.process(Event::Received(&frame)),
                vec![Action::FailWith(ConnectError::UnexpectedEvent {
                    stage: "x224-negotiate",
                    event: EventKind::Received,
                })],
                "reason {reason:#x}: terminal"
            );
        }
    }

    #[test]
    fn a_truncated_or_unexpected_tpdu_in_place_of_the_connection_confirm_stays_a_decode_error() {
        // A Disconnect Request missing its reason octet, and a Disconnect Confirm (0xC0).
        for tpdu in [
            &[0x06, 0x80, 0x00, 0x00, 0x00, 0x00][..],
            &[0x06, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x80][..],
        ] {
            let mut sm = negotiating();
            let actions = sm.process(Event::Received(&tpkt::encode(tpdu).unwrap()));
            assert!(
                matches!(
                    actions.as_slice(),
                    [Action::FailWith(ConnectError::Decode(_))]
                ),
                "{tpdu:02x?}: {actions:?}"
            );
            assert_eq!(sm.stage(), "x224-negotiate");
        }
    }

    // ---- Standard RDP Security (ADR-0020)

    /// `[MS-RDPBCGR]` 2.2.1.13.2.1: a Confirm Active's fixed part, `shareControlHeader` (6),
    /// `shareId` (4), `originatorId`, `lengthSourceDescriptor` and `lengthCombinedCapabilities`
    /// (2 each), the core's 8-byte `sourceDescriptor` `"justrdp\0"`, `numberCapabilities` and
    /// `pad2Octets` (2 each), ahead of the sets.
    const CONFIRM_ACTIVE_FIXED: usize = 6 + 4 + 2 + 2 + 2 + 8 + 2 + 2;

    fn set_len(set: &CapabilitySet) -> usize {
        let mut out = Vec::new();
        set.encode(&mut out).unwrap();
        out.len()
    }

    pub(crate) fn capabilities_with_confirm_active_of(len: usize) -> Vec<CapabilitySet> {
        let mut caps = capability::default_client_capabilities(&core_for_caps());
        let sound = CapabilitySet::Sound(capability::SoundCapabilitySet {
            sound_flags: capability::SOUND_FLAG_BEEPS,
        });
        let codec = capability::BitmapCodec {
            guid: capability::CODEC_GUID_NSCODEC,
            id: capability::CODEC_ID_NSCODEC,
            properties: capability::NsCodecProperties {
                allow_dynamic_fidelity: true,
                allow_subsampling: true,
                color_loss_level: 3,
            }
            .encode(),
        };
        let codecs = |n| {
            CapabilitySet::BitmapCodecs(capability::BitmapCodecsCapabilitySet {
                codecs: vec![codec.clone(); n],
            })
        };
        let full = set_len(&codecs(capability::MAX_BITMAP_CODECS));
        let (header, per_codec) = (
            set_len(&codecs(0)),
            set_len(&codecs(1)) - set_len(&codecs(0)),
        );
        let sound_len = set_len(&sound);
        let mut gap = len - CONFIRM_ACTIVE_FIXED - caps.iter().map(set_len).sum::<usize>();
        while gap > full {
            caps.push(codecs(capability::MAX_BITMAP_CODECS));
            gap -= full;
        }
        let (sounds, sets, n) = (0..per_codec)
            .flat_map(|s| (0..=2).map(move |j| (s, j)))
            .find_map(|(s, j)| {
                let rest = gap.checked_sub(s * sound_len + j * header)?;
                let n = rest / per_codec;
                (rest % per_codec == 0 && n <= j * capability::MAX_BITMAP_CODECS)
                    .then_some((s, j, n))
            })
            .expect("Sound sets and up to two Bitmap Codecs sets reach every length");
        for k in 0..sets {
            caps.push(codecs(n / sets + usize::from(k < n % sets)));
        }
        caps.extend(std::iter::repeat_n(sound, sounds));
        caps
    }

    pub(crate) fn units(units: usize) -> String {
        "\u{AC00}".repeat(units)
    }

    fn largest_config(mut config: ConnectConfig, security_header: usize) -> ConnectConfig {
        let info = &mut config.client_info;
        for string in [
            &mut info.domain,
            &mut info.username,
            &mut info.alternate_shell,
            &mut info.work_dir,
            &mut info.client_dir,
        ] {
            *string = units((512 - 2) / 2);
        }
        info.client_address = units((80 - 2) / 2);
        config.core.client_name = units(15);
        config.channels = (0..31)
            .map(|i| ChannelDef::new(&format!("ch{i}"), CHANNEL_OPTION_INITIALIZED).unwrap())
            .collect();
        config.capabilities = capabilities_with_confirm_active_of(0x7FFF - security_header);
        config
    }

    #[test]
    fn the_largest_accepted_config_goes_out_through_every_host_sized_send() {
        let config = largest_config(config(), 0);
        let username = config.client_info.username.clone();
        let ids: Vec<u16> = (1004..1004 + 31).collect();
        let mut sm = awaiting_connect_response(config);
        sm.process(Event::Received(&connect_response(false, ids.clone())));
        let joins = sm.process(Event::Received(&attach_user_confirm(1007)));
        assert_eq!(joins.len(), 2 + 31, "user + io + 31 static channel joins");
        let mut batch = Vec::new();
        for id in [1007, 1003].into_iter().chain(ids) {
            batch.extend_from_slice(&channel_join_confirm(1007, id, 0));
        }
        let actions = sm.process(Event::Received(&batch));
        let [Action::WriteBytes(info), Action::McsConnected { .. }] = actions.as_slice() else {
            panic!("expected the Client Info write, got {actions:?}");
        };
        let sent = client_info::ClientInfo::decode(&client_user_data(info)).unwrap();
        assert_eq!(sent.username, username, "sent whole");

        let actions = sm.process(Event::Received(&server_io_frame(&server_license_request())));
        let [Action::WriteBytes(request)] = actions.as_slice() else {
            panic!("expected the New License Request, got {actions:?}");
        };
        let user_data = client_user_data(request);
        let mut name = username.into_bytes();
        name.push(0);
        assert!(
            user_data.windows(name.len()).any(|window| window == name),
            "the user name rides the New License Request whole"
        );

        let alert = license_alert(license::STATUS_VALID_CLIENT);
        assert!(
            sm.process(Event::Received(&server_io_frame(&alert)))
                .is_empty()
        );
        let actions = sm.process(Event::Received(&server_io_frame(&server_demand_active(
            1920, 1080,
        ))));
        let Some(Action::WriteBytes(confirm)) = actions.first() else {
            panic!("expected the Confirm Active, got {actions:?}");
        };
        assert_eq!(client_user_data(confirm).len(), 0x7FFF);
        assert_eq!(
            actions.len(),
            5,
            "Confirm Active and the finalization batch"
        );
    }

    const STANDARD_RANDOM: [u8; 32] = [0x44; 32];

    fn standard_config() -> ConnectConfig {
        let mut config = config();
        config.requested = SecurityProtocol::from_bits(0);
        config.security.encryption_methods = 0x02;
        config.standard_security = Some(ClientRandom::new(STANDARD_RANDOM));
        config
    }

    /// The server's view of [`standard_config`]'s session: it decrypts what the client protects.
    fn standard_peer() -> StandardSecurity {
        StandardSecurity::new(
            EncryptionMethod::Rc4Bit128,
            EncryptionLevel::ClientCompatible,
            &ClientRandom::new(STANDARD_RANDOM),
            &SERVER_RANDOM,
        )
        .unwrap()
        .into_server_peer()
    }

    /// A Connect-Response selecting `method` and `level`, whose certificate holds [`TEST_MODULUS`].
    fn standard_connect_response(method: u32, level: u32) -> Vec<u8> {
        connect_response_with(0, standard_server_blocks(method, level))
    }

    fn standard_server_blocks(method: u32, level: u32) -> gcc::ServerGccBlocks {
        gcc::ServerGccBlocks {
            core: gcc::ServerCoreData {
                version: RDP_VERSION_10_12,
                client_requested_protocols: None,
                early_capability_flags: None,
            },
            network: gcc::ServerNetworkData {
                io_channel: 1003,
                channel_ids: vec![1004, 1005],
            },
            security: gcc::ServerSecurityData {
                encryption_method: method,
                encryption_level: level,
                server_random: SERVER_RANDOM.to_vec(),
                server_certificate: proprietary_cert(),
            },
            message_channel_id: None,
            multi_transport_flags: None,
        }
    }

    /// `encryptionMethod` and `encryptionLevel` wire values ([MS-RDPBCGR] 2.2.1.4.3).
    const METHOD_40BIT: u32 = 0x01;
    const METHOD_128BIT: u32 = 0x02;
    const METHOD_FIPS: u32 = 0x10;
    const LEVEL_NONE: u32 = 0;
    const LEVEL_LOW: u32 = 1;
    const LEVEL_CLIENT_COMPATIBLE: u32 = 2;
    const LEVEL_FIPS: u32 = 4;

    #[test]
    fn standard_connect_response_writes_ironrdps_bytes() {
        use iron_gcc::{EncryptionLevel as Level, EncryptionMethod as Method};
        for (method, level, iron_method, iron_level) in [
            (
                METHOD_128BIT,
                LEVEL_CLIENT_COMPATIBLE,
                Method::BIT_128,
                Level::ClientCompatible,
            ),
            (METHOD_FIPS, LEVEL_FIPS, Method::FIPS, Level::Fips),
            (METHOD_128BIT, LEVEL_NONE, Method::BIT_128, Level::None),
            (METHOD_40BIT, LEVEL_LOW, Method::BIT_40, Level::Low),
        ] {
            assert_eq!(
                standard_connect_response(method, level),
                iron_connect_response_frame(
                    None,
                    None,
                    vec![1004, 1005],
                    iron_gcc::ServerSecurityData {
                        encryption_method: iron_method,
                        encryption_level: iron_level,
                        server_random: Some(SERVER_RANDOM),
                        server_cert: proprietary_cert(),
                    }
                ),
                "method {method:#x}, level {level}"
            );
        }
    }

    /// A machine that asked for Standard RDP Security and whose Connect-Initial is out.
    fn standard_awaiting_connect_response(config: ConnectConfig) -> ConnectStateMachine {
        standard_confirmed(negotiating_with(config))
    }

    fn standard_confirmed(mut sm: ConnectStateMachine) -> ConnectStateMachine {
        let actions = sm.process(Event::Received(&connection_confirm(
            SecurityProtocol::from_bits(0),
        )));
        assert!(
            matches!(actions.as_slice(), [Action::WriteBytes(_)]),
            "no TLS upgrade: {actions:?}"
        );
        sm
    }

    /// The `userData` of a client MCS Send Data Request frame.
    fn client_user_data(frame: &[u8]) -> Vec<u8> {
        let parsed: IronX224<iron_mcs::McsMessage<'_>> = ironrdp_pdu::decode(frame).unwrap();
        let iron_mcs::McsMessage::SendDataRequest(request) = parsed.0 else {
            panic!("expected a SendDataRequest");
        };
        request.user_data.into_owned()
    }

    /// Through the channel join: returns the machine and the actions the last confirm produced.
    fn standard_joined() -> (ConnectStateMachine, Vec<Action>) {
        standard_joined_with(standard_config())
    }

    fn standard_joined_with(config: ConnectConfig) -> (ConnectStateMachine, Vec<Action>) {
        standard_joined_from(negotiating_with(config), None)
    }

    /// A `negotiating` machine through the channel join, on a server that names
    /// `message_channel_id`.
    fn standard_joined_from(
        sm: ConnectStateMachine,
        message_channel_id: Option<u16>,
    ) -> (ConnectStateMachine, Vec<Action>) {
        let mut sm = standard_confirmed(sm);
        let actions = sm.process(Event::Received(&connect_response_with(
            0,
            gcc::ServerGccBlocks {
                message_channel_id,
                ..standard_server_blocks(METHOD_128BIT, LEVEL_CLIENT_COMPATIBLE)
            },
        )));
        assert_eq!(actions.len(), 3, "{actions:?}");
        let Action::ServerCertificate { certificate } = &actions[0] else {
            panic!("the certificate goes first, ahead of every later write: {actions:?}");
        };
        assert_eq!(certificate, &proprietary_cert());
        sm.process(Event::Received(&attach_user_confirm(1007)));
        let mut last = Vec::new();
        for id in [1007, 1003]
            .into_iter()
            .chain(message_channel_id)
            .chain([1004, 1005])
        {
            last = sm.process(Event::Received(&channel_join_confirm(1007, id, 0)));
        }
        (sm, last)
    }

    #[test]
    fn a_host_that_opted_in_requests_protocol_rdp_alone() {
        let mut sm = ConnectStateMachine::new(standard_config()).unwrap();
        sm.start();
        let actions = sm.process(Event::Connected);
        let [Action::WriteBytes(request)] = actions.as_slice() else {
            panic!("expected the Connection Request");
        };
        // rdpNegData's requestedProtocols, the request's last four bytes.
        assert_eq!(&request[request.len() - 4..], [0, 0, 0, 0]);
    }

    #[test]
    fn a_host_that_opted_in_is_not_given_tls_instead() {
        let mut sm = negotiating_with(standard_config());
        let actions = sm.process(Event::Received(&connection_confirm(SecurityProtocol::SSL)));
        assert_eq!(
            actions,
            vec![Action::FailWith(ConnectError::UnsupportedProtocol(
                SecurityProtocol::SSL
            ))]
        );
    }

    /// `[MS-RDPBCGR]` 3.2.5.3.10: the Security Exchange PDU, with the client random encrypted to
    /// the certificate's key, then the Client Info PDU under the session keys.
    #[test]
    fn the_security_exchange_precedes_an_encrypted_client_info() {
        let (_, actions) = standard_joined();
        let [
            Action::WriteBytes(exchange),
            Action::WriteBytes(info),
            Action::McsConnected { .. },
        ] = actions.as_slice()
        else {
            panic!("{actions:?}");
        };
        let key = license::RsaPublicKey {
            modulus: TEST_MODULUS.to_vec(),
            exponent: 65537,
        };
        let encrypted = encrypt_client_random(&ClientRandom::new(STANDARD_RANDOM), &key).unwrap();
        assert_eq!(
            **exchange,
            frame_io(&client_info::encode_security_exchange(&encrypted).unwrap())
        );

        let pdu = standard_peer()
            .unprotect_slow_path(&client_user_data(info))
            .unwrap();
        assert_eq!(
            pdu.flags,
            client_info::SEC_INFO_PKT | client_info::SEC_ENCRYPT
        );
        let username: Vec<u8> = "sm-user"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        assert!(
            pdu.payload.windows(username.len()).any(|w| w == username),
            "the Client Info body decrypts"
        );
    }

    /// Licensing and activation under the session keys, end to end, and the state handed on.
    #[test]
    fn a_standard_security_connect_reaches_session_active() {
        let (mut sm, _) = standard_joined();
        let mut peer = standard_peer();
        // The Client Info PDU advanced the client's outbound cipher; keep the peer in step.
        let (_, joined) = standard_joined();
        let Action::WriteBytes(info) = &joined[1] else {
            panic!("{joined:?}");
        };
        peer.unprotect_slow_path(&client_user_data(info)).unwrap();

        let alert = license_alert(license::STATUS_VALID_CLIENT);
        let actions = sm.process(Event::Received(&server_io_frame(
            &peer.protect_slow_path(client_info::SEC_LICENSE_PKT, &alert[4..]),
        )));
        assert!(actions.is_empty(), "{actions:?}");

        let actions = sm.process(Event::Received(&server_io_frame(
            &peer.protect_slow_path(0, &server_demand_active(1920, 1080)),
        )));
        let expected = expected_confirm_and_batch(1920, 1080);
        assert_eq!(actions.len(), expected.len());
        for (action, expected) in actions.iter().zip(&expected) {
            let (Action::WriteBytes(frame), Action::WriteBytes(want)) = (action, expected) else {
                panic!("{action:?}");
            };
            let pdu = peer.unprotect_slow_path(&client_user_data(frame)).unwrap();
            assert_eq!(
                pdu.flags,
                client_info::SEC_ENCRYPT,
                "no salt was advertised"
            );
            assert_eq!(frame_io(&pdu.payload), **want);
        }

        for (pdu_type2, body) in [
            (
                share::PDU_TYPE2_SYNCHRONIZE,
                finalization::Synchronize { target_user: 1007 }.encode(),
            ),
            (
                share::PDU_TYPE2_CONTROL,
                finalization::Control {
                    action: finalization::CTRLACTION_COOPERATE,
                    grant_id: 0,
                    control_id: 0,
                }
                .encode(),
            ),
            (
                share::PDU_TYPE2_CONTROL,
                finalization::Control {
                    action: finalization::CTRLACTION_GRANTED_CONTROL,
                    grant_id: 1007,
                    control_id: 1002,
                }
                .encode(),
            ),
        ] {
            let actions = sm.process(Event::Received(&server_io_frame(
                &peer.protect_slow_path(0, &server_share_data(pdu_type2, &body)),
            )));
            assert!(actions.is_empty(), "{actions:?}");
        }
        let actions = sm.process(Event::Received(&server_io_frame(&peer.protect_slow_path(
            0,
            &server_share_data(share::PDU_TYPE2_FONT_MAP, &[0, 0, 0, 0, 3, 0, 4, 0]),
        ))));
        assert!(
            matches!(actions.as_slice(), [Action::SessionActive { .. }]),
            "{actions:?}"
        );

        // The session continues both ciphers where the connect left them.
        let mut security = sm.take_standard_security().expect("handed over once");
        let (signature, ciphertext) = peer.protect(b"next", false);
        assert_eq!(
            security.unprotect(&signature, &ciphertext, false).unwrap(),
            b"next"
        );
        assert!(sm.take_standard_security().is_none());
    }

    #[test]
    fn the_largest_accepted_confirm_active_fits_under_standard_security() {
        let mut config = standard_config();
        config.capabilities = capabilities_with_confirm_active_of(0x7FFF - 12);
        let (mut sm, joined) = standard_joined_with(config);
        let mut peer = standard_peer();
        let Action::WriteBytes(info) = &joined[1] else {
            panic!("{joined:?}");
        };
        peer.unprotect_slow_path(&client_user_data(info)).unwrap();
        let alert = license_alert(license::STATUS_VALID_CLIENT);
        let actions = sm.process(Event::Received(&server_io_frame(
            &peer.protect_slow_path(client_info::SEC_LICENSE_PKT, &alert[4..]),
        )));
        assert!(actions.is_empty(), "{actions:?}");
        let actions = sm.process(Event::Received(&server_io_frame(
            &peer.protect_slow_path(0, &server_demand_active(1920, 1080)),
        )));
        let Some(Action::WriteBytes(confirm)) = actions.first() else {
            panic!("expected the Confirm Active, got {actions:?}");
        };
        let user_data = client_user_data(confirm);
        assert_eq!(user_data.len(), 0x7FFF);
        let pdu = peer.unprotect_slow_path(&user_data).unwrap();
        assert_eq!(pdu.payload.len(), 0x7FFF - 12);
    }

    /// `[MS-RDPBCGR]` 5.3.6.1.1: the MAC is salted once both sides have advertised it, and only
    /// then.
    #[test]
    fn the_outbound_mac_is_salted_only_when_both_sides_advertised_it() {
        let salted_set = || {
            CapabilitySet::General(capability::GeneralCapabilitySet {
                os_major_type: 1,
                os_minor_type: 3,
                extra_flags: capability::GENERAL_ENC_SALTED_CHECKSUM,
                refresh_rect_support: 0,
                suppress_output_support: 0,
            })
        };
        for (client, server, expected) in [
            (false, false, false),
            (true, false, false),
            (false, true, false),
            (true, true, true),
        ] {
            let mut config = standard_config();
            if client {
                config.capabilities.push(salted_set());
            }
            let (mut sm, joined) = standard_joined_with(config);
            let mut peer = standard_peer();
            let Action::WriteBytes(info) = &joined[1] else {
                panic!("{joined:?}");
            };
            let info = peer.unprotect_slow_path(&client_user_data(info)).unwrap();
            assert_eq!(
                info.flags & client_info::SEC_SECURE_CHECKSUM,
                0,
                "nothing is advertised yet when the Client Info PDU goes"
            );
            let alert = license_alert(license::STATUS_VALID_CLIENT);
            sm.process(Event::Received(&server_io_frame(
                &peer.protect_slow_path(client_info::SEC_LICENSE_PKT, &alert[4..]),
            )));
            let extra = if server {
                vec![salted_set()]
            } else {
                Vec::new()
            };
            let actions = sm.process(Event::Received(&server_io_frame(
                &peer.protect_slow_path(0, &server_demand_active_with(1920, 1080, extra)),
            )));
            let Action::WriteBytes(confirm) = &actions[0] else {
                panic!("{actions:?}");
            };
            let pdu = peer
                .unprotect_slow_path(&client_user_data(confirm))
                .unwrap();
            assert_eq!(
                pdu.flags & client_info::SEC_SECURE_CHECKSUM != 0,
                expected,
                "client {client}, server {server}"
            );
        }
    }

    /// Licensing may stay in the clear while it runs. Past it, a PDU flagged as licensing carries
    /// no MAC, so a forged Demand Active wearing the flag is not read.
    #[test]
    fn a_clear_licensing_pdu_is_read_only_while_licensing_runs() {
        let (mut sm, _) = standard_joined();
        let actions = sm.process(Event::Received(&server_io_frame(&license_alert(
            license::STATUS_VALID_CLIENT,
        ))));
        assert!(actions.is_empty(), "{actions:?}");

        let mut forged = Vec::new();
        client_info::encode_basic_security_header(&mut forged, client_info::SEC_LICENSE_PKT);
        forged.extend_from_slice(&server_demand_active(1920, 1080));
        let actions = sm.process(Event::Received(&server_io_frame(&forged)));
        assert!(
            actions.is_empty(),
            "no Confirm Active answers it: {actions:?}"
        );
    }

    #[test]
    fn a_wrong_mac_ends_a_standard_security_connect() {
        let (mut sm, joined) = standard_joined();
        let mut peer = standard_peer();
        let Action::WriteBytes(info) = &joined[1] else {
            panic!("{joined:?}");
        };
        peer.unprotect_slow_path(&client_user_data(info)).unwrap();
        let alert = license_alert(license::STATUS_VALID_CLIENT);
        let mut pdu = peer.protect_slow_path(client_info::SEC_LICENSE_PKT, &alert[4..]);
        pdu[4] ^= 1;
        assert_eq!(
            sm.process(Event::Received(&server_io_frame(&pdu))),
            vec![Action::FailWith(ConnectError::StandardSecurity(
                StandardSecurityError::MacMismatch
            ))]
        );
    }

    #[test]
    fn an_encryption_level_or_method_the_layer_lacks_fails_naming_it() {
        let mut fips = standard_config();
        fips.security.encryption_methods = 0x0B;
        for (method, level, expected) in [
            (
                METHOD_FIPS,
                LEVEL_FIPS,
                ConnectError::StandardSecurity(StandardSecurityError::UnsupportedMethod(0x10)),
            ),
            (
                METHOD_128BIT,
                LEVEL_FIPS,
                ConnectError::StandardSecurity(StandardSecurityError::UnsupportedLevel(4)),
            ),
            (
                METHOD_128BIT,
                LEVEL_NONE,
                ConnectError::StandardSecurity(StandardSecurityError::UnsupportedLevel(0)),
            ),
        ] {
            let mut sm = standard_awaiting_connect_response(fips.clone());
            assert_eq!(
                sm.process(Event::Received(&standard_connect_response(method, level))),
                vec![Action::FailWith(expected)]
            );
        }
    }

    #[test]
    fn a_method_the_client_did_not_offer_is_refused() {
        let mut sm = standard_awaiting_connect_response(standard_config());
        assert_eq!(
            sm.process(Event::Received(&standard_connect_response(
                METHOD_40BIT,
                LEVEL_LOW,
            ))),
            vec![Action::FailWith(
                ConnectError::UnadvertisedEncryptionMethod(0x01)
            )]
        );
    }

    #[test]
    fn a_session_under_tls_has_no_standard_security_to_hand_over() {
        let (mut sm, _) = session_active();
        assert!(sm.take_standard_security().is_none());
    }
}
