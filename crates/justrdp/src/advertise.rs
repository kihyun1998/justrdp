//! What the connect layer may advertise: the allow-lists [`check`] holds a [`ConnectConfig`]
//! against before the connection starts (ADR-0016 Decision 3). The config still reaches the
//! wire verbatim; an advertisement the core cannot honour is refused instead of sent, and so
//! is a correlation id `[MS-RDPBCGR]` 2.2.1.1.2 rules out, a routing token a CR LF ends early, and a
//! routing token, Client Info string, client name, channel list or Confirm Active longer than the
//! wire carries.
//!
//! Every list here names what the core handles, so it grows as the core implements more.

use crate::connect::ConnectConfig;
use justrdp_pdu::capability::{self, CapabilitySet};
use justrdp_pdu::client_info::{self, ClientInfoFlags};
use justrdp_pdu::gcc::{self, ClientEarlyCapabilityFlags};
use justrdp_pdu::nego::{NegRequest, SecurityProtocol};
use justrdp_pdu::{per, x224};
use justrdp_security::standard::SLOW_PATH_HEADER_LEN;

/// The `earlyCapabilityFlags` the core honours.
pub const HONOURED_EARLY_CAPABILITY_FLAGS: ClientEarlyCapabilityFlags =
    ClientEarlyCapabilityFlags::from_bits(
        ClientEarlyCapabilityFlags::SUPPORT_ERR_INFO_PDU.bits()
            | ClientEarlyCapabilityFlags::WANT_32_BPP_SESSION.bits()
            | ClientEarlyCapabilityFlags::STRONG_ASYMMETRIC_KEYS.bits()
            | ClientEarlyCapabilityFlags::RELATIVE_MOUSE_INPUT.bits()
            | ClientEarlyCapabilityFlags::VALID_CONNECTION_TYPE.bits()
            | ClientEarlyCapabilityFlags::SUPPORT_MONITOR_LAYOUT_PDU.bits()
            | ClientEarlyCapabilityFlags::SUPPORT_NET_CHAR_AUTODETECT.bits()
            | ClientEarlyCapabilityFlags::SUPPORT_DYN_VC_GFX_PROTOCOL.bits()
            | ClientEarlyCapabilityFlags::SUPPORT_HEART_BEAT_PDU.bits()
            | ClientEarlyCapabilityFlags::SUPPORT_SKIP_CHANNELJOIN.bits(),
    );

/// The `CompressionTypeMask` values (Client Info `flags` bits 9-12, a value rather than bits)
/// the session decompresses: MPPC 8K and 64K, NCRUSH, XCRUSH.
pub const HONOURED_COMPRESSION_TYPES: [u32; 4] = [0, 1, 2, 3];

/// The GCC `highColorDepth` values the core renders.
pub const HONOURED_HIGH_COLOR_DEPTHS: [u16; 4] = [
    gcc::HIGH_COLOR_DEPTH_8BPP,
    gcc::HIGH_COLOR_DEPTH_15BPP,
    gcc::HIGH_COLOR_DEPTH_16BPP,
    gcc::HIGH_COLOR_DEPTH_24BPP,
];

/// The GCC `postBeta2ColorDepth` values the core renders.
pub const HONOURED_POST_BETA2_COLOR_DEPTHS: [u16; 4] = [
    gcc::COLOR_DEPTH_8BPP,
    gcc::COLOR_DEPTH_15BPP,
    gcc::COLOR_DEPTH_16BPP,
    gcc::COLOR_DEPTH_24BPP,
];

/// The GCC `supportedColorDepths` bits the core honours.
pub const HONOURED_SUPPORTED_COLOR_DEPTHS: u16 = gcc::SUPPORTED_COLOR_DEPTH_24BPP
    | gcc::SUPPORTED_COLOR_DEPTH_16BPP
    | gcc::SUPPORTED_COLOR_DEPTH_15BPP
    | gcc::SUPPORTED_COLOR_DEPTH_32BPP;

/// The Bitmap set's `preferredBitsPerPixel` values the core renders.
pub const HONOURED_BITS_PER_PIXEL: [u16; 5] = [8, 15, 16, 24, 32];

/// The security protocols the core speaks, of those [`ConnectConfig::requested`] can name.
pub const HONOURED_PROTOCOLS: SecurityProtocol = SecurityProtocol::from_bits(
    SecurityProtocol::SSL.bits()
        | SecurityProtocol::HYBRID.bits()
        | SecurityProtocol::RDSTLS.bits()
        | SecurityProtocol::HYBRID_EX.bits(),
);

/// The Client Info `flags` the core honours, `CompressionTypeMask` aside
/// ([`HONOURED_COMPRESSION_TYPES`]).
pub const HONOURED_CLIENT_INFO_FLAGS: ClientInfoFlags = ClientInfoFlags::from_bits(
    ClientInfoFlags::MOUSE.bits()
        | ClientInfoFlags::DISABLE_CTRL_ALT_DEL.bits()
        | ClientInfoFlags::AUTOLOGON.bits()
        | ClientInfoFlags::UNICODE.bits()
        | ClientInfoFlags::MAXIMIZE_SHELL.bits()
        | ClientInfoFlags::LOGON_NOTIFY.bits()
        | ClientInfoFlags::ENABLE_WINDOWS_KEY.bits()
        | ClientInfoFlags::REMOTE_CONSOLE_AUDIO.bits()
        | ClientInfoFlags::FORCE_ENCRYPTED_CS_PDU.bits()
        | ClientInfoFlags::LOGON_ERRORS.bits()
        | ClientInfoFlags::MOUSE_HAS_WHEEL.bits()
        | ClientInfoFlags::PASSWORD_IS_SC_PIN.bits()
        | ClientInfoFlags::NO_AUDIO_PLAYBACK.bits()
        | ClientInfoFlags::USING_SAVED_CREDS.bits()
        | ClientInfoFlags::COMPRESSION.bits()
        | ClientInfoFlags::AUDIO_CAPTURE.bits()
        | ClientInfoFlags::VIDEO_DISABLE.bits(),
);

/// The Client Cluster Data `Flags` the core honours: the session id request, and Server Redirection
/// with its version bits, which [`check`] holds to the versions `[MS-RDPBCGR]` 2.2.1.3.5 names.
/// `REDIRECTED_SMARTCARD` is not among them.
pub const HONOURED_CLUSTER_FLAGS: gcc::ClusterFlags = gcc::ClusterFlags::from_bits(
    gcc::ClusterFlags::REDIRECTED_SESSION_ID_FIELD_VALID.bits()
        | gcc::ClusterFlags::REDIRECTION_SUPPORTED.bits()
        | gcc::ClusterFlags::REDIRECTION_VERSION_MASK.bits(),
);

/// The static channel `options` the core honours.
pub const HONOURED_CHANNEL_OPTIONS: u32 = gcc::CHANNEL_OPTION_INITIALIZED
    | gcc::CHANNEL_OPTION_ENCRYPT_RDP
    | gcc::CHANNEL_OPTION_ENCRYPT_SC
    | gcc::CHANNEL_OPTION_ENCRYPT_CS
    | gcc::CHANNEL_OPTION_PRI_HIGH
    | gcc::CHANNEL_OPTION_PRI_MED
    | gcc::CHANNEL_OPTION_PRI_LOW
    | gcc::CHANNEL_OPTION_SHOW_PROTOCOL
    | gcc::CHANNEL_OPTION_REMOTE_CONTROL_PERSISTENT;

/// The General set's `extraFlags` the core honours.
pub const HONOURED_GENERAL_EXTRA_FLAGS: u16 = capability::GENERAL_FASTPATH_OUTPUT_SUPPORTED
    | capability::GENERAL_LONG_CREDENTIALS_SUPPORTED
    | capability::GENERAL_AUTORECONNECT_SUPPORTED
    | capability::GENERAL_ENC_SALTED_CHECKSUM
    | capability::GENERAL_NO_BITMAP_COMPRESSION_HDR;

/// The Bitmap set's `drawingFlags` the core honours.
pub const HONOURED_DRAWING_FLAGS: u8 = capability::DRAW_ALLOW_DYNAMIC_COLOR_FIDELITY
    | capability::DRAW_ALLOW_COLOR_SUBSAMPLING
    | capability::DRAW_ALLOW_SKIP_ALPHA
    | capability::DRAW_UNUSED_FLAG;

/// The Virtual Channel set's `flags` the core honours.
pub const HONOURED_VIRTUAL_CHANNEL_FLAGS: u32 = capability::VCCAPS_COMPR_CS_8K;

/// The Sound set's `soundFlags` the core honours.
pub const HONOURED_SOUND_FLAGS: u16 = capability::SOUND_FLAG_BEEPS;

/// The Surface Commands set's `cmdFlags` the core honours.
pub const HONOURED_SURFACE_COMMANDS: u32 = capability::SURFCMDS_SET_SURFACE_BITS;

/// The Large Pointer set's `largePointerSupportFlags` the core honours.
pub const HONOURED_LARGE_POINTER_FLAGS: u16 =
    capability::LARGE_POINTER_FLAG_96X96 | capability::LARGE_POINTER_FLAG_384X384;

const LEAST_MAX_REQUEST_SIZE_96X96: u32 = 38_055;
const LEAST_MAX_REQUEST_SIZE_384X384: u32 = 608_299;

/// The `orderSupport` entries the session paints: DstBlt, PatBlt with OpaqueRect (one index),
/// MultiOpaqueRect, Polyline, ScrBlt, MemBlt, Mem3Blt and GlyphIndex (`crate::orders`).
pub const HONOURED_ORDERS: [usize; 8] = [
    capability::ORDER_NEG_INDEX_INDEX,
    capability::ORDER_NEG_DSTBLT_INDEX,
    capability::ORDER_NEG_PATBLT_INDEX,
    capability::ORDER_NEG_MULTIOPAQUERECT_INDEX,
    capability::ORDER_NEG_POLYLINE_INDEX,
    capability::ORDER_NEG_SCRBLT_INDEX,
    capability::ORDER_NEG_MEMBLT_INDEX,
    capability::ORDER_NEG_MEM3BLT_INDEX,
];

/// The Order set's `orderFlags` the core honours: the two the spec makes mandatory, the brush
/// restriction, and the flag saying `orderSupportExFlags` is valid (it is sent as 0). Not
/// `COLORINDEXSUPPORT`, which makes order colours palette indices at any depth.
pub const HONOURED_ORDER_FLAGS: u16 = capability::ORDER_NEGOTIATE_SUPPORT
    | capability::ORDER_ZERO_BOUNDS_DELTAS_SUPPORT
    | 0x0040 // SOLIDPATTERNBRUSHONLY
    | capability::ORDER_FLAGS_EXTRA_FLAGS;

/// The Order set's `orderSupportExFlags` the core honours: Frame Marker (#462). Not Cache Bitmap
/// (Revision 3), which the session does not decode.
pub const HONOURED_ORDER_EX_FLAGS: u16 = capability::ORDERFLAGS_EX_ALTSEC_FRAME_MARKER_SUPPORT;

/// The Revision 2 Bitmap Cache `CacheFlags` the core honours: the waiting list, which the cache
/// keeps as one extra entry per cache, and the promise of a Persistent Key List PDU, which the
/// connect sequence sends from [`ConnectConfig::persistent_bitmaps`].
pub const HONOURED_BITMAP_CACHE_REV2_FLAGS: u16 =
    capability::ALLOW_CACHE_WAITING_LIST_FLAG | capability::PERSISTENT_KEYS_EXPECTED_FLAG;

/// The largest Multifragment Update `MaxRequestSize` the core honours: the session's fast-path
/// reassembly cap at its floor, which no desktop size lowers.
pub const HONOURED_MAX_REQUEST_SIZE: u32 = (1 << 20) + (64 << 10);

/// The most UTF-16 code units a Client Info `Domain`, `UserName`, `AlternateShell`,
/// `WorkingDir` or `clientDir` carries: 512 bytes with the null terminator (`[MS-RDPBCGR]`
/// 2.2.1.11.1.1, 2.2.1.11.1.1.1).
pub const MAX_CLIENT_INFO_STRING_UNITS: usize = 255;

/// The most UTF-16 code units a Client Info `clientAddress` carries: 80 bytes with the null
/// terminator (`[MS-RDPBCGR]` 2.2.1.11.1.1.1).
pub const MAX_CLIENT_ADDRESS_UNITS: usize = 39;

/// The most UTF-16 code units the Client Core Data `clientName` carries (`[MS-RDPBCGR]`
/// 2.2.1.3.2).
pub const MAX_CLIENT_NAME_UNITS: usize = 15;

/// Why a [`ConnectConfig`] cannot be advertised.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectConfigError {
    /// The Standard RDP Security opt-in does not fit the rest of the config (ADR-0020).
    StandardSecurity(&'static str),
    /// [`ConnectConfig::restricted_admin`] is set and [`ConnectConfig::requested`] names neither
    /// `HYBRID` nor `HYBRID_EX`, so no server could select the NLA the mode runs over.
    RestrictedAdminWithoutNla {
        /// The `requested` refused.
        requested: SecurityProtocol,
    },
    /// [`ConnectConfig::requested`] names `RDSTLS` beside a protocol other than `SSL`. The password a
    /// redirected client signs in with over RDSTLS is of no use to another sign-in, so a server
    /// that selected one would end the connect.
    RdstlsBesideAnotherSignIn {
        /// The `requested` refused.
        requested: SecurityProtocol,
    },
    /// [`ConnectConfig::requested`] outside [`HONOURED_PROTOCOLS`]: the refused bits.
    RequestedProtocols(SecurityProtocol),
    /// `earlyCapabilityFlags` outside [`HONOURED_EARLY_CAPABILITY_FLAGS`]: the refused bits.
    EarlyCapabilityFlags(ClientEarlyCapabilityFlags),
    /// Client Info `flags` outside [`HONOURED_CLIENT_INFO_FLAGS`]: the refused bits.
    ClientInfoFlags(ClientInfoFlags),
    /// Client Cluster Data `Flags` outside [`HONOURED_CLUSTER_FLAGS`], or a redirection version that
    /// is no `REDIRECTION_VERSION*` or has no
    /// [`REDIRECTION_SUPPORTED`](gcc::ClusterFlags::REDIRECTION_SUPPORTED) beside it: the refused
    /// bits.
    ClusterFlags(gcc::ClusterFlags),
    /// A [`ConnectConfig::routing_token`] with a CR LF before its end. The server would take the
    /// token as ended there and read what follows as the negotiation request.
    RoutingTokenEndsEarly,
    /// A GCC Client Core Data colour-depth field outside [`HONOURED_HIGH_COLOR_DEPTHS`],
    /// [`HONOURED_POST_BETA2_COLOR_DEPTHS`] or [`HONOURED_SUPPORTED_COLOR_DEPTHS`].
    ColorDepth {
        /// The field name.
        field: &'static str,
        /// The refused value, or for `supportedColorDepths` the refused bits.
        value: u16,
    },
    /// A static channel's `options` outside [`HONOURED_CHANNEL_OPTIONS`].
    ChannelOptions {
        /// The channel name.
        channel: String,
        /// The refused option bits.
        options: u32,
    },
    /// A capability set whose contents invite traffic the core does not handle.
    CapabilitySet {
        /// `capabilitySetType`.
        set_type: u16,
        /// What in it is refused.
        reason: &'static str,
    },
    /// A capability set the core cannot read, and so cannot judge.
    UnreadableCapabilitySet {
        /// `capabilitySetType`.
        set_type: u16,
    },
    /// A [`ConnectConfig::monitor_layout`] the server would refuse, one with no single meaning, or
    /// one of several monitors whose Virtual Desktop the session's framebuffer could not hold.
    MonitorLayout(crate::MonitorLayoutError),
    /// A `correlationId` whose first byte is 0x00 or 0xF4, or with a 0x0D byte
    /// (`[MS-RDPBCGR]` 2.2.1.1.2).
    CorrelationId([u8; 16]),
    /// A [`ConnectConfig::persistent_bitmaps`] or [`SessionConfig::persistent_bitmaps`] entry the
    /// advertised caches cannot hold.
    ///
    /// [`SessionConfig::persistent_bitmaps`]: crate::SessionConfig::persistent_bitmaps
    PersistentBitmap {
        /// Its position in the list.
        index: usize,
        /// Why.
        reason: &'static str,
    },
    /// A [`ConnectConfig`] string written null-terminated holds U+0000, which the server reads as
    /// the string's end: a Client Info string, `core.client_name`, `core.ime_file_name`,
    /// `core.dig_product_id`, a time zone name, or a `channels` name with a byte other than NUL
    /// after a NUL ([`gcc::ChannelDef::name_holds_nul`]).
    Nul {
        /// The [`ConnectConfig`] field.
        field: &'static str,
    },
    /// A [`ConnectConfig`] value, or the [`SessionConfig::capabilities`] a session is built with,
    /// longer than its place on the wire carries.
    ///
    /// [`SessionConfig::capabilities`]: crate::SessionConfig::capabilities
    TooLong {
        /// The [`ConnectConfig`] or [`SessionConfig`](crate::SessionConfig) field.
        field: &'static str,
        /// Its length, in `unit`.
        length: usize,
        /// The most the wire carries, in `unit`.
        maximum: usize,
        /// What `length` and `maximum` count.
        unit: &'static str,
    },
}

impl core::fmt::Display for ConnectConfigError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::StandardSecurity(reason) => write!(f, "Standard RDP Security: {reason}"),
            Self::RestrictedAdminWithoutNla { requested } => write!(
                f,
                "Restricted Admin mode needs HYBRID or HYBRID_EX in `requested`, which is {:#x}",
                requested.bits()
            ),
            Self::RdstlsBesideAnotherSignIn { requested } => write!(
                f,
                "RDSTLS can be requested beside SSL alone, and `requested` is {:#x}",
                requested.bits()
            ),
            Self::RequestedProtocols(bits) => write!(
                f,
                "requested protocols {:#x} cannot be honoured",
                bits.bits()
            ),
            Self::EarlyCapabilityFlags(bits) => write!(
                f,
                "earlyCapabilityFlags {:#06x} cannot be honoured",
                bits.bits()
            ),
            Self::ClientInfoFlags(bits) => {
                write!(
                    f,
                    "Client Info flags {:#010x} cannot be honoured",
                    bits.bits()
                )
            }
            Self::ClusterFlags(bits) => write!(
                f,
                "Client Cluster Data flags {:#010x} cannot be honoured",
                bits.bits()
            ),
            Self::RoutingTokenEndsEarly => {
                write!(f, "routing_token holds a CR LF before its end")
            }
            Self::ColorDepth { field, value } => {
                write!(f, "{field} {value:#06x} cannot be honoured")
            }
            Self::ChannelOptions { channel, options } => write!(
                f,
                "channel {channel:?} options {options:#010x} cannot be honoured"
            ),
            Self::CapabilitySet { set_type, reason } => {
                write!(
                    f,
                    "capability set {set_type:#06x} cannot be honoured: {reason}"
                )
            }
            Self::UnreadableCapabilitySet { set_type } => {
                write!(
                    f,
                    "capability set {set_type:#06x} cannot be read, so it cannot be judged"
                )
            }
            Self::MonitorLayout(why) => write!(f, "Monitor Layout: {why}"),
            Self::CorrelationId(id) => write!(
                f,
                "correlationId {id:02x?} starts with 0x00 or 0xF4 or holds a 0x0D byte"
            ),
            Self::PersistentBitmap { index, reason } => {
                write!(f, "persistent bitmap {index} cannot be cached: {reason}")
            }
            Self::Nul { field } => {
                write!(
                    f,
                    "{field} holds U+0000, which the server reads as the string's end"
                )
            }
            Self::TooLong {
                field,
                length,
                maximum,
                unit,
            } => write!(
                f,
                "{field} is {length} {unit}, past the maximum of {maximum}"
            ),
        }
    }
}

impl core::error::Error for ConnectConfigError {}

/// Refuse a Standard RDP Security opt-in that does not fit the rest of the config, and any of its
/// fields set without the opt-in (ADR-0020).
pub fn check_standard_security(config: &ConnectConfig) -> Result<(), ConnectConfigError> {
    let refuse = |reason| Err(ConnectConfigError::StandardSecurity(reason));
    let methods = config.security.encryption_methods;
    if config.standard_security.is_some() {
        if config.requested.bits() != 0 {
            return refuse("it is requested alone: `requested` must be empty");
        }
        if methods == 0 || methods & !HONOURED_ENCRYPTION_METHODS != 0 {
            return refuse("`encryption_methods` must name 40, 56 or 128 bits and nothing else");
        }
    } else {
        if config.requested.bits() == 0 {
            return refuse("an empty `requested` asks for it without `standard_security`");
        }
        if methods != 0 {
            return refuse("`encryption_methods` is set without `standard_security`");
        }
    }
    if config.security.ext_encryption_methods != 0 {
        return refuse("`ext_encryption_methods` is only for a French-locale legacy client");
    }
    Ok(())
}

fn check_protocols(config: &ConnectConfig) -> Result<(), ConnectConfigError> {
    let refused = config.requested.bits() & !HONOURED_PROTOCOLS.bits();
    if refused != 0 {
        return Err(ConnectConfigError::RequestedProtocols(
            SecurityProtocol::from_bits(refused),
        ));
    }
    Ok(())
}

fn check_rdstls(config: &ConnectConfig) -> Result<(), ConnectConfigError> {
    let requested = config.requested;
    let with_ssl = SecurityProtocol::SSL | SecurityProtocol::RDSTLS;
    if requested.contains(SecurityProtocol::RDSTLS) && !with_ssl.contains(requested) {
        return Err(ConnectConfigError::RdstlsBesideAnotherSignIn { requested });
    }
    Ok(())
}

fn check_restricted_admin(config: &ConnectConfig) -> Result<(), ConnectConfigError> {
    let requested = config.requested;
    let nla = requested.contains(SecurityProtocol::HYBRID)
        || requested.contains(SecurityProtocol::HYBRID_EX);
    if config.restricted_admin && !nla {
        return Err(ConnectConfigError::RestrictedAdminWithoutNla { requested });
    }
    Ok(())
}

/// `ENCRYPTION_METHOD_40BIT | 128BIT | 56BIT`: what `justrdp_security::standard` implements.
pub const HONOURED_ENCRYPTION_METHODS: u32 = 0x01 | 0x02 | 0x08;

/// Refuse the first of `bitmaps` the Revision 2 caches in `capabilities` cannot hold: a cache
/// past the advertised ones or not persistent, pixels that are not `width × height` RGBA or
/// overflow the cache's tile, or, per cache, entries that are not `0..n` in list order within
/// the advertised count and the 65,535 a `totalEntriesCache` field can state.
pub fn check_persistent_bitmaps(
    capabilities: &[CapabilitySet],
    bitmaps: &[crate::PersistentBitmap],
) -> Result<(), ConnectConfigError> {
    let cells = capabilities
        .iter()
        .find_map(|set| match set {
            CapabilitySet::BitmapCacheRev2(c) => Some(c.cells.as_slice()),
            _ => None,
        })
        .unwrap_or_default();
    let mut filled = [0u32; capability::BITMAP_CACHE_REV2_MAX_CELLS];
    for (index, bitmap) in bitmaps.iter().enumerate() {
        let refuse = |reason| Err(ConnectConfigError::PersistentBitmap { index, reason });
        let cache = usize::from(bitmap.cache_id);
        let Some(cell) = cells.get(cache).filter(|cell| cell.persistent) else {
            return refuse("its cache is not an advertised persistent Revision 2 cache");
        };
        let (width, height) = (usize::from(bitmap.width), usize::from(bitmap.height));
        let tile = 16usize << cache;
        if bitmap.rgba.len() != width * height * 4 || width * height > tile * tile {
            return refuse("its pixels are not width x height RGBA within the cache's tile");
        }
        if u32::from(bitmap.cache_index) != filled[cache]
            || filled[cache] >= cell.entries.min(u32::from(u16::MAX))
        {
            return refuse(
                "its cache's entries are not 0..n in list order within the advertised count",
            );
        }
        filled[cache] += 1;
    }
    Ok(())
}

/// Refuse a `correlationId` `[MS-RDPBCGR]` 2.2.1.1.2 rules out: a first byte of 0x00 or 0xF4,
/// or a 0x0D byte anywhere. [`check`] holds [`ConnectConfig::correlation_id`] to it, and an
/// RD Gateway transport holds the id it sends as `RDG-Correlation-Id` to it, since `[MS-TSGU]`
/// 2.2.3.2.2 makes the two the same id.
pub fn check_correlation_id(id: [u8; 16]) -> Result<(), ConnectConfigError> {
    if matches!(id[0], 0x00 | 0xF4) || id.contains(&0x0D) {
        return Err(ConnectConfigError::CorrelationId(id));
    }
    Ok(())
}

fn check_routing_token(config: &ConnectConfig) -> Result<(), ConnectConfigError> {
    let token = config.routing_token.as_deref().unwrap_or_default();
    let unended = token.strip_suffix(b"\r\n").unwrap_or(token);
    if unended.windows(2).any(|pair| pair == b"\r\n") {
        return Err(ConnectConfigError::RoutingTokenEndsEarly);
    }
    let request = NegRequest {
        correlation_id: config.correlation_id,
        ..NegRequest::new(config.requested)
    };
    let request_length = request.encode().len();
    let length = request.encode_after_routing_token(token).len() - request_length;
    let maximum = x224::MAX_VARIABLE_LEN - request_length;
    if length > maximum {
        return Err(ConnectConfigError::TooLong {
            field: "routing_token",
            length,
            maximum,
            unit: "bytes with the CR LF it ends with",
        });
    }
    Ok(())
}

/// Refuse the first advertisement in `config` the core cannot honour, or the first value longer
/// than its place on the wire carries: a Client Info string past its [`MAX_CLIENT_INFO_STRING_UNITS`]
/// or [`MAX_CLIENT_ADDRESS_UNITS`], a `core.client_name` past [`MAX_CLIENT_NAME_UNITS`], a
/// `core.ime_file_name` or `core.dig_product_id` past [`gcc::MAX_CORE_STRING_UNITS`], a time zone
/// name past [`client_info::MAX_TIME_ZONE_NAME_UNITS`], a channel name with no terminator
/// ([`gcc::ChannelDef::name_unterminated`]), more than [`gcc::MAX_STATIC_CHANNELS`] channels, a
/// Bitmap Codecs set with more than [`capability::MAX_BITMAP_CODECS`] codecs, or capability sets
/// whose Confirm Active, with the security header Standard RDP Security adds, is
/// past the 0x7FFF bytes of a Send Data Request's user data; and a Client Info string,
/// `core.client_name`, `core.ime_file_name`, `core.dig_product_id` or time zone name holding
/// U+0000, or a channel name with a byte other than NUL after a NUL, which the server would read
/// as the string's end ([`ConnectConfigError::Nul`]); and a Monitor Layout with no primary or
/// more than one, more than [`gcc::MAX_MONITORS`] monitors, a monitor with no width or height, a
/// desktop scale factor the server would ignore, or a Virtual Desktop past the Client Core Data's
/// 65535 pixels a side, or for more than one monitor under the 200 pixels a side `[MS-RDPBCGR]`
/// 2.2.1.3.6 allows or past the [`crate::framebuffer::MAX_DESKTOP_DIM`] the session's framebuffer
/// holds ([`ConnectConfigError::MonitorLayout`]); and Client Cluster Data `Flags` outside
/// [`HONOURED_CLUSTER_FLAGS`], or a redirection version there that is none of the six or stands without
/// `REDIRECTION_SUPPORTED` ([`ConnectConfigError::ClusterFlags`]); and a
/// [`ConnectConfig::routing_token`] longer than the Connection Request holds, or with a CR LF before
/// its end ([`ConnectConfigError::RoutingTokenEndsEarly`]); and
/// [`ConnectConfig::restricted_admin`] with neither `HYBRID` nor `HYBRID_EX` in
/// [`ConnectConfig::requested`] ([`ConnectConfigError::RestrictedAdminWithoutNla`]); and `RDSTLS` there
/// beside a protocol other than `SSL` ([`ConnectConfigError::RdstlsBesideAnotherSignIn`]), or any
/// protocol outside [`HONOURED_PROTOCOLS`] ([`ConnectConfigError::RequestedProtocols`]).
pub fn check(config: &ConnectConfig) -> Result<(), ConnectConfigError> {
    check_standard_security(config)?;
    check_protocols(config)?;
    check_restricted_admin(config)?;
    check_rdstls(config)?;
    if let Some(id) = config.correlation_id {
        check_correlation_id(id)?;
    }
    let early = config.core.early_capability_flags.bits() & !HONOURED_EARLY_CAPABILITY_FLAGS.bits();
    if early != 0 {
        return Err(ConnectConfigError::EarlyCapabilityFlags(
            ClientEarlyCapabilityFlags::from_bits(early),
        ));
    }
    check_routing_token(config)?;
    if let Some(cluster) = config.cluster {
        let version = cluster.flags.bits() & gcc::ClusterFlags::REDIRECTION_VERSION_MASK.bits();
        let honoured_version = cluster
            .flags
            .contains(gcc::ClusterFlags::REDIRECTION_SUPPORTED)
            && version <= gcc::ClusterFlags::REDIRECTION_VERSION6.bits();
        let refused = cluster.flags.bits() & !HONOURED_CLUSTER_FLAGS.bits()
            | if honoured_version { 0 } else { version };
        if refused != 0 {
            return Err(ConnectConfigError::ClusterFlags(
                gcc::ClusterFlags::from_bits(refused),
            ));
        }
    }
    let type_mask = ClientInfoFlags::COMPRESSION_TYPE_MASK.bits();
    let info = config.client_info.flags.bits() & !HONOURED_CLIENT_INFO_FLAGS.bits() & !type_mask;
    if info != 0 {
        return Err(ConnectConfigError::ClientInfoFlags(
            ClientInfoFlags::from_bits(info),
        ));
    }
    let compression_type = config.client_info.flags.bits() & type_mask;
    if !HONOURED_COMPRESSION_TYPES.contains(&(compression_type >> 9)) {
        return Err(ConnectConfigError::ClientInfoFlags(
            ClientInfoFlags::from_bits(compression_type),
        ));
    }
    check_color_depths(&config.core)?;
    config
        .monitor_layout
        .check()
        .map_err(ConnectConfigError::MonitorLayout)?;
    for channel in &config.channels {
        if channel.name_holds_nul() {
            return Err(ConnectConfigError::Nul { field: "channels" });
        }
        if channel.name_unterminated() {
            return Err(ConnectConfigError::TooLong {
                field: "channels",
                length: channel.name.len(),
                maximum: gcc::MAX_CHANNEL_NAME_CHARS,
                unit: "characters in a channel name",
            });
        }
        let options = channel.options & !HONOURED_CHANNEL_OPTIONS;
        if options != 0 {
            return Err(ConnectConfigError::ChannelOptions {
                channel: channel.name_str().to_string(),
                options,
            });
        }
    }
    config
        .capabilities
        .iter()
        .try_for_each(check_capability_set)?;
    let security_header = if config.standard_security.is_some() {
        SLOW_PATH_HEADER_LEN
    } else {
        0
    };
    check_confirm_active(&config.capabilities, security_header)?;
    check_persistent_bitmaps(&config.capabilities, &config.persistent_bitmaps)?;
    let promised = config.capabilities.iter().any(|set| {
        matches!(set, CapabilitySet::BitmapCacheRev2(c)
            if c.cache_flags & capability::PERSISTENT_KEYS_EXPECTED_FLAG != 0)
    });
    if !config.persistent_bitmaps.is_empty() && !promised {
        return Err(ConnectConfigError::PersistentBitmap {
            index: 0,
            reason: "no Revision 2 set promises the Persistent Key List PDU that would announce it",
        });
    }
    let surface_commands = config
        .capabilities
        .iter()
        .any(|set| matches!(set, CapabilitySet::SurfaceCommands(s) if s.cmd_flags != 0));
    let fastpath_output = config.capabilities.iter().any(|set| {
        matches!(set, CapabilitySet::General(g)
            if g.extra_flags & capability::GENERAL_FASTPATH_OUTPUT_SUPPORTED != 0)
    });
    if surface_commands && !fastpath_output {
        return refuse(
            capability::CAPSET_SURFACE_COMMANDS,
            "surface commands require FASTPATH_OUTPUT_SUPPORTED in the General set (2.2.7.2.9)",
        );
    }
    check_large_pointers(&config.capabilities)?;
    check_orders(&config.capabilities)?;
    check_lengths(config)
}

fn check_lengths(config: &ConnectConfig) -> Result<(), ConnectConfigError> {
    let too_long = |field, length, maximum, unit| {
        Err(ConnectConfigError::TooLong {
            field,
            length,
            maximum,
            unit,
        })
    };
    let info = &config.client_info;
    let fixed_width = [
        (
            "core.client_name",
            &config.core.client_name,
            MAX_CLIENT_NAME_UNITS,
        ),
        (
            "core.ime_file_name",
            &config.core.ime_file_name,
            gcc::MAX_CORE_STRING_UNITS,
        ),
        (
            "core.dig_product_id",
            &config.core.dig_product_id,
            gcc::MAX_CORE_STRING_UNITS,
        ),
        (
            "client_info.timezone.standard_name",
            &info.timezone.standard_name,
            client_info::MAX_TIME_ZONE_NAME_UNITS,
        ),
        (
            "client_info.timezone.daylight_name",
            &info.timezone.daylight_name,
            client_info::MAX_TIME_ZONE_NAME_UNITS,
        ),
    ];
    let variable = [
        (
            "client_info.domain",
            &info.domain,
            MAX_CLIENT_INFO_STRING_UNITS,
        ),
        (
            "client_info.username",
            &info.username,
            MAX_CLIENT_INFO_STRING_UNITS,
        ),
        (
            "client_info.alternate_shell",
            &info.alternate_shell,
            MAX_CLIENT_INFO_STRING_UNITS,
        ),
        (
            "client_info.work_dir",
            &info.work_dir,
            MAX_CLIENT_INFO_STRING_UNITS,
        ),
        (
            "client_info.client_address",
            &info.client_address,
            MAX_CLIENT_ADDRESS_UNITS,
        ),
        (
            "client_info.client_dir",
            &info.client_dir,
            MAX_CLIENT_INFO_STRING_UNITS,
        ),
    ];
    for (field, value, maximum) in variable.into_iter().chain(fixed_width) {
        let length = value.encode_utf16().count();
        if length > maximum {
            return too_long(field, length, maximum, "UTF-16 code units");
        }
    }
    for (field, value, _) in variable.into_iter().chain(fixed_width) {
        if value.contains('\0') {
            return Err(ConnectConfigError::Nul { field });
        }
    }
    if config.channels.len() > gcc::MAX_STATIC_CHANNELS {
        return too_long(
            "channels",
            config.channels.len(),
            gcc::MAX_STATIC_CHANNELS,
            "static channels",
        );
    }
    Ok(())
}

pub(crate) fn check_confirm_active(
    capabilities: &[CapabilitySet],
    security_header: usize,
) -> Result<(), ConnectConfigError> {
    if capabilities.len() > capability::MAX_CAPABILITY_SETS {
        return Err(ConnectConfigError::TooLong {
            field: "capabilities",
            length: capabilities.len(),
            maximum: capability::MAX_CAPABILITY_SETS,
            unit: "capability sets",
        });
    }
    for set in capabilities {
        let past = match set {
            CapabilitySet::BitmapCodecs(c) => (c.codecs.len() > capability::MAX_BITMAP_CODECS)
                .then_some((
                    c.codecs.len(),
                    capability::MAX_BITMAP_CODECS,
                    "codecs in a Bitmap Codecs set",
                )),
            CapabilitySet::BitmapCacheRev2(c)
                if c.cells.len() > capability::BITMAP_CACHE_REV2_MAX_CELLS =>
            {
                Some((
                    c.cells.len(),
                    capability::BITMAP_CACHE_REV2_MAX_CELLS,
                    "caches in a revision 2 Bitmap Cache set",
                ))
            }
            CapabilitySet::BitmapCacheRev2(c) => c
                .cells
                .iter()
                .find(|cell| cell.entries > capability::BITMAP_CACHE_REV2_FIELD_MAX_ENTRIES)
                .map(|cell| {
                    (
                        cell.entries as usize,
                        capability::BITMAP_CACHE_REV2_FIELD_MAX_ENTRIES as usize,
                        "entries in a revision 2 bitmap cache",
                    )
                }),
            _ => None,
        };
        if let Some((length, maximum, unit)) = past {
            return Err(ConnectConfigError::TooLong {
                field: "capabilities",
                length,
                maximum,
                unit,
            });
        }
    }
    let length = security_header
        + crate::connect::confirm_active_pdu_len(capabilities).expect(
            "the sets CapabilitySet::encode refuses for more than their length, Bitmap Codecs \
             past MAX_BITMAP_CODECS and revision 2 Bitmap Cache past its caches or entries, are \
             refused above",
        );
    let maximum = usize::from(per::MAX_LENGTH);
    if length > maximum {
        return Err(ConnectConfigError::TooLong {
            field: "capabilities",
            length,
            maximum,
            unit: "bytes of Confirm Active user data",
        });
    }
    Ok(())
}

/// Refuse a Client Core Data colour-depth field outside its allow-list.
fn check_color_depths(core: &crate::ClientCoreConfig) -> Result<(), ConnectConfigError> {
    let refuse = |field, value| Err(ConnectConfigError::ColorDepth { field, value });
    if !HONOURED_HIGH_COLOR_DEPTHS.contains(&core.high_color_depth) {
        return refuse("highColorDepth", core.high_color_depth);
    }
    if !HONOURED_POST_BETA2_COLOR_DEPTHS.contains(&core.post_beta2_color_depth) {
        return refuse("postBeta2ColorDepth", core.post_beta2_color_depth);
    }
    let supported = core.supported_color_depths & !HONOURED_SUPPORTED_COLOR_DEPTHS;
    if supported != 0 {
        return refuse("supportedColorDepths", supported);
    }
    Ok(())
}

fn check_large_pointers(sets: &[CapabilitySet]) -> Result<(), ConnectConfigError> {
    let flags = sets.iter().fold(0, |flags, set| match set {
        CapabilitySet::LargePointer(l) => flags | l.large_pointer_support_flags,
        _ => flags,
    });
    let least = if flags & capability::LARGE_POINTER_FLAG_384X384 != 0 {
        LEAST_MAX_REQUEST_SIZE_384X384
    } else if flags & capability::LARGE_POINTER_FLAG_96X96 != 0 {
        LEAST_MAX_REQUEST_SIZE_96X96
    } else {
        return Ok(());
    };
    let max_request_size = sets
        .iter()
        .filter_map(|set| match set {
            CapabilitySet::MultifragmentUpdate(m) => Some(m.max_request_size),
            _ => None,
        })
        .min();
    if max_request_size.is_none_or(|size| size < least) {
        return refuse(
            capability::CAPSET_LARGE_POINTER,
            "MaxRequestSize must be at least 38055 for 96x96 pointers and 608299 for 384x384 (2.2.7.2.7)",
        );
    }
    Ok(())
}

/// The rules between the drawing-order sets: what one set promises another must back.
fn check_orders(sets: &[CapabilitySet]) -> Result<(), ConnectConfigError> {
    let support = sets.iter().find_map(|set| match set {
        CapabilitySet::Order(o) => Some(o.order_support),
        _ => None,
    });
    let offscreen = sets.iter().find_map(|set| match set {
        CapabilitySet::OffscreenCache(o) if o.offscreen_support_level != 0 => Some(o),
        _ => None,
    });
    if let Some(o) = offscreen {
        if o.offscreen_support_level != 1 {
            return refuse(
                capability::CAPSET_OFFSCREEN_CACHE,
                "an offscreenSupportLevel other than FALSE and TRUE",
            );
        }
        if !support.is_some_and(|s| s[capability::ORDER_NEG_MEMBLT_INDEX] != 0) {
            return refuse(
                capability::CAPSET_OFFSCREEN_CACHE,
                "an offscreen cache without MemBlt (3.2.5.1.3.1.1)",
            );
        }
    }
    let rev2 = sets.iter().find_map(|set| match set {
        CapabilitySet::BitmapCacheRev2(c) => Some(c),
        _ => None,
    });
    if rev2.is_some()
        && sets
            .iter()
            .any(|set| matches!(set, CapabilitySet::BitmapCache(_)))
    {
        return refuse(
            capability::CAPSET_BITMAP_CACHE_REV2,
            "a client advertises one bitmap cache revision, not both",
        );
    }
    let blts = support.is_some_and(|s| {
        s[capability::ORDER_NEG_MEMBLT_INDEX] != 0 && s[capability::ORDER_NEG_MEM3BLT_INDEX] != 0
    });
    if rev2.is_some_and(|c| c.cells.iter().any(|cell| cell.entries != 0)) && !blts {
        return refuse(
            capability::CAPSET_BITMAP_CACHE_REV2,
            "receiving Cache Bitmap (Revision 2) requires MemBlt and Mem3Blt (2.2.7.1.4.2)",
        );
    }
    let glyphs = sets
        .iter()
        .any(|set| matches!(set, CapabilitySet::GlyphCache(g) if g.glyph_support_level != 0));
    if support.is_some_and(|s| s[capability::ORDER_NEG_INDEX_INDEX] != 0) && !glyphs {
        return refuse(
            capability::CAPSET_ORDER,
            "GlyphIndex draws from a glyph cache, and none is advertised",
        );
    }
    Ok(())
}

/// Whether a Revision 2 cache set asks for more caches than `NumCellCaches` allows, or
/// more entries than the per-cache maxima of [MS-RDPBCGR] 2.2.7.1.4.2.
fn rev2_beyond_maxima(c: &capability::BitmapCacheRev2CapabilitySet) -> bool {
    c.cells.len() > capability::BITMAP_CACHE_REV2_MAX_CELLS
        || c.cells
            .iter()
            .zip(capability::BITMAP_CACHE_REV2_MAX_ENTRIES)
            .any(|(cell, max)| cell.entries > max)
}

/// Refuse a Revision 2 cache set past the 2.2.7.1.4.2 maxima. The connect path runs this
/// per set in [`check_capability_set`]; the session path runs it on the config it is handed,
/// because `Orders::new` allocates one slot per entry before any PDU arrives. Five cells of
/// `0x7FFF_FFFF` entries are a 68 GB request, and that abort is not catchable.
pub(crate) fn check_bitmap_cache_rev2(
    capabilities: &[CapabilitySet],
) -> Result<(), ConnectConfigError> {
    if capabilities
        .iter()
        .any(|set| matches!(set, CapabilitySet::BitmapCacheRev2(c) if rev2_beyond_maxima(c)))
    {
        return refuse(
            capability::CAPSET_BITMAP_CACHE_REV2,
            "more than five caches, or more entries than 2.2.7.1.4.2 allows",
        );
    }
    Ok(())
}

fn refuse(set_type: u16, reason: &'static str) -> Result<(), ConnectConfigError> {
    Err(ConnectConfigError::CapabilitySet { set_type, reason })
}

/// Refuse a capability set whose contents invite traffic the core does not handle.
fn check_capability_set(set: &CapabilitySet) -> Result<(), ConnectConfigError> {
    match set {
        CapabilitySet::General(g) if g.extra_flags & !HONOURED_GENERAL_EXTRA_FLAGS != 0 => refuse(
            capability::CAPSET_GENERAL,
            "extraFlags outside the honoured set",
        ),
        CapabilitySet::Bitmap(b)
            if !HONOURED_BITS_PER_PIXEL.contains(&b.preferred_bits_per_pixel) =>
        {
            refuse(
                capability::CAPSET_BITMAP,
                "preferredBitsPerPixel is a depth no decoder takes",
            )
        }
        CapabilitySet::Bitmap(b) if b.drawing_flags & !HONOURED_DRAWING_FLAGS != 0 => refuse(
            capability::CAPSET_BITMAP,
            "drawingFlags outside the honoured set",
        ),
        CapabilitySet::Order(o)
            if o.order_support
                .iter()
                .enumerate()
                .any(|(index, &order)| order != 0 && !HONOURED_ORDERS.contains(&index)) =>
        {
            refuse(
                capability::CAPSET_ORDER,
                "orderSupport enables a drawing order other than DstBlt, PatBlt, OpaqueRect, MultiOpaqueRect, Polyline, ScrBlt, MemBlt, Mem3Blt and GlyphIndex",
            )
        }
        CapabilitySet::Order(o) if o.order_flags & !HONOURED_ORDER_FLAGS != 0 => refuse(
            capability::CAPSET_ORDER,
            "orderFlags outside the honoured set",
        ),
        CapabilitySet::Order(o) if o.order_support_ex_flags & !HONOURED_ORDER_EX_FLAGS != 0 => {
            refuse(
                capability::CAPSET_ORDER,
                "orderSupportExFlags outside Frame Marker",
            )
        }
        CapabilitySet::BitmapCacheRev2(c)
            if c.cache_flags & !HONOURED_BITMAP_CACHE_REV2_FLAGS != 0 =>
        {
            refuse(
                capability::CAPSET_BITMAP_CACHE_REV2,
                "CacheFlags outside the waiting list: no Persistent Key List PDU is sent",
            )
        }
        CapabilitySet::BitmapCacheRev2(c) => check_bitmap_cache_rev2_set(c),
        CapabilitySet::BitmapCache(c) if c.caches.iter().any(|&(entries, _)| entries != 0) => {
            refuse(
                capability::CAPSET_BITMAP_CACHE,
                "a bitmap cache invites Cache Bitmap orders, which the session skips",
            )
        }
        CapabilitySet::Brush(b) if b.brush_support_level != 0 => refuse(
            capability::CAPSET_BRUSH,
            "a brush level above BRUSH_DEFAULT invites Cache Brush orders",
        ),
        CapabilitySet::GlyphCache(g) if g.glyph_support_level > capability::GLYPH_SUPPORT_FULL => {
            refuse(
                capability::CAPSET_GLYPH_CACHE,
                "GLYPH_SUPPORT_ENCODE invites Cache Glyph (Revision 2), which the session does not decode",
            )
        }
        CapabilitySet::GlyphCache(g) if g.glyph_support_level != 0 && g.frag_cache != 0 => refuse(
            capability::CAPSET_GLYPH_CACHE,
            "a fragment cache invites glyph fragments, which the session does not keep",
        ),
        CapabilitySet::GlyphCache(g)
            if g.glyph_cache
                .iter()
                .any(|&(entries, cell)| entries > 254 || cell > 2048) =>
        {
            refuse(
                capability::CAPSET_GLYPH_CACHE,
                "a glyph cache past 254 entries or 2048-byte cells (2.2.7.1.8.1)",
            )
        }
        CapabilitySet::VirtualChannel(v) if v.flags & !HONOURED_VIRTUAL_CHANNEL_FLAGS != 0 => {
            refuse(
                capability::CAPSET_VIRTUAL_CHANNEL,
                "VCCAPS_COMPR_SC invites compressed channel data, which is refused",
            )
        }
        CapabilitySet::Sound(s) if s.sound_flags & !HONOURED_SOUND_FLAGS != 0 => refuse(
            capability::CAPSET_SOUND,
            "soundFlags outside SOUND_FLAG_BEEPS",
        ),
        CapabilitySet::SurfaceCommands(c) if c.cmd_flags & !HONOURED_SURFACE_COMMANDS != 0 => {
            refuse(
                capability::CAPSET_SURFACE_COMMANDS,
                "cmdFlags outside the honoured set",
            )
        }
        CapabilitySet::MultifragmentUpdate(m) if m.max_request_size > HONOURED_MAX_REQUEST_SIZE => {
            refuse(
                capability::CAPSET_MULTIFRAGMENT_UPDATE,
                "MaxRequestSize above the session's fast-path reassembly cap",
            )
        }
        CapabilitySet::LargePointer(l)
            if l.large_pointer_support_flags & !HONOURED_LARGE_POINTER_FLAGS != 0 =>
        {
            refuse(
                capability::CAPSET_LARGE_POINTER,
                "largePointerSupportFlags outside the honoured set",
            )
        }
        CapabilitySet::BitmapCodecs(c) => c.codecs.iter().try_for_each(check_bitmap_codec),
        CapabilitySet::Unknown { set_type, .. } => {
            Err(ConnectConfigError::UnreadableCapabilitySet {
                set_type: *set_type,
            })
        }
        _ => Ok(()),
    }
}

/// Refuse the first revision 2 Bitmap Cache set in `capabilities` past five caches, or with a
/// cache past the entries [`capability::BITMAP_CACHE_REV2_MAX_ENTRIES`] gives its cache ID
/// (2.2.7.1.4.2).
pub(crate) fn check_bitmap_cache_rev2_entries(
    capabilities: &[CapabilitySet],
) -> Result<(), ConnectConfigError> {
    capabilities.iter().try_for_each(|set| match set {
        CapabilitySet::BitmapCacheRev2(c) => check_bitmap_cache_rev2_set(c),
        _ => Ok(()),
    })
}

fn check_bitmap_cache_rev2_set(
    set: &capability::BitmapCacheRev2CapabilitySet,
) -> Result<(), ConnectConfigError> {
    if set.cells.len() > capability::BITMAP_CACHE_REV2_MAX_CELLS
        || set
            .cells
            .iter()
            .zip(capability::BITMAP_CACHE_REV2_MAX_ENTRIES)
            .any(|(cell, max)| cell.entries > max)
    {
        return refuse(
            capability::CAPSET_BITMAP_CACHE_REV2,
            "more than five caches, or more entries than 2.2.7.1.4.2 allows",
        );
    }
    Ok(())
}

/// Refuse a Bitmap Codecs entry the session cannot decode: only NSCodec, at the codec ID
/// 2.2.7.2.10.1.1 fixes for it, with properties the decoder handles.
fn check_bitmap_codec(codec: &capability::BitmapCodec) -> Result<(), ConnectConfigError> {
    let reason = if codec.guid != capability::CODEC_GUID_NSCODEC {
        "the session decodes NSCodec alone"
    } else if codec.id != capability::CODEC_ID_NSCODEC {
        "NSCodec's codecID must be 1"
    } else if capability::NsCodecProperties::decode(&codec.properties).is_err() {
        "NSCodec properties outside TS_NSCODEC_CAPABILITYSET"
    } else {
        return Ok(());
    };
    refuse(capability::CAPSET_BITMAP_CODECS, reason)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connect::tests::config;
    use justrdp_pdu::capability::{
        BitmapCacheCapabilitySet, BitmapCodec, BitmapCodecsCapabilitySet, BrushCapabilitySet,
        GlyphCacheCapabilitySet, OffscreenCacheCapabilitySet, OrderCapabilitySet,
        SoundCapabilitySet, VirtualChannelCapabilitySet,
    };

    /// 2.2.1.1.2: the first byte of a `correlationId` SHOULD NOT be 0x00 or 0xF4 and no byte
    /// SHOULD be 0x0D. FreeRDP's server fails a Connection Request carrying one.
    #[test]
    fn correlation_ids_the_spec_rules_out_are_refused() {
        let good = [0x11; 16];
        let mut ruled_out = Vec::new();
        for first in [0x00, 0xF4] {
            let mut id = good;
            id[0] = first;
            ruled_out.push(id);
        }
        for at in [0, 7, 15] {
            let mut id = good;
            id[at] = 0x0D;
            ruled_out.push(id);
        }
        for id in ruled_out {
            let mut config = config();
            config.correlation_id = Some(id);
            assert_eq!(
                check(&config),
                Err(ConnectConfigError::CorrelationId(id)),
                "{id:02x?}"
            );
        }
        // Only the first byte is held to 0x00 / 0xF4.
        let mut fine = good;
        fine[1] = 0xF4;
        fine[2] = 0x00;
        for id in [good, fine] {
            let mut config = config();
            config.correlation_id = Some(id);
            assert_eq!(check(&config), Ok(()), "{id:02x?}");
        }
    }

    #[test]
    fn a_host_string_past_its_spec_maximum_is_refused_naming_it() {
        type Field = fn(&mut ConnectConfig) -> &mut String;
        let fields: [(&str, Field, usize); 11] = [
            (
                "client_info.domain",
                |c| &mut c.client_info.domain,
                (512 - 2) / 2,
            ),
            (
                "client_info.username",
                |c| &mut c.client_info.username,
                (512 - 2) / 2,
            ),
            (
                "client_info.alternate_shell",
                |c| &mut c.client_info.alternate_shell,
                (512 - 2) / 2,
            ),
            (
                "client_info.work_dir",
                |c| &mut c.client_info.work_dir,
                (512 - 2) / 2,
            ),
            (
                "client_info.client_address",
                |c| &mut c.client_info.client_address,
                (80 - 2) / 2,
            ),
            (
                "client_info.client_dir",
                |c| &mut c.client_info.client_dir,
                (512 - 2) / 2,
            ),
            ("core.client_name", |c| &mut c.core.client_name, 15),
            (
                "core.ime_file_name",
                |c| &mut c.core.ime_file_name,
                (64 - 2) / 2,
            ),
            (
                "core.dig_product_id",
                |c| &mut c.core.dig_product_id,
                (64 - 2) / 2,
            ),
            (
                "client_info.timezone.standard_name",
                |c| &mut c.client_info.timezone.standard_name,
                (64 - 2) / 2,
            ),
            (
                "client_info.timezone.daylight_name",
                |c| &mut c.client_info.timezone.daylight_name,
                (64 - 2) / 2,
            ),
        ];
        let bmp = |n: usize| "a".repeat(n);
        let paired = |n: usize| "\u{1F600}".repeat(n / 2) + &"a".repeat(n % 2);
        for (name, field, maximum) in fields {
            for string in [bmp, paired] {
                let mut config = config();
                *field(&mut config) = string(maximum);
                assert_eq!(check(&config), Ok(()), "{name} at {maximum}");
                *field(&mut config) = string(maximum + 1);
                assert_eq!(
                    check(&config),
                    Err(ConnectConfigError::TooLong {
                        field: name,
                        length: maximum + 1,
                        maximum,
                        unit: "UTF-16 code units",
                    }),
                    "{name} past {maximum}"
                );
            }
        }
    }

    #[test]
    fn a_null_terminated_string_holding_u0000_is_refused() {
        type Field = fn(&mut ConnectConfig) -> &mut String;
        let fields: [(&str, Field); 11] = [
            ("client_info.domain", |c| &mut c.client_info.domain),
            ("client_info.username", |c| &mut c.client_info.username),
            ("client_info.alternate_shell", |c| {
                &mut c.client_info.alternate_shell
            }),
            ("client_info.work_dir", |c| &mut c.client_info.work_dir),
            ("client_info.client_address", |c| {
                &mut c.client_info.client_address
            }),
            ("client_info.client_dir", |c| &mut c.client_info.client_dir),
            ("core.client_name", |c| &mut c.core.client_name),
            ("core.ime_file_name", |c| &mut c.core.ime_file_name),
            ("core.dig_product_id", |c| &mut c.core.dig_product_id),
            ("client_info.timezone.standard_name", |c| {
                &mut c.client_info.timezone.standard_name
            }),
            ("client_info.timezone.daylight_name", |c| {
                &mut c.client_info.timezone.daylight_name
            }),
        ];
        for (name, field) in fields {
            let mut config = config();
            *field(&mut config) = "a.b".to_string();
            assert_eq!(check(&config), Ok(()), "{name}");
            for string in ["a\0b", "\0", "ab\0"] {
                *field(&mut config) = string.to_string();
                assert_eq!(
                    check(&config),
                    Err(ConnectConfigError::Nul { field: name }),
                    "{name} {string:?}"
                );
            }
        }
    }

    #[test]
    fn more_than_255_bitmap_codecs_are_refused() {
        let codecs = |n: usize| {
            CapabilitySet::BitmapCodecs(BitmapCodecsCapabilitySet {
                codecs: vec![
                    BitmapCodec {
                        guid: capability::CODEC_GUID_NSCODEC,
                        id: capability::CODEC_ID_NSCODEC,
                        properties: vec![0, 0, 1],
                    };
                    n
                ],
            })
        };
        assert_eq!(with_set(codecs(255)), Ok(()));
        assert_eq!(
            with_set(codecs(256)),
            Err(ConnectConfigError::TooLong {
                field: "capabilities",
                length: 256,
                maximum: 255,
                unit: "codecs in a Bitmap Codecs set",
            })
        );
    }

    #[test]
    fn a_channel_name_with_a_byte_after_a_nul_is_refused() {
        let mut config = config();
        config.channels = vec![gcc::ChannelDef {
            name: *b"a\0b\0\0\0\0\0",
            options: gcc::CHANNEL_OPTION_INITIALIZED,
        }];
        assert_eq!(
            check(&config),
            Err(ConnectConfigError::Nul { field: "channels" })
        );
        config.channels = vec![gcc::ChannelDef {
            name: *b"ab\0\0\0\0\0\0",
            options: gcc::CHANNEL_OPTION_INITIALIZED,
        }];
        assert_eq!(check(&config), Ok(()));
    }

    #[test]
    fn a_channel_name_with_no_terminator_is_refused() {
        let mut config = config();
        config.channels = vec![gcc::ChannelDef {
            name: *b"abcdefgh",
            options: gcc::CHANNEL_OPTION_INITIALIZED,
        }];
        assert_eq!(
            check(&config),
            Err(ConnectConfigError::TooLong {
                field: "channels",
                length: 8,
                maximum: 7,
                unit: "characters in a channel name",
            })
        );
        config.channels = vec![gcc::ChannelDef {
            name: *b"abcdefg\0",
            options: gcc::CHANNEL_OPTION_INITIALIZED,
        }];
        assert_eq!(check(&config), Ok(()));
    }

    #[test]
    fn more_than_31_static_channels_are_refused() {
        let channels = |n: usize| {
            (0..n)
                .map(|i| gcc::ChannelDef::new(&format!("ch{i}"), gcc::CHANNEL_OPTION_INITIALIZED))
                .collect::<Result<Vec<_>, _>>()
                .unwrap()
        };
        let mut config = config();
        config.channels = channels(31);
        assert_eq!(check(&config), Ok(()));
        config.channels = channels(32);
        assert_eq!(
            check(&config),
            Err(ConnectConfigError::TooLong {
                field: "channels",
                length: 32,
                maximum: 31,
                unit: "static channels",
            })
        );
    }

    #[test]
    fn more_capability_sets_than_a_confirm_active_reader_reads_are_refused() {
        let mut config = config();
        let filler = CapabilitySet::Sound(capability::SoundCapabilitySet {
            sound_flags: capability::SOUND_FLAG_BEEPS,
        });
        let base = config.capabilities.len();
        config.capabilities.extend(std::iter::repeat_n(
            filler.clone(),
            capability::MAX_CAPABILITY_SETS - base,
        ));
        assert_eq!(check(&config), Ok(()));
        config.capabilities.push(filler);
        assert_eq!(
            check(&config),
            Err(ConnectConfigError::TooLong {
                field: "capabilities",
                length: capability::MAX_CAPABILITY_SETS + 1,
                maximum: capability::MAX_CAPABILITY_SETS,
                unit: "capability sets",
            })
        );
    }

    #[test]
    fn capability_sets_whose_confirm_active_overflows_send_data_are_refused() {
        use crate::connect::tests::capabilities_with_confirm_active_of as sized;
        let refused = |length| {
            Err(ConnectConfigError::TooLong {
                field: "capabilities",
                length,
                maximum: 0x7FFF,
                unit: "bytes of Confirm Active user data",
            })
        };
        let mut tls = config();
        tls.capabilities = sized(0x7FFF);
        assert_eq!(check(&tls), Ok(()));
        tls.capabilities = sized(0x8000);
        assert_eq!(check(&tls), refused(0x8000));
        tls.capabilities = sized(0x1_0000);
        assert_eq!(check(&tls), refused(0x1_0000));
        tls.capabilities = sized(0x1_0020);
        assert_eq!(check(&tls), refused(0x1_0020));

        let mut standard = config();
        standard.requested = justrdp_pdu::nego::SecurityProtocol::from_bits(0);
        standard.security.encryption_methods = 0x02;
        standard.standard_security =
            Some(justrdp_security::standard::ClientRandom::new([0x44; 32]));
        standard.capabilities = sized(0x7FFF - 12);
        assert_eq!(check(&standard), Ok(()));
        standard.capabilities = sized(0x7FFF);
        assert_eq!(check(&standard), refused(0x7FFF + 12));
    }

    /// Issue #357: the shipped defaults — `ClientCoreData::default`, the default capability
    /// sets, and the Client Info flags the adapter's tests send — advertise nothing refused.
    #[test]
    fn the_defaults_pass() {
        let mut config = config();
        assert_eq!(check(&config), Ok(()));
        config.core = crate::ClientCoreConfig::default();
        config.capabilities =
            capability::default_client_capabilities(&gcc::ClientCoreData::default());
        config.client_info.flags = ClientInfoFlags::MOUSE
            | ClientInfoFlags::AUTOLOGON
            | ClientInfoFlags::LOGON_NOTIFY
            | ClientInfoFlags::LOGON_ERRORS
            | ClientInfoFlags::MOUSE_HAS_WHEEL;
        assert_eq!(check(&config), Ok(()));
    }

    /// The machine itself refuses: no machine, so no action and no byte.
    #[test]
    fn the_machine_refuses_an_unhonourable_config() {
        let mut config = config();
        config.client_info.flags = ClientInfoFlags::MOUSE | ClientInfoFlags::RAIL;
        assert_eq!(
            crate::ConnectStateMachine::new(config).err(),
            Some(ConnectConfigError::ClientInfoFlags(ClientInfoFlags::RAIL))
        );
    }

    #[test]
    fn a_monitor_layout_that_cannot_be_sent_is_refused() {
        use crate::{Monitor, MonitorLayout, MonitorLayoutError as E};
        let with = |monitors: Vec<Monitor>| {
            check(&ConnectConfig {
                monitor_layout: MonitorLayout::new(monitors),
                ..config()
            })
        };
        let refused = |why| Err(ConnectConfigError::MonitorLayout(why));
        let primary = Monitor::new(0, 0, 1280, 800).as_primary();
        let beside = Monitor::new(1280, 0, 1024, 768);

        assert_eq!(with(vec![primary, beside]), Ok(()));
        assert_eq!(with(vec![]), refused(E::NoPrimary));
        assert_eq!(
            with(vec![Monitor::new(0, 0, 1280, 800)]),
            refused(E::NoPrimary)
        );
        assert_eq!(
            with(vec![primary, beside.as_primary()]),
            refused(E::SeveralPrimaries)
        );

        let row = |count: usize| {
            (0..count)
                .map(|i| {
                    let monitor = Monitor::new(i as i32 * 200, 0, 200, 200);
                    if i == 0 {
                        monitor.as_primary()
                    } else {
                        monitor
                    }
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(with(row(16)), Ok(()));
        assert_eq!(with(row(17)), refused(E::TooManyMonitors { count: 17 }));

        assert_eq!(
            with(vec![primary, Monitor::new(1280, 0, 0, 768)]),
            refused(E::EmptyMonitor { index: 1 })
        );
        assert_eq!(
            with(vec![Monitor::new(0, 0, 1280, 0).as_primary()]),
            refused(E::EmptyMonitor { index: 0 })
        );

        for (factor, accepted) in [(99, false), (100, true), (500, true), (501, false)] {
            let scaled = beside.with_scale(factor, crate::DeviceScaleFactor::Percent140);
            let expected = if accepted {
                Ok(())
            } else {
                refused(E::DesktopScaleFactor {
                    index: 1,
                    value: factor,
                })
            };
            assert_eq!(with(vec![primary, scaled]), expected, "{factor}");
        }

        let pair = |width: u32, height: u32| {
            vec![
                Monitor::new(0, 0, width / 2, height).as_primary(),
                Monitor::new((width / 2) as i32, 0, width - width / 2, height),
            ]
        };
        assert_eq!(with(pair(16_384, 16_384)), Ok(()));
        assert_eq!(
            with(pair(16_385, 1000)),
            refused(E::VirtualDesktopTooLarge {
                width: 16_385,
                height: 1000,
                maximum: 16_384,
            })
        );
        assert_eq!(
            with(pair(1000, 16_385)),
            refused(E::VirtualDesktopTooLarge {
                width: 1000,
                height: 16_385,
                maximum: 16_384,
            })
        );
        assert_eq!(with(pair(200, 200)), Ok(()));
        assert_eq!(
            with(pair(199, 1000)),
            refused(E::VirtualDesktopTooSmall {
                width: 199,
                height: 1000,
            })
        );
        assert_eq!(
            with(pair(1000, 199)),
            refused(E::VirtualDesktopTooSmall {
                width: 1000,
                height: 199,
            })
        );
        assert_eq!(
            with(vec![primary, Monitor::new(-15_104, 0, 1000, 800)]),
            Ok(())
        );
        assert_eq!(
            with(vec![primary, Monitor::new(-15_105, 0, 1000, 800)]),
            refused(E::VirtualDesktopTooLarge {
                width: 16_385,
                height: 800,
                maximum: 16_384,
            })
        );

        let single = |width, height| with(vec![Monitor::new(0, 0, width, height).as_primary()]);
        assert_eq!(single(65_535, 65_535), Ok(()));
        assert_eq!(single(100, 100), Ok(()));
        assert_eq!(
            single(65_536, 100),
            refused(E::VirtualDesktopTooLarge {
                width: 65_536,
                height: 100,
                maximum: 65_535,
            })
        );
        assert_eq!(
            single(100, 65_536),
            refused(E::VirtualDesktopTooLarge {
                width: 100,
                height: 65_536,
                maximum: 65_535,
            })
        );
    }

    /// The machine refuses the layout itself, so no action and no byte.
    #[test]
    fn the_machine_refuses_a_layout_with_two_primaries() {
        use crate::{Monitor, MonitorLayout, MonitorLayoutError};
        let config = ConnectConfig {
            monitor_layout: MonitorLayout::new(vec![
                Monitor::new(0, 0, 1280, 800).as_primary(),
                Monitor::new(1280, 0, 1280, 800).as_primary(),
            ]),
            ..config()
        };
        assert_eq!(
            crate::ConnectStateMachine::new(config).err(),
            Some(ConnectConfigError::MonitorLayout(
                MonitorLayoutError::SeveralPrimaries
            ))
        );
    }

    #[test]
    fn the_machine_refuses_several_monitors_wider_than_the_framebuffer() {
        use crate::{Monitor, MonitorLayout, MonitorLayoutError};
        let mut monitors: Vec<Monitor> = (0..5)
            .map(|i| Monitor::new(i * 3840, 0, 3840, 2160))
            .collect();
        monitors[0].primary = true;
        let config = ConnectConfig {
            monitor_layout: MonitorLayout::new(monitors),
            ..config()
        };
        assert_eq!(
            crate::ConnectStateMachine::new(config).err(),
            Some(ConnectConfigError::MonitorLayout(
                MonitorLayoutError::VirtualDesktopTooLarge {
                    width: 19_200,
                    height: 2160,
                    maximum: 16_384,
                }
            ))
        );
    }

    #[test]
    fn every_honoured_early_flag_passes_and_every_other_bit_is_refused() {
        let mut config = config();
        config.core.early_capability_flags = HONOURED_EARLY_CAPABILITY_FLAGS;
        assert_eq!(check(&config), Ok(()));
        for bit in (0..16).map(|n| 1u16 << n) {
            config.core.early_capability_flags = ClientEarlyCapabilityFlags::from_bits(bit);
            let honoured = HONOURED_EARLY_CAPABILITY_FLAGS.bits() & bit != 0;
            assert_eq!(
                check(&config).is_ok(),
                honoured,
                "earlyCapabilityFlags {bit:#06x}"
            );
        }
        config.core.early_capability_flags = ClientEarlyCapabilityFlags::SUPPORT_ERR_INFO_PDU
            | ClientEarlyCapabilityFlags::SUPPORT_STATUS_INFO_PDU;
        assert_eq!(
            check(&config),
            Err(ConnectConfigError::EarlyCapabilityFlags(
                ClientEarlyCapabilityFlags::SUPPORT_STATUS_INFO_PDU
            )),
            "the error names the refused bits alone"
        );
    }

    #[test]
    fn a_cluster_flag_or_redirection_version_the_core_cannot_honour_is_refused() {
        let mut config = config();
        assert_eq!(config.cluster, None);
        assert_eq!(check(&config), Ok(()));
        let with = |flags: u32, redirected_session_id: u32| ConnectConfig {
            cluster: Some(gcc::ClientClusterData {
                flags: gcc::ClusterFlags::from_bits(flags),
                redirected_session_id,
            }),
            ..self::config()
        };
        for bit in (0..32).map(|n| 1u32 << n) {
            assert_eq!(
                check(&with(bit, 0)).is_ok(),
                matches!(bit, 0x0000_0001 | 0x0000_0002),
                "Cluster flags {bit:#010x}"
            );
        }
        for version in 0..16u32 {
            for others in [0x01, 0x03] {
                assert_eq!(
                    check(&with(version << 2 | others, 0)).is_ok(),
                    version <= 5,
                    "REDIRECTION_VERSION{} beside {others:#x}",
                    version + 1
                );
            }
            for others in [0x00, 0x02] {
                assert_eq!(
                    check(&with(version << 2 | others, 0)).is_ok(),
                    version == 0,
                    "a version without REDIRECTION_SUPPORTED, beside {others:#x}"
                );
            }
        }
        assert_eq!(check(&with(0, 0)), Ok(()));
        assert_eq!(
            check(&with(0x0000_0002, 7)),
            Ok(()),
            "any session id is the host's"
        );
        config.cluster = Some(gcc::ClientClusterData {
            flags: gcc::ClusterFlags::from_bits(0x0000_0017),
            redirected_session_id: 0,
        });
        assert_eq!(check(&config), Ok(()), "mstsc's /admin flags");
        for (flags, refused) in [(0x57, 0x40), (0x1B, 0x18), (0x16, 0x14)] {
            assert_eq!(
                check(&with(flags, 0)),
                Err(ConnectConfigError::ClusterFlags(
                    gcc::ClusterFlags::from_bits(refused)
                )),
                "{flags:#x}: the error names the refused bits alone"
            );
        }
    }

    #[test]
    fn a_routing_token_that_does_not_fit_the_connection_request_is_refused() {
        for (correlation_id, room) in [(None, 240), (Some([0x11; 16]), 204)] {
            let with = |routing_token: Vec<u8>| ConnectConfig {
                correlation_id,
                routing_token: Some(routing_token),
                ..self::config()
            };
            let too_long = |length| {
                Err(ConnectConfigError::TooLong {
                    field: "routing_token",
                    length,
                    maximum: room,
                    unit: "bytes with the CR LF it ends with",
                })
            };
            let ended = |len: usize| [&vec![b'a'; len - 2][..], b"\r\n"].concat();
            assert_eq!(check(&with(ended(room))), Ok(()));
            assert_eq!(check(&with(ended(room + 1))), too_long(room + 1));
            assert_eq!(check(&with(vec![b'a'; room - 2])), Ok(()));
            assert_eq!(check(&with(vec![b'a'; room - 1])), too_long(room + 1));
            assert_eq!(check(&with(Vec::new())), Ok(()));
        }
    }

    #[test]
    fn a_routing_token_that_a_cr_lf_ends_early_is_refused() {
        let with = |routing_token: &[u8]| {
            check(&ConnectConfig {
                routing_token: Some(routing_token.to_vec()),
                ..self::config()
            })
        };
        for token in [&b"a\r\nb"[..], b"a\r\nb\r\n", b"a\r\n\r\n", b"\r\na"] {
            assert_eq!(
                with(token),
                Err(ConnectConfigError::RoutingTokenEndsEarly),
                "{token:02x?}"
            );
        }
        for token in [&b"a\rb\nc"[..], b"a\n\r", b"a\r\n", b"\r\n"] {
            assert_eq!(with(token), Ok(()), "{token:02x?}");
        }
    }

    /// `highColorDepth` and `postBeta2ColorDepth`, over every value: of the depths 2.2.1.3.2
    /// lists for each, 8, 15, 16 and 24 bpp pass.
    #[test]
    fn a_gcc_colour_depth_the_core_cannot_render_is_refused() {
        let mut config = config();
        for value in 0..=u16::MAX {
            config.core.high_color_depth = value;
            let expected = if matches!(value, 0x0008 | 0x000F | 0x0010 | 0x0018) {
                Ok(())
            } else {
                Err(ConnectConfigError::ColorDepth {
                    field: "highColorDepth",
                    value,
                })
            };
            assert_eq!(check(&config), expected, "highColorDepth {value:#06x}");
        }
        config.core.high_color_depth = gcc::HIGH_COLOR_DEPTH_24BPP;
        for value in 0..=u16::MAX {
            config.core.post_beta2_color_depth = value;
            let expected = if matches!(value, 0xCA01..=0xCA04) {
                Ok(())
            } else {
                Err(ConnectConfigError::ColorDepth {
                    field: "postBeta2ColorDepth",
                    value,
                })
            };
            assert_eq!(check(&config), expected, "postBeta2ColorDepth {value:#06x}");
        }
    }

    /// `supportedColorDepths` defines four bits, none of them below 15 bpp. The error names the
    /// refused bits alone.
    #[test]
    fn an_undefined_supported_colour_depth_bit_is_refused() {
        let mut config = config();
        for bit in (0..16).map(|n| 1u16 << n) {
            config.core.supported_color_depths = bit;
            let expected = if bit <= 0x0008 {
                Ok(())
            } else {
                Err(ConnectConfigError::ColorDepth {
                    field: "supportedColorDepths",
                    value: bit,
                })
            };
            assert_eq!(check(&config), expected, "supportedColorDepths {bit:#06x}");
        }
        config.core.supported_color_depths = 0x000F;
        assert_eq!(check(&config), Ok(()));
        config.core.supported_color_depths = 0x0011;
        assert_eq!(
            check(&config),
            Err(ConnectConfigError::ColorDepth {
                field: "supportedColorDepths",
                value: 0x0010,
            })
        );
    }

    /// `preferredBitsPerPixel` over every value, with no orders advertised: exactly the depths
    /// `color::bytes_per_pixel` takes pass.
    #[test]
    fn a_bitmap_set_depth_the_core_cannot_render_is_refused() {
        for value in 0..=u16::MAX {
            let result = with_set(CapabilitySet::Bitmap(capability::BitmapCapabilitySet {
                preferred_bits_per_pixel: value,
                ..Default::default()
            }));
            if matches!(value, 8 | 15 | 16 | 24 | 32) {
                assert_eq!(result, Ok(()), "{value}");
            } else {
                assert_eq!(
                    refused_type(result),
                    Some(capability::CAPSET_BITMAP),
                    "{value}"
                );
            }
            assert_eq!(
                HONOURED_BITS_PER_PIXEL.contains(&value),
                justrdp_codecs::color::bytes_per_pixel(value).is_ok(),
                "{value}"
            );
        }
    }

    /// The honoured early flags and Client Info flags, named rather than read back from the
    /// constants, so a flag dropped from an allow-list is seen.
    #[test]
    fn the_honourable_flags_pass_one_by_one() {
        for flag in [
            ClientEarlyCapabilityFlags::SUPPORT_ERR_INFO_PDU,
            ClientEarlyCapabilityFlags::WANT_32_BPP_SESSION,
            ClientEarlyCapabilityFlags::STRONG_ASYMMETRIC_KEYS,
            ClientEarlyCapabilityFlags::RELATIVE_MOUSE_INPUT,
            ClientEarlyCapabilityFlags::VALID_CONNECTION_TYPE,
            ClientEarlyCapabilityFlags::SUPPORT_MONITOR_LAYOUT_PDU,
            ClientEarlyCapabilityFlags::SUPPORT_NET_CHAR_AUTODETECT,
            ClientEarlyCapabilityFlags::SUPPORT_DYN_VC_GFX_PROTOCOL,
            ClientEarlyCapabilityFlags::SUPPORT_HEART_BEAT_PDU,
            ClientEarlyCapabilityFlags::SUPPORT_SKIP_CHANNELJOIN,
        ] {
            let mut config = config();
            config.core.early_capability_flags = flag;
            assert_eq!(check(&config), Ok(()), "{flag:?}");
        }
        for flag in [
            ClientInfoFlags::MOUSE,
            ClientInfoFlags::DISABLE_CTRL_ALT_DEL,
            ClientInfoFlags::AUTOLOGON,
            ClientInfoFlags::UNICODE,
            ClientInfoFlags::MAXIMIZE_SHELL,
            ClientInfoFlags::LOGON_NOTIFY,
            ClientInfoFlags::ENABLE_WINDOWS_KEY,
            ClientInfoFlags::REMOTE_CONSOLE_AUDIO,
            ClientInfoFlags::FORCE_ENCRYPTED_CS_PDU,
            ClientInfoFlags::LOGON_ERRORS,
            ClientInfoFlags::MOUSE_HAS_WHEEL,
            ClientInfoFlags::PASSWORD_IS_SC_PIN,
            ClientInfoFlags::NO_AUDIO_PLAYBACK,
            ClientInfoFlags::USING_SAVED_CREDS,
            ClientInfoFlags::VIDEO_DISABLE,
        ] {
            let mut config = config();
            config.client_info.flags = flag;
            assert_eq!(check(&config), Ok(()), "{flag:?}");
        }
        for option in [
            gcc::CHANNEL_OPTION_INITIALIZED,
            gcc::CHANNEL_OPTION_ENCRYPT_RDP,
            gcc::CHANNEL_OPTION_ENCRYPT_SC,
            gcc::CHANNEL_OPTION_ENCRYPT_CS,
            gcc::CHANNEL_OPTION_PRI_HIGH,
            gcc::CHANNEL_OPTION_PRI_MED,
            gcc::CHANNEL_OPTION_PRI_LOW,
            gcc::CHANNEL_OPTION_SHOW_PROTOCOL,
            gcc::CHANNEL_OPTION_REMOTE_CONTROL_PERSISTENT,
        ] {
            let mut config = config();
            config.channels = vec![gcc::ChannelDef::new("rdpsnd", option).unwrap()];
            assert_eq!(check(&config), Ok(()), "{option:#010x}");
        }
    }

    /// The refused early flags, each for the reason the map's table gives.
    #[test]
    fn the_unhonourable_early_flags_are_refused() {
        for flag in [
            ClientEarlyCapabilityFlags::SUPPORT_STATUS_INFO_PDU,
            ClientEarlyCapabilityFlags::SUPPORT_DYNAMIC_TIME_ZONE,
        ] {
            let mut config = config();
            config.core.early_capability_flags = flag;
            assert_eq!(
                check(&config),
                Err(ConnectConfigError::EarlyCapabilityFlags(flag))
            );
        }
    }

    #[test]
    fn every_honoured_info_flag_passes_and_every_other_bit_is_refused() {
        let mut config = config();
        config.client_info.flags = HONOURED_CLIENT_INFO_FLAGS;
        assert_eq!(check(&config), Ok(()));
        // The type mask's bits are a value, checked in
        // `decompressed_compression_types_pass_and_the_others_are_refused`.
        let type_mask = ClientInfoFlags::COMPRESSION_TYPE_MASK.bits();
        for bit in (0..32)
            .map(|n| 1u32 << n)
            .filter(|bit| bit & type_mask == 0)
        {
            config.client_info.flags = ClientInfoFlags::from_bits(bit);
            let honoured = HONOURED_CLIENT_INFO_FLAGS.bits() & bit != 0;
            assert_eq!(
                check(&config).is_ok(),
                honoured,
                "Client Info flag {bit:#010x}"
            );
        }
        // The compression types past 64K: the type mask's upper three bits.
        let past_64k = ClientInfoFlags::from_bits(
            ClientInfoFlags::COMPRESSION_TYPE_MASK.bits()
                & !ClientInfoFlags::COMPRESSION_TYPE_64K.bits(),
        );
        for flag in [
            past_64k,
            ClientInfoFlags::RAIL,
            ClientInfoFlags::HIDEF_RAIL_SUPPORTED,
        ] {
            config.client_info.flags = ClientInfoFlags::MOUSE | flag;
            assert_eq!(
                check(&config),
                Err(ConnectConfigError::ClientInfoFlags(flag))
            );
        }
    }

    /// Bulk compression is the host's to advertise for every type the session decompresses:
    /// MPPC 8K/64K (#454), NCRUSH (#455) and XCRUSH (#456). `CompressionTypeMask` is a value,
    /// so 4 and above stay refused.
    #[test]
    fn decompressed_compression_types_pass_and_the_others_are_refused() {
        let mut config = config();
        for ty in [0u32, 1, 2, 3] {
            config.client_info.flags = ClientInfoFlags::MOUSE
                | ClientInfoFlags::COMPRESSION
                | ClientInfoFlags::from_bits(ty << 9);
            assert_eq!(check(&config), Ok(()), "type {ty}");
        }
        for ty in [4u32, 8, 15] {
            config.client_info.flags = ClientInfoFlags::MOUSE
                | ClientInfoFlags::COMPRESSION
                | ClientInfoFlags::from_bits(ty << 9);
            assert!(
                matches!(check(&config), Err(ConnectConfigError::ClientInfoFlags(_))),
                "type {ty}"
            );
        }
    }

    /// Audio input redirection is the host's to advertise: the core runs the protocol (#401).
    #[test]
    fn the_audio_capture_flag_passes() {
        let mut config = config();
        config.client_info.flags = ClientInfoFlags::MOUSE | ClientInfoFlags::AUDIO_CAPTURE;
        assert_eq!(check(&config), Ok(()));
    }

    #[test]
    fn a_compressing_channel_option_is_refused() {
        for option in [
            gcc::CHANNEL_OPTION_COMPRESS_RDP,
            gcc::CHANNEL_OPTION_COMPRESS,
        ] {
            let mut config = config();
            config.channels.push(
                gcc::ChannelDef::new("rdpsnd", gcc::CHANNEL_OPTION_INITIALIZED | option).unwrap(),
            );
            assert_eq!(
                check(&config),
                Err(ConnectConfigError::ChannelOptions {
                    channel: "rdpsnd".to_string(),
                    options: option,
                })
            );
        }
        let mut config = config();
        config
            .channels
            .push(gcc::ChannelDef::new("rdpsnd", HONOURED_CHANNEL_OPTIONS).unwrap());
        assert_eq!(check(&config), Ok(()));
    }

    fn with_set(set: CapabilitySet) -> Result<(), ConnectConfigError> {
        let mut config = config();
        config.capabilities.push(set);
        check(&config)
    }

    fn refused_type(result: Result<(), ConnectConfigError>) -> Option<u16> {
        match result {
            Err(ConnectConfigError::CapabilitySet { set_type, .. }) => Some(set_type),
            _ => None,
        }
    }

    /// Each set whose contents invite skipped or refused traffic is refused, by its own type.
    #[test]
    fn capability_sets_that_invite_unhandled_traffic_are_refused() {
        let mut orders = OrderCapabilitySet::default();
        orders.order_support[0x08] = 1; // TS_NEG_LINETO_INDEX
        let mut general = crate::connect::tests::config()
            .capabilities
            .into_iter()
            .find_map(|s| match s {
                CapabilitySet::General(g) => Some(g),
                _ => None,
            })
            .unwrap();
        general.extra_flags |= 0x0002;
        let mut bitmap = capability::BitmapCapabilitySet {
            preferred_bits_per_pixel: 24,
            drawing_flags: 0x01,
            ..Default::default()
        };
        bitmap.desktop_width = 1280;
        for (set, set_type) in [
            (CapabilitySet::General(general), capability::CAPSET_GENERAL),
            (CapabilitySet::Bitmap(bitmap), capability::CAPSET_BITMAP),
            (CapabilitySet::Order(orders), capability::CAPSET_ORDER),
            (
                CapabilitySet::BitmapCache(BitmapCacheCapabilitySet {
                    caches: [(0, 0), (120, 1024), (0, 0)],
                }),
                capability::CAPSET_BITMAP_CACHE,
            ),
            (
                CapabilitySet::Brush(BrushCapabilitySet {
                    brush_support_level: 1,
                }),
                capability::CAPSET_BRUSH,
            ),
            (
                CapabilitySet::GlyphCache(GlyphCacheCapabilitySet {
                    glyph_support_level: capability::GLYPH_SUPPORT_ENCODE,
                    ..Default::default()
                }),
                capability::CAPSET_GLYPH_CACHE,
            ),
            (
                CapabilitySet::OffscreenCache(OffscreenCacheCapabilitySet {
                    offscreen_support_level: 1,
                    ..Default::default()
                }),
                capability::CAPSET_OFFSCREEN_CACHE,
            ),
            (
                CapabilitySet::VirtualChannel(VirtualChannelCapabilitySet {
                    flags: capability::VCCAPS_COMPR_SC,
                    chunk_size: 1600,
                }),
                capability::CAPSET_VIRTUAL_CHANNEL,
            ),
            (
                CapabilitySet::Sound(SoundCapabilitySet {
                    sound_flags: 0x0002,
                }),
                capability::CAPSET_SOUND,
            ),
            (
                CapabilitySet::BitmapCodecs(BitmapCodecsCapabilitySet {
                    codecs: vec![BitmapCodec {
                        guid: [0xAA; 16],
                        id: 1,
                        properties: Vec::new(),
                    }],
                }),
                capability::CAPSET_BITMAP_CODECS,
            ),
        ] {
            assert_eq!(
                refused_type(with_set(set.clone())),
                Some(set_type),
                "{set:?}"
            );
        }
    }

    /// The honoured edges of the same sets pass: every honoured flag, empty codecs.
    #[test]
    fn capability_sets_within_the_honoured_edges_pass() {
        for set in [
            CapabilitySet::VirtualChannel(VirtualChannelCapabilitySet {
                flags: capability::VCCAPS_COMPR_CS_8K,
                chunk_size: 1600,
            }),
            CapabilitySet::Bitmap(capability::BitmapCapabilitySet {
                preferred_bits_per_pixel: 24,
                drawing_flags: capability::DRAW_ALLOW_DYNAMIC_COLOR_FIDELITY
                    | capability::DRAW_ALLOW_COLOR_SUBSAMPLING
                    | capability::DRAW_ALLOW_SKIP_ALPHA
                    | capability::DRAW_UNUSED_FLAG,
                ..Default::default()
            }),
            CapabilitySet::BitmapCodecs(BitmapCodecsCapabilitySet::default()),
            CapabilitySet::BitmapCache(BitmapCacheCapabilitySet {
                caches: [(0, 1024), (0, 2048), (0, 4096)],
            }),
        ] {
            assert_eq!(with_set(set.clone()), Ok(()), "{set:?}");
        }
    }

    /// The default sets with drawing orders on (#460): MemBlt and Mem3Blt, a Revision 2 cache
    /// laid out as `[MS-RDPEGDI]` 3.1.1.1.1's default at 16 bpp in place of the Revision 1 set.
    pub(crate) fn with_orders(capabilities: &mut Vec<CapabilitySet>) {
        capabilities.retain(|set| !matches!(set, CapabilitySet::BitmapCache(_)));
        for set in capabilities.iter_mut() {
            match set {
                CapabilitySet::Order(o) => {
                    o.order_support[capability::ORDER_NEG_MEMBLT_INDEX] = 1;
                    o.order_support[capability::ORDER_NEG_MEM3BLT_INDEX] = 1;
                }
                CapabilitySet::Bitmap(b) => b.preferred_bits_per_pixel = 16,
                _ => {}
            }
        }
        capabilities.push(CapabilitySet::BitmapCacheRev2(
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
    }

    fn orders_config() -> ConnectConfig {
        let mut config = config();
        with_orders(&mut config.capabilities);
        config
    }

    #[test]
    fn memblt_and_mem3blt_from_a_rev2_cache_pass() {
        assert_eq!(check(&orders_config()), Ok(()));
        // Frame Marker with them (#462).
        let mut config = orders_config();
        for set in &mut config.capabilities {
            if let CapabilitySet::Order(o) = set {
                o.order_flags |= capability::ORDER_FLAGS_EXTRA_FLAGS;
                o.order_support_ex_flags = capability::ORDERFLAGS_EX_ALTSEC_FRAME_MARKER_SUPPORT;
            }
        }
        assert_eq!(check(&config), Ok(()));
        // ScrBlt with them (#461), and ScrBlt alone, which needs no cache.
        let mut config = orders_config();
        for set in &mut config.capabilities {
            if let CapabilitySet::Order(o) = set {
                o.order_support[capability::ORDER_NEG_SCRBLT_INDEX] = 1;
            }
        }
        assert_eq!(check(&config), Ok(()));
        let mut scrblt = OrderCapabilitySet::default();
        scrblt.order_support[capability::ORDER_NEG_SCRBLT_INDEX] = 1;
        let mut config = crate::connect::tests::config();
        for set in &mut config.capabilities {
            if let CapabilitySet::Order(o) = set {
                *o = scrblt.clone();
            }
        }
        assert_eq!(check(&config), Ok(()));
        let mut config = orders_config();
        for set in &mut config.capabilities {
            if let CapabilitySet::BitmapCacheRev2(c) = set {
                c.cache_flags = capability::ALLOW_CACHE_WAITING_LIST_FLAG;
                c.cells = capability::BITMAP_CACHE_REV2_MAX_ENTRIES
                    .map(|entries| capability::BitmapCacheCellInfo {
                        entries,
                        persistent: false,
                    })
                    .to_vec();
            }
        }
        assert_eq!(check(&config), Ok(()));
    }

    /// An offscreen cache passes with MemBlt (#489), and is refused without it or at a support
    /// level other than TRUE.
    #[test]
    fn an_offscreen_cache_passes_with_memblt() {
        let with = |level: u32, config: &mut ConnectConfig| {
            config
                .capabilities
                .push(CapabilitySet::OffscreenCache(OffscreenCacheCapabilitySet {
                    offscreen_support_level: level,
                    offscreen_cache_size: 7680,
                    offscreen_cache_entries: 2000,
                }));
        };
        let mut config = orders_config();
        with(1, &mut config);
        assert_eq!(check(&config), Ok(()));
        for (level, mut config) in [(2, orders_config()), (1, crate::connect::tests::config())] {
            with(level, &mut config);
            assert!(
                matches!(
                    check(&config),
                    Err(ConnectConfigError::CapabilitySet {
                        set_type: capability::CAPSET_OFFSCREEN_CACHE,
                        ..
                    })
                ),
                "level {level}"
            );
        }
    }

    /// Orders at 8 bpp pass: their colours resolve through the session palette (#477).
    #[test]
    fn orders_at_8_bpp_pass() {
        let mut config = orders_config();
        for set in &mut config.capabilities {
            if let CapabilitySet::Bitmap(b) = set {
                b.preferred_bits_per_pixel = 8;
            }
        }
        assert_eq!(check(&config), Ok(()));
    }

    /// DstBlt's index and PatBlt's, which also negotiates OpaqueRect, pass alone and with the
    /// blts (#475), and MultiOpaqueRect's (#485); an index the session does not paint, LineTo's,
    /// is refused.
    #[test]
    fn patblt_passes_and_an_unpainted_order_is_refused() {
        let with = |index: usize| {
            let mut config = orders_config();
            for set in &mut config.capabilities {
                if let CapabilitySet::Order(o) = set {
                    o.order_support[index] = 1;
                }
            }
            check(&config)
        };
        assert_eq!(with(capability::ORDER_NEG_PATBLT_INDEX), Ok(()));
        assert_eq!(with(capability::ORDER_NEG_DSTBLT_INDEX), Ok(()));
        assert_eq!(with(capability::ORDER_NEG_MULTIOPAQUERECT_INDEX), Ok(()));
        assert_eq!(with(capability::ORDER_NEG_POLYLINE_INDEX), Ok(()));
        let mut patblt = OrderCapabilitySet::default();
        patblt.order_support[capability::ORDER_NEG_PATBLT_INDEX] = 1;
        let mut config = crate::connect::tests::config();
        for set in &mut config.capabilities {
            if let CapabilitySet::Order(o) = set {
                *o = patblt.clone();
            }
        }
        assert_eq!(check(&config), Ok(()));
        assert!(matches!(
            with(0x08),
            Err(ConnectConfigError::CapabilitySet {
                set_type: capability::CAPSET_ORDER,
                ..
            })
        ));
    }

    /// Issue #571: persistent bitmaps pass when the Revision 2 set promises a key list and each
    /// fits a persistent cache at the next entry; anything else is refused.
    #[test]
    fn persistent_bitmaps_pass_only_where_the_caches_can_hold_them() {
        let bitmap = |cache_id: u8, cache_index: u16, side: u16| crate::PersistentBitmap {
            cache_id,
            cache_index,
            key: u64::from(cache_index),
            width: side,
            height: side,
            rgba: vec![0; usize::from(side) * usize::from(side) * 4],
        };
        let with = |flags: u16, persistent: [bool; 3], bitmaps: Vec<crate::PersistentBitmap>| {
            let mut config = orders_config();
            for set in &mut config.capabilities {
                if let CapabilitySet::BitmapCacheRev2(c) = set {
                    c.cache_flags = flags;
                    for (cell, persistent) in c.cells.iter_mut().zip(persistent) {
                        cell.persistent = persistent;
                    }
                }
            }
            config.persistent_bitmaps = bitmaps;
            check(&config)
        };
        let promise = capability::PERSISTENT_KEYS_EXPECTED_FLAG;
        let all = [true; 3];
        let refused = |result: Result<(), ConnectConfigError>, index: usize| matches!(result, Err(ConnectConfigError::PersistentBitmap { index: i, .. }) if i == index);
        assert_eq!(
            with(
                promise,
                all,
                vec![bitmap(0, 0, 16), bitmap(2, 0, 64), bitmap(0, 1, 8)]
            ),
            Ok(())
        );
        assert_eq!(with(promise, all, Vec::new()), Ok(()), "an empty key list");
        assert!(
            refused(with(0, all, vec![bitmap(0, 0, 16)]), 0),
            "no promise"
        );
        assert!(refused(
            with(promise, [false, true, true], vec![bitmap(0, 0, 16)]),
            0
        ));
        assert!(
            refused(with(promise, all, vec![bitmap(3, 0, 16)]), 0),
            "no cache 3"
        );
        assert!(
            refused(with(promise, all, vec![bitmap(0, 0, 17)]), 0),
            "past the tile"
        );
        assert!(refused(
            with(promise, all, vec![bitmap(0, 0, 16), bitmap(0, 2, 16)]),
            1
        ));
        let mut short = bitmap(1, 0, 4);
        short.rgba.pop();
        assert!(
            refused(with(promise, all, vec![short]), 0),
            "not width x height RGBA"
        );
        // `totalEntriesCache2` is 16 bits, so 65,536 keys cannot be announced.
        let mut config = orders_config();
        for set in &mut config.capabilities {
            if let CapabilitySet::BitmapCacheRev2(c) = set {
                c.cache_flags = promise;
                c.cells[2] = capability::BitmapCacheCellInfo {
                    entries: 65_536,
                    persistent: true,
                };
            }
        }
        config.persistent_bitmaps = (0..=u16::MAX).map(|index| bitmap(2, index, 1)).collect();
        assert!(
            refused(check(&config), usize::from(u16::MAX)),
            "65,536 keys for one cache"
        );
    }

    /// Persistent cells pass, since their keys reach the host (#570); the flag that promises a
    /// Persistent Key List PDU passes too, since #571 sends one.
    #[test]
    fn persistent_cells_and_the_key_list_promise_pass() {
        let with_cache = |persistent: bool, flags: u16| {
            let mut config = orders_config();
            for set in &mut config.capabilities {
                if let CapabilitySet::BitmapCacheRev2(c) = set {
                    c.cache_flags = flags;
                    for cell in &mut c.cells {
                        cell.persistent = persistent;
                    }
                }
            }
            check(&config)
        };
        assert_eq!(with_cache(true, 0), Ok(()));
        assert_eq!(
            with_cache(true, capability::ALLOW_CACHE_WAITING_LIST_FLAG),
            Ok(())
        );
        assert_eq!(
            with_cache(true, capability::PERSISTENT_KEYS_EXPECTED_FLAG),
            Ok(())
        );
    }

    /// A glyph cache of Revision 1 glyphs passes with GlyphIndex (#476); Revision 2, a fragment
    /// cache, a cache past 254 entries or a cell past 2048 bytes is refused, and so is GlyphIndex
    /// with no glyph cache.
    #[test]
    fn a_revision_1_glyph_cache_passes_and_what_it_cannot_keep_is_refused() {
        let with_glyphs = |edit: fn(&mut GlyphCacheCapabilitySet), index: bool| {
            let mut config = orders_config();
            let mut glyphs = GlyphCacheCapabilitySet {
                glyph_cache: [(254, 256); 10],
                frag_cache: 0,
                glyph_support_level: capability::GLYPH_SUPPORT_FULL,
            };
            edit(&mut glyphs);
            for set in &mut config.capabilities {
                match set {
                    CapabilitySet::GlyphCache(g) => *g = glyphs.clone(),
                    CapabilitySet::Order(o) => {
                        o.order_support[capability::ORDER_NEG_INDEX_INDEX] = u8::from(index);
                    }
                    _ => {}
                }
            }
            check(&config)
        };
        assert_eq!(with_glyphs(|_| {}, true), Ok(()));
        assert_eq!(with_glyphs(|g| g.glyph_support_level = 1, true), Ok(()));
        assert_eq!(
            with_glyphs(|_| {}, false),
            Ok(()),
            "the level implies GlyphIndex"
        );
        let refused = |result: Result<(), ConnectConfigError>| {
            matches!(result, Err(ConnectConfigError::CapabilitySet { .. }))
        };
        assert!(refused(with_glyphs(
            |g| g.glyph_support_level = capability::GLYPH_SUPPORT_ENCODE,
            true
        )));
        assert!(refused(with_glyphs(|g| g.frag_cache = 0x0100_0100, true)));
        assert!(refused(with_glyphs(|g| g.glyph_cache[3].0 = 255, true)));
        assert!(refused(with_glyphs(|g| g.glyph_cache[9].1 = 2049, true)));
        assert!(refused(with_glyphs(|g| g.glyph_support_level = 0, true)));
    }

    /// Each way an order advertisement promises what the session does not keep is refused.
    #[test]
    fn order_advertisements_past_what_the_session_keeps_are_refused() {
        type Edit = fn(&mut CapabilitySet);
        let cases: [(&str, Edit, u16); 7] = [
            (
                "Cache Bitmap (Revision 3)",
                |set| {
                    if let CapabilitySet::Order(o) = set {
                        o.order_flags |= capability::ORDER_FLAGS_EXTRA_FLAGS;
                        o.order_support_ex_flags =
                            capability::ORDERFLAGS_EX_CACHE_BITMAP_REV3_SUPPORT;
                    }
                },
                capability::CAPSET_ORDER,
            ),
            (
                "OpaqueRect",
                |set| {
                    if let CapabilitySet::Order(o) = set {
                        o.order_support[0x0A] = 1;
                    }
                },
                capability::CAPSET_ORDER,
            ),
            (
                "COLORINDEXSUPPORT",
                |set| {
                    if let CapabilitySet::Order(o) = set {
                        o.order_flags |= 0x0020;
                    }
                },
                capability::CAPSET_ORDER,
            ),
            (
                "no Mem3Blt",
                |set| {
                    if let CapabilitySet::Order(o) = set {
                        o.order_support[capability::ORDER_NEG_MEM3BLT_INDEX] = 0;
                    }
                },
                capability::CAPSET_BITMAP_CACHE_REV2,
            ),
            (
                "too many entries",
                |set| {
                    if let CapabilitySet::BitmapCacheRev2(c) = set {
                        c.cells[0].entries = 601;
                    }
                },
                capability::CAPSET_BITMAP_CACHE_REV2,
            ),
            (
                "six caches",
                |set| {
                    if let CapabilitySet::BitmapCacheRev2(c) = set {
                        c.cells
                            .resize(6, capability::BitmapCacheCellInfo::default());
                    }
                },
                capability::CAPSET_BITMAP_CACHE_REV2,
            ),
            (
                "4 bpp",
                |set| {
                    if let CapabilitySet::Bitmap(b) = set {
                        b.preferred_bits_per_pixel = 4;
                    }
                },
                capability::CAPSET_BITMAP,
            ),
        ];
        for (name, edit, set_type) in cases {
            let mut config = orders_config();
            config.capabilities.iter_mut().for_each(edit);
            assert_eq!(refused_type(check(&config)), Some(set_type), "{name}");
        }
        let mut both = orders_config();
        both.capabilities.push(CapabilitySet::BitmapCache(
            BitmapCacheCapabilitySet::default(),
        ));
        assert_eq!(
            refused_type(check(&both)),
            Some(capability::CAPSET_BITMAP_CACHE_REV2),
            "both revisions"
        );
    }

    /// A set the core cannot read cannot be judged, so it is refused.
    #[test]
    fn an_unreadable_capability_set_is_refused() {
        for set_type in [0x0005, 0x0012, 0x001E] {
            assert_eq!(
                with_set(CapabilitySet::Unknown {
                    set_type,
                    data: vec![0; 4],
                }),
                Err(ConnectConfigError::UnreadableCapabilitySet { set_type })
            );
        }
    }

    fn nscodec(id: u8, properties: Vec<u8>) -> CapabilitySet {
        CapabilitySet::BitmapCodecs(BitmapCodecsCapabilitySet {
            codecs: vec![BitmapCodec {
                guid: capability::CODEC_GUID_NSCODEC,
                id,
                properties,
            }],
        })
    }

    /// Issue #150: Set Surface Bits carrying NSCodec is honoured at its edges: every honoured
    /// command flag, the reassembly floor as `MaxRequestSize`, NSCodec at codec ID 1 with any
    /// properties the spec allows.
    #[test]
    fn surface_bits_with_nscodec_pass_at_their_edges() {
        for set in [
            CapabilitySet::SurfaceCommands(capability::SurfaceCommandsCapabilitySet {
                cmd_flags: capability::SURFCMDS_SET_SURFACE_BITS,
            }),
            CapabilitySet::MultifragmentUpdate(capability::MultifragmentUpdateCapabilitySet {
                max_request_size: HONOURED_MAX_REQUEST_SIZE,
            }),
            nscodec(capability::CODEC_ID_NSCODEC, vec![0, 0, 1]),
            nscodec(capability::CODEC_ID_NSCODEC, vec![1, 1, 7]),
        ] {
            assert_eq!(with_set(set.clone()), Ok(()), "{set:?}");
        }
    }

    /// Issue #150: past those edges each set is refused by its own type.
    #[test]
    fn surface_bits_with_nscodec_are_refused_past_their_edges() {
        for (set, set_type) in [
            (
                CapabilitySet::SurfaceCommands(capability::SurfaceCommandsCapabilitySet {
                    cmd_flags: capability::SURFCMDS_SET_SURFACE_BITS | 0x0000_0001,
                }),
                capability::CAPSET_SURFACE_COMMANDS,
            ),
            // The session drops Frame Markers, so it does not invite them.
            (
                CapabilitySet::SurfaceCommands(capability::SurfaceCommandsCapabilitySet {
                    cmd_flags: capability::SURFCMDS_SET_SURFACE_BITS
                        | capability::SURFCMDS_FRAME_MARKER,
                }),
                capability::CAPSET_SURFACE_COMMANDS,
            ),
            // 2.2.9.2.2 gives Stream Surface Bits' destination bounds a meaning the session
            // does not read.
            (
                CapabilitySet::SurfaceCommands(capability::SurfaceCommandsCapabilitySet {
                    cmd_flags: capability::SURFCMDS_STREAM_SURFACE_BITS,
                }),
                capability::CAPSET_SURFACE_COMMANDS,
            ),
            (
                CapabilitySet::MultifragmentUpdate(capability::MultifragmentUpdateCapabilitySet {
                    max_request_size: HONOURED_MAX_REQUEST_SIZE + 1,
                }),
                capability::CAPSET_MULTIFRAGMENT_UPDATE,
            ),
            (nscodec(2, vec![1, 1, 3]), capability::CAPSET_BITMAP_CODECS),
            (
                nscodec(capability::CODEC_ID_NSCODEC, vec![1, 1, 8]),
                capability::CAPSET_BITMAP_CODECS,
            ),
            (
                nscodec(capability::CODEC_ID_NSCODEC, Vec::new()),
                capability::CAPSET_BITMAP_CODECS,
            ),
        ] {
            assert_eq!(
                refused_type(with_set(set.clone())),
                Some(set_type),
                "{set:?}"
            );
        }
    }

    fn large_pointers(flags: u16, max_request_sizes: &[u32]) -> Result<(), ConnectConfigError> {
        let mut config = config();
        config
            .capabilities
            .retain(|set| !matches!(set, CapabilitySet::MultifragmentUpdate(_)));
        for &max_request_size in max_request_sizes {
            config.capabilities.push(CapabilitySet::MultifragmentUpdate(
                capability::MultifragmentUpdateCapabilitySet { max_request_size },
            ));
        }
        config.capabilities.push(CapabilitySet::LargePointer(
            capability::LargePointerCapabilitySet {
                large_pointer_support_flags: flags,
            },
        ));
        check(&config)
    }

    /// Issue #767: each `MaxRequestSize` is the least 2.2.7.2.7 allows its flags.
    #[test]
    fn large_pointers_pass_at_their_edges() {
        for (flags, max_request_sizes) in [
            (0, &[][..]),
            (1, &[38_055]),
            (2, &[608_299]),
            (3, &[608_299]),
            (3, &[HONOURED_MAX_REQUEST_SIZE]),
            (1, &[38_055, 608_299]),
        ] {
            assert_eq!(
                large_pointers(flags, max_request_sizes),
                Ok(()),
                "flags {flags:#x}, MaxRequestSize {max_request_sizes:?}"
            );
        }
    }

    #[test]
    fn large_pointers_are_refused_past_their_edges() {
        for (flags, max_request_sizes) in [
            (4, &[HONOURED_MAX_REQUEST_SIZE][..]),
            (0x8003, &[HONOURED_MAX_REQUEST_SIZE]),
            (1, &[38_054]),
            (2, &[608_298]),
            (3, &[608_298]),
            (3, &[38_055]),
            (3, &[38_055, 608_299]),
            (1, &[]),
            (2, &[]),
        ] {
            assert_eq!(
                refused_type(large_pointers(flags, max_request_sizes)),
                Some(capability::CAPSET_LARGE_POINTER),
                "flags {flags:#x}, MaxRequestSize {max_request_sizes:?}"
            );
        }
    }

    /// 2.2.7.2.9: a client advertising surface commands MUST set `FASTPATH_OUTPUT_SUPPORTED`.
    #[test]
    fn surface_commands_without_fastpath_output_are_refused() {
        let mut config = config();
        for set in &mut config.capabilities {
            if let CapabilitySet::General(g) = set {
                g.extra_flags &= !capability::GENERAL_FASTPATH_OUTPUT_SUPPORTED;
            }
        }
        config
            .capabilities
            .retain(|set| !matches!(set, CapabilitySet::SurfaceCommands(_)));
        assert_eq!(check(&config), Ok(()), "no surface commands, no obligation");
        config.capabilities.push(CapabilitySet::SurfaceCommands(
            capability::SurfaceCommandsCapabilitySet { cmd_flags: 0 },
        ));
        assert_eq!(check(&config), Ok(()), "no command flags, no obligation");
        config.capabilities.push(CapabilitySet::SurfaceCommands(
            capability::SurfaceCommandsCapabilitySet {
                cmd_flags: capability::SURFCMDS_SET_SURFACE_BITS,
            },
        ));
        assert_eq!(
            refused_type(check(&config)),
            Some(capability::CAPSET_SURFACE_COMMANDS)
        );
    }

    #[test]
    fn restricted_admin_mode_without_nla_requested_is_refused() {
        let asking = |restricted_admin, requested| {
            let mut config = config();
            config.restricted_admin = restricted_admin;
            config.requested = SecurityProtocol::from_bits(requested);
            check(&config)
        };
        for without_nla in [0x01, 0x04, 0x05] {
            assert_eq!(
                asking(true, without_nla),
                Err(ConnectConfigError::RestrictedAdminWithoutNla {
                    requested: SecurityProtocol::from_bits(without_nla)
                }),
                "{without_nla:#x}"
            );
            assert_eq!(asking(false, without_nla), Ok(()), "{without_nla:#x}");
        }
        for with_nla in [0x02, 0x08, 0x03, 0x09, 0x0A, 0x0B] {
            assert_eq!(asking(true, with_nla), Ok(()), "{with_nla:#x}");
        }
    }

    #[test]
    fn rdstls_beside_another_sign_in_is_refused() {
        let requesting = |requested| {
            check(&ConnectConfig {
                requested: SecurityProtocol::from_bits(requested),
                ..config()
            })
        };
        for alone in [0x04, 0x05] {
            assert_eq!(requesting(alone), Ok(()), "{alone:#x}");
        }
        for beside in [0x06, 0x0C, 0x0F] {
            assert_eq!(
                requesting(beside),
                Err(ConnectConfigError::RdstlsBesideAnotherSignIn {
                    requested: SecurityProtocol::from_bits(beside)
                }),
                "{beside:#x}"
            );
        }
    }

    #[test]
    fn a_protocol_the_core_does_not_speak_is_refused_by_its_bits() {
        let requesting = |requested, restricted_admin| {
            check(&ConnectConfig {
                requested: SecurityProtocol::from_bits(requested),
                restricted_admin,
                ..config()
            })
        };
        for spoken in [0x01, 0x02, 0x08, 0x0B, 0x05] {
            assert_eq!(requesting(spoken, false), Ok(()), "{spoken:#x}");
        }
        for (requested, refused) in [
            (0x10, 0x10),
            (0x1B, 0x10),
            (0x14, 0x10),
            (0x15, 0x10),
            (0x21, 0x20),
            (0x8000_0005, 0x8000_0000),
            (0xFFFF_FFFF, 0xFFFF_FFF0),
        ] {
            for restricted_admin in [false, true] {
                assert_eq!(
                    requesting(requested, restricted_admin),
                    Err(ConnectConfigError::RequestedProtocols(
                        SecurityProtocol::from_bits(refused)
                    )),
                    "{requested:#x}, restricted_admin: {restricted_admin}"
                );
            }
        }
    }

    #[test]
    fn the_standard_security_opt_in_must_fit_the_rest_of_the_config() {
        use justrdp_security::standard::ClientRandom;
        let opted_in = || {
            let mut c = crate::connect::tests::config();
            c.requested = SecurityProtocol::from_bits(0);
            c.security.encryption_methods = 0x02;
            c.standard_security = Some(ClientRandom::new([1; 32]));
            c
        };
        assert_eq!(check(&opted_in()), Ok(()));
        let refused = |c: &ConnectConfig| {
            assert!(
                matches!(check(c), Err(ConnectConfigError::StandardSecurity(_))),
                "{c:?}"
            );
        };

        let mut with_tls = opted_in();
        with_tls.requested = SecurityProtocol::SSL;
        refused(&with_tls);
        let mut no_method = opted_in();
        no_method.security.encryption_methods = 0;
        refused(&no_method);
        let mut fips = opted_in();
        fips.security.encryption_methods = 0x10;
        refused(&fips);
        let mut french = opted_in();
        french.security.ext_encryption_methods = 1;
        refused(&french);
        let mut not_opted = opted_in();
        not_opted.standard_security = None;
        not_opted.security.encryption_methods = 0;
        refused(&not_opted);
        let mut methods_alone = crate::connect::tests::config();
        methods_alone.security.encryption_methods = 0x02;
        refused(&methods_alone);
    }
}
