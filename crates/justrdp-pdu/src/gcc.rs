//! T.124 GCC Conference Create user data — the client/server settings blocks carried inside the
//! MCS Connect-Initial / Connect-Response (MS-RDPBCGR 2.2.1.3 / 2.2.1.4).
//!
//! The client sends Core (0xC001), Security (0xC002), and Network (0xC003) blocks, and Cluster
//! (0xC004) after Core when the host asks for it; the server
//! answers with its own Core (0x0C01), Network (0x0C03), and Security (0x0C02) blocks (plus
//! optional Message Channel / Multitransport blocks). Block bodies are little-endian RDP
//! structures; the T.124 wrapper around them is ALIGNED PER ([`crate::per`]).
//!
//! **The anti-hardcode invariant (ADR-0017, ADR-0016):** every policy-bearing field — most
//! critically `earlyCapabilityFlags`, the EGFX gate — is a plain struct field filled by the caller.
//! This module only serializes; it never decides a flag.

use crate::cursor::{HOLDS_NUL, ReadCursor, put_ansi_fixed, put_utf16_fixed, read_utf16_fixed};
use crate::error::{DecodeError, EncodeError, length_up_to, u16_length, u32_length};
use crate::nego::SecurityProtocol;
use crate::per;

/// `earlyCapabilityFlags` in the Client Core Data (MS-RDPBCGR 2.2.1.3.2). A dependency-free
/// bitflag newtype (ADR-0001 Amendment), mirroring [`SecurityProtocol`]'s shape. All twelve flags
/// are caller-set; justrdp never adds or strips one (ADR-0017 — the EGFX gate trap that motivated
/// this project), and refuses one it cannot honour (#357).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ClientEarlyCapabilityFlags(u16);

impl ClientEarlyCapabilityFlags {
    /// Client supports the Set Error Info PDU (`RNS_UD_CS_SUPPORT_ERRINFO_PDU`).
    pub const SUPPORT_ERR_INFO_PDU: Self = Self(0x0001);
    /// Client wants a 32-bpp session (`RNS_UD_CS_WANT_32BPP_SESSION`).
    pub const WANT_32_BPP_SESSION: Self = Self(0x0002);
    /// Client supports the Server Status Info PDU (`RNS_UD_CS_SUPPORT_STATUSINFO_PDU`).
    pub const SUPPORT_STATUS_INFO_PDU: Self = Self(0x0004);
    /// Client supports asymmetric keys larger than 512 bits (`RNS_UD_CS_STRONG_ASYMMETRIC_KEYS`).
    pub const STRONG_ASYMMETRIC_KEYS: Self = Self(0x0008);
    /// Client supports relative mouse input (`RNS_UD_CS_RELATIVE_MOUSE_INPUT`).
    pub const RELATIVE_MOUSE_INPUT: Self = Self(0x0010);
    /// The connectionType field is valid (`RNS_UD_CS_VALID_CONNECTION_TYPE`).
    pub const VALID_CONNECTION_TYPE: Self = Self(0x0020);
    /// Client supports the Monitor Layout PDU (`RNS_UD_CS_SUPPORT_MONITOR_LAYOUT_PDU`).
    pub const SUPPORT_MONITOR_LAYOUT_PDU: Self = Self(0x0040);
    /// Client supports network characteristics autodetection
    /// (`RNS_UD_CS_SUPPORT_NETCHAR_AUTODETECT`).
    pub const SUPPORT_NET_CHAR_AUTODETECT: Self = Self(0x0080);
    /// Client supports the Graphics Pipeline DVC — **the EGFX gate**
    /// (`RNS_UD_CS_SUPPORT_DYNVC_GFX_PROTOCOL`).
    pub const SUPPORT_DYN_VC_GFX_PROTOCOL: Self = Self(0x0100);
    /// Client supports dynamic time zone updates (`RNS_UD_CS_SUPPORT_DYNAMIC_TIME_ZONE`).
    pub const SUPPORT_DYNAMIC_TIME_ZONE: Self = Self(0x0200);
    /// Client supports the Heartbeat PDU (`RNS_UD_CS_SUPPORT_HEARTBEAT_PDU`,
    /// [`crate::heartbeat::Heartbeat`]), by which it can notice a dead connection early.
    ///
    /// Leave slack over the period the PDU states. WS2019 and Windows 11 state 1 second, and on an
    /// idle desktop their PDUs came about 1 or 2 seconds apart (#773). They came during other
    /// traffic too, where 2.2.16.1 says a server should send none, so a client should count any PDU
    /// as a sign of life and not wait for this one.
    ///
    /// No heartbeat comes on a connect whose `justrdp::McsConnectResult::message_channel_id` is
    /// `None`: the server opened no message channel, and the connect goes on without it.
    pub const SUPPORT_HEART_BEAT_PDU: Self = Self(0x0400);
    /// Client supports skipping the channel join sequence
    /// (`RNS_UD_CS_SUPPORT_SKIP_CHANNELJOIN`).
    pub const SUPPORT_SKIP_CHANNELJOIN: Self = Self(0x0800);

    /// No flags set. Nothing is advertised unless the caller asks for it.
    pub const fn empty() -> Self {
        Self(0)
    }

    /// The raw bitmask.
    pub const fn bits(self) -> u16 {
        self.0
    }

    /// Build from a raw bitmask (unknown bits are preserved — the spec reserves them).
    pub const fn from_bits(bits: u16) -> Self {
        Self(bits)
    }

    /// True if every bit in `other` is set in `self`.
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }
}

impl core::ops::BitOr for ClientEarlyCapabilityFlags {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

/// `earlyCapabilityFlags` in the Server Core Data (MS-RDPBCGR 2.2.1.4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ServerEarlyCapabilityFlags(u32);

impl ServerEarlyCapabilityFlags {
    /// `RNS_UD_SC_EDGE_ACTIONS_SUPPORTED` (v1).
    pub const EDGE_ACTIONS_SUPPORTED_V1: Self = Self(0x0000_0001);
    /// `RNS_UD_SC_DYNAMIC_DST_SUPPORTED`.
    pub const DYNAMIC_DST_SUPPORTED: Self = Self(0x0000_0002);
    /// `RNS_UD_SC_EDGE_ACTIONS_SUPPORTED_V2`.
    pub const EDGE_ACTIONS_SUPPORTED_V2: Self = Self(0x0000_0004);
    /// `RNS_UD_SC_SKIP_CHANNELJOIN_SUPPORTED` — the server allows the client to skip the MCS
    /// channel join sequence.
    pub const SKIP_CHANNELJOIN_SUPPORTED: Self = Self(0x0000_0008);

    /// No flag set.
    pub const fn empty() -> Self {
        Self(0)
    }

    /// The raw bitmask.
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Build from a raw bitmask.
    pub const fn from_bits(bits: u32) -> Self {
        Self(bits)
    }

    /// True if every bit in `other` is set in `self`.
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }
}

/// `rdpVersion` values for the Core Data blocks (a few common ones; the field is a plain `u32`).
pub const RDP_VERSION_5_PLUS: u32 = 0x0008_0004;
/// RDP 10.12 — what current Windows clients report.
pub const RDP_VERSION_10_12: u32 = 0x0008_0011;

/// `highColorDepth` — 15 bpp, a 555 RGB mask.
pub const HIGH_COLOR_DEPTH_15BPP: u16 = 0x000F;
/// `highColorDepth` — 16 bpp.
pub const HIGH_COLOR_DEPTH_16BPP: u16 = 0x0010;
/// `highColorDepth`: 8 bits per pixel.
pub const HIGH_COLOR_DEPTH_8BPP: u16 = 0x0008;
/// `highColorDepth` — 24 bpp.
pub const HIGH_COLOR_DEPTH_24BPP: u16 = 0x0018;
/// `supportedColorDepths` bits: 24, 16, 15, 32 bpp respectively.
pub const SUPPORTED_COLOR_DEPTH_24BPP: u16 = 0x0001;
pub const SUPPORTED_COLOR_DEPTH_16BPP: u16 = 0x0002;
pub const SUPPORTED_COLOR_DEPTH_15BPP: u16 = 0x0004;
pub const SUPPORTED_COLOR_DEPTH_32BPP: u16 = 0x0008;
/// `postBeta2ColorDepth` / `colorDepth` — 8 bpp (`RNS_UD_COLOR_8BPP`). The required-part
/// `colorDepth` is ignored by servers when the post-beta2 field is present, but must hold a
/// valid enum value.
pub const COLOR_DEPTH_8BPP: u16 = 0xCA01;
/// `postBeta2ColorDepth` — 15 bpp, a 555 RGB mask (`RNS_UD_COLOR_16BPP_555`).
pub const COLOR_DEPTH_15BPP: u16 = 0xCA02;
/// `postBeta2ColorDepth` — 16 bpp, a 565 RGB mask (`RNS_UD_COLOR_16BPP_565`).
pub const COLOR_DEPTH_16BPP: u16 = 0xCA03;
/// `postBeta2ColorDepth` — 24 bpp (`RNS_UD_COLOR_24BPP`).
pub const COLOR_DEPTH_24BPP: u16 = 0xCA04;
/// `keyboardType` — IBM enhanced (101/102-key), the common PC keyboard.
pub const KEYBOARD_TYPE_IBM_ENHANCED: u32 = 4;
/// `connectionType` — LAN.
pub const CONNECTION_TYPE_LAN: u8 = 6;
/// `CONNECTION_TYPE_AUTODETECT` (`[MS-RDPBCGR]` 2.2.1.3.2): the server measures the network. It
/// goes with `SUPPORT_NET_CHAR_AUTODETECT` in `earlyCapabilityFlags`. A server that can determine
/// the connection type SHOULD then ignore the client's `performanceFlags`.
pub const CONNECTION_TYPE_AUTODETECT: u8 = 7;

/// `secAccessSequence` — the only defined value, `RNS_UD_SAS_DEL` (protocol constant).
const SAS_SEQUENCE_DEL: u16 = 0xAA03;

/// Channel option bits for [`ChannelDef`] (MS-RDPBCGR 2.2.1.3.4.1 CHANNEL_DEF).
pub const CHANNEL_OPTION_INITIALIZED: u32 = 0x8000_0000;
pub const CHANNEL_OPTION_ENCRYPT_RDP: u32 = 0x4000_0000;
pub const CHANNEL_OPTION_ENCRYPT_SC: u32 = 0x2000_0000;
pub const CHANNEL_OPTION_ENCRYPT_CS: u32 = 0x1000_0000;
pub const CHANNEL_OPTION_PRI_HIGH: u32 = 0x0800_0000;
pub const CHANNEL_OPTION_PRI_MED: u32 = 0x0400_0000;
pub const CHANNEL_OPTION_PRI_LOW: u32 = 0x0200_0000;
pub const CHANNEL_OPTION_COMPRESS_RDP: u32 = 0x0080_0000;
pub const CHANNEL_OPTION_COMPRESS: u32 = 0x0040_0000;
pub const CHANNEL_OPTION_SHOW_PROTOCOL: u32 = 0x0020_0000;
pub const CHANNEL_OPTION_REMOTE_CONTROL_PERSISTENT: u32 = 0x0010_0000;

/// The most characters a static channel's name has: the field's 8 bytes less the null terminator
/// (`[MS-RDPBCGR]` 2.2.1.3.4.1).
pub const MAX_CHANNEL_NAME_CHARS: usize = 7;

const CHANNEL_NAME_FIELD_LEN: usize = MAX_CHANNEL_NAME_CHARS + 1;

/// A static virtual channel definition in the Client Network Data: a 7-character ANSI name
/// (null-padded to 8 bytes on the wire) plus option bits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelDef {
    /// The 8-byte on-wire name; the last byte is always the null terminator.
    /// [`ClientNetworkData::encode_into`] refuses one with a byte other than NUL after a NUL, and
    /// one whose last byte is not NUL.
    pub name: [u8; CHANNEL_NAME_FIELD_LEN],
    /// `CHANNEL_OPTION_*` bits.
    pub options: u32,
}

impl ChannelDef {
    /// Build a channel definition from an ASCII name of at most [`MAX_CHANNEL_NAME_CHARS`] characters.
    ///
    /// Refused with [`EncodeError::InvalidField`] when the name is not ASCII or holds U+0000,
    /// which the server reads as the name's end, and with [`EncodeError::TooLong`] when it is
    /// longer.
    pub fn new(name: &str, options: u32) -> Result<Self, EncodeError> {
        if !name.is_ascii() {
            return Err(EncodeError::InvalidField {
                field: CHANNEL_NAME_FIELD,
                reason: "not ASCII",
            });
        }
        let mut bytes = Vec::with_capacity(CHANNEL_NAME_FIELD_LEN);
        put_ansi_fixed(&mut bytes, CHANNEL_NAME_FIELD, name, CHANNEL_NAME_FIELD_LEN)?;
        let mut name = [0u8; CHANNEL_NAME_FIELD_LEN];
        name.copy_from_slice(&bytes);
        Ok(Self { name, options })
    }

    /// Whether a byte other than NUL follows a NUL in the name. The server reads the name up to
    /// its first NUL, so such a name is not the one written.
    pub fn name_holds_nul(&self) -> bool {
        let end = self
            .name
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(self.name.len());
        self.name[end..].iter().any(|&b| b != 0)
    }

    /// Whether the name's last byte is not NUL, which leaves the name no terminator
    /// (`[MS-RDPBCGR]` 2.2.1.3.4.1).
    pub fn name_unterminated(&self) -> bool {
        self.name[MAX_CHANNEL_NAME_CHARS] != 0
    }

    /// The channel name as a string (bytes before the first null).
    pub fn name_str(&self) -> &str {
        let end = self
            .name
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(self.name.len());
        core::str::from_utf8(&self.name[..end]).unwrap_or("")
    }
}

const CHANNEL_NAME_FIELD: &str = "CHANNEL_DEF.name";

/// Client Core Data (TS_UD_CS_CORE, 0xC001). All policy-bearing fields are caller-supplied; the
/// encoder always emits the optional chain through `serverSelectedProtocol` (the fields modern
/// servers expect), and the DPI tail after it when [`ClientCoreData::dpi`] is set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientCoreData {
    /// `rdpVersion` (e.g. [`RDP_VERSION_10_12`]).
    pub version: u32,
    /// Requested desktop width in pixels. justrdp's connect derives it from the host's Monitor
    /// Layout: the width of the Virtual Desktop that encloses every monitor.
    pub desktop_width: u16,
    /// Requested desktop height in pixels, derived as [`ClientCoreData::desktop_width`] is.
    pub desktop_height: u16,
    /// Active input locale identifier (e.g. 0x0409 en-US, 0x0412 ko-KR).
    pub keyboard_layout: u32,
    /// Client build number (informational).
    pub client_build: u32,
    /// Client machine name, at most 15 UTF-16 code units: [`ClientCoreData::encode_into`] refuses
    /// a longer one (#704), as `justrdp`'s connect layer does (#671).
    pub client_name: String,
    /// Keyboard type (e.g. [`KEYBOARD_TYPE_IBM_ENHANCED`]).
    pub keyboard_type: u32,
    /// Keyboard subtype (OEM-dependent).
    pub keyboard_subtype: u32,
    /// Number of function keys.
    pub keyboard_functional_keys_count: u32,
    /// IME file name (usually empty), at most [`MAX_CORE_STRING_UNITS`] UTF-16 code units:
    /// [`ClientCoreData::encode_into`] refuses a longer one (#704), as `justrdp`'s connect layer
    /// does (#674).
    pub ime_file_name: String,
    /// `postBeta2ColorDepth` (e.g. [`COLOR_DEPTH_8BPP`]); servers ignore it when
    /// `highColorDepth` is present. `justrdp::advertise` holds the values the core honours.
    pub post_beta2_color_depth: u16,
    /// `clientProductId` (informational, typically 1).
    pub client_product_id: u16,
    /// `serialNumber` (informational, typically 0).
    pub serial_number: u32,
    /// `highColorDepth` (e.g. [`HIGH_COLOR_DEPTH_24BPP`]).
    pub high_color_depth: u16,
    /// `supportedColorDepths` bits (`SUPPORTED_COLOR_DEPTH_*`).
    pub supported_color_depths: u16,
    /// **`earlyCapabilityFlags` — fully caller-controlled, all twelve flags** (ADR-0016).
    pub early_capability_flags: ClientEarlyCapabilityFlags,
    /// `clientDigProductId` (informational, usually empty), at most [`MAX_CORE_STRING_UNITS`]
    /// UTF-16 code units: [`ClientCoreData::encode_into`] refuses a longer one (#704), as
    /// `justrdp`'s connect layer does (#674).
    pub dig_product_id: String,
    /// `connectionType` (meaningful only with
    /// [`ClientEarlyCapabilityFlags::VALID_CONNECTION_TYPE`]).
    pub connection_type: u8,
    /// `serverSelectedProtocol` — echoes the protocol the server chose in the X.224 confirm.
    /// The connect state machine fills this with the negotiated value; it is protocol fact, not
    /// caller policy.
    pub server_selected_protocol: SecurityProtocol,
    /// The DPI tail after `serverSelectedProtocol` (`[MS-RDPBCGR]` 2.2.1.3.2): the desktop's
    /// physical size, orientation and scale factors the session starts at. `None` ends the body
    /// at `serverSelectedProtocol`, and the server starts the session at 100 percent. justrdp's
    /// connect derives it from the Monitor Layout's primary monitor, `None` when that monitor is
    /// of unknown size, not rotated and at 100 percent.
    ///
    /// A later resize carries its own scale: `justrdp::MonitorLayout::single` is at 100 percent,
    /// so a host connected at another scale keeps it across a resize only with a monitor built
    /// `with_scale`.
    pub dpi: Option<DesktopDpi>,
}

/// The Client Core Data fields after `serverSelectedProtocol` (`[MS-RDPBCGR]` 2.2.1.3.2), from
/// `desktopPhysicalWidth` on. Each field requires the ones before it, and the nesting holds the
/// three places the chain may end: after `desktopPhysicalHeight`, after `desktopOrientation`, or
/// after `deviceScaleFactor`. Every value reaches the wire verbatim; which ones the server reads
/// is the caller's policy, held by `justrdp`'s connect layer.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DesktopDpi {
    /// `desktopPhysicalWidth`, in millimetres. The server ignores both physical dimensions when
    /// either is outside 10–10000, so 0 says "unknown".
    pub physical_width: u32,
    /// `desktopPhysicalHeight`, in millimetres.
    pub physical_height: u32,
    /// `desktopOrientation` and the fields after it; `None` ends the chain here.
    pub orientation: Option<DesktopOrientation>,
}

/// `desktopOrientation` and the scale factors after it (`[MS-RDPBCGR]` 2.2.1.3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DesktopOrientation {
    /// `desktopOrientation`, in degrees: a 16-bit field here (the Display Control monitor
    /// layout's is 32-bit). The server reads 0, 90, 180 and 270.
    pub degrees: u16,
    /// `desktopScaleFactor` and `deviceScaleFactor`; `None` ends the chain here.
    pub scale: Option<DesktopScale>,
}

/// `desktopScaleFactor` and `deviceScaleFactor` (`[MS-RDPBCGR]` 2.2.1.3.2), in percent. The
/// server reads both only when the desktop factor is within 100–500 and the device factor is 100,
/// 140 or 180.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DesktopScale {
    /// `desktopScaleFactor`.
    pub desktop_scale_factor: u32,
    /// `deviceScaleFactor`.
    pub device_scale_factor: u32,
}

impl DesktopDpi {
    fn write_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.physical_width.to_le_bytes());
        out.extend_from_slice(&self.physical_height.to_le_bytes());
        if let Some(orientation) = &self.orientation {
            out.extend_from_slice(&orientation.degrees.to_le_bytes());
            if let Some(scale) = &orientation.scale {
                out.extend_from_slice(&scale.desktop_scale_factor.to_le_bytes());
                out.extend_from_slice(&scale.device_scale_factor.to_le_bytes());
            }
        }
    }

    fn decode(cur: &mut ReadCursor<'_>) -> Result<Self, DecodeError> {
        let physical_width = cur.read_u32_le()?;
        let physical_height = cur.read_u32_le()?;
        let orientation = if cur.remaining() == 0 {
            None
        } else {
            let degrees = cur.read_u16_le()?;
            let scale = if cur.remaining() == 0 {
                None
            } else {
                Some(DesktopScale {
                    desktop_scale_factor: cur.read_u32_le()?,
                    device_scale_factor: cur.read_u32_le()?,
                })
            };
            Some(DesktopOrientation { degrees, scale })
        };
        Ok(Self {
            physical_width,
            physical_height,
            orientation,
        })
    }
}

/// The most UTF-16 code units the Client Core Data `imeFileName` and `clientDigProductId`
/// carry: each is a 64-byte field (`[MS-RDPBCGR]` 2.2.1.3.2) the encoder ends with a null
/// terminator.
pub const MAX_CORE_STRING_UNITS: usize = 31;

const CORE_STRING_FIELD_LEN: usize = (MAX_CORE_STRING_UNITS + 1) * 2;

const CLIENT_NAME_FIELD_LEN: usize = 32;

impl Default for ClientCoreData {
    /// A sensible host-facing starting point that **advertises every early-capability flag
    /// justrdp can actually honour** — Set Error Info ([`ClientEarlyCapabilityFlags::SUPPORT_ERR_INFO_PDU`]),
    /// the EGFX gate ([`ClientEarlyCapabilityFlags::SUPPORT_DYN_VC_GFX_PROTOCOL`]), and channel-join
    /// skip ([`ClientEarlyCapabilityFlags::SUPPORT_SKIP_CHANNELJOIN`]) — each one a flag
    /// the core can honour (ADR-0016).
    ///
    /// This is a **default, not a hardcode** (ADR-0016): every field, including
    /// `early_capability_flags`, may be overridden — set, cleared, or extended — and the encoder
    /// passes whatever bits remain through verbatim (see `early_capability_flags_pass_through_verbatim`);
    /// `justrdp`'s connect layer refuses a bit it cannot honour rather than sending it (#357).
    /// A default-configured client therefore advertises `SUPPORT_ERR_INFO_PDU` and receives
    /// attributable Set Error Info PDUs without the host opting in (issue #42 C4 / #71), while a
    /// host that wants a leaner advertisement can still clear the flags.
    ///
    /// `server_selected_protocol` is left empty — the connect state machine fills it with the
    /// negotiated value (it is protocol fact, not caller policy).
    fn default() -> Self {
        Self {
            version: RDP_VERSION_10_12,
            desktop_width: 1280,
            desktop_height: 800,
            keyboard_layout: 0x0409, // en-US
            client_build: 18363,
            client_name: "justrdp".to_string(),
            keyboard_type: KEYBOARD_TYPE_IBM_ENHANCED,
            keyboard_subtype: 0,
            keyboard_functional_keys_count: 12,
            ime_file_name: String::new(),
            post_beta2_color_depth: COLOR_DEPTH_8BPP,
            client_product_id: 1,
            serial_number: 0,
            high_color_depth: HIGH_COLOR_DEPTH_24BPP,
            supported_color_depths: SUPPORTED_COLOR_DEPTH_24BPP
                | SUPPORTED_COLOR_DEPTH_16BPP
                | SUPPORTED_COLOR_DEPTH_32BPP,
            early_capability_flags: ClientEarlyCapabilityFlags::SUPPORT_ERR_INFO_PDU
                | ClientEarlyCapabilityFlags::SUPPORT_DYN_VC_GFX_PROTOCOL
                | ClientEarlyCapabilityFlags::SUPPORT_SKIP_CHANNELJOIN
                // Advertise the connectionType below: the server reads it only when this flag is
                // set ([MS-RDPBCGR] 2.2.1.3.2), so without it the LAN hint is dead data (#123).
                | ClientEarlyCapabilityFlags::VALID_CONNECTION_TYPE,
            dig_product_id: String::new(),
            connection_type: CONNECTION_TYPE_LAN,
            server_selected_protocol: SecurityProtocol::from_bits(0),
            dpi: None,
        }
    }
}

impl ClientCoreData {
    /// Append the block body (without the user-data header) to `out`.
    ///
    /// Refused with [`EncodeError::TooLong`] when `client_name` is past 15 UTF-16 code units or
    /// `ime_file_name` or `dig_product_id` past [`MAX_CORE_STRING_UNITS`], the most their
    /// fixed fields carry with a null terminator, and with [`EncodeError::InvalidField`] when one
    /// of the three holds U+0000, which would end it early; `out` is left as it was then.
    pub fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        let start = out.len();
        self.write_into(out).inspect_err(|_| out.truncate(start))
    }

    fn write_into(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        out.extend_from_slice(&self.version.to_le_bytes());
        out.extend_from_slice(&self.desktop_width.to_le_bytes());
        out.extend_from_slice(&self.desktop_height.to_le_bytes());
        out.extend_from_slice(&COLOR_DEPTH_8BPP.to_le_bytes()); // required-part colorDepth (ignored)
        out.extend_from_slice(&SAS_SEQUENCE_DEL.to_le_bytes());
        out.extend_from_slice(&self.keyboard_layout.to_le_bytes());
        out.extend_from_slice(&self.client_build.to_le_bytes());
        put_utf16_fixed(
            out,
            "TS_UD_CS_CORE.clientName",
            &self.client_name,
            CLIENT_NAME_FIELD_LEN,
        )?;
        out.extend_from_slice(&self.keyboard_type.to_le_bytes());
        out.extend_from_slice(&self.keyboard_subtype.to_le_bytes());
        out.extend_from_slice(&self.keyboard_functional_keys_count.to_le_bytes());
        put_utf16_fixed(
            out,
            "TS_UD_CS_CORE.imeFileName",
            &self.ime_file_name,
            CORE_STRING_FIELD_LEN,
        )?;
        // Optional chain (each field requires all previous ones — MS-RDPBCGR 2.2.1.3.2):
        out.extend_from_slice(&self.post_beta2_color_depth.to_le_bytes());
        out.extend_from_slice(&self.client_product_id.to_le_bytes());
        out.extend_from_slice(&self.serial_number.to_le_bytes());
        out.extend_from_slice(&self.high_color_depth.to_le_bytes());
        out.extend_from_slice(&self.supported_color_depths.to_le_bytes());
        out.extend_from_slice(&self.early_capability_flags.bits().to_le_bytes());
        put_utf16_fixed(
            out,
            "TS_UD_CS_CORE.clientDigProductId",
            &self.dig_product_id,
            CORE_STRING_FIELD_LEN,
        )?;
        out.push(self.connection_type);
        out.push(0); // pad1octet
        out.extend_from_slice(&self.server_selected_protocol.bits().to_le_bytes());
        if let Some(dpi) = &self.dpi {
            dpi.write_into(out);
        }
        Ok(())
    }

    /// Decode a block body through `serverSelectedProtocol`, and the DPI tail as far as the body
    /// carries it: after `desktopPhysicalHeight`, `desktopOrientation` or `deviceScaleFactor`,
    /// the three places 2.2.1.3.2 lets it end. A body that stops at an earlier optional field
    /// (2.2.1.3.2 makes every field from `postBeta2ColorDepth` on optional), or inside a field or
    /// a pair 2.2.1.3.2 makes go together, is an error. Every tail value is kept as sent. Bytes
    /// after `deviceScaleFactor` are not read. The 4.1.3 example's body ends at
    /// `serverSelectedProtocol`.
    pub fn decode(body: &[u8]) -> Result<Self, DecodeError> {
        let mut cur = ReadCursor::new(body, "client core data");
        let version = cur.read_u32_le()?;
        let desktop_width = cur.read_u16_le()?;
        let desktop_height = cur.read_u16_le()?;
        cur.read_u16_le()?; // colorDepth (superseded)
        cur.read_u16_le()?; // SASSequence
        let keyboard_layout = cur.read_u32_le()?;
        let client_build = cur.read_u32_le()?;
        let client_name = read_utf16_fixed(&mut cur, CLIENT_NAME_FIELD_LEN)?;
        let keyboard_type = cur.read_u32_le()?;
        let keyboard_subtype = cur.read_u32_le()?;
        let keyboard_functional_keys_count = cur.read_u32_le()?;
        let ime_file_name = read_utf16_fixed(&mut cur, CORE_STRING_FIELD_LEN)?;
        let post_beta2_color_depth = cur.read_u16_le()?;
        let client_product_id = cur.read_u16_le()?;
        let serial_number = cur.read_u32_le()?;
        let high_color_depth = cur.read_u16_le()?;
        let supported_color_depths = cur.read_u16_le()?;
        let early_capability_flags = ClientEarlyCapabilityFlags::from_bits(cur.read_u16_le()?);
        let dig_product_id = read_utf16_fixed(&mut cur, CORE_STRING_FIELD_LEN)?;
        let connection_type = cur.read_u8()?;
        cur.read_u8()?; // pad1octet
        let server_selected_protocol = SecurityProtocol::from_bits(cur.read_u32_le()?);
        let dpi = if cur.remaining() == 0 {
            None
        } else {
            Some(DesktopDpi::decode(&mut cur)?)
        };

        Ok(Self {
            version,
            desktop_width,
            desktop_height,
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
            server_selected_protocol,
            dpi,
        })
    }
}

/// Client Security Data (TS_UD_CS_SEC, 0xC002). With TLS/NLA transport security both fields are
/// zero. Standard RDP Security advertises its methods here (ADR-0020).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ClientSecurityData {
    /// `encryptionMethods` bitmask (0 with TLS).
    pub encryption_methods: u32,
    /// `extEncryptionMethods` (French-locale legacy field; 0 with TLS).
    pub ext_encryption_methods: u32,
}

impl ClientSecurityData {
    /// Append the block body to `out`.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.encryption_methods.to_le_bytes());
        out.extend_from_slice(&self.ext_encryption_methods.to_le_bytes());
    }

    /// Decode a block body.
    pub fn decode(body: &[u8]) -> Result<Self, DecodeError> {
        let mut cur = ReadCursor::new(body, "client security data");
        Ok(Self {
            encryption_methods: cur.read_u32_le()?,
            ext_encryption_methods: cur.read_u32_le()?,
        })
    }
}

/// The most static channels a Client Network Data requests (`[MS-RDPBCGR]` 2.2.1.3.4).
pub const MAX_STATIC_CHANNELS: usize = 31;

/// Client Network Data (TS_UD_CS_NET, 0xC003): the static virtual channel request list. The
/// server answers with one channel ID per requested channel, in order.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ClientNetworkData {
    /// Requested static channels, at most [`MAX_STATIC_CHANNELS`].
    pub channels: Vec<ChannelDef>,
}

impl ClientNetworkData {
    /// Append the block body to `out`.
    ///
    /// Refused, `out` untouched, at the first channel whose name is not the one the server reads:
    /// with [`EncodeError::InvalidField`] when it holds a byte other than NUL after a NUL
    /// ([`ChannelDef::name_holds_nul`]), and with [`EncodeError::TooLong`] when its last byte is
    /// not NUL, an 8-character name ([`ChannelDef::name_unterminated`]). Refused with
    /// [`EncodeError::TooLong`] too, `out` untouched, past `u32::MAX` channels.
    pub fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        for channel in &self.channels {
            if channel.name_holds_nul() {
                return Err(EncodeError::InvalidField {
                    field: CHANNEL_NAME_FIELD,
                    reason: HOLDS_NUL,
                });
            }
            if channel.name_unterminated() {
                return Err(EncodeError::TooLong {
                    field: CHANNEL_NAME_FIELD,
                    len: channel.name.len(),
                    max: MAX_CHANNEL_NAME_CHARS,
                });
            }
        }
        let count = u32_length("TS_UD_CS_NET.channelCount", self.channels.len())?;
        out.extend_from_slice(&count.to_le_bytes());
        for channel in &self.channels {
            out.extend_from_slice(&channel.name);
            out.extend_from_slice(&channel.options.to_le_bytes());
        }
        Ok(())
    }

    /// Decode a block body.
    pub fn decode(body: &[u8]) -> Result<Self, DecodeError> {
        let mut cur = ReadCursor::new(body, "client network data");
        let count = cur.read_u32_le()? as usize;
        if count > MAX_STATIC_CHANNELS {
            return Err(DecodeError::InvalidField {
                field: "channelCount",
                reason: "more than 31 static channels",
            });
        }
        let mut channels = Vec::with_capacity(count);
        for _ in 0..count {
            let name_slice = cur.read_slice(CHANNEL_NAME_FIELD_LEN)?;
            let mut name = [0u8; CHANNEL_NAME_FIELD_LEN];
            name.copy_from_slice(name_slice);
            let options = cur.read_u32_le()?;
            channels.push(ChannelDef { name, options });
        }
        Ok(Self { channels })
    }
}

/// `Flags` of the Client Cluster Data (`[MS-RDPBCGR]` 2.2.1.3.5), redirection version included:
/// bits 2–5 are `ServerSessionRedirectionVersionMask`. Every bit is kept as the caller or the
/// client set it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ClusterFlags(u32);

impl ClusterFlags {
    /// The client can take a Server Redirection PDU (`REDIRECTION_SUPPORTED`).
    pub const REDIRECTION_SUPPORTED: Self = Self(0x0000_0001);
    /// `RedirectedSessionID` is valid: the client asks to be connected to that session
    /// (`REDIRECTED_SESSIONID_FIELD_VALID`). mstsc's `/admin` sets it with session 0.
    pub const REDIRECTED_SESSION_ID_FIELD_VALID: Self = Self(0x0000_0002);
    /// The client is logged on with a smart card (`REDIRECTED_SMARTCARD`).
    pub const REDIRECTED_SMARTCARD: Self = Self(0x0000_0040);
    /// `ServerSessionRedirectionVersionMask`: the bits that hold the `REDIRECTION_VERSION*` value.
    pub const REDIRECTION_VERSION_MASK: Self = Self(0x0000_003C);
    /// `REDIRECTION_VERSION3`, as mstsc sends it from RDP 5.1. This and the versions below go beside
    /// [`Self::REDIRECTION_SUPPORTED`].
    pub const REDIRECTION_VERSION3: Self = Self(0x02 << 2);
    /// `REDIRECTION_VERSION4`, as mstsc sends it from RDP 6.0.
    pub const REDIRECTION_VERSION4: Self = Self(0x03 << 2);
    /// `REDIRECTION_VERSION5`, as mstsc sends it from RDP 7.0.
    pub const REDIRECTION_VERSION5: Self = Self(0x04 << 2);
    /// `REDIRECTION_VERSION6`, as mstsc sends it from RDP 8.0.
    pub const REDIRECTION_VERSION6: Self = Self(0x05 << 2);

    /// The raw bitmask.
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Build from a raw bitmask, every bit kept.
    pub const fn from_bits(bits: u32) -> Self {
        Self(bits)
    }

    /// True if every bit in `other` is set in `self`.
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }
}

impl core::ops::BitOr for ClusterFlags {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

/// Client Cluster Data (TS_UD_CS_CLUSTER, 0xC004, `[MS-RDPBCGR]` 2.2.1.3.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ClientClusterData {
    /// `Flags`.
    pub flags: ClusterFlags,
    /// `RedirectedSessionID`, read by the server only under
    /// [`ClusterFlags::REDIRECTED_SESSION_ID_FIELD_VALID`].
    pub redirected_session_id: u32,
}

impl ClientClusterData {
    /// Append the block body to `out`.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.flags.bits().to_le_bytes());
        out.extend_from_slice(&self.redirected_session_id.to_le_bytes());
    }

    /// Decode a block body.
    pub fn decode(body: &[u8]) -> Result<Self, DecodeError> {
        let mut cur = ReadCursor::new(body, "client cluster data");
        Ok(Self {
            flags: ClusterFlags::from_bits(cur.read_u32_le()?),
            redirected_session_id: cur.read_u32_le()?,
        })
    }
}

/// The most monitors the Client Monitor Data carries (`[MS-RDPBCGR]` 2.2.1.3.6).
pub const MAX_MONITORS: usize = 16;

/// The size of one `TS_MONITOR_DEF` and of one `TS_MONITOR_ATTRIBUTES`.
const MONITOR_ENTRY_LEN: u32 = 20;

/// `flags` of a `TS_MONITOR_DEF` (`[MS-RDPBCGR]` 2.2.1.3.6.1). Every bit is kept as the caller
/// or the client set it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MonitorFlags(u32);

impl MonitorFlags {
    /// `TS_MONITOR_PRIMARY`: this is the primary monitor, whose top-left corner is (0, 0).
    pub const PRIMARY: Self = Self(0x0000_0001);

    /// No flag set.
    pub const fn empty() -> Self {
        Self(0)
    }

    /// The raw bitmask.
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Build from a raw bitmask, every bit kept.
    pub const fn from_bits(bits: u32) -> Self {
        Self(bits)
    }

    /// True if every bit in `other` is set in `self`.
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }
}

/// One monitor (`TS_MONITOR_DEF`, `[MS-RDPBCGR]` 2.2.1.3.6.1) of the Client Monitor Data, the
/// server's Monitor Layout PDU or its Reset Graphics PDU: its rectangle relative to the primary
/// monitor's top-left corner, the right and bottom edges inclusive. Every value reaches the wire,
/// and the decoder, verbatim.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MonitorDef {
    /// `left`.
    pub left: i32,
    /// `top`.
    pub top: i32,
    /// `right`, inclusive.
    pub right: i32,
    /// `bottom`, inclusive.
    pub bottom: i32,
    /// `flags`.
    pub flags: MonitorFlags,
}

/// Client Monitor Data (TS_UD_CS_MONITOR, 0xC005, `[MS-RDPBCGR]` 2.2.1.3.6): the client's monitor
/// layout. An Extended Client Data Block, which 2.2.1.3.6 forbids sending to a server whose
/// `RDP_NEG_RSP` lacks [`crate::nego::EXTENDED_CLIENT_DATA_SUPPORTED`]. The reserved `flags`
/// field is written 0 and not kept.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ClientMonitorData {
    /// `monitorDefArray`, at most [`MAX_MONITORS`].
    pub monitors: Vec<MonitorDef>,
}

impl ClientMonitorData {
    /// Append the block body to `out`. Refused with [`EncodeError::TooLong`] past
    /// [`MAX_MONITORS`] monitors, which the receiver refuses; `out` is left as it was then.
    pub fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        let count = monitor_count("TS_UD_CS_MONITOR.monitorCount", self.monitors.len())?;
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        write_monitor_defs(out, &self.monitors);
        Ok(())
    }

    /// Decode a block body. A `monitorCount` past [`MAX_MONITORS`] is an error, as it is in
    /// FreeRDP 3.32.1 (`gcc_read_client_monitor_data`) and `ironrdp-pdu` 0.11; bytes after the
    /// last monitor are not read.
    pub fn decode(body: &[u8]) -> Result<Self, DecodeError> {
        let mut cur = ReadCursor::new(body, "client monitor data");
        cur.read_u32_le()?; // flags (reserved)
        let count = read_monitor_count(&mut cur, "TS_UD_CS_MONITOR.monitorCount")?;
        Ok(Self {
            monitors: read_monitor_defs(&mut cur, count)?,
        })
    }
}

/// One monitor's attributes in the Client Monitor Extended Data (`TS_MONITOR_ATTRIBUTES`,
/// `[MS-RDPBCGR]` 2.2.1.3.10.1). Every value reaches the wire, and the decoder, verbatim; the
/// server ignores a physical size outside 10–10000 mm, an orientation other than 0, 90, 180 or
/// 270, and both scale factors unless the desktop factor is within 100–500 and the device factor
/// is 100, 140 or 180.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MonitorAttributes {
    /// `physicalWidth`, in millimetres.
    pub physical_width: u32,
    /// `physicalHeight`, in millimetres.
    pub physical_height: u32,
    /// `orientation`, in degrees.
    pub orientation: u32,
    /// `desktopScaleFactor`, in percent.
    pub desktop_scale_factor: u32,
    /// `deviceScaleFactor`, in percent.
    pub device_scale_factor: u32,
}

/// Client Monitor Extended Data (TS_UD_CS_MONITOR_EX, 0xC008, `[MS-RDPBCGR]` 2.2.1.3.10): one
/// [`MonitorAttributes`] per monitor of the Client Monitor Data, in its order. An Extended Client
/// Data Block, like [`ClientMonitorData`]. The reserved `flags` field is written 0 and not kept.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ClientMonitorExtendedData {
    /// `monitorAttributesArray`, at most [`MAX_MONITORS`].
    pub attributes: Vec<MonitorAttributes>,
}

impl ClientMonitorExtendedData {
    /// Append the block body to `out`. Refused with [`EncodeError::TooLong`] past
    /// [`MAX_MONITORS`] entries; `out` is left as it was then.
    pub fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        let count = monitor_count("TS_UD_CS_MONITOR_EX.monitorCount", self.attributes.len())?;
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&MONITOR_ENTRY_LEN.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        for a in &self.attributes {
            for value in [
                a.physical_width,
                a.physical_height,
                a.orientation,
                a.desktop_scale_factor,
                a.device_scale_factor,
            ] {
                out.extend_from_slice(&value.to_le_bytes());
            }
        }
        Ok(())
    }

    /// Decode a block body. A `monitorAttributeSize` other than 20, which 2.2.1.3.10 requires,
    /// and a `monitorCount` past [`MAX_MONITORS`] are errors, as in FreeRDP 3.32.1
    /// (`gcc_read_client_monitor_extended_data`) and `ironrdp-pdu` 0.11; bytes after the last
    /// entry are not read.
    pub fn decode(body: &[u8]) -> Result<Self, DecodeError> {
        let mut cur = ReadCursor::new(body, "client monitor extended data");
        cur.read_u32_le()?; // flags (reserved)
        if cur.read_u32_le()? != MONITOR_ENTRY_LEN {
            return Err(DecodeError::InvalidField {
                field: "TS_UD_CS_MONITOR_EX.monitorAttributeSize",
                reason: "not 20",
            });
        }
        let count = read_monitor_count(&mut cur, "TS_UD_CS_MONITOR_EX.monitorCount")?;
        let attributes = (0..count)
            .map(|_| {
                Ok(MonitorAttributes {
                    physical_width: cur.read_u32_le()?,
                    physical_height: cur.read_u32_le()?,
                    orientation: cur.read_u32_le()?,
                    desktop_scale_factor: cur.read_u32_le()?,
                    device_scale_factor: cur.read_u32_le()?,
                })
            })
            .collect::<Result<_, DecodeError>>()?;
        Ok(Self { attributes })
    }
}

pub(crate) fn monitor_count(field: &'static str, len: usize) -> Result<u32, EncodeError> {
    length_up_to(field, len, MAX_MONITORS)
}

pub(crate) fn read_monitor_count(
    cur: &mut ReadCursor<'_>,
    field: &'static str,
) -> Result<usize, DecodeError> {
    let count = cur.read_u32_le()?;
    if count as usize > MAX_MONITORS {
        return Err(DecodeError::InvalidField {
            field,
            reason: "more than 16 monitors",
        });
    }
    Ok(count as usize)
}

pub(crate) fn write_monitor_defs(out: &mut Vec<u8>, monitors: &[MonitorDef]) {
    for m in monitors {
        for edge in [m.left, m.top, m.right, m.bottom] {
            out.extend_from_slice(&edge.to_le_bytes());
        }
        out.extend_from_slice(&m.flags.bits().to_le_bytes());
    }
}

pub(crate) fn read_monitor_defs(
    cur: &mut ReadCursor<'_>,
    count: usize,
) -> Result<Vec<MonitorDef>, DecodeError> {
    (0..count)
        .map(|_| {
            Ok(MonitorDef {
                left: cur.read_u32_le()? as i32,
                top: cur.read_u32_le()? as i32,
                right: cur.read_u32_le()? as i32,
                bottom: cur.read_u32_le()? as i32,
                flags: MonitorFlags::from_bits(cur.read_u32_le()?),
            })
        })
        .collect()
}

const MONITOR_COUNT_MISMATCH: &str = "not the Client Monitor Data's monitorCount";

fn monitor_counts_agree(
    monitor: Option<&ClientMonitorData>,
    extended: Option<&ClientMonitorExtendedData>,
) -> bool {
    extended.is_none_or(|e| e.attributes.len() == monitor.map_or(0, |m| m.monitors.len()))
}

/// GCC user-data block types the client sends.
const CS_CORE: u16 = 0xC001;
const CS_SECURITY: u16 = 0xC002;
const CS_NET: u16 = 0xC003;
const CS_CLUSTER: u16 = 0xC004;
const CS_MONITOR: u16 = 0xC005;
const CS_MCS_MSGCHANNEL: u16 = 0xC006;
const CS_MONITOR_EX: u16 = 0xC008;
const CS_MULTITRANSPORT: u16 = 0xC00A;
/// GCC user-data block types the server sends.
const SC_CORE: u16 = 0x0C01;
const SC_SECURITY: u16 = 0x0C02;
const SC_NET: u16 = 0x0C03;
const SC_MCS_MSGCHANNEL: u16 = 0x0C04;
const SC_MULTITRANSPORT: u16 = 0x0C08;

/// The full set of client GCC blocks for the Connect-Initial.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientGccBlocks {
    pub core: ClientCoreData,
    /// Sent after the Core block when `Some`; `None` sends no Cluster block.
    pub cluster: Option<ClientClusterData>,
    pub security: ClientSecurityData,
    /// Always sent (MS-RDPBCGR mandates Core/Security/Network), possibly with zero channels.
    pub network: ClientNetworkData,
    /// Sent after the Network block when `Some`; `None` sends no Monitor block.
    pub monitor: Option<ClientMonitorData>,
    /// Whether to send the Client Message Channel Data (TS_UD_CS_MCS_MSGCHANNEL, 0xC006,
    /// `[MS-RDPBCGR]` 2.2.1.3.7), which asks the server for the MCS message channel
    /// ([`ServerGccBlocks::message_channel_id`]). Sent after the Monitor block. An Extended Client
    /// Data Block, like [`ClientMonitorData`]. Its reserved `flags` field is written 0 and not
    /// kept.
    pub message_channel: bool,
    /// `flags` of the Client Multitransport Channel Data (TS_UD_CS_MULTITRANSPORT, 0xC00A,
    /// `[MS-RDPBCGR]` 2.2.1.3.8), the transports the client's multitransport layer supports.
    /// Every bit is kept as sent. Sent after the Message Channel block when `Some`; `None` sends
    /// no such block. An Extended Client Data Block, like [`ClientMonitorData`].
    pub multi_transport_flags: Option<u32>,
    /// Sent after the Monitor block when `Some`, with as many entries as it has monitors;
    /// `None` sends no Monitor Extended block.
    pub monitor_extended: Option<ClientMonitorExtendedData>,
}

/// Write one user-data block: TS_UD_HEADER (type LE, length LE including the 4-byte header)
/// followed by the body.
fn write_block(out: &mut Vec<u8>, block_type: u16, body: &[u8]) -> Result<(), EncodeError> {
    let length = u16_length("TS_UD_HEADER.length", body.len() + 4)?;
    out.extend_from_slice(&block_type.to_le_bytes());
    out.extend_from_slice(&length.to_le_bytes());
    out.extend_from_slice(body);
    Ok(())
}

impl ClientGccBlocks {
    /// Encode all blocks (Core, Cluster when set, Security, Network, then Monitor, Message Channel,
    /// Multitransport and Monitor Extended when set) back to back. FreeRDP 3.32.1
    /// (`gcc_write_client_data_blocks`) writes the same order, except that its Message Channel
    /// and Multitransport blocks follow the Monitor Extended block; `[MS-RDPBCGR]` 2.2.1.3 lists
    /// them before.
    ///
    /// Refused with [`EncodeError::TooLong`] when a block is past the 65535 bytes its
    /// `TS_UD_HEADER.length` carries, which only the Network block's channels can reach, when a
    /// Client Core Data string is past its fixed field, or when a channel name has no terminator,
    /// or with [`EncodeError::InvalidField`] when a Client Core Data string holds U+0000
    /// ([`ClientCoreData::encode_into`]) or a channel name holds a byte other than NUL after a
    /// NUL ([`ClientNetworkData::encode_into`]). Also refused with [`EncodeError::TooLong`] past
    /// [`MAX_MONITORS`] monitors or attribute entries, and with [`EncodeError::InvalidField`]
    /// when the Monitor Extended block's count is not the Monitor block's (none counts 0), which
    /// 2.2.1.3.10 requires.
    pub fn encode(&self) -> Result<Vec<u8>, EncodeError> {
        let mut out = Vec::with_capacity(256);
        let mut body = Vec::with_capacity(216);
        self.core.encode_into(&mut body)?;
        write_block(&mut out, CS_CORE, &body)?;
        if let Some(cluster) = self.cluster {
            body.clear();
            cluster.encode_into(&mut body);
            write_block(&mut out, CS_CLUSTER, &body)?;
        }
        body.clear();
        self.security.encode_into(&mut body);
        write_block(&mut out, CS_SECURITY, &body)?;
        body.clear();
        self.network.encode_into(&mut body)?;
        write_block(&mut out, CS_NET, &body)?;
        if let Some(monitor) = &self.monitor {
            body.clear();
            monitor.encode_into(&mut body)?;
            write_block(&mut out, CS_MONITOR, &body)?;
        }
        if self.message_channel {
            write_block(&mut out, CS_MCS_MSGCHANNEL, &0u32.to_le_bytes())?;
        }
        if let Some(flags) = self.multi_transport_flags {
            write_block(&mut out, CS_MULTITRANSPORT, &flags.to_le_bytes())?;
        }
        if let Some(extended) = &self.monitor_extended {
            if !monitor_counts_agree(self.monitor.as_ref(), Some(extended)) {
                return Err(EncodeError::InvalidField {
                    field: "TS_UD_CS_MONITOR_EX.monitorCount",
                    reason: MONITOR_COUNT_MISMATCH,
                });
            }
            body.clear();
            extended.encode_into(&mut body)?;
            write_block(&mut out, CS_MONITOR_EX, &body)?;
        }
        Ok(out)
    }

    /// Decode a block sequence: the client's, as a relay host reads it through
    /// [`decode_conference_create_request`] (ADR-0021). Blocks of other types are skipped. A
    /// Monitor Extended block whose count is not the Monitor block's (none counts 0) is an error,
    /// as in FreeRDP 3.32.1 (`gcc_read_client_monitor_extended_data`).
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut cur = ReadCursor::new(bytes, "client gcc blocks");
        let mut core = None;
        let mut cluster = None;
        let mut security = None;
        let mut network = None;
        let mut monitor = None;
        let mut monitor_extended = None;
        let mut message_channel = false;
        let mut multi_transport_flags = None;
        while cur.remaining() >= 4 {
            let (block_type, body) = read_block(&mut cur)?;
            match block_type {
                CS_CORE => core = Some(ClientCoreData::decode(body)?),
                CS_CLUSTER => cluster = Some(ClientClusterData::decode(body)?),
                CS_SECURITY => security = Some(ClientSecurityData::decode(body)?),
                CS_NET => network = Some(ClientNetworkData::decode(body)?),
                CS_MONITOR => monitor = Some(ClientMonitorData::decode(body)?),
                CS_MCS_MSGCHANNEL => {
                    ReadCursor::new(body, "client message channel data").read_u32_le()?; // flags (reserved)
                    message_channel = true;
                }
                CS_MULTITRANSPORT => {
                    let mut c = ReadCursor::new(body, "client multitransport channel data");
                    multi_transport_flags = Some(c.read_u32_le()?);
                }
                CS_MONITOR_EX => monitor_extended = Some(ClientMonitorExtendedData::decode(body)?),
                _ => {} // unknown blocks are skipped (length-prefixed)
            }
        }
        if !monitor_counts_agree(monitor.as_ref(), monitor_extended.as_ref()) {
            return Err(DecodeError::InvalidField {
                field: "TS_UD_CS_MONITOR_EX.monitorCount",
                reason: MONITOR_COUNT_MISMATCH,
            });
        }
        Ok(Self {
            core: core.ok_or(DecodeError::InvalidField {
                field: "gcc.core",
                reason: "Client Core Data block missing",
            })?,
            cluster,
            security: security.ok_or(DecodeError::InvalidField {
                field: "gcc.security",
                reason: "Client Security Data block missing",
            })?,
            network: network.unwrap_or_default(),
            monitor,
            message_channel,
            multi_transport_flags,
            monitor_extended,
        })
    }
}

/// Read one user-data block header + body.
fn read_block<'a>(cur: &mut ReadCursor<'a>) -> Result<(u16, &'a [u8]), DecodeError> {
    let block_type = cur.read_u16_le()?;
    let block_len = cur.read_u16_le()? as usize;
    let body_len = block_len.checked_sub(4).ok_or(DecodeError::InvalidField {
        field: "gcc.blockLen",
        reason: "shorter than the 4-byte user-data header",
    })?;
    Ok((block_type, cur.read_slice(body_len)?))
}

/// Server Core Data (TS_UD_SC_CORE, 0x0C01). The optional fields appear in order; truncation at
/// any boundary is valid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServerCoreData {
    /// The server's `rdpVersion`.
    pub version: u32,
    /// `clientRequestedProtocols` echoed back, if present.
    pub client_requested_protocols: Option<SecurityProtocol>,
    /// The server's `earlyCapabilityFlags`, if present — carries
    /// [`ServerEarlyCapabilityFlags::SKIP_CHANNELJOIN_SUPPORTED`].
    pub early_capability_flags: Option<ServerEarlyCapabilityFlags>,
}

impl ServerCoreData {
    /// Decode a block body, tolerating the optional-field truncation points.
    pub fn decode(body: &[u8]) -> Result<Self, DecodeError> {
        let mut cur = ReadCursor::new(body, "server core data");
        let version = cur.read_u32_le()?;
        let client_requested_protocols = if cur.remaining() >= 4 {
            Some(SecurityProtocol::from_bits(cur.read_u32_le()?))
        } else {
            None
        };
        let early_capability_flags = if cur.remaining() >= 4 {
            Some(ServerEarlyCapabilityFlags::from_bits(cur.read_u32_le()?))
        } else {
            None
        };
        Ok(Self {
            version,
            client_requested_protocols,
            early_capability_flags,
        })
    }

    /// Append the block body: `rdpVersion`, then each optional field that is set.
    ///
    /// Refused with [`EncodeError::InvalidField`] when `early_capability_flags` is set without
    /// `client_requested_protocols`, since [`ServerCoreData::decode`] would read the flags back
    /// as the echoed protocols; nothing is written then.
    pub fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        if self.early_capability_flags.is_some() && self.client_requested_protocols.is_none() {
            return Err(EncodeError::InvalidField {
                field: "TS_UD_SC_CORE.earlyCapabilityFlags",
                reason: "set without clientRequestedProtocols, the optional field before it",
            });
        }
        out.extend_from_slice(&self.version.to_le_bytes());
        if let Some(protocols) = self.client_requested_protocols {
            out.extend_from_slice(&protocols.bits().to_le_bytes());
        }
        if let Some(flags) = self.early_capability_flags {
            out.extend_from_slice(&flags.bits().to_le_bytes());
        }
        Ok(())
    }
}

/// Server Network Data (TS_UD_SC_NET, 0x0C03): the I/O channel ID plus one channel ID per
/// requested static channel (0 marks a refused channel).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerNetworkData {
    /// `MCSChannelId` of the I/O channel (conventionally 1003).
    pub io_channel: u16,
    /// Channel IDs answering the client's channel list, in request order.
    pub channel_ids: Vec<u16>,
}

impl ServerNetworkData {
    /// Decode a block body (the trailing 2-byte pad for odd counts is tolerated).
    pub fn decode(body: &[u8]) -> Result<Self, DecodeError> {
        let mut cur = ReadCursor::new(body, "server network data");
        let io_channel = cur.read_u16_le()?;
        let count = cur.read_u16_le()? as usize;
        let mut channel_ids = Vec::with_capacity(count);
        for _ in 0..count {
            channel_ids.push(cur.read_u16_le()?);
        }
        Ok(Self {
            io_channel,
            channel_ids,
        })
    }

    /// Append the block body, with the 2-byte `Pad` [MS-RDPBCGR] 2.2.1.4.4 requires after an odd
    /// number of channel IDs.
    ///
    /// Refused with [`EncodeError::TooLong`] when there are more channel IDs than the 65535
    /// `channelCount` carries; nothing is written then.
    pub fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        let count = u16_length("TS_UD_SC_NET.channelCount", self.channel_ids.len())?;
        out.extend_from_slice(&self.io_channel.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        for id in &self.channel_ids {
            out.extend_from_slice(&id.to_le_bytes());
        }
        if self.channel_ids.len() % 2 == 1 {
            out.extend_from_slice(&[0, 0]);
        }
        Ok(())
    }
}

/// Server Security Data (TS_UD_SC_SEC1, 0x0C02). With TLS both fields are zero and no server
/// random / certificate follows, which is what [`Default`] gives: no encryption.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServerSecurityData {
    /// `encryptionMethod` the server selected (0 with TLS).
    pub encryption_method: u32,
    /// `encryptionLevel` (0 = none, with TLS).
    pub encryption_level: u32,
    /// `serverRandom`, as long as the server sent it; empty with TLS.
    pub server_random: Vec<u8>,
    /// `serverCertificate`, undecoded (`license::ServerCertificate::decode`); empty with TLS.
    pub server_certificate: Vec<u8>,
}

impl ServerSecurityData {
    /// Decode a block body.
    pub fn decode(body: &[u8]) -> Result<Self, DecodeError> {
        let mut cur = ReadCursor::new(body, "server security data");
        let encryption_method = cur.read_u32_le()?;
        let encryption_level = cur.read_u32_le()?;
        let (mut server_random, mut server_certificate) = (Vec::new(), Vec::new());
        if encryption_method != 0 || encryption_level != 0 {
            let random_len = cur.read_u32_le()? as usize;
            let cert_len = cur.read_u32_le()? as usize;
            server_random = cur.read_slice(random_len)?.to_vec();
            server_certificate = cur.read_slice(cert_len)?.to_vec();
        }
        Ok(Self {
            encryption_method,
            encryption_level,
            server_random,
            server_certificate,
        })
    }

    /// Append the block body. The random and certificate, with their lengths, follow only when
    /// `encryption_method` or `encryption_level` is set, as [`ServerSecurityData::decode`] reads
    /// them.
    ///
    /// Refused with [`EncodeError::InvalidField`] when both are 0 and a server random or
    /// certificate is given, which the decoder would not read, and with [`EncodeError::TooLong`]
    /// when either is past the `u32::MAX` bytes of its length field; nothing is written then.
    pub fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        let encrypted = self.encryption_method != 0 || self.encryption_level != 0;
        if !encrypted && !(self.server_random.is_empty() && self.server_certificate.is_empty()) {
            return Err(EncodeError::InvalidField {
                field: "TS_UD_SC_SEC1",
                reason: "a server random or certificate with no encryption method or level",
            });
        }
        let random_len = u32_length("TS_UD_SC_SEC1.serverRandomLen", self.server_random.len())?;
        let cert_len = u32_length("TS_UD_SC_SEC1.serverCertLen", self.server_certificate.len())?;
        out.extend_from_slice(&self.encryption_method.to_le_bytes());
        out.extend_from_slice(&self.encryption_level.to_le_bytes());
        if encrypted {
            out.extend_from_slice(&random_len.to_le_bytes());
            out.extend_from_slice(&cert_len.to_le_bytes());
            out.extend_from_slice(&self.server_random);
            out.extend_from_slice(&self.server_certificate);
        }
        Ok(())
    }
}

/// The server GCC blocks from the Connect-Response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerGccBlocks {
    pub core: ServerCoreData,
    pub network: ServerNetworkData,
    pub security: ServerSecurityData,
    /// `MCSChannelId` of the message channel (0x0C04), if the server opened one.
    pub message_channel_id: Option<u16>,
    /// Multitransport flags (0x0C08), if advertised.
    pub multi_transport_flags: Option<u32>,
}

impl ServerGccBlocks {
    /// Decode the block sequence. Unknown block types are skipped (forward compatibility);
    /// Core, Network, and Security are required.
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut cur = ReadCursor::new(bytes, "server gcc blocks");
        let mut core = None;
        let mut network = None;
        let mut security = None;
        let mut message_channel_id = None;
        let mut multi_transport_flags = None;
        while cur.remaining() >= 4 {
            let (block_type, body) = read_block(&mut cur)?;
            match block_type {
                SC_CORE => core = Some(ServerCoreData::decode(body)?),
                SC_NET => network = Some(ServerNetworkData::decode(body)?),
                SC_SECURITY => security = Some(ServerSecurityData::decode(body)?),
                SC_MCS_MSGCHANNEL => {
                    let mut c = ReadCursor::new(body, "server message channel data");
                    message_channel_id = Some(c.read_u16_le()?);
                }
                SC_MULTITRANSPORT => {
                    let mut c = ReadCursor::new(body, "server multitransport data");
                    multi_transport_flags = Some(c.read_u32_le()?);
                }
                _ => {} // unknown blocks are skipped
            }
        }
        Ok(Self {
            core: core.ok_or(DecodeError::InvalidField {
                field: "gcc.server_core",
                reason: "Server Core Data block missing",
            })?,
            network: network.ok_or(DecodeError::InvalidField {
                field: "gcc.server_network",
                reason: "Server Network Data block missing",
            })?,
            security: security.ok_or(DecodeError::InvalidField {
                field: "gcc.server_security",
                reason: "Server Security Data block missing",
            })?,
            message_channel_id,
            multi_transport_flags,
        })
    }

    /// Encode the blocks back to back: Core, Network and Security, then the Message Channel and
    /// Multitransport blocks when set — the order Windows and `ironrdp` write them in.
    ///
    /// Refused as [`ServerCoreData::encode_into`], [`ServerNetworkData::encode_into`] and
    /// [`ServerSecurityData::encode_into`] refuse, and with [`EncodeError::TooLong`] when a block
    /// is past the 65535 bytes its `TS_UD_HEADER.length` carries.
    pub fn encode(&self) -> Result<Vec<u8>, EncodeError> {
        let mut out = Vec::with_capacity(64);
        let mut body = Vec::with_capacity(32);
        self.core.encode_into(&mut body)?;
        write_block(&mut out, SC_CORE, &body)?;
        body.clear();
        self.network.encode_into(&mut body)?;
        write_block(&mut out, SC_NET, &body)?;
        body.clear();
        self.security.encode_into(&mut body)?;
        write_block(&mut out, SC_SECURITY, &body)?;
        if let Some(id) = self.message_channel_id {
            write_block(&mut out, SC_MCS_MSGCHANNEL, &id.to_le_bytes())?;
        }
        if let Some(flags) = self.multi_transport_flags {
            write_block(&mut out, SC_MULTITRANSPORT, &flags.to_le_bytes())?;
        }
        Ok(out)
    }
}

/// The T.124 key identifying GCC conference PDUs: `{ itu-t(0) recommendation(0) t(20) t124(124)
/// version(0) 1 }`.
const T124_OBJECT_ID: [u8; 6] = [0, 0, 20, 124, 0, 1];
/// `ConnectGCCPDU` CHOICE indices.
const CONFERENCE_CREATE_REQUEST_CHOICE: u8 = 0x00;
const CONFERENCE_CREATE_RESPONSE_CHOICE: u8 = 0x14;
/// `ConferenceCreateRequest` selection bitmap: the optional `userData` field is present.
const USER_DATA_SELECTION: u8 = 0x08;
/// `UserData` SET OF: exactly one set, keyed h221NonStandard.
const USER_DATA_NUMBER_OF_SETS: u8 = 1;
const H221_NON_STANDARD_CHOICE: u8 = 0xC0;
/// The fixed connectPDU prefix size the oracle counts for the request (choice + selection +
/// conference name + padding + sets + choice + "Duca" octet string).
const REQUEST_CONNECT_PDU_SIZE: usize = 12;
const RESPONSE_CONNECT_PDU_SIZE: usize = 14;
/// `ConferenceCreateResponse.nodeID` is a T.124 `UserID`, PER-encoded from 1001.
const NODE_ID_BASE: u16 = 1001;
/// `ConferenceCreateResponse.tag` and `result` (`success`).
const CONFERENCE_RESPONSE_TAG: u32 = 1;
const CONFERENCE_RESPONSE_SUCCESS: u8 = 0;

/// Encode a GCC Conference Create Request wrapping `blocks` — the `userData` payload of the MCS
/// Connect-Initial. The wrapper bytes (T.124 key, conference name "1", the "Duca" H.221 key)
/// are protocol constants fixed by MS-RDPBCGR 3.2.5.3.3.
///
/// Refused as [`ClientGccBlocks::encode`] refuses, and with [`EncodeError::TooLong`] when the
/// blocks encode past what the 15-bit PER length of the `connectPDU` carries: [`per::MAX_LENGTH`]
/// less the 12 bytes of its fixed prefix.
pub fn encode_conference_create_request(blocks: &ClientGccBlocks) -> Result<Vec<u8>, EncodeError> {
    write_connect_data(
        &blocks.encode()?,
        REQUEST_CONNECT_PDU_SIZE,
        b"Duca",
        |out| {
            // ConnectGCCPDU CHOICE: conferenceCreateRequest, with the optional userData selected.
            per::write_choice(out, CONFERENCE_CREATE_REQUEST_CHOICE);
            per::write_choice(out, USER_DATA_SELECTION);
            // ConferenceName: the NumericString "1" + one alignment pad byte.
            per::write_numeric_string(out, b"1", 1).expect("\"1\" satisfies SIZE >= 1");
            per::write_padding(out, 1);
            Ok(())
        },
    )
}

fn write_connect_data(
    gcc: &[u8],
    connect_pdu_size: usize,
    h221_key: &[u8; 4],
    write_conference: impl FnOnce(&mut Vec<u8>) -> Result<(), EncodeError>,
) -> Result<Vec<u8>, EncodeError> {
    let mut out = Vec::with_capacity(gcc.len() + 24);
    // ConnectData::Key — CHOICE object (0), then the T.124 OBJECT IDENTIFIER.
    per::write_choice(&mut out, 0);
    per::write_object_id(&mut out, T124_OBJECT_ID);
    // ConnectData::connectPDU length. Mirrors the oracle: the fixed prefix + the gcc bytes
    // (the gcc length determinant itself is not counted; receivers ignore this field).
    per::write_length(
        &mut out,
        "ConnectData.connectPDU",
        gcc.len() + connect_pdu_size,
    )?;
    write_conference(&mut out)?;
    // UserData: one set under its h221NonStandard key, then the blocks.
    out.push(USER_DATA_NUMBER_OF_SETS);
    per::write_choice(&mut out, H221_NON_STANDARD_CHOICE);
    per::write_octet_string(&mut out, h221_key, 4).expect("four bytes satisfy SIZE >= 4");
    per::write_length(&mut out, "UserData.value", gcc.len())?;
    out.extend_from_slice(gcc);
    Ok(out)
}

/// Decode a GCC Conference Create Request, the `userData` of the MCS Connect-Initial, and return
/// the client's blocks: a relay host reads it from the client it serves (ADR-0021). The wrapper
/// must hold the constants [`encode_conference_create_request`] writes, which are the 4.1.3
/// example's; a request selecting an optional field besides `userData` is an error, since this
/// does not parse them. The client blocks must fill the user data length exactly; the connectPDU
/// length is not read.
pub fn decode_conference_create_request(bytes: &[u8]) -> Result<ClientGccBlocks, DecodeError> {
    let mut cur = ReadCursor::new(bytes, "conference create request");
    read_t124_key(&mut cur)?;
    let _connect_pdu_length = per::read_length(&mut cur)?;
    if per::read_choice(&mut cur)? != CONFERENCE_CREATE_REQUEST_CHOICE {
        return Err(DecodeError::InvalidField {
            field: "ConnectGCCPDU",
            reason: "expected the conferenceCreateRequest choice",
        });
    }
    if per::read_choice(&mut cur)? != USER_DATA_SELECTION {
        return Err(DecodeError::InvalidField {
            field: "ConferenceCreateRequest",
            reason: "expected userData as the only optional field",
        });
    }
    per::read_numeric_string(&mut cur, 1)?;
    per::read_padding(&mut cur, 1)?;
    read_h221_key(
        &mut cur,
        "ConferenceCreateRequest.userData",
        b"Duca",
        "expected the client-to-server H.221 key \"Duca\"",
    )?;
    let blocks_length = usize::from(per::read_length(&mut cur)?);
    let blocks = cur.read_slice(blocks_length)?;
    if cur.remaining() != 0 {
        return Err(DecodeError::InvalidField {
            field: "ConferenceCreateRequest.userData",
            reason: "bytes after the client blocks",
        });
    }
    ClientGccBlocks::decode(blocks)
}

fn read_t124_key(cur: &mut ReadCursor<'_>) -> Result<(), DecodeError> {
    if per::read_choice(cur)? != 0 {
        return Err(DecodeError::InvalidField {
            field: "ConnectData.key",
            reason: "expected the OBJECT IDENTIFIER key choice",
        });
    }
    if per::read_object_id(cur)? != T124_OBJECT_ID {
        return Err(DecodeError::InvalidField {
            field: "ConnectData.key",
            reason: "unexpected T.124 object identifier",
        });
    }
    Ok(())
}

fn read_h221_key(
    cur: &mut ReadCursor<'_>,
    field: &'static str,
    key: &[u8; 4],
    wrong_key: &'static str,
) -> Result<(), DecodeError> {
    if cur.read_u8()? != USER_DATA_NUMBER_OF_SETS {
        return Err(DecodeError::InvalidField {
            field,
            reason: "expected exactly one user data set",
        });
    }
    if per::read_choice(cur)? != H221_NON_STANDARD_CHOICE {
        return Err(DecodeError::InvalidField {
            field,
            reason: "expected the h221NonStandard choice",
        });
    }
    if per::read_octet_string(cur, 4)? != key {
        return Err(DecodeError::InvalidField {
            field,
            reason: wrong_key,
        });
    }
    Ok(())
}

/// A decoded GCC Conference Create Response — the `userData` payload of the MCS
/// Connect-Response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConferenceCreateResponse {
    /// `nodeID` the GCC provider assigned (PER u16, base 1001).
    pub node_id: u16,
    /// The server's settings blocks.
    pub blocks: ServerGccBlocks,
}

impl ConferenceCreateResponse {
    /// Decode the wrapper + server blocks (MS-RDPBCGR 2.2.1.4).
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut cur = ReadCursor::new(bytes, "conference create response");
        read_t124_key(&mut cur)?;
        per::read_length(&mut cur)?; // connectPDU length — MUST be ignored per MS-RDPBCGR
        if per::read_choice(&mut cur)? != CONFERENCE_CREATE_RESPONSE_CHOICE {
            return Err(DecodeError::InvalidField {
                field: "ConnectGCCPDU",
                reason: "expected the conferenceCreateResponse choice",
            });
        }
        let node_id = per::read_u16(&mut cur, NODE_ID_BASE)?;
        if per::read_u32(&mut cur)? != CONFERENCE_RESPONSE_TAG {
            return Err(DecodeError::InvalidField {
                field: "ConferenceCreateResponse.tag",
                reason: "expected tag 1",
            });
        }
        if per::read_enum(&mut cur, 16)? != CONFERENCE_RESPONSE_SUCCESS {
            return Err(DecodeError::InvalidField {
                field: "ConferenceCreateResponse.result",
                reason: "conference create was not successful",
            });
        }
        read_h221_key(
            &mut cur,
            "ConferenceCreateResponse.userData",
            b"McDn",
            "expected the server-to-client H.221 key \"McDn\"",
        )?;
        per::read_length(&mut cur)?; // gcc blocks length (the remainder)
        let blocks = ServerGccBlocks::decode(cur.read_slice(cur.remaining())?)?;
        Ok(Self { node_id, blocks })
    }

    /// Encode the wrapper and the server blocks — the `userData` of the MCS Connect-Response a
    /// host's test server writes (ADR-0021's 2026-12-09 amendment). The wrapper bytes are the
    /// constants [`ConferenceCreateResponse::decode`] checks, with `result` `success`.
    ///
    /// Refused as [`ServerGccBlocks::encode`] refuses; with [`EncodeError::BelowBase`] when
    /// `node_id` is below 1001; and with [`EncodeError::TooLong`] when the blocks are past what
    /// the 15-bit PER length of the `connectPDU` carries, [`per::MAX_LENGTH`] less 14.
    pub fn encode(&self) -> Result<Vec<u8>, EncodeError> {
        write_connect_data(
            &self.blocks.encode()?,
            RESPONSE_CONNECT_PDU_SIZE,
            b"McDn",
            |out| {
                per::write_choice(out, CONFERENCE_CREATE_RESPONSE_CHOICE);
                per::write_u16(
                    out,
                    self.node_id,
                    NODE_ID_BASE,
                    "ConferenceCreateResponse.nodeID",
                )?;
                per::write_u32(out, CONFERENCE_RESPONSE_TAG);
                per::write_enum(out, CONFERENCE_RESPONSE_SUCCESS);
                Ok(())
            },
        )
    }
}

#[cfg(test)]
pub(crate) fn blocks_with_channels(channels: usize) -> ClientGccBlocks {
    ClientGccBlocks {
        core: ClientCoreData::default(),
        cluster: None,
        security: ClientSecurityData::default(),
        network: ClientNetworkData {
            channels: vec![
                ChannelDef::new("ch", CHANNEL_OPTION_INITIALIZED)
                    .expect("\"ch\" fits 7 bytes");
                channels
            ],
        },
        monitor: None,
        message_channel: false,
        multi_transport_flags: None,
        monitor_extended: None,
    }
}

#[cfg(test)]
pub(crate) fn connect_pdu_len(blocks: &ClientGccBlocks) -> usize {
    blocks.encode().unwrap().len() + REQUEST_CONNECT_PDU_SIZE
}

#[cfg(test)]
pub(crate) fn most_channels_within_the_connect_pdu_length() -> usize {
    (0..)
        .take_while(|&n| connect_pdu_len(&blocks_with_channels(n)) <= usize::from(per::MAX_LENGTH))
        .last()
        .expect("no channels fit")
}

#[cfg(test)]
pub(crate) fn arb_client_gcc_blocks() -> impl proptest::strategy::Strategy<Value = ClientGccBlocks>
{
    use proptest::prelude::*;
    let core = (
        (
            any::<u32>(),
            any::<u16>(),
            any::<u16>(),
            any::<u32>(),
            any::<u32>(),
            "[A-Za-z0-9 .-]{0,15}",
            any::<u32>(),
            any::<u32>(),
        ),
        (
            any::<u32>(),
            "[A-Za-z0-9 .-]{0,31}",
            any::<u16>(),
            any::<u16>(),
            any::<u32>(),
            any::<u16>(),
            any::<u16>(),
            any::<u16>(),
        ),
        (
            "[A-Za-z0-9 .-]{0,31}",
            any::<u8>(),
            any::<u32>(),
            proptest::option::of(arb_desktop_dpi()),
        ),
    )
        .prop_map(
            |(
                (
                    version,
                    desktop_width,
                    desktop_height,
                    keyboard_layout,
                    client_build,
                    client_name,
                    keyboard_type,
                    keyboard_subtype,
                ),
                (
                    keyboard_functional_keys_count,
                    ime_file_name,
                    post_beta2_color_depth,
                    client_product_id,
                    serial_number,
                    high_color_depth,
                    supported_color_depths,
                    early,
                ),
                (dig_product_id, connection_type, selected, dpi),
            )| ClientCoreData {
                version,
                desktop_width,
                desktop_height,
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
                early_capability_flags: ClientEarlyCapabilityFlags::from_bits(early),
                dig_product_id,
                connection_type,
                server_selected_protocol: SecurityProtocol::from_bits(selected),
                dpi,
            },
        );
    let security =
        (any::<u32>(), any::<u32>()).prop_map(|(encryption_methods, ext)| ClientSecurityData {
            encryption_methods,
            ext_encryption_methods: ext,
        });
    let network =
        proptest::collection::vec(("[a-z0-9]{0,7}", any::<u32>()), 0..=31).prop_map(|channels| {
            ClientNetworkData {
                channels: channels
                    .iter()
                    .map(|(name, options)| ChannelDef::new(name, *options).unwrap())
                    .collect(),
            }
        });
    let cluster = proptest::option::of((any::<u32>(), any::<u32>()).prop_map(|(flags, id)| {
        ClientClusterData {
            flags: ClusterFlags::from_bits(flags),
            redirected_session_id: id,
        }
    }));
    let def = arb_monitor_def();
    let attributes = (
        any::<u32>(),
        any::<u32>(),
        any::<u32>(),
        any::<u32>(),
        any::<u32>(),
    )
        .prop_map(
            |(physical_width, physical_height, orientation, desktop, device)| MonitorAttributes {
                physical_width,
                physical_height,
                orientation,
                desktop_scale_factor: desktop,
                device_scale_factor: device,
            },
        );
    let monitors = proptest::option::of(
        proptest::collection::vec((def, attributes), 0..=MAX_MONITORS)
            .prop_flat_map(|entries| (Just(entries), any::<bool>())),
    )
    .prop_map(|chosen| match chosen {
        None => (None, None),
        Some((entries, extended)) => {
            let (monitors, attributes): (Vec<_>, Vec<_>) = entries.into_iter().unzip();
            (
                Some(ClientMonitorData { monitors }),
                extended.then_some(ClientMonitorExtendedData { attributes }),
            )
        }
    });
    let extended = (any::<bool>(), proptest::option::of(any::<u32>()));
    (core, cluster, security, network, monitors, extended).prop_map(
        |(core, cluster, security, network, monitors, (message_channel, multi_transport_flags))| {
            let (monitor, monitor_extended) = monitors;
            ClientGccBlocks {
                core,
                cluster,
                security,
                network,
                monitor,
                message_channel,
                multi_transport_flags,
                monitor_extended,
            }
        },
    )
}

#[cfg(test)]
pub(crate) fn arb_monitor_def() -> impl proptest::strategy::Strategy<Value = MonitorDef> {
    use proptest::prelude::*;
    (
        any::<i32>(),
        any::<i32>(),
        any::<i32>(),
        any::<i32>(),
        any::<u32>(),
    )
        .prop_map(|(left, top, right, bottom, flags)| MonitorDef {
            left,
            top,
            right,
            bottom,
            flags: MonitorFlags::from_bits(flags),
        })
}

#[cfg(test)]
fn arb_desktop_dpi() -> impl proptest::strategy::Strategy<Value = DesktopDpi> {
    use proptest::prelude::*;
    let scale = proptest::option::of((any::<u32>(), any::<u32>()).prop_map(
        |(desktop_scale_factor, device_scale_factor)| DesktopScale {
            desktop_scale_factor,
            device_scale_factor,
        },
    ));
    let orientation = proptest::option::of(
        (any::<u16>(), scale).prop_map(|(degrees, scale)| DesktopOrientation { degrees, scale }),
    );
    (any::<u32>(), any::<u32>(), orientation).prop_map(
        |(physical_width, physical_height, orientation)| DesktopDpi {
            physical_width,
            physical_height,
            orientation,
        },
    )
}

#[cfg(test)]
pub(crate) fn arb_server_gcc_blocks() -> impl proptest::strategy::Strategy<Value = ServerGccBlocks>
{
    use proptest::prelude::*;
    let core = (
        any::<u32>(),
        proptest::option::of((any::<u32>(), proptest::option::of(any::<u32>()))),
    )
        .prop_map(|(version, optional)| ServerCoreData {
            version,
            client_requested_protocols: optional.map(|(p, _)| SecurityProtocol::from_bits(p)),
            early_capability_flags: optional
                .and_then(|(_, flags)| flags.map(ServerEarlyCapabilityFlags::from_bits)),
        });
    let network = (
        any::<u16>(),
        proptest::collection::vec(any::<u16>(), 0..=MAX_STATIC_CHANNELS),
    )
        .prop_map(|(io_channel, channel_ids)| ServerNetworkData {
            io_channel,
            channel_ids,
        });
    let bytes = || proptest::collection::vec(any::<u8>(), 0..=64);
    let security = prop_oneof![
        Just(ServerSecurityData::default()),
        (any::<u32>(), 1..=u32::MAX, bytes(), bytes()).prop_map(
            |(encryption_method, encryption_level, server_random, server_certificate)| {
                ServerSecurityData {
                    encryption_method,
                    encryption_level,
                    server_random,
                    server_certificate,
                }
            }
        ),
    ];
    (
        core,
        network,
        security,
        proptest::option::of(any::<u16>()),
        proptest::option::of(any::<u32>()),
    )
        .prop_map(
            |(core, network, security, message_channel_id, multi_transport_flags)| {
                ServerGccBlocks {
                    core,
                    network,
                    security,
                    message_channel_id,
                    multi_transport_flags,
                }
            },
        )
}

#[cfg(test)]
pub(crate) fn server_blocks_with_channel_ids(count: usize) -> ServerGccBlocks {
    ServerGccBlocks {
        core: ServerCoreData {
            version: RDP_VERSION_10_12,
            client_requested_protocols: None,
            early_capability_flags: None,
        },
        network: ServerNetworkData {
            io_channel: 1003,
            channel_ids: vec![1004; count],
        },
        security: ServerSecurityData::default(),
        message_channel_id: None,
        multi_transport_flags: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn core_data() -> ClientCoreData {
        ClientCoreData {
            version: RDP_VERSION_10_12,
            desktop_width: 1280,
            desktop_height: 800,
            keyboard_layout: 0x0412, // ko-KR
            client_build: 18363,
            client_name: "justrdp-test".to_string(),
            keyboard_type: KEYBOARD_TYPE_IBM_ENHANCED,
            keyboard_subtype: 0,
            keyboard_functional_keys_count: 12,
            ime_file_name: String::new(),
            post_beta2_color_depth: COLOR_DEPTH_8BPP,
            client_product_id: 1,
            serial_number: 0,
            high_color_depth: HIGH_COLOR_DEPTH_24BPP,
            supported_color_depths: SUPPORTED_COLOR_DEPTH_24BPP
                | SUPPORTED_COLOR_DEPTH_16BPP
                | SUPPORTED_COLOR_DEPTH_32BPP,
            early_capability_flags: ClientEarlyCapabilityFlags::SUPPORT_ERR_INFO_PDU
                | ClientEarlyCapabilityFlags::SUPPORT_DYN_VC_GFX_PROTOCOL
                | ClientEarlyCapabilityFlags::SUPPORT_SKIP_CHANNELJOIN,
            dig_product_id: String::new(),
            connection_type: CONNECTION_TYPE_LAN,
            server_selected_protocol: SecurityProtocol::HYBRID,
            dpi: None,
        }
    }

    fn dpi() -> DesktopDpi {
        DesktopDpi {
            physical_width: 527,
            physical_height: 296,
            orientation: Some(DesktopOrientation {
                degrees: 270,
                scale: Some(DesktopScale {
                    desktop_scale_factor: 150,
                    device_scale_factor: 140,
                }),
            }),
        }
    }

    #[test]
    fn the_dpi_tail_follows_server_selected_protocol_and_round_trips() {
        let mut without = Vec::new();
        core_data().encode_into(&mut without).unwrap();
        let core = ClientCoreData {
            dpi: Some(dpi()),
            ..core_data()
        };
        let mut body = Vec::new();
        core.encode_into(&mut body).unwrap();
        assert_eq!(body.len(), 212 + 18);
        assert_eq!(
            body[..212],
            without[..],
            "the chain before the tail is unchanged"
        );
        // 2.2.1.3.2: desktopPhysicalWidth and desktopPhysicalHeight (u32 each),
        // desktopOrientation (u16), desktopScaleFactor and deviceScaleFactor (u32 each).
        assert_eq!(
            body[212..],
            [
                0x0F, 0x02, 0x00, 0x00, 0x28, 0x01, 0x00, 0x00, 0x0E, 0x01, 0x96, 0x00, 0x00, 0x00,
                0x8C, 0x00, 0x00, 0x00,
            ]
        );
        assert_eq!(ClientCoreData::decode(&body), Ok(core));
    }

    #[test]
    fn the_dpi_tail_ends_where_2_2_1_3_2_lets_it_and_nowhere_else() {
        let full = ClientCoreData {
            dpi: Some(dpi()),
            ..core_data()
        };
        let mut body = Vec::new();
        full.encode_into(&mut body).unwrap();
        let after_height = ClientCoreData {
            dpi: Some(DesktopDpi {
                orientation: None,
                ..dpi()
            }),
            ..core_data()
        };
        let after_orientation = ClientCoreData {
            dpi: Some(DesktopDpi {
                orientation: Some(DesktopOrientation {
                    degrees: 270,
                    scale: None,
                }),
                ..dpi()
            }),
            ..core_data()
        };
        for (tail, core) in [
            (0, core_data()),
            (8, after_height),
            (10, after_orientation),
            (18, full.clone()),
        ] {
            assert_eq!(
                ClientCoreData::decode(&body[..212 + tail]),
                Ok(core.clone()),
                "{tail}"
            );
            let mut encoded = Vec::new();
            core.encode_into(&mut encoded).unwrap();
            assert_eq!(
                encoded,
                body[..212 + tail],
                "{tail} bytes of the tail are written"
            );
        }
        for tail in (1..18).filter(|t| ![8, 10].contains(t)) {
            assert!(
                matches!(
                    ClientCoreData::decode(&body[..212 + tail]),
                    Err(DecodeError::NotEnoughBytes { .. })
                ),
                "{tail} bytes of the tail"
            );
        }
        body.push(0xEE);
        assert_eq!(
            ClientCoreData::decode(&body),
            Ok(full),
            "a byte after deviceScaleFactor is not read"
        );
    }

    #[test]
    fn a_dpi_tail_value_the_server_ignores_is_kept_as_sent() {
        let mut body = Vec::new();
        ClientCoreData {
            dpi: Some(dpi()),
            ..core_data()
        }
        .encode_into(&mut body)
        .unwrap();
        body[212..230].copy_from_slice(&[
            0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0x2D, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x7D, 0x00, 0x00, 0x00,
        ]);
        assert_eq!(
            ClientCoreData::decode(&body).unwrap().dpi,
            Some(DesktopDpi {
                physical_width: 0,
                physical_height: u32::MAX,
                orientation: Some(DesktopOrientation {
                    degrees: 45,
                    scale: Some(DesktopScale {
                        desktop_scale_factor: 0,
                        device_scale_factor: 125,
                    }),
                }),
            })
        );
    }

    fn client_blocks() -> ClientGccBlocks {
        ClientGccBlocks {
            core: core_data(),
            cluster: None,
            security: ClientSecurityData::default(),
            network: ClientNetworkData::default(),
            monitor: None,
            message_channel: false,
            multi_transport_flags: None,
            monitor_extended: None,
        }
    }

    #[test]
    fn client_core_data_round_trips() {
        let core = core_data();
        let mut body = Vec::new();
        core.encode_into(&mut body).unwrap();
        // 212 bytes: the fixed part (128) + the optional chain through serverSelectedProtocol
        // (84 — post-beta2 depth through the 4-byte protocol echo).
        assert_eq!(body.len(), 212);
        assert_eq!(ClientCoreData::decode(&body).unwrap(), core);
    }

    type StringField = fn(&mut ClientCoreData) -> &mut String;

    #[test]
    fn a_core_string_past_its_fixed_field_is_refused_and_writes_nothing() {
        let fields: [(&str, usize, StringField); 3] = [
            ("TS_UD_CS_CORE.clientName", 15, |c| &mut c.client_name),
            ("TS_UD_CS_CORE.imeFileName", MAX_CORE_STRING_UNITS, |c| {
                &mut c.ime_file_name
            }),
            (
                "TS_UD_CS_CORE.clientDigProductId",
                MAX_CORE_STRING_UNITS,
                |c| &mut c.dig_product_id,
            ),
        ];
        for (field, max, string) in fields {
            let mut core = core_data();
            // A surrogate pair counts two code units, the unit the field holds.
            *string(&mut core) = "\u{1F600}".repeat(max / 2) + &"n".repeat(max % 2);
            let mut body = vec![0xEE];
            core.encode_into(&mut body).unwrap();
            assert_eq!(body.len(), 1 + 212, "{field}");
            assert_eq!(ClientCoreData::decode(&body[1..]).unwrap(), core, "{field}");

            string(&mut core).push('n');
            let mut refused = vec![0xEE];
            assert_eq!(
                core.encode_into(&mut refused),
                Err(EncodeError::TooLong {
                    field,
                    len: max + 1,
                    max,
                })
            );
            assert_eq!(refused, [0xEE], "{field}: nothing is written");
            assert_eq!(
                ClientGccBlocks {
                    core,
                    ..client_blocks()
                }
                .encode(),
                Err(EncodeError::TooLong {
                    field,
                    len: max + 1,
                    max,
                })
            );
        }
    }

    #[test]
    fn early_capability_flags_pass_through_verbatim() {
        // The anti-hardcode invariant: whatever bits the caller sets appear on the wire,
        // including "impossible" combinations — the encoder must not normalize them.
        let mut core = core_data();
        core.early_capability_flags = ClientEarlyCapabilityFlags::from_bits(0x0FFF);
        let mut body = Vec::new();
        core.encode_into(&mut body).unwrap();
        let decoded = ClientCoreData::decode(&body).unwrap();
        assert_eq!(decoded.early_capability_flags.bits(), 0x0FFF);

        core.early_capability_flags = ClientEarlyCapabilityFlags::empty();
        body.clear();
        core.encode_into(&mut body).unwrap();
        assert_eq!(
            ClientCoreData::decode(&body)
                .unwrap()
                .early_capability_flags
                .bits(),
            0
        );
    }

    #[test]
    fn default_core_advertises_set_error_info_and_stays_overridable() {
        // issue #42 C4 / #71: a default-configured client must advertise SUPPORT_ERR_INFO_PDU,
        // so it receives attributable Set Error Info PDUs without the host opting in — and the
        // flag must survive the encode (not be normalized away).
        let core = ClientCoreData::default();
        assert!(
            core.early_capability_flags
                .contains(ClientEarlyCapabilityFlags::SUPPORT_ERR_INFO_PDU),
            "the default must advertise the Set Error Info PDU support flag"
        );
        let mut body = Vec::new();
        core.encode_into(&mut body).unwrap();
        assert!(
            ClientCoreData::decode(&body)
                .unwrap()
                .early_capability_flags
                .contains(ClientEarlyCapabilityFlags::SUPPORT_ERR_INFO_PDU)
        );

        // It is a default, not a hardcode: the caller can still clear it (ADR-0016).
        let leaner = ClientCoreData {
            early_capability_flags: ClientEarlyCapabilityFlags::empty(),
            ..ClientCoreData::default()
        };
        assert_eq!(
            leaner.early_capability_flags,
            ClientEarlyCapabilityFlags::empty()
        );
    }

    #[test]
    fn default_connection_type_is_advertised_with_the_valid_flag() {
        // #123: the server reads `connectionType` only when RNS_UD_CS_VALID_CONNECTION_TYPE is set
        // ([MS-RDPBCGR] 2.2.1.3.2). The default advertises CONNECTION_TYPE_LAN, so it must also set
        // that flag — otherwise the LAN hint is dead data the server ignores. IronRDP pairs them
        // (connection.rs: VALID_CONNECTION_TYPE alongside ConnectionType::Lan).
        let core = ClientCoreData::default();
        assert_eq!(core.connection_type, CONNECTION_TYPE_LAN);
        assert!(
            core.early_capability_flags
                .contains(ClientEarlyCapabilityFlags::VALID_CONNECTION_TYPE),
            "a default advertising CONNECTION_TYPE_LAN must also set VALID_CONNECTION_TYPE"
        );
    }

    #[test]
    fn client_gcc_blocks_round_trip_with_channels() {
        let blocks = ClientGccBlocks {
            core: core_data(),
            cluster: None,
            security: ClientSecurityData::default(),
            network: ClientNetworkData {
                channels: vec![
                    ChannelDef::new("cliprdr", CHANNEL_OPTION_INITIALIZED).unwrap(),
                    ChannelDef::new("drdynvc", CHANNEL_OPTION_INITIALIZED).unwrap(),
                ],
            },
            monitor: None,
            message_channel: false,
            multi_transport_flags: None,
            monitor_extended: None,
        };
        let bytes = blocks.encode().unwrap();
        let decoded = ClientGccBlocks::decode(&bytes).unwrap();
        assert_eq!(decoded, blocks);
        assert_eq!(decoded.network.channels[0].name_str(), "cliprdr");
    }

    /// mstsc's `/admin` block, captured from `mstsc.exe` on 2026-12-21 through a TLS-only
    /// listener (`docs/map/territory/mcs-gcc-channel-setup.md`): `REDIRECTION_SUPPORTED`, redirection
    /// version 6 and `REDIRECTED_SESSIONID_FIELD_VALID`, with `RedirectedSessionID` 0. A plain
    /// mstsc connect sent `0x15`, the same less the session id bit.
    const MSTSC_ADMIN_CLUSTER_BLOCK: [u8; 12] = [
        0x04, 0xc0, 0x0c, 0x00, 0x17, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];

    #[test]
    fn mstsc_admin_cluster_block_asks_for_the_session_id_and_round_trips() {
        let data = ClientClusterData::decode(&MSTSC_ADMIN_CLUSTER_BLOCK[4..]).unwrap();
        assert_eq!(data.flags.bits(), 0x17);
        assert!(
            data.flags
                .contains(ClusterFlags::REDIRECTED_SESSION_ID_FIELD_VALID)
        );
        assert!(data.flags.contains(ClusterFlags::REDIRECTION_SUPPORTED));
        assert!(!data.flags.contains(ClusterFlags::REDIRECTED_SMARTCARD));
        assert_eq!(data.redirected_session_id, 0);
        let mut body = Vec::new();
        data.encode_into(&mut body);
        assert_eq!(body, MSTSC_ADMIN_CLUSTER_BLOCK[4..]);
    }

    #[test]
    fn a_cluster_block_follows_the_core_block_and_round_trips() {
        let cluster = ClientClusterData {
            flags: ClusterFlags::REDIRECTED_SESSION_ID_FIELD_VALID,
            redirected_session_id: 0,
        };
        let blocks = ClientGccBlocks {
            cluster: Some(cluster),
            ..client_blocks()
        };
        let bytes = blocks.encode().unwrap();
        let core_len = usize::from(u16::from_le_bytes([bytes[2], bytes[3]]));
        assert_eq!(
            bytes[core_len..core_len + 12],
            [
                0x04, 0xc0, 0x0c, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
            ],
            "Core, then Cluster, as mstsc and the 4.1.3 example order them"
        );
        assert_eq!(
            &bytes[core_len + 12..core_len + 14],
            &CS_SECURITY.to_le_bytes()
        );
        assert_eq!(ClientGccBlocks::decode(&bytes), Ok(blocks));
    }

    #[test]
    fn without_a_cluster_entry_no_cluster_block_is_written() {
        let bytes = client_blocks().encode().unwrap();
        let mut cur = ReadCursor::new(&bytes, "t");
        let mut types = Vec::new();
        while cur.remaining() >= 4 {
            types.push(read_block(&mut cur).unwrap().0);
        }
        assert_eq!(types, [CS_CORE, CS_SECURITY, CS_NET]);
    }

    fn two_monitor_blocks() -> (ClientMonitorData, ClientMonitorExtendedData) {
        let monitor = ClientMonitorData {
            monitors: vec![
                MonitorDef {
                    left: 0,
                    top: 0,
                    right: 1919,
                    bottom: 1079,
                    flags: MonitorFlags::PRIMARY,
                },
                MonitorDef {
                    left: 1920,
                    top: 0,
                    right: 3199,
                    bottom: 1023,
                    flags: MonitorFlags::empty(),
                },
            ],
        };
        let extended = ClientMonitorExtendedData {
            attributes: vec![
                MonitorAttributes {
                    physical_width: 527,
                    physical_height: 296,
                    orientation: 0,
                    desktop_scale_factor: 150,
                    device_scale_factor: 140,
                },
                MonitorAttributes {
                    physical_width: 0,
                    physical_height: 0,
                    orientation: 90,
                    desktop_scale_factor: 100,
                    device_scale_factor: 100,
                },
            ],
        };
        (monitor, extended)
    }

    /// The two blocks as `[MS-RDPBCGR]` 2.2.1.3.6 and 2.2.1.3.10 lay them out, computed by hand:
    /// the Monitor block after the Network block, the Monitor Extended block after it.
    #[test]
    fn two_monitors_write_both_blocks_after_the_network_block() {
        let (monitor, extended) = two_monitor_blocks();
        let blocks = ClientGccBlocks {
            monitor: Some(monitor),
            monitor_extended: Some(extended),
            ..client_blocks()
        };
        let bytes = blocks.encode().unwrap();
        let without = client_blocks().encode().unwrap();
        assert_eq!(
            bytes[..without.len()],
            without[..],
            "the basic blocks are unchanged"
        );
        #[rustfmt::skip]
        let expected: [u8; 108] = [
            // TS_UD_CS_MONITOR: header (0xC005, 52), flags 0, monitorCount 2
            0x05, 0xc0, 0x34, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00,
            // (0, 0)-(1919, 1079), TS_MONITOR_PRIMARY
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x7f, 0x07, 0x00, 0x00,
            0x37, 0x04, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
            // (1920, 0)-(3199, 1023), no flags
            0x80, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x7f, 0x0c, 0x00, 0x00,
            0xff, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            // TS_UD_CS_MONITOR_EX: header (0xC008, 56), flags 0, monitorAttributeSize 20,
            // monitorCount 2
            0x08, 0xc0, 0x38, 0x00, 0x00, 0x00, 0x00, 0x00, 0x14, 0x00, 0x00, 0x00,
            0x02, 0x00, 0x00, 0x00,
            // 527 x 296 mm, 0 degrees, 150 / 140 percent
            0x0f, 0x02, 0x00, 0x00, 0x28, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x96, 0x00, 0x00, 0x00, 0x8c, 0x00, 0x00, 0x00,
            // 0 x 0 mm, 90 degrees, 100 / 100 percent
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x5a, 0x00, 0x00, 0x00,
            0x64, 0x00, 0x00, 0x00, 0x64, 0x00, 0x00, 0x00,
        ];
        assert_eq!(bytes[without.len()..], expected[..]);
        assert_eq!(ClientGccBlocks::decode(&bytes), Ok(blocks));
    }

    #[test]
    fn without_monitor_entries_no_monitor_block_is_written() {
        let bytes = client_blocks().encode().unwrap();
        let decoded = ClientGccBlocks::decode(&bytes).unwrap();
        assert_eq!(decoded.monitor, None);
        assert_eq!(decoded.monitor_extended, None);
    }

    /// 2.2.1.3.6 allows at most 16 monitors; FreeRDP and IronRDP refuse a 17th on both sides.
    #[test]
    fn a_seventeenth_monitor_is_refused_on_both_sides() {
        let (monitor, extended) = two_monitor_blocks();
        let def = monitor.monitors[1];
        let attributes = extended.attributes[1];
        let sixteen = ClientGccBlocks {
            monitor: Some(ClientMonitorData {
                monitors: vec![def; MAX_MONITORS],
            }),
            monitor_extended: Some(ClientMonitorExtendedData {
                attributes: vec![attributes; MAX_MONITORS],
            }),
            ..client_blocks()
        };
        let bytes = sixteen.encode().unwrap();
        assert_eq!(ClientGccBlocks::decode(&bytes), Ok(sixteen.clone()));

        let mut seventeen = sixteen.clone();
        seventeen.monitor.as_mut().unwrap().monitors.push(def);
        assert_eq!(
            seventeen.encode(),
            Err(EncodeError::TooLong {
                field: "TS_UD_CS_MONITOR.monitorCount",
                len: 17,
                max: 16,
            })
        );
        let mut out = vec![0xEE];
        assert_eq!(
            ClientMonitorExtendedData {
                attributes: vec![attributes; MAX_MONITORS + 1],
            }
            .encode_into(&mut out),
            Err(EncodeError::TooLong {
                field: "TS_UD_CS_MONITOR_EX.monitorCount",
                len: 17,
                max: 16,
            })
        );
        assert_eq!(out, [0xEE], "nothing is written");

        let mut body = Vec::new();
        body.extend_from_slice(&0u32.to_le_bytes());
        body.extend_from_slice(&17u32.to_le_bytes());
        body.extend(core::iter::repeat_n(0, 17 * 20));
        assert!(matches!(
            ClientMonitorData::decode(&body),
            Err(DecodeError::InvalidField {
                field: "TS_UD_CS_MONITOR.monitorCount",
                ..
            })
        ));
        let mut body = Vec::new();
        body.extend_from_slice(&0u32.to_le_bytes());
        body.extend_from_slice(&20u32.to_le_bytes());
        body.extend_from_slice(&17u32.to_le_bytes());
        body.extend(core::iter::repeat_n(0, 17 * 20));
        assert!(matches!(
            ClientMonitorExtendedData::decode(&body),
            Err(DecodeError::InvalidField {
                field: "TS_UD_CS_MONITOR_EX.monitorCount",
                ..
            })
        ));
    }

    /// 2.2.1.3.10: `monitorAttributeSize` MUST be 20 and `monitorCount` MUST equal the Monitor
    /// block's. The encoder refuses the second, and the decoder both.
    #[test]
    fn a_monitor_extended_block_that_disagrees_is_refused() {
        let (monitor, extended) = two_monitor_blocks();
        let mut one_short = extended.clone();
        one_short.attributes.pop();
        let blocks = ClientGccBlocks {
            monitor: Some(monitor.clone()),
            monitor_extended: Some(one_short.clone()),
            ..client_blocks()
        };
        assert_eq!(
            blocks.encode(),
            Err(EncodeError::InvalidField {
                field: "TS_UD_CS_MONITOR_EX.monitorCount",
                reason: "not the Client Monitor Data's monitorCount",
            })
        );
        let alone = ClientGccBlocks {
            monitor: None,
            monitor_extended: Some(extended.clone()),
            ..client_blocks()
        };
        assert!(matches!(
            alone.encode(),
            Err(EncodeError::InvalidField {
                field: "TS_UD_CS_MONITOR_EX.monitorCount",
                ..
            })
        ));

        let mut ex_body = Vec::new();
        one_short.encode_into(&mut ex_body).unwrap();
        let mut bytes = ClientGccBlocks {
            monitor: Some(monitor),
            monitor_extended: None,
            ..client_blocks()
        }
        .encode()
        .unwrap();
        write_block(&mut bytes, CS_MONITOR_EX, &ex_body).unwrap();
        assert_eq!(
            ClientGccBlocks::decode(&bytes),
            Err(DecodeError::InvalidField {
                field: "TS_UD_CS_MONITOR_EX.monitorCount",
                reason: "not the Client Monitor Data's monitorCount",
            })
        );

        let mut body = Vec::new();
        extended.encode_into(&mut body).unwrap();
        body[4] = 24;
        assert_eq!(
            ClientMonitorExtendedData::decode(&body),
            Err(DecodeError::InvalidField {
                field: "TS_UD_CS_MONITOR_EX.monitorAttributeSize",
                reason: "not 20",
            })
        );
    }

    /// `[MS-RDPBCGR]` 2.2.1.3.7: type 0xC006, length 8, `flags` zero, between the Monitor and the
    /// Monitor Extended blocks (2.2.1.3). Without it the blocks are the ones written before (#770).
    #[test]
    fn the_message_channel_block_is_sent_between_the_monitor_blocks_only_when_asked_for() {
        const BLOCK: [u8; 8] = [0x06, 0xC0, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00];
        let (monitor, extended) = two_monitor_blocks();
        let without = ClientGccBlocks {
            monitor: Some(monitor),
            monitor_extended: Some(extended.clone()),
            ..client_blocks()
        };
        let asked = ClientGccBlocks {
            message_channel: true,
            ..without.clone()
        };
        let plain = without.encode().unwrap();
        let mut extended_body = Vec::new();
        extended.encode_into(&mut extended_body).unwrap();
        let at = plain.len() - 4 - extended_body.len();
        let expected = [&plain[..at], &BLOCK, &plain[at..]].concat();
        assert_eq!(asked.encode().unwrap(), expected);
        assert_eq!(ClientGccBlocks::decode(&expected), Ok(asked));
        assert_eq!(ClientGccBlocks::decode(&plain), Ok(without));
    }

    /// `[MS-RDPBCGR]` 2.2.1.3 lists the Multitransport block between the Message Channel and the
    /// Monitor Extended blocks. A bit 2.2.1.3.8 does not name is kept.
    #[test]
    fn the_multitransport_block_follows_the_message_channel_block() {
        let (monitor, extended) = two_monitor_blocks();
        let without = ClientGccBlocks {
            monitor: Some(monitor),
            message_channel: true,
            monitor_extended: Some(extended.clone()),
            ..client_blocks()
        };
        let plain = without.encode().unwrap();
        let mut extended_body = Vec::new();
        extended.encode_into(&mut extended_body).unwrap();
        let at = plain.len() - 4 - extended_body.len();
        for (flags, block) in [
            (0, [0x0A, 0xC0, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00]),
            (
                0x8000_0305,
                [0x0A, 0xC0, 0x08, 0x00, 0x05, 0x03, 0x00, 0x80],
            ),
        ] {
            let with = ClientGccBlocks {
                multi_transport_flags: Some(flags),
                ..without.clone()
            };
            let expected = [&plain[..at], &block, &plain[at..]].concat();
            assert_eq!(with.encode().unwrap(), expected);
            assert_eq!(ClientGccBlocks::decode(&expected), Ok(with));
        }
        assert_eq!(ClientGccBlocks::decode(&plain), Ok(without));
    }

    /// The block without its `flags` is an error, as in FreeRDP 3.32.1
    /// (`gcc_read_client_multitransport_channel_data`) and `ironrdp-pdu` 0.11.
    #[test]
    fn a_multitransport_block_without_its_flags_is_refused() {
        let mut bytes = client_blocks().encode().unwrap();
        write_block(&mut bytes, 0xC00A, &[0, 0, 0]).unwrap();
        assert_eq!(
            ClientGccBlocks::decode(&bytes),
            Err(DecodeError::NotEnoughBytes {
                context: "client multitransport channel data",
                needed: 4,
                got: 3,
            })
        );
    }

    /// The block without its `flags` is an error, as in FreeRDP 3.32.1
    /// (`gcc_read_client_message_channel_data`) and `ironrdp-pdu` 0.11.
    #[test]
    fn a_message_channel_block_without_its_flags_is_refused() {
        let mut bytes = client_blocks().encode().unwrap();
        write_block(&mut bytes, 0xC006, &[0, 0, 0]).unwrap();
        assert_eq!(
            ClientGccBlocks::decode(&bytes),
            Err(DecodeError::NotEnoughBytes {
                context: "client message channel data",
                needed: 4,
                got: 3,
            })
        );
    }

    /// Values outside what the server reads are kept as sent, as the Core Data's DPI tail keeps
    /// them, so a relay host forwards what the client wrote.
    #[test]
    fn monitor_values_the_server_ignores_are_kept_as_sent() {
        let data = ClientMonitorData {
            monitors: vec![MonitorDef {
                left: -5,
                top: i32::MIN,
                right: -10,
                bottom: i32::MAX,
                flags: MonitorFlags::from_bits(0xFFFF_FFFE),
            }],
        };
        let mut body = Vec::new();
        data.encode_into(&mut body).unwrap();
        assert_eq!(ClientMonitorData::decode(&body), Ok(data));
        let extended = ClientMonitorExtendedData {
            attributes: vec![MonitorAttributes {
                physical_width: 1,
                physical_height: 99_999,
                orientation: 45,
                desktop_scale_factor: 1000,
                device_scale_factor: 7,
            }],
        };
        let mut body = Vec::new();
        extended.encode_into(&mut body).unwrap();
        assert_eq!(ClientMonitorExtendedData::decode(&body), Ok(extended));
    }

    #[test]
    fn conference_create_request_decode_reads_what_the_encoder_writes() {
        let blocks = client_blocks();
        let bytes = encode_conference_create_request(&blocks).unwrap();
        assert_eq!(decode_conference_create_request(&bytes), Ok(blocks));
    }

    #[test]
    fn a_user_data_block_past_its_16_bit_length_is_refused() {
        // TS_UD_HEADER 4, channelCount 4, then 12 bytes per CHANNEL_DEF.
        let network_block = |channels: usize| 4 + 4 + 12 * channels;
        let most = (0xFFFF - 8) / 12;
        let bytes = blocks_with_channels(most).encode().unwrap();
        let network = &bytes[bytes.len() - network_block(most)..];
        assert_eq!(&network[..2], &CS_NET.to_le_bytes());
        assert_eq!(
            &network[2..4],
            &u16::try_from(network_block(most)).unwrap().to_le_bytes()
        );
        assert_eq!(
            ClientGccBlocks::decode(&bytes).unwrap_err(),
            DecodeError::InvalidField {
                field: "channelCount",
                reason: "more than 31 static channels",
            },
            "the decoder reads the block whole and refuses its channel count, not its length"
        );

        assert_eq!(
            blocks_with_channels(most + 1).encode(),
            Err(EncodeError::TooLong {
                field: "TS_UD_HEADER.length",
                len: network_block(most + 1),
                max: 0xFFFF,
            })
        );
    }

    #[test]
    fn a_conference_create_request_past_the_15_bit_connect_pdu_length_is_refused() {
        let fits = most_channels_within_the_connect_pdu_length();
        let (most, one_more) = (blocks_with_channels(fits), blocks_with_channels(fits + 1));
        assert!(
            connect_pdu_len(&most) > 0x7FFF - 12,
            "a channel is 12 bytes"
        );

        let bytes = encode_conference_create_request(&most).unwrap();
        let mut cur = ReadCursor::new(&bytes[7..], "connectPDU length");
        assert_eq!(
            usize::from(per::read_length(&mut cur).unwrap()),
            connect_pdu_len(&most)
        );
        assert_eq!(
            encode_conference_create_request(&one_more),
            Err(EncodeError::TooLong {
                field: "ConnectData.connectPDU",
                len: connect_pdu_len(&one_more),
                max: 0x7FFF,
            })
        );
    }

    #[test]
    fn a_conference_create_request_whose_blocks_length_disagrees_is_a_decode_error() {
        let blocks = client_blocks();
        let good = encode_conference_create_request(&blocks).unwrap();
        let len_at = 21;
        let declared = usize::from(u16::from_be_bytes([good[len_at], good[len_at + 1]]) & 0x3FFF);
        assert_eq!(declared, good.len() - len_at - 2);
        let mut short = good.clone();
        short[len_at..len_at + 2]
            .copy_from_slice(&(0x8000u16 | (declared as u16 - 1)).to_be_bytes());
        assert_eq!(
            decode_conference_create_request(&short),
            Err(DecodeError::InvalidField {
                field: "ConferenceCreateRequest.userData",
                reason: "bytes after the client blocks",
            })
        );
        let mut long = good.clone();
        long[len_at..len_at + 2]
            .copy_from_slice(&(0x8000u16 | (declared as u16 + 1)).to_be_bytes());
        assert!(matches!(
            decode_conference_create_request(&long),
            Err(DecodeError::NotEnoughBytes { .. })
        ));
    }

    #[test]
    fn a_conference_create_request_with_another_wrapper_is_a_decode_error() {
        let blocks = client_blocks();
        let good = encode_conference_create_request(&blocks).unwrap();
        let invalid = |field, reason| DecodeError::InvalidField { field, reason };
        for (offset, value, err) in [
            (
                0,
                0x01,
                invalid(
                    "ConnectData.key",
                    "expected the OBJECT IDENTIFIER key choice",
                ),
            ),
            (
                3,
                0x15,
                invalid("ConnectData.key", "unexpected T.124 object identifier"),
            ),
            (
                9,
                0x14,
                invalid(
                    "ConnectGCCPDU",
                    "expected the conferenceCreateRequest choice",
                ),
            ),
            (
                10,
                0x0C,
                invalid(
                    "ConferenceCreateRequest",
                    "expected userData as the only optional field",
                ),
            ),
            (
                14,
                0x02,
                invalid(
                    "ConferenceCreateRequest.userData",
                    "expected exactly one user data set",
                ),
            ),
            (
                15,
                0x80,
                invalid(
                    "ConferenceCreateRequest.userData",
                    "expected the h221NonStandard choice",
                ),
            ),
            (
                17,
                b'M',
                invalid(
                    "ConferenceCreateRequest.userData",
                    "expected the client-to-server H.221 key \"Duca\"",
                ),
            ),
        ] {
            let mut bytes = good.clone();
            bytes[offset] = value;
            assert_eq!(
                decode_conference_create_request(&bytes),
                Err(err),
                "byte {offset}"
            );
        }
        for len in 0..21 {
            assert!(
                decode_conference_create_request(&good[..len]).is_err(),
                "a {len}-byte prefix decoded"
            );
        }
    }

    #[test]
    fn channel_def_refuses_a_long_non_ascii_or_nul_name() {
        let def = ChannelDef::new("rdpdr", 0).unwrap();
        assert_eq!(def.name, *b"rdpdr\0\0\0");
        assert_eq!(def.name_str(), "rdpdr");
        assert_eq!(ChannelDef::new("sevench", 0).unwrap().name, *b"sevench\0");
        assert_eq!(
            ChannelDef::new("eightcha", 0),
            Err(EncodeError::TooLong {
                field: "CHANNEL_DEF.name",
                len: 8,
                max: 7,
            })
        );
        assert_eq!(
            ChannelDef::new("채널", 0),
            Err(EncodeError::InvalidField {
                field: "CHANNEL_DEF.name",
                reason: "not ASCII",
            })
        );
        for name in ["a\0b", "\0", "ab\0"] {
            assert_eq!(
                ChannelDef::new(name, 0),
                Err(EncodeError::InvalidField {
                    field: "CHANNEL_DEF.name",
                    reason: "holds U+0000, which the decoder reads as the string's end",
                }),
                "{name:?}"
            );
        }
    }

    #[test]
    fn client_network_data_refuses_a_name_with_no_terminator_and_writes_nothing() {
        let good = ChannelDef::new("cliprdr", CHANNEL_OPTION_INITIALIZED).unwrap();
        let bad = ChannelDef {
            name: *b"abcdefgh",
            options: CHANNEL_OPTION_INITIALIZED,
        };
        let mut out = vec![0xEE];
        assert_eq!(
            ClientNetworkData {
                channels: vec![good, bad],
            }
            .encode_into(&mut out),
            Err(EncodeError::TooLong {
                field: "CHANNEL_DEF.name",
                len: 8,
                max: 7,
            })
        );
        assert_eq!(out, [0xEE]);
    }

    #[test]
    fn client_network_data_refuses_a_name_with_a_byte_after_a_nul_and_writes_nothing() {
        let good = ChannelDef::new("cliprdr", CHANNEL_OPTION_INITIALIZED).unwrap();
        let bad = ChannelDef {
            name: *b"a\0b\0\0\0\0\0",
            options: CHANNEL_OPTION_INITIALIZED,
        };
        let mut out = vec![0xEE];
        assert_eq!(
            ClientNetworkData {
                channels: vec![good.clone(), bad],
            }
            .encode_into(&mut out),
            Err(EncodeError::InvalidField {
                field: "CHANNEL_DEF.name",
                reason: "holds U+0000, which the decoder reads as the string's end",
            })
        );
        assert_eq!(out, [0xEE]);

        let data = ClientNetworkData {
            channels: vec![good],
        };
        let mut out = Vec::new();
        data.encode_into(&mut out).unwrap();
        assert_eq!(ClientNetworkData::decode(&out), Ok(data));
    }

    #[test]
    fn server_security_data_keeps_the_random_and_certificate() {
        // encryptionMethod=2 (128-bit), level=1, a 4-byte "random" and 2-byte "certificate".
        let body = [
            0x02, 0x00, 0x00, 0x00, // method
            0x01, 0x00, 0x00, 0x00, // level
            0x04, 0x00, 0x00, 0x00, // serverRandomLen = 4
            0x02, 0x00, 0x00, 0x00, // serverCertLen = 2
            0xAA, 0xBB, 0xCC, 0xDD, // random
            0xEE, 0xFF, // certificate
        ];
        let decoded = ServerSecurityData::decode(&body).unwrap();
        assert_eq!(decoded.encryption_method, 2);
        assert_eq!(decoded.encryption_level, 1);
        assert_eq!(decoded.server_random, [0xAA, 0xBB, 0xCC, 0xDD]);
        assert_eq!(decoded.server_certificate, [0xEE, 0xFF]);
    }

    /// With a method or a level, the two lengths follow; with neither, nothing does.
    #[test]
    fn server_security_data_reads_lengths_when_either_field_is_set() {
        let lengths = [1, 0, 0, 0, 0, 0, 0, 0, 0xAA];
        for (method, level) in [(2u32, 0u32), (0, 2)] {
            let mut body = method.to_le_bytes().to_vec();
            body.extend_from_slice(&level.to_le_bytes());
            body.extend_from_slice(&lengths);
            assert_eq!(
                ServerSecurityData::decode(&body).unwrap().server_random,
                [0xAA]
            );
        }
        let mut none = [0u8; 8].to_vec();
        none.extend_from_slice(&lengths);
        assert!(
            ServerSecurityData::decode(&none)
                .unwrap()
                .server_random
                .is_empty()
        );
    }

    /// The Server Security Data of `[MS-RDPBCGR]` 4.1.4's annotated Connect Response.
    #[test]
    fn server_security_data_decodes_the_spec_dump() {
        let mut body = vec![2, 0, 0, 0, 2, 0, 0, 0, 0x20, 0, 0, 0, 0xb8, 0, 0, 0];
        let random = [
            0x10, 0x11, 0x77, 0x20, 0x30, 0x61, 0x0a, 0x12, 0xe4, 0x34, 0xa1, 0x1e, 0xf2, 0xc3,
            0x9f, 0x31, 0x7d, 0xa4, 0x5f, 0x01, 0x89, 0x34, 0x96, 0xe0, 0xff, 0x11, 0x08, 0x69,
            0x7f, 0x1a, 0xc3, 0xd2,
        ];
        body.extend_from_slice(&random);
        let certificate: [u8; 184] = [
            0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x06, 0x00,
            0x5c, 0x00, 0x52, 0x53, 0x41, 0x31, 0x48, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00,
            0x3f, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0xcb, 0x81, 0xfe, 0xba, 0x6d, 0x61,
            0xc3, 0x55, 0x05, 0xd5, 0x5f, 0x2e, 0x87, 0xf8, 0x71, 0x94, 0xd6, 0xf1, 0xa5, 0xcb,
            0xf1, 0x5f, 0x0c, 0x3d, 0xf8, 0x70, 0x02, 0x96, 0xc4, 0xfb, 0x9b, 0xc8, 0x3c, 0x2d,
            0x55, 0xae, 0xe8, 0xff, 0x32, 0x75, 0xea, 0x68, 0x79, 0xe5, 0xa2, 0x01, 0xfd, 0x31,
            0xa0, 0xb1, 0x1f, 0x55, 0xa6, 0x1f, 0xc1, 0xf6, 0xd1, 0x83, 0x88, 0x63, 0x26, 0x56,
            0x12, 0xbc, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x48, 0x00,
            0xe9, 0xe1, 0xd6, 0x28, 0x46, 0x8b, 0x4e, 0xf5, 0x0a, 0xdf, 0xfd, 0xee, 0x21, 0x99,
            0xac, 0xb4, 0xe1, 0x8f, 0x5f, 0x81, 0x57, 0x82, 0xef, 0x9d, 0x96, 0x52, 0x63, 0x27,
            0x18, 0x29, 0xdb, 0xb3, 0x4a, 0xfd, 0x9a, 0xda, 0x42, 0xad, 0xb5, 0x69, 0x21, 0x89,
            0x0e, 0x1d, 0xc0, 0x4c, 0x1a, 0xa8, 0xaa, 0x71, 0x3e, 0x0f, 0x54, 0xb9, 0x9a, 0xe4,
            0x99, 0x68, 0x3f, 0x6c, 0xd6, 0x76, 0x84, 0x61, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00,
        ];
        body.extend_from_slice(&certificate);

        let decoded = ServerSecurityData::decode(&body).unwrap();
        assert_eq!(decoded.encryption_method, 2);
        assert_eq!(decoded.encryption_level, 2);
        assert_eq!(decoded.server_random, random);
        assert_eq!(decoded.server_certificate, certificate);

        let crate::license::ServerCertificate::Proprietary(key) =
            crate::license::ServerCertificate::decode(&decoded.server_certificate).unwrap()
        else {
            panic!("the dump holds a proprietary certificate");
        };
        assert_eq!(key.exponent, 65537);
        assert_eq!(key.modulus.len(), 64);
        assert_eq!(key.modulus[63], 0xcb);
        assert_eq!(key.modulus[0], 0xbc);
    }

    // ADR-0008 / issue #97 - the no-panic robustness properties for this module, added with its
    // fuzz target (#203). Every length and count below is server-supplied, so malformed bytes
    // must surface as a typed `DecodeError`, never a panic / overflow / OOB. Reaching the end
    // without unwinding IS the assertion; proptest shrinks any failure to a minimal
    // counterexample.
    //
    // The inner blocks are driven directly rather than only through their root, and that is
    // measured rather than stylistic. 200k undirected inputs reach 11.98% of this file's regions
    // and leave all six per-block decoders dark, because the root demands ~12 bytes of exact
    // magic (the T.124 OID and the literal "McDn") before it parses a single block -- and
    // `read_block` then needs an exact `u16` block type on top. Checked by mutation rather than
    // inferred: an out-of-bounds read injected into `ServerNetworkData::decode` turns that
    // parser's own property red while `server_gcc_blocks_...`, which *calls* it, stays green.
    // A property that only drove the root would have passed over the defect.
    proptest! {
        #![proptest_config(ProptestConfig::with_cases(2048))]

        #[test]
        fn conference_create_response_decode_never_panics_on_arbitrary_input(
            bytes in proptest::collection::vec(any::<u8>(), 0..=512),
        ) {
            let _ = ConferenceCreateResponse::decode(&bytes);
        }

        #[test]
        fn server_gcc_blocks_decode_never_panics_on_arbitrary_input(
            bytes in proptest::collection::vec(any::<u8>(), 0..=512),
        ) {
            let _ = ServerGccBlocks::decode(&bytes);
        }

        #[test]
        fn server_core_data_decode_never_panics_on_arbitrary_input(
            body in proptest::collection::vec(any::<u8>(), 0..=512),
        ) {
            let _ = ServerCoreData::decode(&body);
        }

        #[test]
        fn server_network_data_decode_never_panics_on_arbitrary_input(
            body in proptest::collection::vec(any::<u8>(), 0..=512),
        ) {
            let _ = ServerNetworkData::decode(&body);
        }

        #[test]
        fn server_security_data_decode_never_panics_on_arbitrary_input(
            body in proptest::collection::vec(any::<u8>(), 0..=512),
        ) {
            let _ = ServerSecurityData::decode(&body);
        }

        #[test]
        fn server_security_data_keeps_what_its_lengths_declare(
            method in 1u32..,
            random in proptest::collection::vec(any::<u8>(), 0..=64),
            certificate in proptest::collection::vec(any::<u8>(), 0..=256),
            trailing in proptest::collection::vec(any::<u8>(), 0..=8),
        ) {
            let mut body = method.to_le_bytes().to_vec();
            body.extend_from_slice(&1u32.to_le_bytes());
            body.extend_from_slice(&(random.len() as u32).to_le_bytes());
            body.extend_from_slice(&(certificate.len() as u32).to_le_bytes());
            body.extend_from_slice(&random);
            body.extend_from_slice(&certificate);
            body.extend_from_slice(&trailing);
            let decoded = ServerSecurityData::decode(&body).unwrap();
            prop_assert_eq!(decoded.server_random, random);
            prop_assert_eq!(decoded.server_certificate, certificate);
        }

        #[test]
        fn client_core_data_refuses_exactly_the_strings_past_their_fields(
            client_name in "[A-Za-z0-9]{0,20}",
            ime_file_name in "[A-Za-z0-9]{0,40}",
            dig_product_id in "[A-Za-z0-9]{0,40}",
        ) {
            let core = ClientCoreData {
                client_name,
                ime_file_name,
                dig_product_id,
                ..ClientCoreData::default()
            };
            let refusal = [
                ("TS_UD_CS_CORE.clientName", &core.client_name, 15),
                ("TS_UD_CS_CORE.imeFileName", &core.ime_file_name, MAX_CORE_STRING_UNITS),
                ("TS_UD_CS_CORE.clientDigProductId", &core.dig_product_id, MAX_CORE_STRING_UNITS),
            ]
            .into_iter()
            .find(|(_, s, max)| s.len() > *max)
            .map(|(field, s, max)| EncodeError::TooLong { field, len: s.len(), max });
            let mut body = Vec::new();
            match refusal {
                None => {
                    prop_assert_eq!(core.encode_into(&mut body), Ok(()));
                    prop_assert_eq!(ClientCoreData::decode(&body), Ok(core));
                }
                Some(refusal) => {
                    prop_assert_eq!(core.encode_into(&mut body), Err(refusal));
                    prop_assert!(body.is_empty());
                }
            }
        }

        #[test]
        fn conference_create_request_round_trips(blocks in arb_client_gcc_blocks()) {
            prop_assert_eq!(
                decode_conference_create_request(&encode_conference_create_request(&blocks).unwrap()),
                Ok(blocks)
            );
        }

        #[test]
        fn conference_create_request_decode_never_panics_on_arbitrary_input(
            bytes in proptest::collection::vec(any::<u8>(), 0..=512),
        ) {
            let _ = decode_conference_create_request(&bytes);
        }

        #[test]
        fn client_gcc_blocks_decode_never_panics_on_arbitrary_input(
            bytes in proptest::collection::vec(any::<u8>(), 0..=512),
        ) {
            let _ = ClientGccBlocks::decode(&bytes);
        }

        #[test]
        fn client_core_data_decode_never_panics_on_arbitrary_input(
            body in proptest::collection::vec(any::<u8>(), 0..=512),
        ) {
            let _ = ClientCoreData::decode(&body);
        }

        #[test]
        fn client_cluster_data_decode_never_panics_on_arbitrary_input(
            body in proptest::collection::vec(any::<u8>(), 0..=512),
        ) {
            let _ = ClientClusterData::decode(&body);
        }

        #[test]
        fn client_monitor_data_decode_never_panics_on_arbitrary_input(
            body in proptest::collection::vec(any::<u8>(), 0..=512),
        ) {
            let _ = ClientMonitorData::decode(&body);
        }

        #[test]
        fn client_monitor_extended_data_decode_never_panics_on_arbitrary_input(
            body in proptest::collection::vec(any::<u8>(), 0..=512),
        ) {
            let _ = ClientMonitorExtendedData::decode(&body);
        }

        #[test]
        fn client_security_data_decode_never_panics_on_arbitrary_input(
            body in proptest::collection::vec(any::<u8>(), 0..=512),
        ) {
            let _ = ClientSecurityData::decode(&body);
        }

        #[test]
        fn client_network_data_refuses_exactly_a_name_the_server_reads_otherwise(
            channels in proptest::collection::vec(
                (proptest::array::uniform8(prop_oneof![Just(0u8), any::<u8>()]), any::<u32>()),
                0..=4,
            ),
        ) {
            let data = ClientNetworkData {
                channels: channels
                    .into_iter()
                    .map(|(name, options)| ChannelDef { name, options })
                    .collect(),
            };
            let refusal = data.channels.iter().find_map(|c| {
                let mut read = [0u8; 8];
                for (slot, &b) in read.iter_mut().zip(c.name.iter().take_while(|&&b| b != 0)) {
                    *slot = b;
                }
                if read != c.name {
                    Some(EncodeError::InvalidField {
                        field: "CHANNEL_DEF.name",
                        reason: "holds U+0000, which the decoder reads as the string's end",
                    })
                } else if !c.name.contains(&0) {
                    Some(EncodeError::TooLong {
                        field: "CHANNEL_DEF.name",
                        len: 8,
                        max: 7,
                    })
                } else {
                    None
                }
            });
            let mut out = Vec::new();
            if let Some(refusal) = refusal {
                prop_assert_eq!(data.encode_into(&mut out), Err(refusal));
                prop_assert!(out.is_empty());
            } else {
                prop_assert_eq!(data.encode_into(&mut out), Ok(()));
                prop_assert_eq!(ClientNetworkData::decode(&out), Ok(data));
            }
        }

        #[test]
        fn client_network_data_decode_never_panics_on_arbitrary_input(
            body in proptest::collection::vec(any::<u8>(), 0..=512),
        ) {
            let _ = ClientNetworkData::decode(&body);
        }
    }

    #[test]
    fn server_network_data_pads_an_odd_channel_count_to_four_bytes() {
        let mut odd = Vec::new();
        ServerNetworkData {
            io_channel: 1003,
            channel_ids: vec![1004],
        }
        .encode_into(&mut odd)
        .unwrap();
        assert_eq!(odd, [0xEB, 0x03, 0x01, 0x00, 0xEC, 0x03, 0x00, 0x00]);
        let mut even = Vec::new();
        ServerNetworkData {
            io_channel: 1003,
            channel_ids: vec![1004, 1005],
        }
        .encode_into(&mut even)
        .unwrap();
        assert_eq!(even, [0xEB, 0x03, 0x02, 0x00, 0xEC, 0x03, 0xED, 0x03]);
    }

    #[test]
    fn server_core_data_refuses_early_flags_without_the_echo_and_writes_nothing() {
        let mut out = vec![0xAA];
        let flags_alone = ServerCoreData {
            version: RDP_VERSION_10_12,
            client_requested_protocols: None,
            early_capability_flags: Some(ServerEarlyCapabilityFlags::SKIP_CHANNELJOIN_SUPPORTED),
        };
        assert_eq!(
            flags_alone.encode_into(&mut out),
            Err(EncodeError::InvalidField {
                field: "TS_UD_SC_CORE.earlyCapabilityFlags",
                reason: "set without clientRequestedProtocols, the optional field before it",
            })
        );
        assert_eq!(out, [0xAA]);
    }

    #[test]
    fn a_conference_create_request_counts_twelve_bytes_before_its_blocks() {
        let blocks = blocks_with_channels(0);
        let len = blocks.encode().unwrap().len() as u16 + 12;
        let request = encode_conference_create_request(&blocks).unwrap();
        assert_eq!(request[7..9], (0x8000 | len).to_be_bytes());
    }

    #[test]
    fn server_security_data_with_no_encryption_is_two_zero_fields() {
        let mut out = Vec::new();
        ServerSecurityData::default().encode_into(&mut out).unwrap();
        assert_eq!(out, [0; 8]);
    }

    #[test]
    fn server_security_data_refuses_a_random_or_certificate_with_no_encryption() {
        for (random, certificate) in [(vec![1], vec![]), (vec![], vec![2])] {
            let mut out = vec![0xAA];
            let data = ServerSecurityData {
                server_random: random,
                server_certificate: certificate,
                ..ServerSecurityData::default()
            };
            assert_eq!(
                data.encode_into(&mut out),
                Err(EncodeError::InvalidField {
                    field: "TS_UD_SC_SEC1",
                    reason: "a server random or certificate with no encryption method or level",
                })
            );
            assert_eq!(out, [0xAA]);
        }
    }

    #[test]
    fn server_security_data_writes_lengths_when_either_field_is_set() {
        for (method, level) in [(0x02, 0), (0, 0x02)] {
            let data = ServerSecurityData {
                encryption_method: method,
                encryption_level: level,
                server_random: vec![0x5A; 32],
                server_certificate: vec![0xC3; 3],
            };
            let mut out = Vec::new();
            data.encode_into(&mut out).unwrap();
            assert_eq!(&out[8..16], &[32, 0, 0, 0, 3, 0, 0, 0]);
            assert_eq!(out.len(), 16 + 32 + 3);
            assert_eq!(ServerSecurityData::decode(&out), Ok(data));
        }
    }

    #[test]
    fn a_conference_create_response_past_the_15_bit_connect_pdu_length_is_refused() {
        let gcc_len = |count| {
            server_blocks_with_channel_ids(count)
                .encode()
                .unwrap()
                .len()
        };
        let fits = (0..)
            .take_while(|&n| gcc_len(n) + RESPONSE_CONNECT_PDU_SIZE <= usize::from(per::MAX_LENGTH))
            .last()
            .unwrap();
        let response = |count| ConferenceCreateResponse {
            node_id: 1002,
            blocks: server_blocks_with_channel_ids(count),
        };
        let most = response(fits).encode().unwrap();
        assert_eq!(ConferenceCreateResponse::decode(&most), Ok(response(fits)));
        assert_eq!(
            response(fits + 1).encode(),
            Err(EncodeError::TooLong {
                field: "ConnectData.connectPDU",
                len: gcc_len(fits + 1) + RESPONSE_CONNECT_PDU_SIZE,
                max: 0x7FFF,
            })
        );
    }

    #[test]
    fn a_conference_create_response_node_id_below_1001_is_refused() {
        let response = ConferenceCreateResponse {
            node_id: 1000,
            blocks: server_blocks_with_channel_ids(0),
        };
        assert_eq!(
            response.encode(),
            Err(EncodeError::BelowBase {
                field: "ConferenceCreateResponse.nodeID",
                value: 1000,
                base: 1001,
            })
        );
    }

    proptest! {
        #[test]
        fn server_gcc_blocks_round_trip(blocks in arb_server_gcc_blocks()) {
            prop_assert_eq!(ServerGccBlocks::decode(&blocks.encode().unwrap()), Ok(blocks));
        }

        #[test]
        fn conference_create_response_round_trips(
            node_id in NODE_ID_BASE..=u16::MAX,
            blocks in arb_server_gcc_blocks(),
        ) {
            let response = ConferenceCreateResponse { node_id, blocks };
            prop_assert_eq!(
                ConferenceCreateResponse::decode(&response.encode().unwrap()),
                Ok(response)
            );
        }
    }
}
