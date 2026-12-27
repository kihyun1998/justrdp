//! The Client Info PDU (MS-RDPBCGR 2.2.1.11) — the Secure Settings Exchange payload the client
//! MUST send on the I/O channel right after MCS channel join; the server does not begin
//! licensing until it arrives.
//!
//! Layout: a [`basic security header`](encode_basic_security_header) with [`SEC_INFO_PKT`],
//! then `TS_INFO_PACKET` (code page, INFO_* flags, five length-prefixed strings) followed by
//! `TS_EXTENDED_INFO_PACKET` (client address, directory, time zone, session id, performance
//! flags, and the auto-reconnect cookie: [`ClientAutoReconnect`], or a zero length).
//!
//! Length-field semantics differ between the two packets and are the classic trap here: the
//! `TS_INFO_PACKET` `cb*` fields **exclude** each string's mandatory null terminator, while the
//! extended packet's `cbClientAddress`/`cbClientDir` **include** it.
//!
//! Wire-format reference: ironrdp-pdu `rdp/client_info.rs` (the differential oracle).

use crate::cursor::{
    ReadCursor, put_utf16_fixed, put_utf16_nul, read_utf16_fixed, utf16_secret, utf16_string,
};
use crate::error::{DecodeError, EncodeError, u16_length, u32_length};
use zeroize::{Zeroize, Zeroizing};

/// `TS_SECURITY_HEADER` flag: the payload is a Security Exchange PDU (`SEC_EXCHANGE_PKT`).
pub const SEC_EXCHANGE_PKT: u16 = 0x0001;
/// `TS_SECURITY_HEADER` flag: an Initiate Multitransport Request PDU (`SEC_TRANSPORT_REQ`).
pub const SEC_TRANSPORT_REQ: u16 = 0x0002;
/// `TS_SECURITY_HEADER` flag: an Auto-Detect Request PDU (`SEC_AUTODETECT_REQ`).
pub const SEC_AUTODETECT_REQ: u16 = 0x1000;
/// `TS_SECURITY_HEADER` flag: an Auto-Detect Response PDU (`SEC_AUTODETECT_RSP`).
pub const SEC_AUTODETECT_RSP: u16 = 0x2000;
/// `TS_SECURITY_HEADER` flag: a Heartbeat PDU (`SEC_HEARTBEAT`).
pub const SEC_HEARTBEAT: u16 = 0x4000;
/// `TS_SECURITY_HEADER` flag: the payload is encrypted and a MAC precedes it (`SEC_ENCRYPT`).
pub const SEC_ENCRYPT: u16 = 0x0008;
/// `TS_SECURITY_HEADER` flag: the client can process encrypted licensing PDUs
/// (`SEC_LICENSE_ENCRYPT_SC`), sent with [`SEC_EXCHANGE_PKT`].
pub const SEC_LICENSE_ENCRYPT_SC: u16 = 0x0200;
/// `TS_SECURITY_HEADER` flag: a Standard Security Server Redirection PDU, encrypted
/// (`SEC_REDIRECTION_PKT`).
pub const SEC_REDIRECTION_PKT: u16 = 0x0400;
/// `TS_SECURITY_HEADER` flag: the MAC is salted with the encryption count (`SEC_SECURE_CHECKSUM`).
pub const SEC_SECURE_CHECKSUM: u16 = 0x0800;
/// The size of `dataSignature` in the non-FIPS security header and in a fast-path PDU.
pub const MAC_SIGNATURE_SIZE: usize = 8;

/// The Security Exchange PDU's data (`TS_SECURITY_PACKET`, `[MS-RDPBCGR]` 2.2.1.10.1): a basic
/// security header, a 32-bit length, then `encrypted_client_random`, which already carries its
/// 8 trailing zero bytes.
///
/// Refused with [`EncodeError::TooLong`] when `encrypted_client_random` is longer than that
/// length carries.
pub fn encode_security_exchange(encrypted_client_random: &[u8]) -> Result<Vec<u8>, EncodeError> {
    let length = u32_length("TS_SECURITY_PACKET.length", encrypted_client_random.len())?;
    let mut out = Vec::with_capacity(8 + encrypted_client_random.len());
    encode_basic_security_header(&mut out, SEC_EXCHANGE_PKT | SEC_LICENSE_ENCRYPT_SC);
    out.extend_from_slice(&length.to_le_bytes());
    out.extend_from_slice(encrypted_client_random);
    Ok(out)
}

/// `TS_SECURITY_HEADER` flag: the payload is a Client Info PDU (`SEC_INFO_PKT`).
pub const SEC_INFO_PKT: u16 = 0x0040;
/// `TS_SECURITY_HEADER` flag: the payload is a licensing PDU (`SEC_LICENSE_PKT`) — the first
/// thing the server sends back after the Client Info PDU.
pub const SEC_LICENSE_PKT: u16 = 0x0080;

/// The size of a basic security header (`TS_SECURITY_HEADER`, `[MS-RDPBCGR]` 2.2.8.1.1.2.1).
pub const BASIC_SECURITY_HEADER_LEN: usize = 4;

/// Write a basic security header (`TS_SECURITY_HEADER`): `flags` + `flagsHi` (always 0; the
/// `FLAGSHI_VALID` bit is never set by this client).
pub fn encode_basic_security_header(out: &mut Vec<u8>, flags: u16) {
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
}

/// Read a basic security header, returning its flags.
pub fn decode_basic_security_header(cur: &mut ReadCursor<'_>) -> Result<u16, DecodeError> {
    let flags = cur.read_u16_le()?;
    cur.read_u16_le()?; // flagsHi — unused without FLAGSHI_VALID
    Ok(flags)
}

/// `flags` in the `TS_INFO_PACKET` (MS-RDPBCGR 2.2.1.11.1.1). A dependency-free bitflag newtype
/// (ADR-0001 Amendment); all bits are caller-set — justrdp adds only [`ClientInfoFlags::UNICODE`],
/// the encoding-mechanics bit that must match the UTF-16 strings the encoder actually writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ClientInfoFlags(u32);

impl ClientInfoFlags {
    /// `INFO_MOUSE` — the client uses mouse coordinates in input PDUs.
    pub const MOUSE: Self = Self(0x0000_0001);
    /// `INFO_DISABLECTRLALTDEL` — the server does not require Ctrl+Alt+Del before logon.
    pub const DISABLE_CTRL_ALT_DEL: Self = Self(0x0000_0002);
    /// `INFO_AUTOLOGON` — log the user on automatically with the supplied (or, under NLA, the
    /// CredSSP-delegated) credentials.
    pub const AUTOLOGON: Self = Self(0x0000_0008);
    /// `INFO_UNICODE` — the string fields are UTF-16. The encoder always sets this bit because
    /// it only ever writes UTF-16 strings (wire consistency, not caller policy).
    pub const UNICODE: Self = Self(0x0000_0010);
    /// `INFO_MAXIMIZESHELL` — maximize the alternate shell.
    pub const MAXIMIZE_SHELL: Self = Self(0x0000_0020);
    /// `INFO_LOGONNOTIFY` — the client wants Save Session Info logon notifications.
    pub const LOGON_NOTIFY: Self = Self(0x0000_0040);
    /// `INFO_COMPRESSION` — bulk compression is requested (the type rides bits 9–12).
    pub const COMPRESSION: Self = Self(0x0000_0080);
    /// `INFO_ENABLEWINDOWSKEY` — the client keyboard has a Windows key.
    pub const ENABLE_WINDOWS_KEY: Self = Self(0x0000_0100);
    /// `INFO_LOGONERRORS` — the client wants typed logon error notifications.
    pub const LOGON_ERRORS: Self = Self(0x0001_0000);
    /// `INFO_MOUSE_HAS_WHEEL` — the mouse has a wheel.
    pub const MOUSE_HAS_WHEEL: Self = Self(0x0002_0000);
    /// `INFO_NOAUDIOPLAYBACK` — do not play audio on the client.
    pub const NO_AUDIO_PLAYBACK: Self = Self(0x0008_0000);
    /// `INFO_VIDEO_DISABLE` — disable video redirection.
    pub const VIDEO_DISABLE: Self = Self(0x0040_0000);
    /// `CompressionTypeMask` — the highest bulk compression package the client supports, read
    /// with [`Self::COMPRESSION`].
    pub const COMPRESSION_TYPE_MASK: Self = Self(0x0000_1E00);
    /// `PACKET_COMPR_TYPE_64K` (1) in [`Self::COMPRESSION_TYPE_MASK`]: MPPC with a 64 KB
    /// history. Type 0 (8K) is the mask left clear.
    pub const COMPRESSION_TYPE_64K: Self = Self(0x0000_0200);
    /// `INFO_REMOTECONSOLEAUDIO` — audio plays on the server, not redirected.
    pub const REMOTE_CONSOLE_AUDIO: Self = Self(0x0000_2000);
    /// `INFO_FORCE_ENCRYPTED_CS_PDU` — all client-to-server traffic is encrypted.
    pub const FORCE_ENCRYPTED_CS_PDU: Self = Self(0x0000_4000);
    /// `INFO_RAIL` — the session is for remote programs ([MS-RDPERP]).
    pub const RAIL: Self = Self(0x0000_8000);
    /// `INFO_PASSWORD_IS_SC_PIN` — the password is a smart card PIN.
    pub const PASSWORD_IS_SC_PIN: Self = Self(0x0004_0000);
    /// `INFO_USING_SAVED_CREDS` — the credentials were saved on the client.
    pub const USING_SAVED_CREDS: Self = Self(0x0010_0000);
    /// `INFO_AUDIOCAPTURE` — client audio input may be redirected ([MS-RDPEAI]).
    pub const AUDIO_CAPTURE: Self = Self(0x0020_0000);
    /// `INFO_HIDEF_RAIL_SUPPORTED` — enhanced RemoteApp; read only with [`Self::RAIL`].
    pub const HIDEF_RAIL_SUPPORTED: Self = Self(0x0200_0000);

    /// No flags set.
    pub const fn empty() -> Self {
        Self(0)
    }

    /// The raw bitmask.
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Build from a raw bitmask (unknown bits preserved).
    pub const fn from_bits(bits: u32) -> Self {
        Self(bits)
    }

    /// True if every bit in `other` is set in `self`.
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }
}

impl core::ops::BitOr for ClientInfoFlags {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

/// `clientAddressFamily` — IPv4.
pub const ADDRESS_FAMILY_INET: u16 = 0x0002;
/// `clientAddressFamily` — IPv6.
pub const ADDRESS_FAMILY_INET6: u16 = 0x0017;

/// `TS_TIME_ZONE_INFORMATION` (MS-RDPBCGR 2.2.1.11.1.1.1.1), 172 bytes on the wire. This slice
/// models fixed-offset zones: bias values and zone names are caller-set, while the DST
/// transition dates (`StandardDate`/`DaylightDate` SYSTEMTIMEs) are encoded as all-zero
/// ("no transition"), which every decoder — including the oracle — reads back as absent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimezoneInfo {
    /// Minutes west of UTC (`UTC = local time + bias`); e.g. -540 for KST (UTC+9).
    pub bias: i32,
    /// Standard-time zone name, at most [`MAX_TIME_ZONE_NAME_UNITS`] UTF-16 code units: the
    /// encoder refuses a longer one (#704), as `justrdp`'s connect layer does (#674).
    pub standard_name: String,
    /// Additional bias while standard time is active (usually 0).
    pub standard_bias: i32,
    /// Daylight-time zone name, at most [`MAX_TIME_ZONE_NAME_UNITS`] UTF-16 code units: the
    /// encoder refuses a longer one (#704), as `justrdp`'s connect layer does (#674).
    pub daylight_name: String,
    /// Additional bias while daylight time is active (conventionally -60).
    pub daylight_bias: i32,
}

impl TimezoneInfo {
    /// The fixed on-wire size.
    pub const ENCODED_LEN: usize = 172;

    /// A UTC zone: zero bias, empty names.
    pub fn utc() -> Self {
        Self {
            bias: 0,
            standard_name: String::new(),
            standard_bias: 0,
            daylight_name: String::new(),
            daylight_bias: 0,
        }
    }

    fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        out.extend_from_slice(&self.bias.to_le_bytes());
        put_utf16_fixed(
            out,
            "TS_TIME_ZONE_INFORMATION.StandardName",
            &self.standard_name,
            TIME_ZONE_NAME_FIELD_LEN,
        )?;
        out.extend(std::iter::repeat_n(0u8, 16)); // StandardDate: no transition
        out.extend_from_slice(&self.standard_bias.to_le_bytes());
        put_utf16_fixed(
            out,
            "TS_TIME_ZONE_INFORMATION.DaylightName",
            &self.daylight_name,
            TIME_ZONE_NAME_FIELD_LEN,
        )?;
        out.extend(std::iter::repeat_n(0u8, 16)); // DaylightDate: no transition
        out.extend_from_slice(&self.daylight_bias.to_le_bytes());
        Ok(())
    }

    fn decode(cur: &mut ReadCursor<'_>) -> Result<Self, DecodeError> {
        let bias = cur.read_u32_le()? as i32;
        let standard_name = read_utf16_fixed(cur, TIME_ZONE_NAME_FIELD_LEN)?;
        cur.read_slice(16)?; // StandardDate
        let standard_bias = cur.read_u32_le()? as i32;
        let daylight_name = read_utf16_fixed(cur, TIME_ZONE_NAME_FIELD_LEN)?;
        cur.read_slice(16)?; // DaylightDate
        let daylight_bias = cur.read_u32_le()? as i32;
        Ok(Self {
            bias,
            standard_name,
            standard_bias,
            daylight_name,
            daylight_bias,
        })
    }
}

/// `TS_EXTENDED_INFO_PACKET` (MS-RDPBCGR 2.2.1.11.1.1.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtendedClientInfo {
    /// `clientAddressFamily` ([`ADDRESS_FAMILY_INET`] / [`ADDRESS_FAMILY_INET6`]).
    pub address_family: u16,
    /// The client's own address as text (informational; servers log it).
    pub address: String,
    /// `clientDir` — the client software's working directory (informational).
    pub dir: String,
    /// The client time zone.
    pub timezone: TimezoneInfo,
    /// `clientSessionId` — 2.2.1.11.1.1.1: ignored by the server, SHOULD be zero.
    pub session_id: u32,
    /// `performanceFlags` (`PERF_*` bits, raw — caller policy).
    pub performance_flags: u32,
    /// `autoReconnectCookie`, the client's answer to a previous session's auto-reconnect cookie
    /// (issue #306). `None` encodes `cbAutoReconnectCookie = 0` — the field is always present.
    pub reconnect_cookie: Option<ClientAutoReconnect>,
}

/// `ARC_CS_PRIVATE_PACKET` (`[MS-RDPBCGR]` 2.2.4.3): the 28-byte packet that asks the server to
/// resume a session.
#[derive(Clone, PartialEq, Eq)]
pub struct ClientAutoReconnect {
    /// `Version` (`AUTO_RECONNECT_VERSION_1` is the only defined value).
    pub version: u32,
    /// `LogonId` — the session to resume.
    pub logon_id: u32,
    /// `SecurityVerifier` — `HMAC-MD5(ArcRandomBits, ClientRandom)` (5.5). Zeroed when dropped, and
    /// boxed so that moving this struct leaves no copy behind.
    pub security_verifier: Box<Zeroizing<[u8; 16]>>,
}

impl ClientAutoReconnect {
    /// `cbLen`, which 2.2.4.3 fixes at 28.
    pub const LEN: u32 = Self::COOKIE_LEN as u32;

    /// `cbAutoReconnectCookie`, the length of the cookie [`Self::LEN`] states inside it.
    const COOKIE_LEN: u16 = 28;
}

/// The verifier proves possession of the session's auto-reconnect random, so it is redacted
/// the way [`crate::session_info::ServerAutoReconnect`] redacts that random.
impl core::fmt::Debug for ClientAutoReconnect {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ClientAutoReconnect")
            .field("version", &self.version)
            .field("logon_id", &self.logon_id)
            .field("security_verifier", &"<redacted>")
            .finish()
    }
}

/// The Client Info PDU body (security header excluded — see [`ClientInfo::encode`] for the
/// framed form). String fields are always encoded UTF-16; the password field exists because the
/// wire demands one, and stays empty under NLA where CredSSP already delegated the real
/// credentials.
#[derive(Clone, PartialEq, Eq)]
pub struct ClientInfo {
    /// `CodePage` (0 with UTF-16 strings; carries the ANSI code page only for ANSI clients).
    pub code_page: u32,
    /// `INFO_*` flags — caller policy, plus [`ClientInfoFlags::UNICODE`] which the encoder
    /// enforces to match its UTF-16 strings.
    pub flags: ClientInfoFlags,
    /// Logon domain (may be empty).
    pub domain: String,
    /// Logon user name (may be empty under NLA).
    pub username: String,
    /// Logon password — empty under NLA (CredSSP delegates the real credentials, or empty ones in
    /// Restricted Admin mode). Zeroed when dropped.
    pub password: Zeroizing<String>,
    /// `AlternateShell` — program to run instead of explorer.
    pub alternate_shell: String,
    /// `WorkingDir` for the alternate shell.
    pub work_dir: String,
    /// The extended info packet.
    pub extra: ExtendedClientInfo,
}

/// Every field as the derive would print it, except `password`, which prints as `"<redacted>"`
/// whether or not it is empty.
impl core::fmt::Debug for ClientInfo {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let Self {
            code_page,
            flags,
            domain,
            username,
            password: _,
            alternate_shell,
            work_dir,
            extra,
        } = self;
        f.debug_struct("ClientInfo")
            .field("code_page", code_page)
            .field("flags", flags)
            .field("domain", domain)
            .field("username", username)
            .field("password", &"<redacted>")
            .field("alternate_shell", alternate_shell)
            .field("work_dir", work_dir)
            .field("extra", extra)
            .finish()
    }
}

/// The most UTF-16 code units a `TS_TIME_ZONE_INFORMATION` `StandardName` or `DaylightName`
/// carries as encoded here: a 64-byte field (`[MS-RDPBCGR]` 2.2.1.11.1.1.1.1) the encoder ends
/// with at least one null code unit.
pub const MAX_TIME_ZONE_NAME_UNITS: usize = 31;

const TIME_ZONE_NAME_FIELD_LEN: usize = (MAX_TIME_ZONE_NAME_UNITS + 1) * 2;

impl ClientInfo {
    /// Encode the full Client Info PDU: basic security header ([`SEC_INFO_PKT`]) + `TS_INFO` +
    /// `TS_EXTENDED_INFO`. This is the byte blob carried by the MCS Send Data Request.
    ///
    /// The bytes hold the password and the auto-reconnect verifier, and are zeroed when dropped.
    ///
    /// Refused as [`ClientInfo::encode_body_into`] refuses.
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, EncodeError> {
        let mut out = Zeroizing::default();
        encode_basic_security_header(&mut out, SEC_INFO_PKT);
        self.encode_body_into(&mut out)?;
        Ok(out)
    }

    /// The most bytes the body takes: every fixed field and null terminator, and two bytes for
    /// each UTF-8 byte of a string.
    fn max_body_len(&self) -> usize {
        const INFO_PACKET_FIXED: usize = 4 + 4 + 5 * 2 + 5 * 2;
        const EXTENDED_INFO_FIXED: usize = 2 + (2 + 2) + (2 + 2) + 4 + 4;
        INFO_PACKET_FIXED
            + EXTENDED_INFO_FIXED
            + TimezoneInfo::ENCODED_LEN
            + 2
            + ClientAutoReconnect::LEN as usize
            + (self.domain.len()
                + self.username.len()
                + self.password.len()
                + self.alternate_shell.len()
                + self.work_dir.len()
                + self.extra.address.len()
                + self.extra.dir.len())
                * 2
    }

    /// Encode only the `TS_INFO_PACKET` + `TS_EXTENDED_INFO_PACKET` body (no security header).
    ///
    /// Refused with [`EncodeError::TooLong`] when a string is past the 65535 bytes its 16-bit
    /// `cb*` field carries (32767 UTF-16 code units, or 32766 for `address` and `dir`, whose
    /// length counts the null terminator), or a time zone name past [`MAX_TIME_ZONE_NAME_UNITS`],
    /// and with [`EncodeError::InvalidField`] when a string holds U+0000, which would end it
    /// early; `out` is left as it was then.
    ///
    /// `out` holds the password and the auto-reconnect verifier afterwards, and is the caller's to
    /// clear. It grows once, before either is written, so no copy of them is left in freed memory.
    pub fn encode_body_into(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        let start = out.len();
        out.reserve(self.max_body_len());
        self.write_body(out).inspect_err(|_| {
            out[start..].zeroize();
            out.truncate(start);
        })
    }

    fn write_body(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        out.extend_from_slice(&self.code_page.to_le_bytes());
        // The encoder writes UTF-16 strings unconditionally, so INFO_UNICODE must be set on the
        // wire regardless of the caller's bits — encoding mechanics, not policy.
        let flags = self.flags | ClientInfoFlags::UNICODE;
        out.extend_from_slice(&flags.bits().to_le_bytes());

        // The five cb* fields exclude each string's null terminator. Reserve, write strings,
        // backfill the lengths.
        let cb_at = out.len();
        out.extend_from_slice(&[0u8; 10]);
        let mut cbs = [0u16; 5];
        let strings = [
            (
                "TS_INFO_PACKET.cbDomain",
                "TS_INFO_PACKET.Domain",
                &self.domain,
            ),
            (
                "TS_INFO_PACKET.cbUserName",
                "TS_INFO_PACKET.UserName",
                &self.username,
            ),
            (
                "TS_INFO_PACKET.cbPassword",
                "TS_INFO_PACKET.Password",
                &self.password,
            ),
            (
                "TS_INFO_PACKET.cbAlternateShell",
                "TS_INFO_PACKET.AlternateShell",
                &self.alternate_shell,
            ),
            (
                "TS_INFO_PACKET.cbWorkingDir",
                "TS_INFO_PACKET.WorkingDir",
                &self.work_dir,
            ),
        ];
        for (i, (length, field, s)) in strings.into_iter().enumerate() {
            cbs[i] = u16_length(length, put_utf16_nul(out, field, s)?)?;
        }
        for (i, cb) in cbs.iter().enumerate() {
            out[cb_at + i * 2..cb_at + i * 2 + 2].copy_from_slice(&cb.to_le_bytes());
        }

        // TS_EXTENDED_INFO_PACKET. Unlike the cb* fields above, these two lengths INCLUDE the
        // null terminator.
        out.extend_from_slice(&self.extra.address_family.to_le_bytes());
        let len_at = out.len();
        out.extend_from_slice(&[0u8; 2]);
        let n = u16_length(
            "TS_EXTENDED_INFO_PACKET.cbClientAddress",
            put_utf16_nul(
                out,
                "TS_EXTENDED_INFO_PACKET.clientAddress",
                &self.extra.address,
            )? + 2,
        )?;
        out[len_at..len_at + 2].copy_from_slice(&n.to_le_bytes());
        let len_at = out.len();
        out.extend_from_slice(&[0u8; 2]);
        let n = u16_length(
            "TS_EXTENDED_INFO_PACKET.cbClientDir",
            put_utf16_nul(out, "TS_EXTENDED_INFO_PACKET.clientDir", &self.extra.dir)? + 2,
        )?;
        out[len_at..len_at + 2].copy_from_slice(&n.to_le_bytes());

        self.extra.timezone.encode_into(out)?;
        out.extend_from_slice(&self.extra.session_id.to_le_bytes());
        out.extend_from_slice(&self.extra.performance_flags.to_le_bytes());
        match &self.extra.reconnect_cookie {
            // cbAutoReconnectCookie is always emitted; zero means "no cookie".
            None => out.extend_from_slice(&0u16.to_le_bytes()),
            Some(cookie) => {
                out.extend_from_slice(&ClientAutoReconnect::COOKIE_LEN.to_le_bytes());
                out.extend_from_slice(&ClientAutoReconnect::LEN.to_le_bytes());
                out.extend_from_slice(&cookie.version.to_le_bytes());
                out.extend_from_slice(&cookie.logon_id.to_le_bytes());
                out.extend_from_slice(cookie.security_verifier.as_slice());
            }
        }
        Ok(())
    }

    /// Decode a full Client Info PDU (security header + body), as a relay host reads it from the
    /// client it serves (ADR-0021). The core never receives this PDU.
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut cur = ReadCursor::new(bytes, "client info pdu");
        let flags = decode_basic_security_header(&mut cur)?;
        if flags & SEC_INFO_PKT == 0 {
            return Err(DecodeError::InvalidField {
                field: "securityHeader.flags",
                reason: "SEC_INFO_PKT not set",
            });
        }
        Self::decode_body(&mut cur)
    }

    fn decode_body(cur: &mut ReadCursor<'_>) -> Result<Self, DecodeError> {
        let code_page = cur.read_u32_le()?;
        let flags = ClientInfoFlags::from_bits(cur.read_u32_le()?);
        if !flags.contains(ClientInfoFlags::UNICODE) {
            return Err(DecodeError::InvalidField {
                field: "TS_INFO_PACKET.flags",
                reason: "only INFO_UNICODE encodings are supported",
            });
        }
        let mut cbs = [0usize; 5];
        for cb in &mut cbs {
            *cb = cur.read_u16_le()? as usize;
        }
        // cb excludes the null terminator; the field includes it.
        let [domain, username, password, alternate_shell, work_dir] = cbs.map(|cb| cb + 2);
        let domain = utf16_string(cur.read_slice(domain)?);
        let username = utf16_string(cur.read_slice(username)?);
        let password = utf16_secret(cur.read_slice(password)?);
        let alternate_shell = utf16_string(cur.read_slice(alternate_shell)?);
        let work_dir = utf16_string(cur.read_slice(work_dir)?);

        let address_family = cur.read_u16_le()?;
        let n = cur.read_u16_le()? as usize; // includes the null terminator
        let address = utf16_string(cur.read_slice(n)?);
        let n = cur.read_u16_le()? as usize;
        let dir = utf16_string(cur.read_slice(n)?);
        let timezone = TimezoneInfo::decode(cur)?;
        let session_id = cur.read_u32_le()?;
        let performance_flags = cur.read_u32_le()?;
        let cookie_len = cur.read_u16_le()? as usize;
        let reconnect_cookie = match cookie_len {
            0 => None,
            28 => {
                if cur.read_u32_le()? != ClientAutoReconnect::LEN {
                    return Err(DecodeError::InvalidField {
                        field: "ARC_CS_PRIVATE_PACKET.cbLen",
                        reason: "not 28",
                    });
                }
                let version = cur.read_u32_le()?;
                let logon_id = cur.read_u32_le()?;
                let mut security_verifier = Box::new(Zeroizing::new([0u8; 16]));
                security_verifier.copy_from_slice(cur.read_slice(16)?);
                Some(ClientAutoReconnect {
                    version,
                    logon_id,
                    security_verifier,
                })
            }
            _ => {
                return Err(DecodeError::InvalidField {
                    field: "cbAutoReconnectCookie",
                    reason: "cookie length is neither 0 nor 28",
                });
            }
        };

        Ok(Self {
            code_page,
            flags,
            domain,
            username,
            password,
            alternate_shell,
            work_dir,
            extra: ExtendedClientInfo {
                address_family,
                address,
                dir,
                timezone,
                session_id,
                performance_flags,
                reconnect_cookie,
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::freed_blocks::freed_holding;
    use crate::logon_extended_body::RANDOM_BITS;

    const PASSWORD: &str = "a pässword, long enough to outgrow a small buffer";

    fn utf16(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    fn info_with_secrets() -> ClientInfo {
        let mut info = client_info();
        info.password = PASSWORD.to_string().into();
        info.extra.reconnect_cookie = Some(arc_cs());
        info
    }

    #[test]
    fn a_client_info_leaves_no_copy_of_its_secrets_in_freed_memory() {
        let wire = utf16(PASSWORD);
        let needles: [&[u8]; 3] = [&PASSWORD.as_bytes()[..24], &wire[..32], &RANDOM_BITS];
        let info = info_with_secrets();

        let mut encoded = Default::default();
        let freed = freed_holding(&needles, || encoded = info.encode().unwrap());
        assert_eq!(freed, 0, "encode");
        let mut body = Vec::new();
        let freed = freed_holding(&needles, || info.encode_body_into(&mut body).unwrap());
        assert_eq!(freed, 0, "encode_body_into an empty buffer");
        let freed = freed_holding(&needles, || drop(ClientInfo::decode(&encoded).unwrap()));
        assert_eq!(freed, 0, "decode and drop");
        let freed = freed_holding(&needles, || drop(info.clone()));
        assert_eq!(freed, 0, "a clone");
        let freed = freed_holding(&needles, || drop(info));
        assert_eq!(freed, 0, "drop");
        let freed = freed_holding(&needles, || drop(encoded));
        assert_eq!(freed, 0, "the encoded PDU");
    }

    #[test]
    fn decoding_a_password_of_three_byte_characters_leaves_no_copy_of_it() {
        let password = "비밀번호는충분히길어야합니다그래야버퍼가커집니다";
        let mut info = client_info();
        info.password = password.to_string().into();
        let encoded = info.encode().unwrap();
        let freed = freed_holding(&[&password.as_bytes()[..24]], || {
            let decoded = ClientInfo::decode(&encoded).unwrap();
            assert_eq!(*decoded.password, password);
        });
        assert_eq!(freed, 0);
    }

    #[test]
    fn a_refused_client_info_leaves_no_copy_of_its_password() {
        let wire = utf16(PASSWORD);
        let needles: [&[u8]; 2] = [&PASSWORD.as_bytes()[..24], &wire[..32]];
        let mut info = info_with_secrets();
        info.extra.dir = "a\0b".to_string();
        let freed = freed_holding(&needles, || {
            info.encode().unwrap_err();
        });
        assert_eq!(freed, 0, "encode");
        let mut out = vec![0xEE];
        info.encode_body_into(&mut out).unwrap_err();
        assert_eq!(out, [0xEE]);
        assert_eq!(
            freed_holding(&needles, || drop(out)),
            0,
            "the caller's buffer"
        );
    }

    #[test]
    fn a_moved_client_info_leaves_no_verifier_behind() {
        let boxed = Box::new(info_with_secrets());
        assert_eq!(freed_holding(&[&RANDOM_BITS], || drop(*boxed)), 0);
    }
    use proptest::prelude::*;

    proptest! {
        // ADR-0008 / issue #230. `decode_basic_security_header` is a `pub fn` over server bytes on
        // the live path — `ConnectStateMachine::license_step` hands it the raw MCS user data of
        // every licensing message — and it carried neither a property nor a fuzz target, having
        // simply not been in the uncovered list the untrusted-decode invariant derived.
        //
        // It is the shallowest parser in this crate: two bounds-checked `read_u16_le`s and no
        // length, count or offset arithmetic, so it is total by inspection. The property is here
        // anyway because "total by inspection" is a claim about today's body, and this keeps
        // holding it over an input space no vector covers — measured by mutation: replacing
        // either `read_u16_le()?` with an unchecked read turns this red.
        //
        // It is **not** the only thing holding it, and an earlier revision of this comment said
        // it was. `truncated_input_is_a_typed_error_not_a_panic` below predates this property and
        // goes red on the identical mutation, because it cuts the encoded buffer at 0 and 3 bytes
        // — which is exactly the short header. What this adds over that test is the space between
        // and beyond those two lengths, not the first line of defence.
        //
        // For the same reason it gets no fuzz target of its own; it is driven inside
        // `fuzz/fuzz_targets/licensing.rs`, which starts where its only live caller does. A
        // 4-byte total parser given its own lane job would idle through a 300s budget.
        #![proptest_config(ProptestConfig::with_cases(2048))]

        #[test]
        fn decode_basic_security_header_never_panics_on_arbitrary_input(
            body in proptest::collection::vec(any::<u8>(), 0..=512),
        ) {
            let mut cur = ReadCursor::new(&body, "proptest basic security header");
            let _ = decode_basic_security_header(&mut cur);
        }

        #[test]
        fn client_info_round_trips_or_refuses_a_nul_or_a_time_zone_name_past_its_field(
            (code_page, flags, address_family, session_id, performance_flags) in
                (any::<u32>(), any::<u32>(), any::<u16>(), any::<u32>(), any::<u32>()),
            (domain, username, password, alternate_shell, work_dir) in (
                maybe_nul("[A-Za-z0-9 .-]{0,40}"),
                maybe_nul("[A-Za-z0-9 .-]{0,40}"),
                maybe_nul("[A-Za-z0-9 .-]{0,40}"),
                maybe_nul("[A-Za-z0-9 .-]{0,40}"),
                maybe_nul("[A-Za-z0-9 .-]{0,40}"),
            ),
            (address, dir) in (maybe_nul("[A-Za-z0-9 .:-]{0,40}"), maybe_nul("[A-Za-z0-9 .:-]{0,40}")),
            (bias, standard_name, standard_bias, daylight_name, daylight_bias) in (
                any::<i32>(),
                "[A-Za-z0-9 .-]{0,40}",
                any::<i32>(),
                "[A-Za-z0-9 .-]{0,40}",
                any::<i32>(),
            ),
            cookie in proptest::option::of((any::<u32>(), any::<u32>(), any::<[u8; 16]>())),
        ) {
            let info = ClientInfo {
                code_page,
                flags: ClientInfoFlags::from_bits(flags) | ClientInfoFlags::UNICODE,
                domain,
                username,
                password: password.into(),
                alternate_shell,
                work_dir,
                extra: ExtendedClientInfo {
                    address_family,
                    address,
                    dir,
                    timezone: TimezoneInfo {
                        bias,
                        standard_name,
                        standard_bias,
                        daylight_name,
                        daylight_bias,
                    },
                    session_id,
                    performance_flags,
                    reconnect_cookie: cookie.map(|(version, logon_id, security_verifier)| {
                        ClientAutoReconnect {
                            version,
                            logon_id,
                            security_verifier: Box::new(security_verifier.into()),
                        }
                    }),
                },
            };
            let timezone = &info.extra.timezone;
            let nul = [
                ("TS_INFO_PACKET.Domain", &info.domain),
                ("TS_INFO_PACKET.UserName", &info.username),
                ("TS_INFO_PACKET.Password", &info.password),
                ("TS_INFO_PACKET.AlternateShell", &info.alternate_shell),
                ("TS_INFO_PACKET.WorkingDir", &info.work_dir),
                ("TS_EXTENDED_INFO_PACKET.clientAddress", &info.extra.address),
                ("TS_EXTENDED_INFO_PACKET.clientDir", &info.extra.dir),
            ]
            .into_iter()
            .find(|(_, s)| s.contains('\0'))
            .map(|(field, _)| EncodeError::InvalidField {
                field,
                reason: "holds U+0000, which the decoder reads as the string's end",
            });
            let refusal = nul.or_else(|| {
                [
                    ("TS_TIME_ZONE_INFORMATION.StandardName", &timezone.standard_name),
                    ("TS_TIME_ZONE_INFORMATION.DaylightName", &timezone.daylight_name),
                ]
                .into_iter()
                .find(|(_, name)| name.len() > MAX_TIME_ZONE_NAME_UNITS)
                .map(|(field, name)| EncodeError::TooLong {
                    field,
                    len: name.len(),
                    max: MAX_TIME_ZONE_NAME_UNITS,
                })
            });
            match refusal {
                None => prop_assert_eq!(ClientInfo::decode(&info.encode().unwrap()), Ok(info)),
                Some(refusal) => prop_assert_eq!(info.encode(), Err(refusal)),
            }
        }

        #[test]
        fn client_info_decode_never_panics_on_arbitrary_input(
            bytes in proptest::collection::vec(any::<u8>(), 0..=512),
        ) {
            let _ = ClientInfo::decode(&bytes);
        }

        #[test]
        fn client_info_decode_never_panics_past_its_header(
            body in proptest::collection::vec(any::<u8>(), 0..=512),
        ) {
            let mut bytes = vec![0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00];
            bytes.extend_from_slice(&body);
            let _ = ClientInfo::decode(&bytes);
        }
    }

    type StringField<T> = fn(&mut T) -> &mut String;

    fn maybe_nul(pattern: &'static str) -> impl Strategy<Value = String> {
        (pattern, proptest::bool::weighted(0.05)).prop_map(|(mut s, nul)| {
            if nul {
                s.insert(s.len() / 2, '\0');
            }
            s
        })
    }

    #[test]
    fn a_client_info_string_holding_u0000_is_refused_and_writes_nothing() {
        let fields: [(&str, StringField<ClientInfo>); 7] = [
            ("TS_INFO_PACKET.Domain", |i| &mut i.domain),
            ("TS_INFO_PACKET.UserName", |i| &mut i.username),
            ("TS_INFO_PACKET.Password", |i| &mut i.password),
            ("TS_INFO_PACKET.AlternateShell", |i| &mut i.alternate_shell),
            ("TS_INFO_PACKET.WorkingDir", |i| &mut i.work_dir),
            ("TS_EXTENDED_INFO_PACKET.clientAddress", |i| {
                &mut i.extra.address
            }),
            ("TS_EXTENDED_INFO_PACKET.clientDir", |i| &mut i.extra.dir),
        ];
        for (field, string) in fields {
            let mut info = client_info();
            info.flags = info.flags | ClientInfoFlags::UNICODE;
            *string(&mut info) = "a.b".to_string();
            let bytes = info.encode().unwrap();
            assert_eq!(ClientInfo::decode(&bytes).as_ref(), Ok(&info), "{field}");

            for s in ["a\0b", "\0", "ab\0"] {
                *string(&mut info) = s.to_string();
                let refused = EncodeError::InvalidField {
                    field,
                    reason: "holds U+0000, which the decoder reads as the string's end",
                };
                assert_eq!(info.encode(), Err(refused.clone()), "{field} {s:?}");
                let mut out = vec![0xEE];
                assert_eq!(
                    info.encode_body_into(&mut out),
                    Err(refused),
                    "{field} {s:?}"
                );
                assert_eq!(out, [0xEE], "{field} {s:?}");
            }
        }
    }

    #[test]
    fn a_client_info_string_past_its_16_bit_length_is_refused_and_writes_nothing() {
        let fields: [(&str, usize, StringField<ClientInfo>); 7] = [
            ("TS_INFO_PACKET.cbDomain", 0x7FFF, |i| &mut i.domain),
            ("TS_INFO_PACKET.cbUserName", 0x7FFF, |i| &mut i.username),
            ("TS_INFO_PACKET.cbPassword", 0x7FFF, |i| &mut i.password),
            ("TS_INFO_PACKET.cbAlternateShell", 0x7FFF, |i| {
                &mut i.alternate_shell
            }),
            ("TS_INFO_PACKET.cbWorkingDir", 0x7FFF, |i| &mut i.work_dir),
            // cbClientAddress and cbClientDir count the null terminator.
            ("TS_EXTENDED_INFO_PACKET.cbClientAddress", 0x7FFE, |i| {
                &mut i.extra.address
            }),
            ("TS_EXTENDED_INFO_PACKET.cbClientDir", 0x7FFE, |i| {
                &mut i.extra.dir
            }),
        ];
        for (field, most, string) in fields {
            let mut info = client_info();
            info.flags = info.flags | ClientInfoFlags::UNICODE;
            *string(&mut info) = "n".repeat(most);
            let bytes = info.encode().unwrap();
            assert_eq!(ClientInfo::decode(&bytes).as_ref(), Ok(&info), "{field}");

            string(&mut info).push('n');
            let refused = Err(EncodeError::TooLong {
                field,
                len: 0x1_0000,
                max: 0xFFFF,
            });
            let mut out = vec![0xEE];
            assert_eq!(info.encode_body_into(&mut out), refused);
            assert_eq!(out, [0xEE], "{field}: nothing is written");
            assert_eq!(info.encode().map(|_| ()), refused);
        }
    }

    #[test]
    fn a_time_zone_name_past_31_code_units_is_refused_and_writes_nothing() {
        let names: [(&str, StringField<TimezoneInfo>); 2] = [
            ("TS_TIME_ZONE_INFORMATION.StandardName", |t| {
                &mut t.standard_name
            }),
            ("TS_TIME_ZONE_INFORMATION.DaylightName", |t| {
                &mut t.daylight_name
            }),
        ];
        for (field, name) in names {
            let mut info = client_info();
            info.flags = info.flags | ClientInfoFlags::UNICODE;
            // A surrogate pair counts two code units, the unit the field holds.
            *name(&mut info.extra.timezone) = "\u{1F600}".repeat(15) + "n";
            let bytes = info.encode().unwrap();
            assert_eq!(ClientInfo::decode(&bytes).as_ref(), Ok(&info), "{field}");

            name(&mut info.extra.timezone).push('n');
            let refused = Err(EncodeError::TooLong {
                field,
                len: MAX_TIME_ZONE_NAME_UNITS + 1,
                max: MAX_TIME_ZONE_NAME_UNITS,
            });
            let mut out = vec![0xEE];
            assert_eq!(info.encode_body_into(&mut out), refused);
            assert_eq!(out, [0xEE], "{field}: nothing is written");
            assert_eq!(info.encode().map(|_| ()), refused);
        }
    }

    fn client_info() -> ClientInfo {
        ClientInfo {
            code_page: 0,
            flags: ClientInfoFlags::MOUSE
                | ClientInfoFlags::AUTOLOGON
                | ClientInfoFlags::LOGON_NOTIFY
                | ClientInfoFlags::LOGON_ERRORS
                | ClientInfoFlags::MOUSE_HAS_WHEEL,
            domain: "WORKGROUP".to_string(),
            username: "rdptest".to_string(),
            password: Zeroizing::default(),
            alternate_shell: String::new(),
            work_dir: String::new(),
            extra: ExtendedClientInfo {
                address_family: ADDRESS_FAMILY_INET,
                address: "192.168.0.10".to_string(),
                dir: "C:\\justrdp".to_string(),
                timezone: TimezoneInfo {
                    bias: -540, // KST, UTC+9
                    standard_name: "Korea Standard Time".to_string(),
                    standard_bias: 0,
                    daylight_name: "Korea Daylight Time".to_string(),
                    daylight_bias: -60,
                },
                session_id: 0,
                performance_flags: 0x0000_0007,
                reconnect_cookie: None,
            },
        }
    }

    #[test]
    fn client_info_round_trips_through_the_security_header() {
        let info = client_info();
        let bytes = info.encode().unwrap();
        // The security header leads with SEC_INFO_PKT, flagsHi 0.
        assert_eq!(&bytes[..4], &[0x40, 0x00, 0x00, 0x00]);
        let mut decoded = ClientInfo::decode(&bytes).unwrap();
        // The encoder forces INFO_UNICODE; normalize before comparing.
        let expected_flags = info.flags | ClientInfoFlags::UNICODE;
        assert_eq!(decoded.flags, expected_flags);
        decoded.flags = info.flags;
        assert_eq!(decoded, info);
    }

    #[test]
    fn cb_fields_exclude_the_null_terminator_in_ts_info() {
        // A single-character username: cbUserName must be 2 (one UTF-16 unit), while the field
        // itself occupies 4 bytes (unit + null terminator).
        let mut info = client_info();
        info.domain = String::new();
        info.username = "a".to_string();
        let bytes = info.encode().unwrap();
        // Offsets: header 4 + codePage 4 + flags 4 = 12; cbDomain at 12, cbUserName at 14.
        assert_eq!(&bytes[12..14], &[0x00, 0x00]); // cbDomain = 0
        assert_eq!(&bytes[14..16], &[0x02, 0x00]); // cbUserName = 2, null excluded
    }

    #[test]
    fn extended_lengths_include_the_null_terminator() {
        let mut info = client_info();
        info.domain = String::new();
        info.username = String::new();
        info.password = Zeroizing::default();
        info.alternate_shell = String::new();
        info.work_dir = String::new();
        info.extra.address = "ab".to_string();
        let bytes = info.encode().unwrap();
        // Header 4 + fixed TS_INFO 18 + five empty strings (2 bytes null each) = 32; then
        // addressFamily (2) at 32, cbClientAddress at 34: "ab" = 4 bytes + 2 null = 6.
        assert_eq!(&bytes[34..36], &[0x06, 0x00]);
    }

    #[test]
    fn timezone_block_is_exactly_172_bytes() {
        let mut out = Vec::new();
        client_info().extra.timezone.encode_into(&mut out).unwrap();
        assert_eq!(out.len(), TimezoneInfo::ENCODED_LEN);
    }

    #[test]
    fn empty_cookie_encodes_a_zero_length_field() {
        let bytes = client_info().encode().unwrap();
        // The very last two bytes are cbAutoReconnectCookie = 0: the field is present and
        // empty when no cookie is configured.
        assert_eq!(&bytes[bytes.len() - 2..], &[0x00, 0x00]);
    }

    fn arc_cs() -> ClientAutoReconnect {
        ClientAutoReconnect {
            version: 1,
            logon_id: 0x0102_0304,
            security_verifier: Box::new(RANDOM_BITS.into()),
        }
    }

    /// 2.2.4.3: `cbLen` (28), `Version`, `LogonId`, `SecurityVerifier`, after a
    /// `cbAutoReconnectCookie` of 28 (2.2.1.11.1.1.1).
    #[test]
    fn the_client_auto_reconnect_packet_is_28_bytes_in_spec_order() {
        let mut info = client_info();
        info.extra.reconnect_cookie = Some(arc_cs());
        let bytes = info.encode().unwrap();
        let tail = &bytes[bytes.len() - 30..];
        let mut want = vec![28, 0, 28, 0, 0, 0, 1, 0, 0, 0, 0x04, 0x03, 0x02, 0x01];
        want.extend(RANDOM_BITS);
        assert_eq!(tail, &want[..]);
    }

    #[test]
    fn reconnect_cookie_round_trips_when_present() {
        let mut info = client_info();
        info.extra.reconnect_cookie = Some(arc_cs());
        let bytes = info.encode().unwrap();
        let decoded = ClientInfo::decode(&bytes).unwrap();
        assert_eq!(decoded.extra.reconnect_cookie, Some(arc_cs()));
    }

    #[test]
    fn a_client_auto_reconnect_packet_whose_cb_len_is_not_28_is_rejected() {
        let mut info = client_info();
        info.extra.reconnect_cookie = Some(arc_cs());
        let mut bytes = info.encode().unwrap();
        let at = bytes.len() - 28;
        bytes[at] = 27;
        assert!(matches!(
            ClientInfo::decode(&bytes),
            Err(DecodeError::InvalidField {
                field: "ARC_CS_PRIVATE_PACKET.cbLen",
                ..
            })
        ));
    }

    #[test]
    fn the_security_verifier_is_not_printed_by_debug() {
        let shown = format!("{:?}", arc_cs());
        assert!(shown.contains("logon_id"), "{shown}");
        assert!(
            !shown.contains("160"),
            "the verifier's first byte leaked: {shown}"
        );
        assert!(!shown.to_lowercase().contains("a0"), "{shown}");
    }

    #[test]
    fn the_password_is_not_printed_by_debug() {
        let mut info = client_info();
        info.alternate_shell = "shell.exe".to_string();
        info.work_dir = "C:\\work".to_string();
        // The derive's output for this value, with the placeholder in place of the password.
        let expected = r#"ClientInfo { code_page: 0, flags: ClientInfoFlags(196681), domain: "WORKGROUP", username: "rdptest", password: "<redacted>", alternate_shell: "shell.exe", work_dir: "C:\\work", extra: ExtendedClientInfo { address_family: 2, address: "192.168.0.10", dir: "C:\\justrdp", timezone: TimezoneInfo { bias: -540, standard_name: "Korea Standard Time", standard_bias: 0, daylight_name: "Korea Daylight Time", daylight_bias: -60 }, session_id: 0, performance_flags: 7, reconnect_cookie: None } }"#;
        assert_eq!(format!("{info:?}"), expected, "an empty password");
        info.password = "Hunter2Secret".to_string().into();
        assert_eq!(format!("{info:?}"), expected, "a set password");
        let pretty = format!("{info:#?}");
        assert!(!pretty.contains("Hunter2Secret"), "{pretty}");
        assert!(pretty.contains(r#"password: "<redacted>","#), "{pretty}");
    }

    #[test]
    fn truncated_input_is_a_typed_error_not_a_panic() {
        let bytes = client_info().encode().unwrap();
        for cut in [0, 3, 11, 30, bytes.len() - 1] {
            let err = ClientInfo::decode(&bytes[..cut]).unwrap_err();
            assert!(
                matches!(err, DecodeError::NotEnoughBytes { .. }),
                "cut at {cut}: {err:?}"
            );
        }
    }
}
