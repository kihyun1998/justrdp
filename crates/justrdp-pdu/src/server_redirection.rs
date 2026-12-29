//! Server Redirection (`[MS-RDPBCGR]` 2.2.13): a server or broker tells the client to connect to
//! another server, with the routing token, session, account and certificate to do it with.
//!
//! The packet arrives in one of two PDUs. Under Standard RDP Security it follows the security
//! header that carries `SEC_REDIRECTION_PKT`, and [`ServerRedirection::decode`] reads it. Otherwise
//! a share control header is in front of it, and [`ServerRedirection::decode_enhanced`] reads both.

use crate::client_info::SEC_REDIRECTION_PKT;
use crate::cursor::{ReadCursor, counted_body, utf16_secret, utf16_string};
use crate::error::DecodeError;
use crate::share::{PDU_TYPE_MASK, PDU_TYPE_SERVER_REDIRECT, SHARE_CONTROL_FLOW_PDU};
use zeroize::Zeroizing;

const LB_TARGET_NET_ADDRESS: u32 = 0x0000_0001;
const LB_LOAD_BALANCE_INFO: u32 = 0x0000_0002;
const LB_USERNAME: u32 = 0x0000_0004;
const LB_DOMAIN: u32 = 0x0000_0008;
const LB_PASSWORD: u32 = 0x0000_0010;
const LB_TARGET_FQDN: u32 = 0x0000_0100;
const LB_TARGET_NETBIOS_NAME: u32 = 0x0000_0200;
const LB_TARGET_NET_ADDRESSES: u32 = 0x0000_0800;
const LB_CLIENT_TSV_URL: u32 = 0x0000_1000;
const LB_PASSWORD_IS_PK_ENCRYPTED: u32 = 0x0000_4000;
const LB_REDIRECTION_GUID: u32 = 0x0000_8000;
const LB_TARGET_CERTIFICATE: u32 = 0x0001_0000;

const CONTEXT: &str = "server redirection packet";
const FLAGS_AND_LENGTH_LEN: usize = 4;
const PAD_LEN: usize = 8;

const SHARE_CONTROL_HEADER_LEN: usize = 6;
const PAD2_OCTETS_LEN: usize = 2;

const ELEMENT_TYPE_CERTIFICATE: u32 = 32;
const ENCODING_TYPE_ASN1_DER: u32 = 1;

/// `RedirFlags` of the Server Redirection Packet (`[MS-RDPBCGR]` 2.2.13.1), every bit kept as the
/// server sent it. The bits that only announce a field are not named here: the field's `Option` in
/// [`ServerRedirection`] says the same.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RedirectionFlags(u32);

impl RedirectionFlags {
    /// The user name must be sent to the next server in the Client Info PDU
    /// (`LB_DONTSTOREUSERNAME`).
    pub const DONT_STORE_USERNAME: Self = Self(0x0000_0020);
    /// The user can sign in with a smart card (`LB_SMARTCARD_LOGON`).
    pub const SMARTCARD_LOGON: Self = Self(0x0000_0040);
    /// The packet is information only, and nothing is to be redirected (`LB_NOREDIRECT`).
    pub const NO_REDIRECT: Self = Self(0x0000_0080);
    /// The server takes a `tsv://` routing token (`LB_SERVER_TSV_CAPABLE`).
    pub const SERVER_TSV_CAPABLE: Self = Self(0x0000_2000);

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

/// The `Password` of a Server Redirection Packet, by what can carry it to the next server. Its
/// bytes are zeroed when it drops, and its `Debug` prints none of them.
#[derive(Clone, PartialEq, Eq)]
pub enum RedirectionPassword {
    /// A password in clear text, for the next connection's sign-in.
    Text(Zeroizing<String>),
    /// A blob the server marked `LB_PASSWORD_IS_PK_ENCRYPTED`. Only the RDSTLS protocol can carry it
    /// (`[MS-RDPBCGR]` 5.4.5.3, [`crate::rdstls`]).
    Rdstls(Zeroizing<Vec<u8>>),
    /// Bytes without that mark that are no clear text password either: not whole UTF-16 ended by
    /// its one null, or with a control character in it. The cookies in `[MS-RDPBCGR]` 4.5 and 4.6
    /// are such. 2.2.13.1 has the client pass them on to the target, and justrdp has no way to: the
    /// Client Info PDU goes out with no password, and the adapter's sign-in takes text.
    Opaque(Zeroizing<Vec<u8>>),
}

impl core::fmt::Debug for RedirectionPassword {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Text(_) => "Text(<redacted>)",
            Self::Rdstls(_) => "Rdstls(<redacted>)",
            Self::Opaque(_) => "Opaque(<redacted>)",
        })
    }
}

/// An `RDP_SERVER_REDIRECTION_PACKET` (`[MS-RDPBCGR]` 2.2.13.1). A field the server left out is
/// `None`; one it sent empty is `Some` and empty.
///
/// Its `Debug` prints neither the password nor the `RedirectionGuid`, only whether each was sent.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct ServerRedirection {
    /// `SessionID`: the session to reconnect to, for the Client Cluster Data's
    /// `RedirectedSessionID`.
    pub session_id: u32,
    /// `RedirFlags`.
    pub flags: RedirectionFlags,
    /// `TargetNetAddress`: an address of the target.
    pub target_net_address: Option<String>,
    /// `LoadBalanceInfo`: the routing token for the X.224 Connection Request, as the server sent
    /// it.
    pub load_balance_info: Option<Vec<u8>>,
    /// `UserName`: the account to sign in to the target with.
    pub user_name: Option<String>,
    /// `Domain`: that account's domain.
    pub domain: Option<String>,
    /// `Password`.
    pub password: Option<RedirectionPassword>,
    /// `TargetFQDN`: the target's fully qualified domain name.
    pub target_fqdn: Option<String>,
    /// `TargetNetBiosName`: the target's NetBIOS name.
    pub target_netbios_name: Option<String>,
    /// `TsvUrl`, as the server sent it: the `tsv://` routing token the client connected with, where
    /// it had one. 2.2.13.1 has the client compare the two and disconnect when they differ, and
    /// `RedirectionChain::next_config` in `justrdp` refuses the redirection then.
    pub tsv_url: Option<Vec<u8>>,
    /// `RedirectionGuid`, as the server sent it: Base64 in UTF-16.
    pub redirection_guid: Option<Vec<u8>>,
    /// The X.509 certificate in `TargetCertificate`, DER: what the server says the target will
    /// present. It is information for the host's trust decision, and nothing trusts it by itself.
    /// Under RDSTLS the target has to present exactly this one (5.4.5.3.1).
    /// `None` too where the field holds no certificate in that encoding.
    pub target_certificate: Option<Vec<u8>>,
    /// `TargetNetAddresses`: every address of the target, in the server's order. Empty when the
    /// server left the field out.
    pub target_net_addresses: Vec<String>,
}

impl core::fmt::Debug for ServerRedirection {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let Self {
            session_id,
            flags,
            target_net_address,
            load_balance_info,
            user_name,
            domain,
            password,
            target_fqdn,
            target_netbios_name,
            tsv_url,
            redirection_guid,
            target_certificate,
            target_net_addresses,
        } = self;
        let redirection_guid = redirection_guid
            .as_ref()
            .map(|_| format_args!("<redacted>"));
        f.debug_struct("ServerRedirection")
            .field("session_id", session_id)
            .field("flags", flags)
            .field("target_net_address", target_net_address)
            .field("load_balance_info", load_balance_info)
            .field("user_name", user_name)
            .field("domain", domain)
            .field("password", password)
            .field("target_fqdn", target_fqdn)
            .field("target_netbios_name", target_netbios_name)
            .field("tsv_url", tsv_url)
            .field("redirection_guid", &redirection_guid)
            .field("target_certificate", target_certificate)
            .field("target_net_addresses", target_net_addresses)
            .finish()
    }
}

impl ServerRedirection {
    /// Decode a packet with nothing in front of it, as it follows the security header that carries
    /// `SEC_REDIRECTION_PKT` (2.2.13.2).
    ///
    /// The closing `Pad` may be missing, whole or in part. Any other shortfall is an error.
    pub fn decode(packet: &[u8]) -> Result<Self, DecodeError> {
        let mut header = ReadCursor::new(packet, CONTEXT);
        if header.read_u16_le()? != SEC_REDIRECTION_PKT {
            return Err(DecodeError::InvalidField {
                field: "RDP_SERVER_REDIRECTION_PACKET.Flags",
                reason: "not SEC_REDIRECTION_PKT",
            });
        }
        let length = usize::from(header.read_u16_le()?);
        let mut cur = ReadCursor::new(&packet[..length.min(packet.len())], CONTEXT);
        cur.read_slice(FLAGS_AND_LENGTH_LEN)?;
        let session_id = cur.read_u32_le()?;
        let flags = cur.read_u32_le()?;

        let target_net_address = string(&mut cur, flags & LB_TARGET_NET_ADDRESS)?;
        let load_balance_info = bytes(&mut cur, flags & LB_LOAD_BALANCE_INFO)?;
        let user_name = string(&mut cur, flags & LB_USERNAME)?;
        let domain = string(&mut cur, flags & LB_DOMAIN)?;
        let password = field(&mut cur, flags & LB_PASSWORD)?
            .map(|sent| password(sent, flags & LB_PASSWORD_IS_PK_ENCRYPTED != 0));
        let target_fqdn = string(&mut cur, flags & LB_TARGET_FQDN)?;
        let target_netbios_name = string(&mut cur, flags & LB_TARGET_NETBIOS_NAME)?;
        let tsv_url = bytes(&mut cur, flags & LB_CLIENT_TSV_URL)?;
        let redirection_guid = bytes(&mut cur, flags & LB_REDIRECTION_GUID)?;
        let target_certificate = match field(&mut cur, flags & LB_TARGET_CERTIFICATE)? {
            Some(sent) => x509_element(&base64_utf16(sent)?)?,
            None => None,
        };
        let target_net_addresses = match field(&mut cur, flags & LB_TARGET_NET_ADDRESSES)? {
            Some(sent) => addresses(sent)?,
            None => Vec::new(),
        };
        if length > packet.len() && length > cur.position() + PAD_LEN {
            return Err(DecodeError::NotEnoughBytes {
                context: CONTEXT,
                needed: length,
                got: packet.len(),
            });
        }
        Ok(Self {
            session_id,
            flags: RedirectionFlags::from_bits(flags),
            target_net_address,
            load_balance_info,
            user_name,
            domain,
            password,
            target_fqdn,
            target_netbios_name,
            tsv_url,
            redirection_guid,
            target_certificate,
            target_net_addresses,
        })
    }

    /// The user name and the domain for the next server, in place of `user_name` and `domain`, which
    /// signed in to this one; an empty domain is none. The server's are taken, each where it sent one
    /// that is not empty.
    ///
    /// A user name can hold its domain itself, as `DOMAIN\user` or `user@domain`. One the server
    /// sent leaves the domain empty, whether or not it sent a `Domain` too. The present one, kept
    /// because the server sent none, loses its own to a `Domain` the server sent.
    pub fn next_account(&self, user_name: &str, domain: &str) -> (String, String) {
        let sent = |field: &Option<String>| field.clone().filter(|text| !text.is_empty());
        let (own_account, own_domain) = account_and_domain(user_name, domain);
        match (sent(&self.user_name), sent(&self.domain)) {
            (None, None) => (user_name.to_string(), domain.to_string()),
            (None, Some(next_domain)) => (own_account.to_string(), next_domain),
            (Some(next_user_name), _) if next_user_name.contains(['\\', '@']) => {
                (next_user_name, String::new())
            }
            (Some(next_user_name), next_domain) => (
                next_user_name,
                next_domain.unwrap_or_else(|| own_domain.to_string()),
            ),
        }
    }

    /// Decode the user data of a Send Data Indication as an Enhanced Security Server Redirection PDU
    /// (2.2.13.3): `None` when its share control header names another PDU type.
    pub fn decode_enhanced(user_data: &[u8]) -> Result<Option<Self>, DecodeError> {
        let &[length_low, length_high, pdu_type, ..] = user_data else {
            return Ok(None);
        };
        let total_length = u16::from_le_bytes([length_low, length_high]);
        if total_length == SHARE_CONTROL_FLOW_PDU
            || u16::from(pdu_type) & PDU_TYPE_MASK != PDU_TYPE_SERVER_REDIRECT
        {
            return Ok(None);
        }
        let packet = counted_body(
            user_data,
            SHARE_CONTROL_HEADER_LEN + PAD2_OCTETS_LEN,
            usize::from(total_length),
            "shareControlHeader.totalLength",
        )?;
        Self::decode(packet).map(Some)
    }
}

/// True when `user_data` holds `SEC_REDIRECTION_PKT` where an Enhanced Security Server Redirection
/// PDU has its packet's `Flags`. While licensing runs with no security layer, a licensing PDU's
/// security header can look like the share control header of [`ServerRedirection::decode_enhanced`],
/// and this tells the two apart.
pub fn has_enhanced_packet_flags(user_data: &[u8]) -> bool {
    user_data
        .get(SHARE_CONTROL_HEADER_LEN + PAD2_OCTETS_LEN..)
        .is_some_and(|packet| packet.starts_with(&SEC_REDIRECTION_PKT.to_le_bytes()))
}

fn account_and_domain<'a>(user_name: &'a str, domain: &'a str) -> (&'a str, &'a str) {
    if !domain.is_empty() {
        (user_name, domain)
    } else if let Some((own_domain, account)) = user_name.split_once('\\') {
        (account, own_domain)
    } else if let Some((account, _)) = user_name.rsplit_once('@') {
        (account, "")
    } else {
        (user_name, "")
    }
}

fn field<'a>(cur: &mut ReadCursor<'a>, announced: u32) -> Result<Option<&'a [u8]>, DecodeError> {
    if announced == 0 {
        return Ok(None);
    }
    let length = cur.read_u32_le()? as usize;
    cur.read_slice(length).map(Some)
}

fn bytes(cur: &mut ReadCursor<'_>, announced: u32) -> Result<Option<Vec<u8>>, DecodeError> {
    Ok(field(cur, announced)?.map(<[u8]>::to_vec))
}

fn string(cur: &mut ReadCursor<'_>, announced: u32) -> Result<Option<String>, DecodeError> {
    field(cur, announced)?.map(whole_utf16).transpose()
}

fn whole_utf16(sent: &[u8]) -> Result<String, DecodeError> {
    if !sent.len().is_multiple_of(2) {
        return Err(DecodeError::InvalidField {
            field: "RDP_SERVER_REDIRECTION_PACKET string",
            reason: "an odd number of bytes is no UTF-16",
        });
    }
    Ok(utf16_string(sent))
}

fn password(sent: &[u8], is_pk_encrypted: bool) -> RedirectionPassword {
    if is_pk_encrypted {
        RedirectionPassword::Rdstls(Zeroizing::new(sent.to_vec()))
    } else if is_clear_text(sent) {
        RedirectionPassword::Text(utf16_secret(sent))
    } else {
        RedirectionPassword::Opaque(Zeroizing::new(sent.to_vec()))
    }
}

fn is_clear_text(sent: &[u8]) -> bool {
    let (units, odd_byte) = sent.as_chunks::<2>();
    let Some(([0, 0], text)) = units.split_last() else {
        return false;
    };
    odd_byte.is_empty()
        && char::decode_utf16(text.iter().copied().map(u16::from_le_bytes))
            .all(|c| c.is_ok_and(|c| !c.is_control()))
}

fn addresses(sent: &[u8]) -> Result<Vec<String>, DecodeError> {
    let mut cur = ReadCursor::new(sent, "TARGET_NET_ADDRESSES");
    let count = cur.read_u32_le()?;
    let mut out = Vec::new();
    for _ in 0..count {
        let length = cur.read_u32_le()? as usize;
        out.push(whole_utf16(cur.read_slice(length)?)?);
    }
    Ok(out)
}

fn x509_element(container: &[u8]) -> Result<Option<Vec<u8>>, DecodeError> {
    let mut cur = ReadCursor::new(container, "TARGET_CERTIFICATE_CONTAINER");
    let mut certificate = None;
    while cur.remaining() > 0 {
        let element_type = cur.read_u32_le()?;
        let encoding = cur.read_u32_le()?;
        let size = cur.read_u32_le()? as usize;
        let value = cur.read_slice(size)?;
        if element_type == ELEMENT_TYPE_CERTIFICATE && encoding == ENCODING_TYPE_ASN1_DER {
            certificate.get_or_insert_with(|| value.to_vec());
        }
    }
    Ok(certificate)
}

fn base64_utf16(sent: &[u8]) -> Result<Vec<u8>, DecodeError> {
    let malformed = DecodeError::InvalidField {
        field: "RDP_SERVER_REDIRECTION_PACKET.TargetCertificate",
        reason: "not Base64",
    };
    let mut out = Vec::with_capacity(sent.len() / 2);
    let mut group = Vec::with_capacity(4);
    for c in whole_utf16(sent)?.bytes() {
        let sextet = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' | b'\r' | b'\n' => continue,
            _ => return Err(malformed),
        };
        group.push(sextet);
        if let [a, b, c, d] = group[..] {
            out.extend_from_slice(&[a << 2 | b >> 4, b << 4 | c >> 2, c << 6 | d]);
            group.clear();
        }
    }
    match group[..] {
        [] => {}
        [a, b] => out.push(a << 2 | b >> 4),
        [a, b, c] => out.extend_from_slice(&[a << 2 | b >> 4, b << 4 | c >> 2]),
        _ => return Err(malformed),
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::freed_blocks::freed_holding;
    use crate::redirection_packet::{
        LOAD_BALANCE_INFO, PASSWORD, USERNAME, enhanced, packet, utf16,
    };
    use crate::test_hex::hex;
    use proptest::prelude::*;

    const TARGET_NET_ADDRESS: u32 = 0x0000_0001;
    const DOMAIN: u32 = 0x0000_0008;
    const TARGET_FQDN: u32 = 0x0000_0100;
    const TARGET_NETBIOS_NAME: u32 = 0x0000_0200;
    const TARGET_NET_ADDRESSES: u32 = 0x0000_0800;
    const TSV_URL: u32 = 0x0000_1000;
    const PASSWORD_IS_PK_ENCRYPTED: u32 = 0x0000_4000;
    const REDIRECTION_GUID: u32 = 0x0000_8000;
    const TARGET_CERTIFICATE: u32 = 0x0001_0000;

    const SPEC_4_5_DECRYPTED_PACKET: &str = "
    00040402020000001d0b00004600000032003000300031003a00340038003900
    38003a00320062003a0032003a0039006400650037003a003400350036003900
    3a0066006200330039003a00650066003200390000001c000000610064006d00
    69006e006900730074007200610074006f007200000016000000540053002d00
    5300540052004500530053003100000078000000020000804453484c066f271b
    2910f9d958fb467df9e10214a215aa00345c76a45276fd04d62d858d64698880
    1b8d0eb0b79bd3d884c610a2e9b6e006995d85162dbfd8f19977752dbee277a6
    3f5efb86caed04813111d3b9fc32ad45dfadcab78d026f9265c6d7b468cdf649
    bcb888876e01ced095fd00005a0000006a00690061007a006f0075002d007400
    65007300740032002e00740073002d0073007400720065007300730031002e00
    6e00740074006500730074002e006d006900630072006f0073006f0066007400
    2e0063006f006d0000001a0000004a00490041005a004f0055002d0054004500
    530054003200000070000000020000004600000032003000300031003a003400
    3800390038003a00320062003a0032003a0039006400650037003a0034003500
    360039003a0066006200330039003a00650066003200390000001e0000003100
    350037002e00350039002e003200340030002e003100340034000000c0c0c0c0
    c0c0c0c0
";

    const SPEC_4_6_FRAME: &str = "
    0300021c02f08068000103eb70820d0d020a00ea035f5900040402020000001d
    0b00004600000032003000300031003a0034003800390038003a00320062003a
    0032003a0039006400650037003a0034003500360039003a0066006200330039
    003a00650066003200390000001c000000610064006d0069006e006900730074
    007200610074006f007200000016000000540053002d00530054005200450053
    0053003100000078000000020000804453484c0210f3e3bfb137952880b756f3
    7c274a43cc50985905b56b509762f8cfc01b6a0616dbb9b1ba2101f4ea82dc37
    17657dbe58ec34e9330712c1768df5bca29f2cef32a7a480a905f70294968d95
    b82cdb554a7808eb8710c78ba90ae644abec6bee42bb32e7b0ef3cae4573a669
    6900005a0000006a00690061007a006f0075002d00740065007300740032002e
    00740073002d0073007400720065007300730031002e006e0074007400650073
    0074002e006d006900630072006f0073006f00660074002e0063006f006d0000
    001a0000004a00490041005a004f0055002d0054004500530054003200000070
    000000020000004600000032003000300031003a0034003800390038003a0032
    0062003a0032003a0039006400650037003a0034003500360039003a00660062
    00330039003a00650066003200390000001e0000003100350037002e00350039
    002e003200340030002e003100340034000000c0c0c0c0c0c0c0c000
";
    const TPKT_X224_AND_MCS_LEN: usize = 15;

    fn spec_redirection(password_at: &[u8]) -> ServerRedirection {
        ServerRedirection {
            session_id: 2,
            flags: RedirectionFlags::from_bits(0x0000_0B1D),
            target_net_address: Some("2001:4898:2b:2:9de7:4569:fb39:ef29".to_string()),
            user_name: Some("administrator".to_string()),
            domain: Some("TS-STRESS1".to_string()),
            password: Some(RedirectionPassword::Opaque(Zeroizing::new(
                password_at[..120].to_vec(),
            ))),
            target_fqdn: Some("jiazou-test2.ts-stress1.nttest.microsoft.com".to_string()),
            target_netbios_name: Some("JIAZOU-TEST2".to_string()),
            target_net_addresses: vec![
                "2001:4898:2b:2:9de7:4569:fb39:ef29".to_string(),
                "157.59.240.144".to_string(),
            ],
            ..ServerRedirection::default()
        }
    }

    #[test]
    fn the_standard_security_dump_decodes_to_its_annotation() {
        let bytes = hex(SPEC_4_5_DECRYPTED_PACKET);
        assert_eq!(bytes.len(), 0x204);
        assert_eq!(
            ServerRedirection::decode(&bytes),
            Ok(spec_redirection(&bytes[148..]))
        );
    }

    #[test]
    fn the_enhanced_security_dump_decodes_to_its_annotation() {
        let frame = hex(SPEC_4_6_FRAME);
        assert_eq!(frame.len(), 540);
        let user_data = &frame[TPKT_X224_AND_MCS_LEN..];
        assert_eq!(
            ServerRedirection::decode_enhanced(user_data),
            Ok(Some(spec_redirection(&user_data[156..])))
        );
    }

    #[test]
    fn every_field_is_read_in_wire_order() {
        let addresses = {
            let mut out = 2u32.to_le_bytes().to_vec();
            for address in ["10.0.0.1", "10.0.0.2"] {
                let address = utf16(address);
                out.extend_from_slice(&(address.len() as u32).to_le_bytes());
                out.extend_from_slice(&address);
            }
            out
        };
        let guid = utf16("AAECAwQFBgcICQoLDA0ODw==");
        let bytes = packet(
            7,
            0x0000_2060,
            &[
                (TARGET_NET_ADDRESS, utf16("10.0.0.1")),
                (LOAD_BALANCE_INFO, b"Cookie: msts=1.2.3\r\n".to_vec()),
                (USERNAME, utf16("alice")),
                (DOMAIN, utf16("CORP")),
                (PASSWORD, utf16("p\u{e4}ss")),
                (TARGET_FQDN, utf16("host.example.test")),
                (TARGET_NETBIOS_NAME, utf16("HOST")),
                (TSV_URL, b"tsv://x".to_vec()),
                (REDIRECTION_GUID, guid.clone()),
                (TARGET_CERTIFICATE, utf16("IAAAAAEAAAADAAAAMIIB")),
                (TARGET_NET_ADDRESSES, addresses),
            ],
        );
        let expected = ServerRedirection {
            session_id: 7,
            flags: RedirectionFlags::from_bits(0x0001_BB7F),
            target_net_address: Some("10.0.0.1".to_string()),
            load_balance_info: Some(b"Cookie: msts=1.2.3\r\n".to_vec()),
            user_name: Some("alice".to_string()),
            domain: Some("CORP".to_string()),
            password: Some(RedirectionPassword::Text(Zeroizing::new(
                "p\u{e4}ss".to_string(),
            ))),
            target_fqdn: Some("host.example.test".to_string()),
            target_netbios_name: Some("HOST".to_string()),
            tsv_url: Some(b"tsv://x".to_vec()),
            redirection_guid: Some(guid),
            target_certificate: Some(vec![0x30, 0x82, 0x01]),
            target_net_addresses: vec!["10.0.0.1".to_string(), "10.0.0.2".to_string()],
        };
        assert_eq!(ServerRedirection::decode(&bytes), Ok(expected.clone()));
        assert_eq!(
            ServerRedirection::decode_enhanced(&enhanced(&bytes)),
            Ok(Some(expected))
        );
    }

    fn password_of(flags: u32, bytes: Vec<u8>) -> RedirectionPassword {
        ServerRedirection::decode(&packet(0, flags, &[(PASSWORD, bytes)]))
            .unwrap()
            .password
            .unwrap()
    }

    #[test]
    fn a_password_is_text_only_when_it_can_be_one() {
        let text = |s: &str| RedirectionPassword::Text(Zeroizing::new(s.to_string()));
        assert_eq!(password_of(0, utf16("secret")), text("secret"));
        assert_eq!(password_of(0, utf16("")), text(""));
        for bytes in [
            b"s\0e\0".to_vec(),
            b"s\0\0\0e\0\0\0".to_vec(),
            b"s\0\0\0\0".to_vec(),
            b"\x02\0e\0\0\0".to_vec(),
            b"\x00\xD8e\0\0\0".to_vec(),
            Vec::new(),
        ] {
            assert_eq!(
                password_of(0, bytes.clone()),
                RedirectionPassword::Opaque(Zeroizing::new(bytes.clone())),
                "{bytes:02x?}"
            );
        }
        let bytes = utf16("secret");
        assert_eq!(
            password_of(PASSWORD_IS_PK_ENCRYPTED, bytes.clone()),
            RedirectionPassword::Rdstls(Zeroizing::new(bytes))
        );
    }

    #[test]
    fn a_redirection_guid_is_printed_as_sent_or_not_and_never_as_its_bytes() {
        let guid = utf16("AAECAwQFBgcICQoLDA0ODw==");
        let digits = format!("{:?}", &guid[..8]);
        let digits = digits.trim_matches(['[', ']']);
        let with = ServerRedirection {
            target_fqdn: Some("host.example.test".to_string()),
            redirection_guid: Some(guid.clone()),
            ..ServerRedirection::default()
        };
        let printed = format!("{with:?}");
        assert!(
            printed.contains("redirection_guid: Some(<redacted>)"),
            "{printed}"
        );
        assert!(!printed.contains(digits), "{printed}");
        assert!(printed.contains("host.example.test"), "{printed}");
        let without = format!("{:?}", ServerRedirection::default());
        assert!(without.contains("redirection_guid: None"), "{without}");
    }

    #[test]
    fn a_password_is_printed_nowhere_and_left_in_no_freed_block() {
        let secret = "correct horse battery staple";
        for flags in [0, PASSWORD_IS_PK_ENCRYPTED] {
            for bytes in [utf16(secret), secret.as_bytes().to_vec()] {
                let sent = packet(0, flags, &[(PASSWORD, bytes.clone())]);
                let printed = format!("{:?}", ServerRedirection::decode(&sent).unwrap());
                assert!(printed.contains("<redacted>"), "{printed}");
                assert!(!printed.contains("horse"), "{printed}");
                assert!(!printed.contains(&format!("{}, {}", bytes[0], bytes[1])));
                let held = freed_holding(&[&utf16(secret), secret.as_bytes()], || {
                    drop(ServerRedirection::decode(&sent));
                });
                assert_eq!(held, 0, "flags {flags:#x}");
            }
        }
    }

    #[test]
    fn a_missing_pad_is_no_error_and_a_cut_field_is() {
        let whole = packet(1, 0, &[(TARGET_FQDN, utf16("host"))]);
        let fields_end = whole.len() - 8;
        for len in 0..whole.len() {
            let decoded = ServerRedirection::decode(&whole[..len]);
            assert_eq!(decoded.is_ok(), len >= fields_end, "{len}: {decoded:?}");
        }
        let mut long = whole.clone();
        long[2] += 1;
        assert!(
            ServerRedirection::decode(&long).is_err(),
            "the length states a byte that is neither a field nor the pad"
        );
        long.push(0);
        assert!(ServerRedirection::decode(&long).is_ok(), "it is there");
        let mut short = whole;
        short[2] = 12;
        assert!(
            ServerRedirection::decode(&short).is_err(),
            "the length ends the packet before its field"
        );
    }

    #[test]
    fn a_malformed_packet_is_a_decode_error() {
        let refused = |bytes: &[u8]| {
            matches!(
                ServerRedirection::decode(bytes),
                Err(DecodeError::InvalidField { .. })
            )
        };
        let mut other_flags = packet(0, 0, &[]);
        assert!(!refused(&other_flags));
        other_flags[1] = 0;
        assert!(refused(&other_flags), "Flags is not SEC_REDIRECTION_PKT");
        assert!(
            refused(&packet(0, 0, &[(USERNAME, b"a\0b".to_vec())])),
            "half a UTF-16 unit"
        );
        for certificate in ["!AAA", "A", "AAAAA"] {
            assert!(
                refused(&packet(0, 0, &[(TARGET_CERTIFICATE, utf16(certificate))])),
                "{certificate}"
            );
        }
        let mut addresses = u32::MAX.to_le_bytes().to_vec();
        addresses.extend_from_slice(&[0; 4]);
        assert!(
            ServerRedirection::decode(&packet(0, 0, &[(TARGET_NET_ADDRESSES, addresses)])).is_err()
        );
        assert!(
            ServerRedirection::decode(&packet(
                0,
                0,
                &[(TARGET_CERTIFICATE, utf16("IAAAAAEAAAAEAAAAMIIB"))]
            ))
            .is_err(),
            "an element longer than its container"
        );
    }

    #[test]
    fn the_certificate_is_the_x509_element_in_der() {
        let certificate = |base64: &str| {
            ServerRedirection::decode(&packet(0, 0, &[(TARGET_CERTIFICATE, utf16(base64))]))
                .unwrap()
                .target_certificate
        };
        let der = Some(vec![0x30, 0x82, 0x01]);
        let other_type_then_other_encoding_then_x509 =
            "AwAAAAEAAAABAAAAeCAAAAACAAAAAQAAAHkgAAAAAQAAAAMAAAAwggE=";
        assert_eq!(certificate(other_type_then_other_encoding_then_x509), der);
        assert_eq!(
            certificate(&{
                let (first, rest) = other_type_then_other_encoding_then_x509.split_at(20);
                format!("{first}\r\n{rest}\r\n")
            }),
            der,
            "Base64 in lines"
        );
        assert_eq!(certificate("AwAAAAEAAAABAAAAeA=="), None);
        assert_eq!(certificate(""), None);
    }

    #[test]
    fn only_a_share_control_header_naming_the_redirection_is_one() {
        let user_data = enhanced(&packet(1, 0, &[]));
        assert!(
            ServerRedirection::decode_enhanced(&user_data)
                .unwrap()
                .is_some()
        );
        for pdu_type in [0x11, 0x13, 0x16, 0x17, 0x00] {
            let mut other = user_data.clone();
            other[2] = pdu_type;
            assert_eq!(
                ServerRedirection::decode_enhanced(&other),
                Ok(None),
                "{pdu_type:#x}"
            );
        }
        let mut flow = user_data.clone();
        flow[..2].copy_from_slice(&0x8000u16.to_le_bytes());
        assert_eq!(ServerRedirection::decode_enhanced(&flow), Ok(None));
        assert_eq!(
            ServerRedirection::decode_enhanced(&user_data[..2]),
            Ok(None)
        );
        assert!(ServerRedirection::decode_enhanced(&user_data[..3]).is_err());
        for total_length in [0u16, 7, 10, user_data.len() as u16 + 1] {
            let mut wrong = user_data.clone();
            wrong[..2].copy_from_slice(&total_length.to_le_bytes());
            assert!(
                ServerRedirection::decode_enhanced(&wrong).is_err(),
                "{total_length}"
            );
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(2048))]
        #[test]
        fn decode_never_panics_on_arbitrary_input(
            bytes in proptest::collection::vec(any::<u8>(), 0..=512),
        ) {
            let _ = ServerRedirection::decode(&bytes);
            let _ = ServerRedirection::decode_enhanced(&bytes);
        }

        #[test]
        fn decode_never_panics_past_its_header(
            redir_flags in any::<u32>(),
            fields in proptest::collection::vec(
                (0u32..=40, proptest::collection::vec(any::<u8>(), 0..=40)),
                0..=11,
            ),
        ) {
            let mut bytes = packet(1, redir_flags, &[]);
            bytes.truncate(12);
            for (length, body) in fields {
                bytes.extend_from_slice(&length.to_le_bytes());
                bytes.extend_from_slice(&body);
            }
            let total = (bytes.len() as u16).to_le_bytes();
            bytes[2..4].copy_from_slice(&total);
            let _ = ServerRedirection::decode(&bytes);
            let _ = ServerRedirection::decode_enhanced(&enhanced(&bytes));
        }
    }
}
