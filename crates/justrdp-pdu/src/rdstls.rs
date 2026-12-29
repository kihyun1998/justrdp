//! The RDSTLS PDUs (`[MS-RDPBCGR]` 2.2.17, 5.4.5.3), by which a redirected client signs in to its
//! target with a password it cannot read. They follow the TLS handshake in place of CredSSP, with no
//! TPKT header and no length: each of the server's two has one size.

use crate::cursor::{ReadCursor, put_utf16_nul};
use crate::error::u16_length;
use crate::{DecodeError, EncodeError};
use zeroize::Zeroizing;

/// The size of the server's [`Capabilities`].
pub const CAPABILITIES_LEN: usize = 8;

/// The size of the server's [`AuthenticationResponse`].
pub const AUTHENTICATION_RESPONSE_LEN: usize = 10;

/// `RDSTLS_VERSION_1`, the one version the specification names and this module writes and reads.
pub const VERSION_1: u16 = 0x0001;

const TYPE_CAPABILITIES: u16 = 0x0001;
const TYPE_AUTHENTICATION_REQUEST: u16 = 0x0002;
const TYPE_AUTHENTICATION_RESPONSE: u16 = 0x0004;

const FIRST_DATA_TYPE: u16 = 0x0001;

const HEADER_LEN: usize = 6;
const LENGTH_LEN: usize = 2;

fn put_header(out: &mut Vec<u8>, pdu_type: u16) {
    for field in [VERSION_1, pdu_type, FIRST_DATA_TYPE] {
        out.extend_from_slice(&field.to_le_bytes());
    }
}

fn put_bytes(out: &mut Vec<u8>, field: &'static str, bytes: &[u8]) -> Result<(), EncodeError> {
    out.extend_from_slice(&u16_length(field, bytes.len())?.to_le_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

fn put_string(out: &mut Vec<u8>, field: &'static str, text: &str) -> Result<(), EncodeError> {
    out.extend_from_slice(&u16_length(field, string_len(text))?.to_le_bytes());
    put_utf16_nul(out, field, text)?;
    Ok(())
}

fn string_len(text: &str) -> usize {
    2 * (text.encode_utf16().count() + 1)
}

fn read_header(cur: &mut ReadCursor<'_>, pdu_type: u16) -> Result<(), DecodeError> {
    for (field, expected, reason) in [
        ("RDSTLS Version", VERSION_1, "not RDSTLS_VERSION_1"),
        ("RDSTLS PduType", pdu_type, "not the PDU that comes next"),
        ("RDSTLS DataType", FIRST_DATA_TYPE, "not 1"),
    ] {
        if cur.read_u16_le()? != expected {
            return Err(DecodeError::InvalidField { field, reason });
        }
    }
    Ok(())
}

/// The RDSTLS Capabilities PDU (2.2.17.1), the server's first message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Capabilities {
    /// `SupportedVersions`, a set of bits. The specification allows [`VERSION_1`] alone, and
    /// `FreeRDP`'s server sends 0x0003.
    pub supported_versions: u16,
}

impl Capabilities {
    /// Decode a whole PDU, [`CAPABILITIES_LEN`] bytes.
    pub fn decode(pdu: &[u8]) -> Result<Self, DecodeError> {
        let mut cur = ReadCursor::new(pdu, "RDSTLS Capabilities");
        read_header(&mut cur, TYPE_CAPABILITIES)?;
        Ok(Self {
            supported_versions: cur.read_u16_le()?,
        })
    }
}

/// The RDSTLS Authentication Request PDU with Password Credentials (2.2.17.2), the client's one
/// message.
#[derive(Clone, Copy)]
pub struct PasswordRequest<'a> {
    /// `RedirectionGuid`, as the Server Redirection packet held it.
    pub redirection_guid: &'a [u8],
    /// `UserName`. The null terminator is added.
    pub user_name: &'a str,
    /// `Domain`, a lone null terminator when empty.
    pub domain: &'a str,
    /// `Password`, the blob the Server Redirection packet held, unchanged.
    pub password: &'a [u8],
}

impl PasswordRequest<'_> {
    /// Encode the PDU, zeroed when dropped.
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, EncodeError> {
        let len = HEADER_LEN
            + 4 * LENGTH_LEN
            + self.redirection_guid.len()
            + string_len(self.user_name)
            + string_len(self.domain)
            + self.password.len();
        let mut out = Zeroizing::new(Vec::with_capacity(len));
        put_header(&mut out, TYPE_AUTHENTICATION_REQUEST);
        put_bytes(&mut out, "RedirectionGuid", self.redirection_guid)?;
        put_string(&mut out, "UserName", self.user_name)?;
        put_string(&mut out, "Domain", self.domain)?;
        put_bytes(&mut out, "Password", self.password)?;
        Ok(out)
    }
}

/// The RDSTLS Authentication Response PDU (2.2.17.4), the server's answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthenticationResponse {
    /// `ResultCode`.
    pub result: RdstlsResultCode,
}

impl AuthenticationResponse {
    /// Decode a whole PDU, [`AUTHENTICATION_RESPONSE_LEN`] bytes.
    pub fn decode(pdu: &[u8]) -> Result<Self, DecodeError> {
        let mut cur = ReadCursor::new(pdu, "RDSTLS Authentication Response");
        read_header(&mut cur, TYPE_AUTHENTICATION_RESPONSE)?;
        Ok(Self {
            result: RdstlsResultCode(cur.read_u32_le()?),
        })
    }
}

/// The `ResultCode` of an [`AuthenticationResponse`]. One the specification does not name is kept as
/// the server sent it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RdstlsResultCode(pub u32);

impl RdstlsResultCode {
    /// `RDSTLS_RESULT_SUCCESS`: the user is signed in.
    pub const SUCCESS: Self = Self(0x0000_0000);
    /// `RDSTLS_RESULT_ACCESS_DENIED`: the user may not access the server.
    pub const ACCESS_DENIED: Self = Self(0x0000_0005);
    /// `RDSTLS_RESULT_LOGON_FAILURE`: the user name is unknown or the password is wrong.
    pub const LOGON_FAILURE: Self = Self(0x0000_052E);
    /// `RDSTLS_RESULT_INVALID_LOGON_HOURS`: the account may not sign in at this time.
    pub const INVALID_LOGON_HOURS: Self = Self(0x0000_0530);
    /// `RDSTLS_RESULT_PASSWORD_EXPIRED`: the password has expired.
    pub const PASSWORD_EXPIRED: Self = Self(0x0000_0532);
    /// `RDSTLS_RESULT_ACCOUNT_DISABLED`: the account is disabled.
    pub const ACCOUNT_DISABLED: Self = Self(0x0000_0533);
    /// `RDSTLS_RESULT_PASSWORD_MUST_CHANGE`: the password has to be changed first.
    pub const PASSWORD_MUST_CHANGE: Self = Self(0x0000_0773);
    /// `RDSTLS_RESULT_ACCOUNT_LOCKED_OUT`: the account is locked.
    pub const ACCOUNT_LOCKED_OUT: Self = Self(0x0000_0775);

    fn name(self) -> Option<&'static str> {
        Some(match self {
            Self::SUCCESS => "SUCCESS",
            Self::ACCESS_DENIED => "ACCESS_DENIED",
            Self::LOGON_FAILURE => "LOGON_FAILURE",
            Self::INVALID_LOGON_HOURS => "INVALID_LOGON_HOURS",
            Self::PASSWORD_EXPIRED => "PASSWORD_EXPIRED",
            Self::ACCOUNT_DISABLED => "ACCOUNT_DISABLED",
            Self::PASSWORD_MUST_CHANGE => "PASSWORD_MUST_CHANGE",
            Self::ACCOUNT_LOCKED_OUT => "ACCOUNT_LOCKED_OUT",
            _ => return None,
        })
    }
}

impl core::fmt::Display for RdstlsResultCode {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.name() {
            Some(name) => write!(f, "{name} ({:#010x})", self.0),
            None => write!(f, "{:#010x}", self.0),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::freed_blocks::freed_holding;
    use proptest::prelude::*;

    const BLOB: &[u8] = b"\x00\xD8 a blob for the target \x00\x00";

    fn request() -> PasswordRequest<'static> {
        PasswordRequest {
            redirection_guid: b"Z\0w\0",
            user_name: "a\\b",
            domain: "",
            password: BLOB,
        }
    }

    #[test]
    fn the_capabilities_name_every_version_the_server_takes() {
        for (sent, supported_versions) in [([1, 0], 1), ([3, 0], 3), ([0, 0x80], 0x8000)] {
            let pdu = [&[1, 0, 1, 0, 1, 0][..], &sent].concat();
            assert_eq!(pdu.len(), CAPABILITIES_LEN);
            assert_eq!(
                Capabilities::decode(&pdu),
                Ok(Capabilities { supported_versions })
            );
        }
    }

    #[test]
    fn the_request_holds_each_field_behind_its_length_in_bytes() {
        let expected = [
            &[1, 0, 2, 0, 1, 0][..],
            &[4, 0],
            b"Z\0w\0",
            &[8, 0],
            b"a\0\\\0b\0\0\0",
            &[2, 0],
            &[0, 0],
            &[27, 0],
            BLOB,
        ]
        .concat();
        assert_eq!(*request().encode().unwrap(), expected);
    }

    #[test]
    fn a_field_its_length_cannot_state_is_refused() {
        let long = "u".repeat(0x7FFF);
        let too_long = |field, len| {
            Err(EncodeError::TooLong {
                field,
                len,
                max: 0xFFFF,
            })
        };
        for (request, refused) in [
            (
                PasswordRequest {
                    redirection_guid: &[0; 0x1_0000],
                    ..request()
                },
                too_long("RedirectionGuid", 0x1_0000),
            ),
            (
                PasswordRequest {
                    user_name: &long,
                    ..request()
                },
                too_long("UserName", 0x1_0000),
            ),
            (
                PasswordRequest {
                    domain: &long,
                    ..request()
                },
                too_long("Domain", 0x1_0000),
            ),
            (
                PasswordRequest {
                    password: &[0; 0x1_0000],
                    ..request()
                },
                too_long("Password", 0x1_0000),
            ),
        ] {
            assert_eq!(request.encode(), refused);
        }
        let longest = PasswordRequest {
            user_name: &long[1..],
            password: &[7; 0xFFFF],
            ..request()
        };
        assert!(longest.encode().is_ok());
        let holds_nul = PasswordRequest {
            user_name: "alice\0",
            ..request()
        };
        assert!(matches!(
            holds_nul.encode(),
            Err(EncodeError::InvalidField {
                field: "UserName",
                ..
            })
        ));
    }

    #[test]
    fn the_password_is_left_in_no_freed_memory() {
        let freed = freed_holding(&[BLOB], || drop(request().encode().unwrap()));
        assert_eq!(freed, 0);
    }

    #[test]
    fn the_response_gives_the_servers_code_whatever_it_is() {
        for (sent, result, printed) in [
            (
                [0, 0, 0, 0],
                RdstlsResultCode::SUCCESS,
                "SUCCESS (0x00000000)",
            ),
            (
                [0x2E, 5, 0, 0],
                RdstlsResultCode::LOGON_FAILURE,
                "LOGON_FAILURE (0x0000052e)",
            ),
            (
                [0x0C, 3, 9, 0x80],
                RdstlsResultCode(0x8009_030C),
                "0x8009030c",
            ),
        ] {
            let pdu = [&[1, 0, 4, 0, 1, 0][..], &sent].concat();
            assert_eq!(pdu.len(), AUTHENTICATION_RESPONSE_LEN);
            assert_eq!(
                AuthenticationResponse::decode(&pdu),
                Ok(AuthenticationResponse { result })
            );
            assert_eq!(result.to_string(), printed);
        }
    }

    #[test]
    fn a_pdu_of_another_version_or_type_and_a_short_one_are_errors() {
        let capabilities = [1, 0, 1, 0, 1, 0, 1, 0];
        let response = [1, 0, 4, 0, 1, 0, 0, 0, 0, 0];
        let decode = |pdu: &[u8], is_response: bool| {
            if is_response {
                AuthenticationResponse::decode(pdu).map(drop)
            } else {
                Capabilities::decode(pdu).map(drop)
            }
        };
        for (pdu, is_response) in [(&capabilities[..], false), (&response[..], true)] {
            assert_eq!(decode(pdu, is_response), Ok(()));
            for (at, field) in [
                (0, "RDSTLS Version"),
                (2, "RDSTLS PduType"),
                (4, "RDSTLS DataType"),
            ] {
                for byte in [at, at + 1] {
                    let mut other = pdu.to_vec();
                    other[byte] ^= 2;
                    assert!(
                        matches!(
                            decode(&other, is_response),
                            Err(DecodeError::InvalidField { field: named, .. }) if named == field
                        ),
                        "byte {byte} of {pdu:?}"
                    );
                }
            }
            for length in 0..pdu.len() {
                assert!(
                    matches!(
                        decode(&pdu[..length], is_response),
                        Err(DecodeError::NotEnoughBytes { .. })
                    ),
                    "{length} bytes of {pdu:?}"
                );
            }
        }
    }

    proptest! {
        #[test]
        fn decode_never_panics_on_arbitrary_input(
            pdu_type in prop_oneof![Just(TYPE_CAPABILITIES), Just(TYPE_AUTHENTICATION_RESPONSE), any::<u16>()],
            body in proptest::collection::vec(any::<u8>(), 0..=12),
            keep in 0..=18usize,
        ) {
            let mut pdu = Vec::new();
            put_header(&mut pdu, pdu_type);
            pdu.extend_from_slice(&body);
            pdu.truncate(keep);
            let _ = Capabilities::decode(&pdu);
            let _ = AuthenticationResponse::decode(&pdu);
            let _ = Capabilities::decode(&body);
            let _ = AuthenticationResponse::decode(&body);
        }
    }
}
