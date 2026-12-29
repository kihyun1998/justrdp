//! RDP security-negotiation structures (MS-RDPBCGR 2.2.1.1.1 / 2.2.1.2.1). The client sends an
//! `RDP_NEG_REQ` inside the X.224 Connection Request advertising which transport security
//! protocols it supports; the server replies with an `RDP_NEG_RSP` (selected protocol) or an
//! `RDP_NEG_FAILURE` (why it refused). The core encodes the request and decodes the reply; a relay
//! host decodes the request and encodes the reply (ADR-0021).

use crate::cursor::ReadCursor;
use crate::error::DecodeError;

/// The set of transport security protocols a client advertises / a server selects, as the
/// `requestedProtocols` / `selectedProtocol` bitmask. A hand-rolled bitflag newtype needs
/// no dependency (ADR-0001 Amendment). `PROTOCOL_RDP`, Standard RDP Security, is
/// 0x0000 and so the empty set (ADR-0020).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecurityProtocol(u32);

impl SecurityProtocol {
    /// TLS 1.x (`PROTOCOL_SSL`).
    pub const SSL: Self = Self(0x0000_0001);
    /// CredSSP / NLA (`PROTOCOL_HYBRID`).
    pub const HYBRID: Self = Self(0x0000_0002);
    /// RDSTLS (`PROTOCOL_RDSTLS`), the sign-in of a redirected client ([`crate::rdstls`]).
    pub const RDSTLS: Self = Self(0x0000_0004);
    /// CredSSP with Early User Authorization (`PROTOCOL_HYBRID_EX`).
    pub const HYBRID_EX: Self = Self(0x0000_0008);

    /// The raw bitmask value.
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Build from a raw bitmask (e.g. a decoded `selectedProtocol`).
    pub const fn from_bits(bits: u32) -> Self {
        Self(bits)
    }

    /// True if every bit in `other` is set in `self`.
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }
}

impl core::ops::BitOr for SecurityProtocol {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

const CR_LF: &[u8] = b"\r\n";

const NEG_DATA_LEN: u16 = 8;
const NEG_RESPONSE_LEN: usize = NEG_DATA_LEN as usize;

fn write_neg_data(out: &mut Vec<u8>, ty: u8, flags: u8, value: u32) {
    out.extend_from_slice(&[ty, flags]);
    out.extend_from_slice(&NEG_DATA_LEN.to_le_bytes());
    out.extend_from_slice(&value.to_le_bytes());
}

/// `TYPE_RDP_NEG_REQ` — the type byte of an `RDP_NEG_REQ`.
const TYPE_RDP_NEG_REQ: u8 = 0x01;
/// `TYPE_RDP_CORRELATION_INFO` — the type byte of an `RDP_NEG_CORRELATION_INFO`.
const TYPE_RDP_CORRELATION_INFO: u8 = 0x06;
/// `RDP_NEG_REQ` flag `RESTRICTED_ADMIN_MODE_REQUIRED` (2.2.1.1.1): the client requires
/// credential-less logon over CredSSP, "restricted admin mode".
pub const RESTRICTED_ADMIN_MODE_REQUIRED: u8 = 0x01;
/// `RDP_NEG_REQ` flag `CORRELATION_INFO_PRESENT` (2.2.1.1.1): an `RDP_NEG_CORRELATION_INFO`
/// follows the request.
pub const CORRELATION_INFO_PRESENT: u8 = 0x08;

/// An `RDP_NEG_REQ` (MS-RDPBCGR 2.2.1.1.1): the client's advertised security protocols, carried
/// in the X.224 Connection Request variable part, followed by an `RDP_NEG_CORRELATION_INFO`
/// (2.2.1.1.2) when a correlation id is set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NegRequest {
    /// Protocols the client supports (`requestedProtocols`).
    pub requested_protocols: SecurityProtocol,
    /// `RDP_NEG_REQ` flags (e.g. [`RESTRICTED_ADMIN_MODE_REQUIRED`]); 0 for a plain request.
    /// [`CORRELATION_INFO_PRESENT`] is set from [`Self::correlation_id`], whatever this holds.
    pub flags: u8,
    /// The `correlationId` of the `RDP_NEG_CORRELATION_INFO` that follows the request.
    pub correlation_id: Option<[u8; 16]>,
}

impl NegRequest {
    /// Size of an `RDP_NEG_REQ` on the wire (fixed by the spec).
    pub const ENCODED_LEN: usize = NEG_DATA_LEN as usize;
    /// Size of an `RDP_NEG_CORRELATION_INFO` on the wire (fixed by the spec).
    pub const CORRELATION_INFO_LEN: usize = 36;

    /// A plain request advertising `protocols` with no flags set and no correlation id.
    pub fn new(protocols: SecurityProtocol) -> Self {
        Self {
            requested_protocols: protocols,
            flags: 0,
            correlation_id: None,
        }
    }

    /// Encode the request, and the correlation info after it when a correlation id is set.
    pub fn encode(&self) -> Vec<u8> {
        let flags = match self.correlation_id {
            Some(_) => self.flags | CORRELATION_INFO_PRESENT,
            None => self.flags & !CORRELATION_INFO_PRESENT,
        };
        let mut out = Vec::with_capacity(Self::ENCODED_LEN + Self::CORRELATION_INFO_LEN);
        write_neg_data(
            &mut out,
            TYPE_RDP_NEG_REQ,
            flags,
            self.requested_protocols.bits(),
        );
        if let Some(id) = self.correlation_id {
            #[expect(clippy::cast_possible_truncation, reason = "the constant is 36")]
            let length = Self::CORRELATION_INFO_LEN as u16;
            out.extend_from_slice(&[TYPE_RDP_CORRELATION_INFO, 0x00]);
            out.extend_from_slice(&length.to_le_bytes());
            out.extend_from_slice(&id);
            out.extend_from_slice(&[0; 16]); // reserved
        }
        out
    }

    /// The Connection Request variable part with `routing_token` in front of the request
    /// (2.2.1.1): the token as given, the CR LF it must end with added where it has none. An empty
    /// token is none.
    pub fn encode_after_routing_token(&self, routing_token: &[u8]) -> Vec<u8> {
        let ending: &[u8] = if routing_token.is_empty() || routing_token.ends_with(CR_LF) {
            b""
        } else {
            CR_LF
        };
        [routing_token, ending, &self.encode()].concat()
    }

    /// Decode the Connection Request variable part a client sent
    /// ([`crate::x224::decode_connection_request`]), as a relay host reads it (ADR-0021).
    ///
    /// A routing token or cookie in front of the request is skipped through its CR LF and not
    /// kept (2.2.1.1). `None` when no `RDP_NEG_REQ` follows, which 2.2.1.1 allows. `flags` is
    /// kept as sent, [`CORRELATION_INFO_PRESENT`] included. The correlation info's `reserved`
    /// bytes are not read. Bytes after the request or its correlation info are an error.
    pub fn decode(variable: &[u8]) -> Result<Option<Self>, DecodeError> {
        let request = skip_routing_token_or_cookie(variable)?;
        if request.is_empty() {
            return Ok(None);
        }
        let mut cur = ReadCursor::new(request, "rdp negotiation request");
        if cur.read_u8()? != TYPE_RDP_NEG_REQ {
            return Err(DecodeError::InvalidField {
                field: "rdp_neg_req.type",
                reason: "expected TYPE_RDP_NEG_REQ",
            });
        }
        let flags = cur.read_u8()?;
        if usize::from(cur.read_u16_le()?) != Self::ENCODED_LEN {
            return Err(DecodeError::InvalidField {
                field: "rdp_neg_req.length",
                reason: "not 8",
            });
        }
        let requested_protocols = SecurityProtocol::from_bits(cur.read_u32_le()?);
        let correlation_id = if flags & CORRELATION_INFO_PRESENT != 0 {
            Some(read_correlation_info(&mut cur)?)
        } else {
            None
        };
        if cur.remaining() != 0 {
            return Err(DecodeError::InvalidField {
                field: "x224.variable",
                reason: "bytes after the negotiation request",
            });
        }
        Ok(Some(Self {
            requested_protocols,
            flags,
            correlation_id,
        }))
    }
}

fn skip_routing_token_or_cookie(variable: &[u8]) -> Result<&[u8], DecodeError> {
    match variable.first() {
        Some(0x20..=0x7E) => {
            let end = variable.windows(2).position(|pair| pair == CR_LF).ok_or(
                DecodeError::InvalidField {
                    field: "x224.cookie",
                    reason: "routing token or cookie without its CR LF",
                },
            )?;
            Ok(&variable[end + 2..])
        }
        _ => Ok(variable),
    }
}

fn read_correlation_info(cur: &mut ReadCursor<'_>) -> Result<[u8; 16], DecodeError> {
    if cur.read_u8()? != TYPE_RDP_CORRELATION_INFO {
        return Err(DecodeError::InvalidField {
            field: "rdp_neg_correlation_info.type",
            reason: "expected TYPE_RDP_CORRELATION_INFO",
        });
    }
    if cur.read_u8()? != 0 {
        return Err(DecodeError::InvalidField {
            field: "rdp_neg_correlation_info.flags",
            reason: "not 0",
        });
    }
    if usize::from(cur.read_u16_le()?) != NegRequest::CORRELATION_INFO_LEN {
        return Err(DecodeError::InvalidField {
            field: "rdp_neg_correlation_info.length",
            reason: "not 36",
        });
    }
    let mut id = [0u8; 16];
    id.copy_from_slice(cur.read_slice(16)?);
    let _reserved = cur.read_slice(16)?;
    Ok(id)
}

/// `TYPE_RDP_NEG_RSP` — the type byte of an `RDP_NEG_RSP`.
const TYPE_RDP_NEG_RSP: u8 = 0x02;
/// `RDP_NEG_RSP` flag `EXTENDED_CLIENT_DATA_SUPPORTED` (2.2.1.2.1): the server takes Extended
/// Client Data Blocks, among them the Client Monitor Data and Client Monitor Extended Data
/// ([`crate::gcc::ClientMonitorData`], [`crate::gcc::ClientMonitorExtendedData`]).
pub const EXTENDED_CLIENT_DATA_SUPPORTED: u8 = 0x01;
/// `RDP_NEG_RSP` flag `RESTRICTED_ADMIN_MODE_SUPPORTED` (2.2.1.2.1): the server supports
/// credential-less logon over CredSSP, "restricted admin mode".
pub const RESTRICTED_ADMIN_MODE_SUPPORTED: u8 = 0x08;
/// `TYPE_RDP_NEG_FAILURE` — the type byte of an `RDP_NEG_FAILURE`.
const TYPE_RDP_NEG_FAILURE: u8 = 0x03;

/// A reason the server refused every advertised protocol (`RDP_NEG_FAILURE.failureCode`,
/// MS-RDPBCGR 2.2.1.2.2). Kept as a newtype so unknown codes survive a round-trip.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NegFailureCode(pub u32);

impl NegFailureCode {
    /// The server requires SSL/TLS but the client did not offer it.
    pub const SSL_REQUIRED_BY_SERVER: Self = Self(0x0000_0001);
    /// The server forbids SSL/TLS.
    pub const SSL_NOT_ALLOWED_BY_SERVER: Self = Self(0x0000_0002);
    /// The server has no certificate available for SSL/TLS.
    pub const SSL_CERT_NOT_ON_SERVER: Self = Self(0x0000_0003);
    /// The advertised flags were inconsistent.
    pub const INCONSISTENT_FLAGS: Self = Self(0x0000_0004);
    /// The server requires CredSSP/NLA (HYBRID) but the client did not offer it.
    pub const HYBRID_REQUIRED_BY_SERVER: Self = Self(0x0000_0005);
}

/// The server's response inside the X.224 Connection Confirm: either it selected one protocol
/// (`RDP_NEG_RSP`) or it refused them all (`RDP_NEG_FAILURE`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NegResponse {
    /// The single protocol the server chose (`RDP_NEG_RSP`).
    Selected {
        /// `selectedProtocol`.
        protocol: SecurityProtocol,
        /// `flags`, every bit kept as sent (e.g. [`EXTENDED_CLIENT_DATA_SUPPORTED`]).
        flags: u8,
    },
    /// The server refused; carries the failure code.
    Failure(NegFailureCode),
}

impl NegResponse {
    /// Decode a negotiation response from the Connection Confirm variable part (the 8-byte
    /// `RDP_NEG_RSP` / `RDP_NEG_FAILURE`). The `RDP_NEG_RSP` flags are kept; the length is not
    /// read.
    pub fn decode(variable: &[u8]) -> Result<Self, DecodeError> {
        let mut cur = ReadCursor::new(variable, "rdp negotiation response");
        let ty = cur.read_u8()?;
        let flags = cur.read_u8()?;
        cur.read_slice(2)?; // length — fixed, unused
        let value = cur.read_u32_le()?;
        match ty {
            TYPE_RDP_NEG_RSP => Ok(NegResponse::Selected {
                protocol: SecurityProtocol::from_bits(value),
                flags,
            }),
            TYPE_RDP_NEG_FAILURE => Ok(NegResponse::Failure(NegFailureCode(value))),
            _ => Err(DecodeError::InvalidField {
                field: "rdp_neg.type",
                reason: "expected RDP_NEG_RSP or RDP_NEG_FAILURE",
            }),
        }
    }
}

/// Encode an `RDP_NEG_RSP` (2.2.1.2.1) selecting `selected`, with `flags` as given: the
/// Connection Confirm variable part a relay host answers a client with (ADR-0021).
pub fn encode_neg_rsp(selected: SecurityProtocol, flags: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(NEG_RESPONSE_LEN);
    write_neg_data(&mut out, TYPE_RDP_NEG_RSP, flags, selected.bits());
    out
}

/// Encode an `RDP_NEG_FAILURE` (2.2.1.2.2) carrying `code`, with the flags 2.2.1.2.2 fixes at 0:
/// the Connection Confirm variable part a relay host refuses a client with (ADR-0021).
pub fn encode_neg_failure(code: NegFailureCode) -> Vec<u8> {
    let mut out = Vec::with_capacity(NEG_RESPONSE_LEN);
    write_neg_data(&mut out, TYPE_RDP_NEG_FAILURE, 0, code.0);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::DecodeError;
    use proptest::prelude::*;

    proptest! {
        // ADR-0008 / issue #97 — the no-panic robustness property for a server-controlled PDU
        // parser, added with this module's fuzz target (#200). `NegResponse::decode` reads the
        // server's answer out of the Connection-Confirm variable part — the PDU that decides which
        // security protocol the session uses, parsed before any of it is authenticated. Malformed
        // bytes must surface as a typed `DecodeError`, never a panic / overflow / OOB. Reaching
        // the end without unwinding IS the assertion.
        #![proptest_config(ProptestConfig::with_cases(2048))]
        #[test]
        fn neg_response_decode_never_panics_on_arbitrary_input(
            variable in proptest::collection::vec(any::<u8>(), 0..=512),
        ) {
            let _ = NegResponse::decode(&variable);
        }

        #[test]
        fn neg_request_decode_never_panics_on_arbitrary_input(
            variable in proptest::collection::vec(any::<u8>(), 0..=512),
        ) {
            let _ = NegRequest::decode(&variable);
        }

        #[test]
        fn neg_request_round_trips(
            requested in any::<u32>(),
            flags in any::<u8>(),
            correlation_id in proptest::option::of(any::<[u8; 16]>()),
        ) {
            let request = NegRequest {
                requested_protocols: SecurityProtocol::from_bits(requested),
                flags,
                correlation_id,
            };
            let sent_flags = match correlation_id {
                Some(_) => flags | CORRELATION_INFO_PRESENT,
                None => flags & !CORRELATION_INFO_PRESENT,
            };
            prop_assert_eq!(
                NegRequest::decode(&request.encode()),
                Ok(Some(NegRequest { flags: sent_flags, ..request }))
            );
        }

        #[test]
        fn neg_response_encoders_round_trip(
            selected in any::<u32>(),
            flags in any::<u8>(),
            code in any::<u32>(),
        ) {
            let selected = SecurityProtocol::from_bits(selected);
            prop_assert_eq!(
                NegResponse::decode(&encode_neg_rsp(selected, flags)),
                Ok(NegResponse::Selected { protocol: selected, flags })
            );
            prop_assert_eq!(
                NegResponse::decode(&encode_neg_failure(NegFailureCode(code))),
                Ok(NegResponse::Failure(NegFailureCode(code)))
            );
        }

        #[test]
        fn neg_request_decode_never_panics_past_its_type_byte(
            depth in 0..=2u8,
            flags in any::<u8>(),
            rest in proptest::collection::vec(any::<u8>(), 0..=48),
        ) {
            let mut variable = vec![TYPE_RDP_NEG_REQ];
            if depth >= 1 {
                variable.extend_from_slice(&[flags, 0x08, 0x00, 0x0B, 0x00, 0x00, 0x00]);
            }
            if depth == 2 {
                variable[1] |= CORRELATION_INFO_PRESENT;
                variable.extend_from_slice(&[TYPE_RDP_CORRELATION_INFO, 0x00, 0x24, 0x00]);
            }
            variable.extend_from_slice(&rest);
            let _ = NegRequest::decode(&variable);
        }
    }

    #[test]
    fn decode_neg_response_reads_selected_protocol() {
        // RDP_NEG_RSP selecting HYBRID (0x02).
        let variable = [0x02, 0x00, 0x08, 0x00, 0x02, 0x00, 0x00, 0x00];
        let resp = NegResponse::decode(&variable).unwrap();
        assert_eq!(
            resp,
            NegResponse::Selected {
                protocol: SecurityProtocol::HYBRID,
                flags: 0,
            }
        );
    }

    /// The `RDP_NEG_RSP` a WS2019 server sent to a request for TLS and CredSSP (192.168.136.136,
    /// read off the socket on 2026-12-21): flags 0x1F, `EXTENDED_CLIENT_DATA_SUPPORTED` among them.
    #[test]
    fn decode_neg_response_keeps_the_flags() {
        let variable = [0x02, 0x1f, 0x08, 0x00, 0x02, 0x00, 0x00, 0x00];
        let resp = NegResponse::decode(&variable).unwrap();
        assert_eq!(
            resp,
            NegResponse::Selected {
                protocol: SecurityProtocol::HYBRID,
                flags: 0x1f,
            }
        );
        let NegResponse::Selected { flags, .. } = resp else {
            unreachable!()
        };
        assert_ne!(flags & EXTENDED_CLIENT_DATA_SUPPORTED, 0);
    }

    #[test]
    fn decode_neg_response_reads_failure_code() {
        // RDP_NEG_FAILURE with HYBRID_REQUIRED_BY_SERVER (0x05).
        let variable = [0x03, 0x00, 0x08, 0x00, 0x05, 0x00, 0x00, 0x00];
        let resp = NegResponse::decode(&variable).unwrap();
        assert_eq!(
            resp,
            NegResponse::Failure(NegFailureCode::HYBRID_REQUIRED_BY_SERVER)
        );
    }

    #[test]
    fn decode_neg_response_needs_eight_bytes() {
        let truncated = [0x02, 0x00, 0x08, 0x00, 0x02];
        let err = NegResponse::decode(&truncated).unwrap_err();
        assert!(matches!(err, DecodeError::NotEnoughBytes { .. }));
    }

    /// `CORRELATION_INFO_PRESENT` and the 36-byte `RDP_NEG_CORRELATION_INFO` (2.2.1.1.2) go out
    /// together: the flag in the request, the structure right after it.
    #[test]
    fn a_correlation_id_sets_the_flag_and_follows_the_request() {
        let id = [
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE,
            0xF0, 0x01,
        ];
        let req = NegRequest {
            correlation_id: Some(id),
            ..NegRequest::new(SecurityProtocol::HYBRID_EX)
        };
        let mut expected = vec![
            0x01, // TYPE_RDP_NEG_REQ
            0x08, // flags: CORRELATION_INFO_PRESENT
            0x08, 0x00, // length = 8
            0x08, 0x00, 0x00, 0x00, // requestedProtocols = HYBRID_EX
            0x06, // TYPE_RDP_CORRELATION_INFO
            0x00, // flags
            0x24, 0x00, // length = 36
        ];
        expected.extend_from_slice(&id);
        expected.extend_from_slice(&[0; 16]); // reserved
        assert_eq!(req.encode(), expected);
    }

    /// `CORRELATION_INFO_PRESENT` set by hand without a correlation id is not sent: 2.2.1.1
    /// forbids the flag without the structure.
    #[test]
    fn the_correlation_flag_without_an_id_is_cleared() {
        let req = NegRequest {
            flags: CORRELATION_INFO_PRESENT | 0x01,
            ..NegRequest::new(SecurityProtocol::HYBRID)
        };
        assert_eq!(
            req.encode(),
            [0x01, 0x01, 0x08, 0x00, 0x02, 0x00, 0x00, 0x00]
        );
    }

    #[test]
    fn a_routing_token_goes_in_front_of_the_request_ending_in_one_cr_lf() {
        let request = NegRequest {
            correlation_id: Some(ID),
            ..NegRequest::new(SecurityProtocol::HYBRID)
        };
        for (token, sent) in [
            (
                &b"Cookie: msts=1.2.3\r\n"[..],
                &b"Cookie: msts=1.2.3\r\n"[..],
            ),
            (b"Cookie: msts=1.2.3", b"Cookie: msts=1.2.3\r\n"),
            (b"tsv://x\r", b"tsv://x\r\r\n"),
            (b"\xFF\x00", b"\xFF\x00\r\n"),
            (b"", b""),
        ] {
            assert_eq!(
                request.encode_after_routing_token(token),
                [sent, &request.encode()[..]].concat(),
                "{token:02x?}"
            );
        }
    }

    fn neg_req(flags: u8, requested: u32) -> Vec<u8> {
        let mut out = vec![0x01, flags, 0x08, 0x00];
        out.extend_from_slice(&requested.to_le_bytes());
        out
    }

    fn correlation_info(id: [u8; 16]) -> Vec<u8> {
        let mut out = vec![0x06, 0x00, 0x24, 0x00];
        out.extend_from_slice(&id);
        out.extend_from_slice(&[0; 16]);
        out
    }

    const ID: [u8; 16] = [
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xF0,
        0x01,
    ];

    #[test]
    fn neg_request_decode_reads_protocols_flags_and_correlation_id() {
        let mut variable = neg_req(0x08 | 0x01, 0x0B);
        variable.extend_from_slice(&correlation_info(ID));
        assert_eq!(
            NegRequest::decode(&variable),
            Ok(Some(NegRequest {
                requested_protocols: SecurityProtocol::SSL
                    | SecurityProtocol::HYBRID
                    | SecurityProtocol::HYBRID_EX,
                flags: 0x09,
                correlation_id: Some(ID),
            }))
        );
    }

    #[test]
    fn neg_request_decode_skips_a_cookie_or_a_routing_token() {
        for text in [
            &b"Cookie: mstshash=eltons\r\n"[..],
            b"Cookie: msts=3640205228.15629.0000\r\n",
            b"tsv://MS Terminal Services Plugin.1.Sessions\r\n",
        ] {
            let mut variable = text.to_vec();
            variable.extend_from_slice(&neg_req(0, 0x03));
            assert_eq!(
                NegRequest::decode(&variable),
                Ok(Some(NegRequest::new(
                    SecurityProtocol::SSL | SecurityProtocol::HYBRID
                ))),
                "{text:?}"
            );
            assert_eq!(NegRequest::decode(text), Ok(None), "{text:?} alone");
        }
        assert_eq!(NegRequest::decode(&[]), Ok(None));
    }

    #[test]
    fn neg_request_decode_without_correlation_info_keeps_none() {
        assert_eq!(
            NegRequest::decode(&neg_req(0x01, 0x02)),
            Ok(Some(NegRequest {
                requested_protocols: SecurityProtocol::HYBRID,
                flags: 0x01,
                correlation_id: None,
            }))
        );
    }

    #[test]
    fn neg_request_decode_reads_what_the_encoder_writes() {
        let req = NegRequest {
            requested_protocols: SecurityProtocol::HYBRID_EX,
            flags: 0x01,
            correlation_id: Some(ID),
        };
        let decoded = NegRequest::decode(&req.encode()).unwrap().unwrap();
        assert_eq!(decoded.flags, 0x01 | CORRELATION_INFO_PRESENT);
        assert_eq!(decoded.requested_protocols, req.requested_protocols);
        assert_eq!(decoded.correlation_id, req.correlation_id);
    }

    #[test]
    fn a_malformed_neg_request_is_a_decode_error() {
        let invalid = |field, reason| DecodeError::InvalidField { field, reason };
        let mut bad_correlation_type = neg_req(0x08, 0x03);
        bad_correlation_type.extend_from_slice(&correlation_info(ID));
        bad_correlation_type[8] = 0x07;
        let mut bad_correlation_flags = neg_req(0x08, 0x03);
        bad_correlation_flags.extend_from_slice(&correlation_info(ID));
        bad_correlation_flags[9] = 0x01;
        let mut bad_correlation_length = neg_req(0x08, 0x03);
        bad_correlation_length.extend_from_slice(&correlation_info(ID));
        bad_correlation_length[10] = 0x23;
        let mut trailing = neg_req(0x00, 0x03);
        trailing.push(0x00);
        let mut bad_length = neg_req(0x00, 0x03);
        bad_length[2] = 0x09;
        for (variable, err) in [
            (
                b"Cookie: mstshash=eltons".to_vec(),
                invalid("x224.cookie", "routing token or cookie without its CR LF"),
            ),
            (
                vec![0x02, 0x00, 0x08, 0x00, 0x03, 0x00, 0x00, 0x00],
                invalid("rdp_neg_req.type", "expected TYPE_RDP_NEG_REQ"),
            ),
            (bad_length, invalid("rdp_neg_req.length", "not 8")),
            (
                bad_correlation_type,
                invalid(
                    "rdp_neg_correlation_info.type",
                    "expected TYPE_RDP_CORRELATION_INFO",
                ),
            ),
            (
                bad_correlation_flags,
                invalid("rdp_neg_correlation_info.flags", "not 0"),
            ),
            (
                bad_correlation_length,
                invalid("rdp_neg_correlation_info.length", "not 36"),
            ),
            (
                trailing,
                invalid("x224.variable", "bytes after the negotiation request"),
            ),
        ] {
            assert_eq!(NegRequest::decode(&variable), Err(err), "{variable:02x?}");
        }
    }

    #[test]
    fn a_truncated_neg_request_is_a_decode_error() {
        let mut variable = neg_req(0x08, 0x0B);
        variable.extend_from_slice(&correlation_info(ID));
        for len in 1..variable.len() {
            assert!(
                matches!(
                    NegRequest::decode(&variable[..len]),
                    Err(DecodeError::NotEnoughBytes { .. })
                ),
                "a {len}-byte prefix decoded"
            );
        }
    }

    #[test]
    fn encode_neg_rsp_writes_the_flags_it_is_given() {
        assert_eq!(
            encode_neg_rsp(SecurityProtocol::HYBRID_EX, 0x1F),
            [0x02, 0x1F, 0x08, 0x00, 0x08, 0x00, 0x00, 0x00]
        );
    }

    #[test]
    fn encode_neg_failure_writes_flags_zero() {
        assert_eq!(
            encode_neg_failure(NegFailureCode::HYBRID_REQUIRED_BY_SERVER),
            [0x03, 0x00, 0x08, 0x00, 0x05, 0x00, 0x00, 0x00]
        );
    }

    #[test]
    fn neg_request_encodes_advertised_protocols() {
        let req = NegRequest::new(
            SecurityProtocol::SSL | SecurityProtocol::HYBRID | SecurityProtocol::HYBRID_EX,
        );
        assert_eq!(
            req.encode(),
            [
                0x01, // TYPE_RDP_NEG_REQ
                0x00, // flags
                0x08, 0x00, // length = 8 (little-endian)
                0x0B, 0x00, 0x00, 0x00, // requestedProtocols = SSL|HYBRID|HYBRID_EX (LE)
            ]
        );
    }
}
