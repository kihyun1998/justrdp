//! Network Characteristics Detection (`[MS-RDPBCGR]` 2.2.14): the RTT Measure Request a server
//! sends on the MCS message channel and the RTT Measure Response a client answers with. Each
//! follows a basic security header, whose flag is [`SEC_AUTODETECT_REQ`] on a request and
//! [`SEC_AUTODETECT_RSP`] on a response; the types here are what follows that header.
//!
//! [`SEC_AUTODETECT_REQ`]: crate::client_info::SEC_AUTODETECT_REQ
//! [`SEC_AUTODETECT_RSP`]: crate::client_info::SEC_AUTODETECT_RSP

use crate::cursor::ReadCursor;
use crate::error::DecodeError;

const TYPE_ID_AUTODETECT_REQUEST: u8 = 0x00;
const TYPE_ID_AUTODETECT_RESPONSE: u8 = 0x01;
const RTT_REQUEST_AFTER_CONNECT: u16 = 0x0001;
const RTT_REQUEST_CONNECT_TIME: u16 = 0x1001;
const RTT_RESPONSE: u16 = 0x0000;
const RTT_HEADER_LEN: u8 = 0x06;

/// An auto-detect request (2.2.14.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutoDetectRequest {
    /// An RTT Measure Request.
    RttMeasure(RttMeasureRequest),
    /// Another request type, whose fields after `requestType` are not read.
    Other {
        /// `sequenceNumber`.
        sequence_number: u16,
        /// `requestType`.
        request_type: u16,
    },
}

/// RTT Measure Request (`RDP_RTT_REQUEST`, 2.2.14.1.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RttMeasureRequest {
    /// `sequenceNumber`, which the response repeats.
    pub sequence_number: u16,
    /// `requestType` 0x1001, sent during the connect sequence, rather than 0x0001, sent after it.
    pub connect_time: bool,
}

/// RTT Measure Response (`RDP_RTT_RESPONSE`, 2.2.14.2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RttMeasureResponse {
    /// `sequenceNumber` of the request it answers.
    pub sequence_number: u16,
}

impl AutoDetectRequest {
    /// Decode a request. A `headerTypeId` other than 0, and an RTT Measure Request whose
    /// `headerLength` is not 6, are errors.
    pub fn decode(cur: &mut ReadCursor<'_>) -> Result<Self, DecodeError> {
        let header_length = cur.read_u8()?;
        type_id(cur, TYPE_ID_AUTODETECT_REQUEST)?;
        let sequence_number = cur.read_u16_le()?;
        let request_type = cur.read_u16_le()?;
        let connect_time = match request_type {
            RTT_REQUEST_AFTER_CONNECT => false,
            RTT_REQUEST_CONNECT_TIME => true,
            _ => {
                return Ok(Self::Other {
                    sequence_number,
                    request_type,
                });
            }
        };
        rtt_header_length(header_length)?;
        Ok(Self::RttMeasure(RttMeasureRequest {
            sequence_number,
            connect_time,
        }))
    }
}

impl RttMeasureRequest {
    /// The request's bytes.
    pub fn encode(&self) -> [u8; 6] {
        let request_type = if self.connect_time {
            RTT_REQUEST_CONNECT_TIME
        } else {
            RTT_REQUEST_AFTER_CONNECT
        };
        rtt_pdu(
            TYPE_ID_AUTODETECT_REQUEST,
            self.sequence_number,
            request_type,
        )
    }
}

impl RttMeasureResponse {
    /// Decode a response, as a relay host reads it (ADR-0021). A `headerTypeId` other than 1, a
    /// `headerLength` other than 6 and a `responseType` other than 0 are errors.
    pub fn decode(cur: &mut ReadCursor<'_>) -> Result<Self, DecodeError> {
        let header_length = cur.read_u8()?;
        type_id(cur, TYPE_ID_AUTODETECT_RESPONSE)?;
        let sequence_number = cur.read_u16_le()?;
        if cur.read_u16_le()? != RTT_RESPONSE {
            return Err(DecodeError::InvalidField {
                field: "responseType",
                reason: "not an RTT Measure Response",
            });
        }
        rtt_header_length(header_length)?;
        Ok(Self { sequence_number })
    }

    /// The response's bytes.
    pub fn encode(&self) -> [u8; 6] {
        rtt_pdu(
            TYPE_ID_AUTODETECT_RESPONSE,
            self.sequence_number,
            RTT_RESPONSE,
        )
    }
}

fn type_id(cur: &mut ReadCursor<'_>, expected: u8) -> Result<(), DecodeError> {
    if cur.read_u8()? != expected {
        return Err(DecodeError::InvalidField {
            field: "headerTypeId",
            reason: "not the auto-detect direction being read",
        });
    }
    Ok(())
}

fn rtt_header_length(header_length: u8) -> Result<(), DecodeError> {
    if header_length != RTT_HEADER_LEN {
        return Err(DecodeError::InvalidField {
            field: "headerLength",
            reason: "not 6 on an RTT measure PDU",
        });
    }
    Ok(())
}

fn rtt_pdu(type_id: u8, sequence_number: u16, pdu_type: u16) -> [u8; 6] {
    let [s0, s1] = sequence_number.to_le_bytes();
    let [t0, t1] = pdu_type.to_le_bytes();
    [RTT_HEADER_LEN, type_id, s0, s1, t0, t1]
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn request(body: &[u8]) -> Result<AutoDetectRequest, DecodeError> {
        AutoDetectRequest::decode(&mut ReadCursor::new(body, "test request"))
    }

    fn response(body: &[u8]) -> Result<RttMeasureResponse, DecodeError> {
        RttMeasureResponse::decode(&mut ReadCursor::new(body, "test response"))
    }

    /// WS2019 and Windows 11 send the first request, and FreeRDP 3.33.1 answers with the response
    /// but for its sequence number (#770); 0x1001 is 2.2.14.1.1's value for the connect sequence.
    #[test]
    fn the_rtt_pdus_are_these_bytes() {
        for (bytes, expected) in [
            (
                [0x06, 0x00, 0x01, 0x00, 0x01, 0x00],
                RttMeasureRequest {
                    sequence_number: 1,
                    connect_time: false,
                },
            ),
            (
                [0x06, 0x00, 0x34, 0x12, 0x01, 0x10],
                RttMeasureRequest {
                    sequence_number: 0x1234,
                    connect_time: true,
                },
            ),
        ] {
            assert_eq!(request(&bytes), Ok(AutoDetectRequest::RttMeasure(expected)));
            assert_eq!(expected.encode(), bytes);
        }
        let answer = RttMeasureResponse {
            sequence_number: 0x1234,
        };
        assert_eq!(answer.encode(), [0x06, 0x01, 0x34, 0x12, 0x00, 0x00]);
        assert_eq!(response(&answer.encode()), Ok(answer));
    }

    /// Request types WS2019 sends in a session (#770): a Bandwidth Measure Start and Stop, and a
    /// Network Characteristics Result, whose two fields here are made up and left unread.
    #[test]
    fn another_request_type_is_named_and_its_body_left_unread() {
        for (bytes, request_type) in [
            (&[0x06, 0x00, 0x00, 0x00, 0x14, 0x00][..], 0x0014),
            (&[0x06, 0x00, 0x00, 0x00, 0x29, 0x04], 0x0429),
            (
                &[0x0E, 0x00, 0x00, 0x00, 0x40, 0x08, 1, 0, 0, 0, 1, 0, 0, 0],
                0x0840,
            ),
        ] {
            assert_eq!(
                request(bytes),
                Ok(AutoDetectRequest::Other {
                    sequence_number: 0,
                    request_type,
                })
            );
        }
    }

    /// 2.2.14.1.1 and 2.2.14.2.1 fix `headerLength` at 6, `headerTypeId` at 0 or 1 and the
    /// response's `responseType` at 0.
    #[test]
    fn a_field_outside_what_the_section_allows_is_refused() {
        let field = |result: Result<(), DecodeError>| match result {
            Err(DecodeError::InvalidField { field, .. }) => field,
            other => panic!("{other:?}"),
        };
        let request = |bytes: &[u8]| field(request(bytes).map(drop));
        let response = |bytes: &[u8]| field(response(bytes).map(drop));
        assert_eq!(request(&[6, 1, 1, 0, 1, 0]), "headerTypeId");
        assert_eq!(request(&[8, 0, 1, 0, 1, 0]), "headerLength");
        assert_eq!(request(&[8, 0, 1, 0, 1, 0x10]), "headerLength");
        assert_eq!(response(&[6, 0, 1, 0, 0, 0]), "headerTypeId");
        assert_eq!(response(&[8, 1, 1, 0, 0, 0]), "headerLength");
        assert_eq!(response(&[6, 1, 1, 0, 3, 0]), "responseType");
    }

    proptest! {
        // ADR-0008. The fixed fields are weighted onto the values that pass, so the reads after
        // them are reached.
        #![proptest_config(ProptestConfig::with_cases(2048))]
        #[test]
        fn decode_never_panics_on_arbitrary_input(
            header_length in prop_oneof![3 => Just(6u8), 1 => any::<u8>()],
            type_id in prop_oneof![3 => 0u8..=1, 1 => any::<u8>()],
            rest in proptest::collection::vec(any::<u8>(), 0..=32),
            keep in 0usize..=34,
        ) {
            let mut body = vec![header_length, type_id];
            body.extend_from_slice(&rest);
            body.truncate(keep);
            let _ = request(&body);
            let _ = response(&body);
        }

        #[test]
        fn the_rtt_pdus_round_trip(sequence_number in any::<u16>(), connect_time in any::<bool>()) {
            let asked = RttMeasureRequest { sequence_number, connect_time };
            prop_assert_eq!(request(&asked.encode()), Ok(AutoDetectRequest::RttMeasure(asked)));
            let answer = RttMeasureResponse { sequence_number };
            prop_assert_eq!(response(&answer.encode()), Ok(answer));
        }
    }
}
