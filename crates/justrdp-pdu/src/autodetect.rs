//! Network Characteristics Detection (`[MS-RDPBCGR]` 2.2.14): the RTT and bandwidth measure
//! requests a server sends on the MCS message channel, the responses a client answers with, and the
//! results the server then states. Each follows a basic security header, whose flag is
//! [`SEC_AUTODETECT_REQ`] on what the server sends and [`SEC_AUTODETECT_RSP`] on what the client
//! answers; the types here are what follows that header.
//!
//! [`SEC_AUTODETECT_REQ`]: crate::client_info::SEC_AUTODETECT_REQ
//! [`SEC_AUTODETECT_RSP`]: crate::client_info::SEC_AUTODETECT_RSP

use crate::cursor::ReadCursor;
use crate::error::{DecodeError, EncodeError};

const TYPE_ID_AUTODETECT_REQUEST: u8 = 0x00;
const TYPE_ID_AUTODETECT_RESPONSE: u8 = 0x01;
const RTT_REQUEST_AFTER_CONNECT: u16 = 0x0001;
const RTT_REQUEST_CONNECT_TIME: u16 = 0x1001;
const RTT_RESPONSE: u16 = 0x0000;
const BANDWIDTH_START_AFTER_CONNECT: u16 = 0x0014;
const BANDWIDTH_START_CONNECT_TIME: u16 = 0x1014;
const BANDWIDTH_PAYLOAD: u16 = 0x0002;
const BANDWIDTH_STOP_AFTER_CONNECT: u16 = 0x0429;
const BANDWIDTH_STOP_CONNECT_TIME: u16 = 0x002B;
const BANDWIDTH_RESULTS_AFTER_CONNECT: u16 = 0x000B;
const BANDWIDTH_RESULTS_CONNECT_TIME: u16 = 0x0003;
/// `headerLength` of a PDU that ends at its type.
const HEADER_LEN: u8 = 0x06;
/// `headerLength` of a request that carries a payload, whose `payloadLength` it counts.
const PAYLOAD_HEADER_LEN: u8 = 0x08;
const BANDWIDTH_RESULTS_LEN: u8 = 0x0E;
const CHARACTERISTICS_BASE_RTT: u16 = 0x0840;
const CHARACTERISTICS_BANDWIDTH: u16 = 0x0880;
const CHARACTERISTICS_BASE_RTT_AND_BANDWIDTH: u16 = 0x08C0;
/// `headerLength` of a Network Characteristics Result with two fields.
const TWO_CHARACTERISTICS_LEN: u8 = 0x0E;
/// `headerLength` of a Network Characteristics Result with three.
const THREE_CHARACTERISTICS_LEN: u8 = 0x12;

/// An auto-detect request (2.2.14.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutoDetectRequest<'a> {
    /// An RTT Measure Request.
    RttMeasure(RttMeasureRequest),
    /// A Bandwidth Measure Start.
    BandwidthMeasureStart(BandwidthMeasureStart),
    /// A Bandwidth Measure Payload.
    BandwidthMeasurePayload(BandwidthMeasurePayload<'a>),
    /// A Bandwidth Measure Stop.
    BandwidthMeasureStop(BandwidthMeasureStop<'a>),
    /// A Network Characteristics Result.
    NetworkCharacteristicsResult(NetworkCharacteristicsResult),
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

/// Bandwidth Measure Start (`RDP_BW_START`, 2.2.14.1.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BandwidthMeasureStart {
    /// `sequenceNumber`.
    pub sequence_number: u16,
    /// `requestType` 0x1014, whose measurement counts the Bandwidth Measure Payloads, rather than
    /// 0x0014, whose measurement counts every byte received.
    pub connect_time: bool,
}

/// Bandwidth Measure Payload (`RDP_BW_PAYLOAD`, 2.2.14.1.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BandwidthMeasurePayload<'a> {
    /// `sequenceNumber`.
    pub sequence_number: u16,
    /// `payload`.
    pub payload: &'a [u8],
}

/// Bandwidth Measure Stop (`RDP_BW_STOP`, 2.2.14.1.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BandwidthMeasureStop<'a> {
    /// `sequenceNumber`, which the results repeat.
    pub sequence_number: u16,
    /// `payload` of a `requestType` 0x002B, sent during the connect sequence, or `None` for 0x0429,
    /// sent after it.
    pub payload: Option<&'a [u8]>,
}

/// Network Characteristics Result (`RDP_NETCHAR_RESULTS`, 2.2.14.1.5): the round-trip time and
/// bandwidth of the connection, as the server states them. A server sends one of three forms: with
/// the base RTT, with the bandwidth, or with both, and the average RTT in each.
///
/// **The first one may be no measurement.** Windows Server 2019 and Windows 11 were seen to open with
/// a base RTT of 400, a bandwidth of 512 and an average RTT of 400 before they had measured
/// anything. Nothing in the message says so.
///
/// A time of 0 is a value the server sent, not one it left out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetworkCharacteristicsResult {
    /// `sequenceNumber`.
    pub sequence_number: u16,
    /// `baseRTT`, the lowest round-trip time detected, in milliseconds. `None` when the server did
    /// not send it.
    pub base_rtt_ms: Option<u32>,
    /// `bandwidth`, the current one, in kilobits per second. `None` when the server did not send it.
    pub bandwidth_kbps: Option<u32>,
    /// `averageRTT`, the current average round-trip time, in milliseconds.
    pub average_rtt_ms: u32,
}

/// Bandwidth Measure Results (`RDP_BW_RESULTS`, 2.2.14.2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BandwidthMeasureResults {
    /// `sequenceNumber` of the Stop it answers.
    pub sequence_number: u16,
    /// `responseType` 0x0003, which answers a connect-time Stop, rather than 0x000B.
    pub connect_time: bool,
    /// `timeDelta`, the milliseconds from the Start to the Stop.
    pub time_delta_ms: u32,
    /// `byteCount`, the bytes the measurement counted.
    pub byte_count: u32,
}

impl<'a> AutoDetectRequest<'a> {
    /// Decode a request. A `headerTypeId` other than 0 is an error, and so is a `headerLength` other
    /// than the one its type has, except on [`Self::Other`].
    pub fn decode(cur: &mut ReadCursor<'a>) -> Result<Self, DecodeError> {
        let (header_length, sequence_number, request_type) =
            read_header(cur, TYPE_ID_AUTODETECT_REQUEST)?;
        match request_type {
            RTT_REQUEST_AFTER_CONNECT | RTT_REQUEST_CONNECT_TIME => {
                expect_header_length(header_length, HEADER_LEN)?;
                Ok(Self::RttMeasure(RttMeasureRequest {
                    sequence_number,
                    connect_time: request_type == RTT_REQUEST_CONNECT_TIME,
                }))
            }
            BANDWIDTH_START_AFTER_CONNECT | BANDWIDTH_START_CONNECT_TIME => {
                expect_header_length(header_length, HEADER_LEN)?;
                Ok(Self::BandwidthMeasureStart(BandwidthMeasureStart {
                    sequence_number,
                    connect_time: request_type == BANDWIDTH_START_CONNECT_TIME,
                }))
            }
            BANDWIDTH_PAYLOAD => {
                expect_header_length(header_length, PAYLOAD_HEADER_LEN)?;
                Ok(Self::BandwidthMeasurePayload(BandwidthMeasurePayload {
                    sequence_number,
                    payload: payload(cur)?,
                }))
            }
            BANDWIDTH_STOP_CONNECT_TIME => {
                expect_header_length(header_length, PAYLOAD_HEADER_LEN)?;
                Ok(Self::BandwidthMeasureStop(BandwidthMeasureStop {
                    sequence_number,
                    payload: Some(payload(cur)?),
                }))
            }
            BANDWIDTH_STOP_AFTER_CONNECT => {
                expect_header_length(header_length, HEADER_LEN)?;
                Ok(Self::BandwidthMeasureStop(BandwidthMeasureStop {
                    sequence_number,
                    payload: None,
                }))
            }
            CHARACTERISTICS_BASE_RTT => {
                expect_header_length(header_length, TWO_CHARACTERISTICS_LEN)?;
                Ok(Self::NetworkCharacteristicsResult(
                    NetworkCharacteristicsResult {
                        sequence_number,
                        base_rtt_ms: Some(cur.read_u32_le()?),
                        bandwidth_kbps: None,
                        average_rtt_ms: cur.read_u32_le()?,
                    },
                ))
            }
            CHARACTERISTICS_BANDWIDTH => {
                expect_header_length(header_length, TWO_CHARACTERISTICS_LEN)?;
                Ok(Self::NetworkCharacteristicsResult(
                    NetworkCharacteristicsResult {
                        sequence_number,
                        base_rtt_ms: None,
                        bandwidth_kbps: Some(cur.read_u32_le()?),
                        average_rtt_ms: cur.read_u32_le()?,
                    },
                ))
            }
            CHARACTERISTICS_BASE_RTT_AND_BANDWIDTH => {
                expect_header_length(header_length, THREE_CHARACTERISTICS_LEN)?;
                Ok(Self::NetworkCharacteristicsResult(
                    NetworkCharacteristicsResult {
                        sequence_number,
                        base_rtt_ms: Some(cur.read_u32_le()?),
                        bandwidth_kbps: Some(cur.read_u32_le()?),
                        average_rtt_ms: cur.read_u32_le()?,
                    },
                ))
            }
            _ => Ok(Self::Other {
                sequence_number,
                request_type,
            }),
        }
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
        header(
            HEADER_LEN,
            TYPE_ID_AUTODETECT_REQUEST,
            self.sequence_number,
            request_type,
        )
    }
}

impl BandwidthMeasureStart {
    /// The request's bytes.
    pub fn encode(&self) -> [u8; 6] {
        let request_type = if self.connect_time {
            BANDWIDTH_START_CONNECT_TIME
        } else {
            BANDWIDTH_START_AFTER_CONNECT
        };
        header(
            HEADER_LEN,
            TYPE_ID_AUTODETECT_REQUEST,
            self.sequence_number,
            request_type,
        )
    }
}

impl BandwidthMeasurePayload<'_> {
    /// The request's bytes. A payload over 65535 bytes is refused.
    pub fn encode(&self) -> Result<Vec<u8>, EncodeError> {
        payload_pdu(self.sequence_number, BANDWIDTH_PAYLOAD, self.payload)
    }
}

impl BandwidthMeasureStop<'_> {
    /// The request's bytes. A payload that is empty, or over 65535 bytes, is refused.
    pub fn encode(&self) -> Result<Vec<u8>, EncodeError> {
        match self.payload {
            Some([]) => Err(EncodeError::InvalidField {
                field: "payload",
                reason: "empty on a connect-time Bandwidth Measure Stop",
            }),
            Some(payload) => {
                payload_pdu(self.sequence_number, BANDWIDTH_STOP_CONNECT_TIME, payload)
            }
            None => Ok(header(
                HEADER_LEN,
                TYPE_ID_AUTODETECT_REQUEST,
                self.sequence_number,
                BANDWIDTH_STOP_AFTER_CONNECT,
            )
            .to_vec()),
        }
    }
}

impl NetworkCharacteristicsResult {
    /// The result's bytes. One with neither a base RTT nor a bandwidth is refused: no form of the
    /// message carries the average RTT alone.
    pub fn encode(&self) -> Result<Vec<u8>, EncodeError> {
        let (header_length, request_type) = match (self.base_rtt_ms, self.bandwidth_kbps) {
            (Some(_), None) => (TWO_CHARACTERISTICS_LEN, CHARACTERISTICS_BASE_RTT),
            (None, Some(_)) => (TWO_CHARACTERISTICS_LEN, CHARACTERISTICS_BANDWIDTH),
            (Some(_), Some(_)) => (
                THREE_CHARACTERISTICS_LEN,
                CHARACTERISTICS_BASE_RTT_AND_BANDWIDTH,
            ),
            (None, None) => {
                return Err(EncodeError::InvalidField {
                    field: "requestType",
                    reason: "a Network Characteristics Result with neither a base RTT nor a bandwidth",
                });
            }
        };
        let mut out = header(
            header_length,
            TYPE_ID_AUTODETECT_REQUEST,
            self.sequence_number,
            request_type,
        )
        .to_vec();
        for value in [self.base_rtt_ms, self.bandwidth_kbps]
            .into_iter()
            .flatten()
        {
            out.extend_from_slice(&value.to_le_bytes());
        }
        out.extend_from_slice(&self.average_rtt_ms.to_le_bytes());
        Ok(out)
    }
}

impl RttMeasureResponse {
    /// Decode a response, as a relay host reads it (ADR-0021). A `headerTypeId` other than 1, a
    /// `headerLength` other than 6 and a `responseType` other than 0 are errors.
    pub fn decode(cur: &mut ReadCursor<'_>) -> Result<Self, DecodeError> {
        let (header_length, sequence_number, response_type) =
            read_header(cur, TYPE_ID_AUTODETECT_RESPONSE)?;
        if response_type != RTT_RESPONSE {
            return Err(DecodeError::InvalidField {
                field: "responseType",
                reason: "not an RTT Measure Response",
            });
        }
        expect_header_length(header_length, HEADER_LEN)?;
        Ok(Self { sequence_number })
    }

    /// The response's bytes.
    pub fn encode(&self) -> [u8; 6] {
        header(
            HEADER_LEN,
            TYPE_ID_AUTODETECT_RESPONSE,
            self.sequence_number,
            RTT_RESPONSE,
        )
    }
}

impl BandwidthMeasureResults {
    /// Decode the results, as a relay host reads them (ADR-0021). A `headerTypeId` other than 1, a
    /// `headerLength` other than 14 and a `responseType` other than 0x0003 and 0x000B are errors.
    pub fn decode(cur: &mut ReadCursor<'_>) -> Result<Self, DecodeError> {
        let (header_length, sequence_number, response_type) =
            read_header(cur, TYPE_ID_AUTODETECT_RESPONSE)?;
        let connect_time = match response_type {
            BANDWIDTH_RESULTS_CONNECT_TIME => true,
            BANDWIDTH_RESULTS_AFTER_CONNECT => false,
            _ => {
                return Err(DecodeError::InvalidField {
                    field: "responseType",
                    reason: "not a Bandwidth Measure Results",
                });
            }
        };
        expect_header_length(header_length, BANDWIDTH_RESULTS_LEN)?;
        Ok(Self {
            sequence_number,
            connect_time,
            time_delta_ms: cur.read_u32_le()?,
            byte_count: cur.read_u32_le()?,
        })
    }

    /// The results' bytes.
    pub fn encode(&self) -> [u8; 14] {
        let response_type = if self.connect_time {
            BANDWIDTH_RESULTS_CONNECT_TIME
        } else {
            BANDWIDTH_RESULTS_AFTER_CONNECT
        };
        let mut out = [0; 14];
        out[..6].copy_from_slice(&header(
            BANDWIDTH_RESULTS_LEN,
            TYPE_ID_AUTODETECT_RESPONSE,
            self.sequence_number,
            response_type,
        ));
        out[6..10].copy_from_slice(&self.time_delta_ms.to_le_bytes());
        out[10..].copy_from_slice(&self.byte_count.to_le_bytes());
        out
    }
}

/// `headerLength`, `sequenceNumber` and the type of a PDU whose `headerTypeId` is `type_id`.
fn read_header(cur: &mut ReadCursor<'_>, type_id: u8) -> Result<(u8, u16, u16), DecodeError> {
    let header_length = cur.read_u8()?;
    if cur.read_u8()? != type_id {
        return Err(DecodeError::InvalidField {
            field: "headerTypeId",
            reason: "not the auto-detect direction being read",
        });
    }
    Ok((header_length, cur.read_u16_le()?, cur.read_u16_le()?))
}

fn expect_header_length(header_length: u8, expected: u8) -> Result<(), DecodeError> {
    if header_length != expected {
        return Err(DecodeError::InvalidField {
            field: "headerLength",
            reason: "not the length of the auto-detect PDU's type",
        });
    }
    Ok(())
}

/// `payloadLength` and the payload it counts.
fn payload<'a>(cur: &mut ReadCursor<'a>) -> Result<&'a [u8], DecodeError> {
    let len = cur.read_u16_le()?;
    cur.read_slice(usize::from(len))
}

fn header(header_length: u8, type_id: u8, sequence_number: u16, pdu_type: u16) -> [u8; 6] {
    let [s0, s1] = sequence_number.to_le_bytes();
    let [t0, t1] = pdu_type.to_le_bytes();
    [header_length, type_id, s0, s1, t0, t1]
}

fn payload_pdu(
    sequence_number: u16,
    request_type: u16,
    payload: &[u8],
) -> Result<Vec<u8>, EncodeError> {
    let len = u16::try_from(payload.len()).map_err(|_| EncodeError::TooLong {
        field: "payload",
        len: payload.len(),
        max: usize::from(u16::MAX),
    })?;
    let mut out = Vec::with_capacity(usize::from(PAYLOAD_HEADER_LEN) + payload.len());
    out.extend_from_slice(&header(
        PAYLOAD_HEADER_LEN,
        TYPE_ID_AUTODETECT_REQUEST,
        sequence_number,
        request_type,
    ));
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn request(body: &[u8]) -> Result<AutoDetectRequest<'_>, DecodeError> {
        AutoDetectRequest::decode(&mut ReadCursor::new(body, "test request"))
    }

    fn response(body: &[u8]) -> Result<RttMeasureResponse, DecodeError> {
        RttMeasureResponse::decode(&mut ReadCursor::new(body, "test response"))
    }

    fn results(body: &[u8]) -> Result<BandwidthMeasureResults, DecodeError> {
        BandwidthMeasureResults::decode(&mut ReadCursor::new(body, "test results"))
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

    /// WS2019 and Windows 11 send the Start and the Stop that carry 0x0014 and 0x0429 (#770); the
    /// connect-time types and the Payload are 2.2.14.1.2 to 2.2.14.1.4's values.
    #[test]
    fn the_bandwidth_requests_are_these_bytes() {
        for (bytes, connect_time) in [
            ([0x06, 0x00, 0x00, 0x00, 0x14, 0x00], false),
            ([0x06, 0x00, 0x00, 0x00, 0x14, 0x10], true),
        ] {
            let start = BandwidthMeasureStart {
                sequence_number: 0,
                connect_time,
            };
            assert_eq!(
                request(&bytes),
                Ok(AutoDetectRequest::BandwidthMeasureStart(start))
            );
            assert_eq!(start.encode(), bytes);
        }
        let payload = BandwidthMeasurePayload {
            sequence_number: 0x1234,
            payload: &[0xAA, 0xBB, 0xCC],
        };
        let bytes = [
            0x08, 0x00, 0x34, 0x12, 0x02, 0x00, 0x03, 0x00, 0xAA, 0xBB, 0xCC,
        ];
        assert_eq!(
            request(&bytes),
            Ok(AutoDetectRequest::BandwidthMeasurePayload(payload))
        );
        assert_eq!(payload.encode().unwrap(), bytes);
        for (bytes, payload) in [
            (&[0x06, 0x00, 0x05, 0x00, 0x29, 0x04][..], None),
            (
                &[0x08, 0x00, 0x05, 0x00, 0x2B, 0x00, 0x02, 0x00, 0xAA, 0xBB],
                Some(&[0xAAu8, 0xBB][..]),
            ),
        ] {
            let stop = BandwidthMeasureStop {
                sequence_number: 5,
                payload,
            };
            assert_eq!(
                request(bytes),
                Ok(AutoDetectRequest::BandwidthMeasureStop(stop))
            );
            assert_eq!(stop.encode().unwrap(), bytes);
        }
    }

    /// 2.2.14.2.2: `responseType` 0x0003 for the connect sequence and 0x000B after it.
    #[test]
    fn the_bandwidth_results_are_these_bytes() {
        for (response_type, connect_time) in [(0x03, true), (0x0B, false)] {
            let measured = BandwidthMeasureResults {
                sequence_number: 0x1234,
                connect_time,
                time_delta_ms: 0x0102_0304,
                byte_count: 4882,
            };
            let bytes = [
                0x0E,
                0x01,
                0x34,
                0x12,
                response_type,
                0x00,
                0x04,
                0x03,
                0x02,
                0x01,
                0x12,
                0x13,
                0x00,
                0x00,
            ];
            assert_eq!(measured.encode(), bytes);
            assert_eq!(results(&bytes), Ok(measured));
        }
    }

    /// 2.2.14.1.5's three forms. The last is WS2019's first result, as captured (#771).
    #[test]
    fn the_network_characteristics_results_are_these_bytes() {
        for (bytes, base_rtt_ms, bandwidth_kbps, average_rtt_ms) in [
            (
                &[0x0E, 0x00, 0x34, 0x12, 0x40, 0x08, 3, 0, 0, 0, 7, 1, 0, 0][..],
                Some(3),
                None,
                263,
            ),
            (
                &[
                    0x0E, 0x00, 0x34, 0x12, 0x80, 0x08, 0x1C, 0x14, 0, 0, 9, 0, 0, 0,
                ],
                None,
                Some(5148),
                9,
            ),
            (
                &[
                    0x12, 0x00, 0x00, 0x00, 0xC0, 0x08, 0x90, 0x01, 0, 0, 0x00, 0x02, 0, 0, 0x90,
                    0x01, 0, 0,
                ],
                Some(400),
                Some(512),
                400,
            ),
        ] {
            let result = NetworkCharacteristicsResult {
                sequence_number: u16::from_le_bytes([bytes[2], bytes[3]]),
                base_rtt_ms,
                bandwidth_kbps,
                average_rtt_ms,
            };
            assert_eq!(result.encode().unwrap(), bytes);
            assert_eq!(
                request(bytes),
                Ok(AutoDetectRequest::NetworkCharacteristicsResult(result))
            );
        }
    }

    #[test]
    fn a_result_of_the_average_rtt_alone_is_not_written() {
        let result = NetworkCharacteristicsResult {
            sequence_number: 1,
            base_rtt_ms: None,
            bandwidth_kbps: None,
            average_rtt_ms: 5,
        };
        assert!(matches!(
            result.encode(),
            Err(EncodeError::InvalidField {
                field: "requestType",
                ..
            })
        ));
    }

    /// 2.2.14.1.4 wants a connect-time Stop's payload to be longer than zero: one that is not is
    /// read, since its answer needs nothing more, and is not written.
    #[test]
    fn an_empty_connect_time_stop_is_read_and_not_written() {
        let stop = BandwidthMeasureStop {
            sequence_number: 1,
            payload: Some(&[]),
        };
        assert_eq!(
            request(&[0x08, 0x00, 0x01, 0x00, 0x2B, 0x00, 0x00, 0x00]),
            Ok(AutoDetectRequest::BandwidthMeasureStop(stop))
        );
        assert!(matches!(
            stop.encode(),
            Err(EncodeError::InvalidField {
                field: "payload",
                ..
            })
        ));
    }

    #[test]
    fn a_payload_its_length_field_cannot_carry_is_refused() {
        let longest = vec![0; 0xFFFF];
        let too_long = vec![0; 0x1_0000];
        let refused = Err(EncodeError::TooLong {
            field: "payload",
            len: 0x1_0000,
            max: 0xFFFF,
        });
        let payload = |payload| BandwidthMeasurePayload {
            sequence_number: 0,
            payload,
        };
        assert!(payload(&longest).encode().is_ok());
        assert_eq!(payload(&too_long).encode(), refused);
        let stop = |payload| BandwidthMeasureStop {
            sequence_number: 0,
            payload: Some(payload),
        };
        assert!(stop(&longest).encode().is_ok());
        assert_eq!(stop(&too_long).encode(), refused);
    }

    /// The two types only a UDP transport carries (2.2.14.1.2, 2.2.14.1.4), and a Network
    /// Characteristics Result's bits without either optional field, which 2.2.14.1.5 does not name.
    #[test]
    fn another_request_type_is_named_and_its_body_left_unread() {
        for (bytes, request_type) in [
            ([0x06, 0x00, 0x00, 0x00, 0x14, 0x01], 0x0114),
            ([0x06, 0x00, 0x00, 0x00, 0x29, 0x06], 0x0629),
            ([0x0A, 0x00, 0x00, 0x00, 0x00, 0x08], 0x0800),
        ] {
            assert_eq!(
                request(&bytes),
                Ok(AutoDetectRequest::Other {
                    sequence_number: 0,
                    request_type,
                })
            );
        }
    }

    /// 2.2.14.1.1 to 2.2.14.1.5, 2.2.14.2.1 and 2.2.14.2.2 fix `headerLength` by the type,
    /// `headerTypeId` at 0 or 1 and each response's `responseType`.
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
        assert_eq!(request(&[8, 0, 1, 0, 0x14, 0x00]), "headerLength");
        assert_eq!(request(&[8, 0, 1, 0, 0x14, 0x10]), "headerLength");
        assert_eq!(request(&[6, 0, 1, 0, 0x02, 0x00, 0, 0]), "headerLength");
        assert_eq!(request(&[6, 0, 1, 0, 0x2B, 0x00, 1, 0, 0]), "headerLength");
        assert_eq!(request(&[8, 0, 1, 0, 0x29, 0x04]), "headerLength");
        for (header_length, request_type) in [(0x12, 0x40), (0x12, 0x80), (0x0E, 0xC0)] {
            let bytes = [&[header_length, 0, 1, 0, request_type, 0x08][..], &[0; 12]].concat();
            assert_eq!(request(&bytes), "headerLength", "{request_type:#x}");
        }
        let results = |head: [u8; 6]| {
            let bytes = [&head[..], &[0; 8]].concat();
            field(results(&bytes).map(drop))
        };
        assert_eq!(results([0x0E, 0, 1, 0, 3, 0]), "headerTypeId");
        assert_eq!(results([0x06, 1, 1, 0, 3, 0]), "headerLength");
        assert_eq!(results([0x0E, 1, 1, 0, 0, 0]), "responseType");
    }

    #[test]
    fn a_payload_shorter_than_its_length_is_refused() {
        for request_type in [0x02, 0x2B] {
            assert_eq!(
                request(&[8, 0, 1, 0, request_type, 0, 3, 0, 0xAA, 0xBB]),
                Err(DecodeError::NotEnoughBytes {
                    context: "test request",
                    needed: 3,
                    got: 2,
                })
            );
        }
    }

    #[test]
    fn a_network_characteristics_result_cut_short_is_refused() {
        for (header_length, request_type) in [(0x0E, 0x40), (0x0E, 0x80), (0x12, 0xC0)] {
            let whole = [&[header_length, 0, 1, 0, request_type, 0x08][..], &[0; 12]].concat();
            let whole = &whole[..usize::from(header_length)];
            assert!(request(whole).is_ok(), "{request_type:#x}");
            for len in 0..whole.len() {
                assert!(
                    matches!(
                        request(&whole[..len]),
                        Err(DecodeError::NotEnoughBytes { .. })
                    ),
                    "{request_type:#x} cut to {len}"
                );
            }
        }
    }

    proptest! {
        // ADR-0008. The fixed fields are weighted onto the values that pass, so the reads after
        // them are reached.
        #![proptest_config(ProptestConfig::with_cases(2048))]
        #[test]
        fn decode_never_panics_on_arbitrary_input(
            header_length in prop_oneof![6 => prop::sample::select(vec![6u8, 8, 14, 18]), 1 => any::<u8>()],
            type_id in prop_oneof![3 => 0u8..=1, 1 => any::<u8>()],
            sequence_number in any::<[u8; 2]>(),
            pdu_type in prop_oneof![
                6 => prop::sample::select(vec![
                    0x0001u16, 0x1001, 0x0014, 0x1014, 0x0002, 0x002B, 0x0429, 0x0000, 0x0003, 0x000B,
                    0x0840, 0x0880, 0x08C0,
                ]),
                1 => any::<u16>(),
            ],
            rest in proptest::collection::vec(prop_oneof![1 => Just(0u8), 1 => any::<u8>()], 0..=28),
            keep in 0usize..=34,
        ) {
            let mut body = vec![header_length, type_id];
            body.extend_from_slice(&sequence_number);
            body.extend_from_slice(&pdu_type.to_le_bytes());
            body.extend_from_slice(&rest);
            body.truncate(keep);
            let _ = request(&body);
            let _ = response(&body);
            let _ = results(&body);
        }

        #[test]
        fn the_rtt_pdus_round_trip(sequence_number in any::<u16>(), connect_time in any::<bool>()) {
            let asked = RttMeasureRequest { sequence_number, connect_time };
            let bytes = asked.encode();
            prop_assert_eq!(request(&bytes), Ok(AutoDetectRequest::RttMeasure(asked)));
            let answer = RttMeasureResponse { sequence_number };
            prop_assert_eq!(response(&answer.encode()), Ok(answer));
        }

        #[test]
        fn the_bandwidth_pdus_round_trip(
            sequence_number in any::<u16>(),
            connect_time in any::<bool>(),
            payload in proptest::collection::vec(any::<u8>(), 1..=64),
            (time_delta_ms, byte_count) in any::<(u32, u32)>(),
        ) {
            let start = BandwidthMeasureStart { sequence_number, connect_time };
            let bytes = start.encode();
            prop_assert_eq!(request(&bytes), Ok(AutoDetectRequest::BandwidthMeasureStart(start)));
            let load = BandwidthMeasurePayload { sequence_number, payload: &payload };
            let bytes = load.encode().unwrap();
            prop_assert_eq!(request(&bytes), Ok(AutoDetectRequest::BandwidthMeasurePayload(load)));
            let stop = BandwidthMeasureStop {
                sequence_number,
                payload: connect_time.then_some(&payload[..]),
            };
            let bytes = stop.encode().unwrap();
            prop_assert_eq!(request(&bytes), Ok(AutoDetectRequest::BandwidthMeasureStop(stop)));
            let measured = BandwidthMeasureResults {
                sequence_number,
                connect_time,
                time_delta_ms,
                byte_count,
            };
            prop_assert_eq!(results(&measured.encode()), Ok(measured));
        }

        #[test]
        fn a_network_characteristics_result_round_trips(
            sequence_number in any::<u16>(),
            (base_rtt_ms, bandwidth_kbps) in any::<(Option<u32>, Option<u32>)>()
                .prop_filter("a form of the message", |fields| *fields != (None, None)),
            average_rtt_ms in any::<u32>(),
        ) {
            let result = NetworkCharacteristicsResult {
                sequence_number,
                base_rtt_ms,
                bandwidth_kbps,
                average_rtt_ms,
            };
            let bytes = result.encode().unwrap();
            prop_assert_eq!(
                request(&bytes),
                Ok(AutoDetectRequest::NetworkCharacteristicsResult(result))
            );
        }
    }
}
