//! Location virtual channel PDUs (MS-RDPEL), carried over the dynamic channel [`CHANNEL_NAME`].
//! Every PDU opens with a `pduType` and a `pduLength` that counts the whole PDU (2.2.1.3), and
//! multi-byte fields are little-endian.
//!
//! The server speaks first with its Server Ready PDU; the client answers Client Ready, and from
//! then on sends the position ([`encode_base_location3d`]).

use crate::cursor::ReadCursor;
use crate::error::{DecodeError, EncodeError};

/// The dynamic channel name (2.1).
pub const CHANNEL_NAME: &str = "Microsoft::Windows::RDS::Location";

/// `PDUTYPE_SERVER_READY`, the Server Ready PDU (2.2.2.1).
pub const PDUTYPE_SERVER_READY: u16 = 0x0001;
/// `PDUTYPE_CLIENT_READY`, the Client Ready PDU (2.2.2.2).
pub const PDUTYPE_CLIENT_READY: u16 = 0x0002;
/// `PDUTYPE_BASE_LOCATION3D`, the Base Location 3D PDU (2.2.2.3).
pub const PDUTYPE_BASE_LOCATION3D: u16 = 0x0003;

/// `RDPLOCATION_PROTOCOL_VERSION_100`: latitude, longitude and altitude (2.2.2.1).
pub const PROTOCOL_VERSION_100: u32 = 0x0001_0000;
/// `RDPLOCATION_PROTOCOL_VERSION_200`: adds speed, heading, horizontal accuracy and source.
pub const PROTOCOL_VERSION_200: u32 = 0x0002_0000;

const HEADER_SIZE: usize = 6;

const FOUR_BYTE_SIGNED_INTEGER_MAX: u32 = 0x1FFF_FFFF;
const FOUR_BYTE_FLOAT_MAX: f64 = 0x3FF_FFFF as f64;
const FOUR_BYTE_FLOAT_MAX_EXPONENT: u8 = 7;

/// A message the server sends on the location channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerPdu {
    /// The server is ready, and speaks this `protocolVersion` (2.2.2.1). The optional `flags`
    /// are not read: the protocol defines none.
    Ready {
        /// The `protocolVersion` field.
        protocol_version: u32,
    },
    /// A `pduType` the server does not send.
    Unknown {
        /// The `pduType` field.
        pdu_type: u16,
    },
}

impl ServerPdu {
    /// Decode one channel message. Its body ends at `pduLength`, which must cover the header and
    /// lie within the message; it is not read for an unknown `pduType` (3.1.5.1).
    pub fn decode(message: &[u8]) -> Result<Self, DecodeError> {
        let mut cur = ReadCursor::new(message, "RDPLOCATION_HEADER");
        let pdu_type = cur.read_u16_le()?;
        let length = cur.read_u32_le()? as usize;
        if pdu_type != PDUTYPE_SERVER_READY {
            return Ok(ServerPdu::Unknown { pdu_type });
        }
        let body = message
            .get(HEADER_SIZE..length)
            .ok_or(DecodeError::InvalidField {
                field: "RDPLOCATION_HEADER.pduLength",
                reason: "it does not cover the header or exceeds the message",
            })?;
        let mut body = ReadCursor::new(body, "RDPLOCATION_SERVER_READY_PDU");
        Ok(ServerPdu::Ready {
            protocol_version: body.read_u32_le()?,
        })
    }
}

/// Where a position came from: the `source` field (2.2.2.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LocationSource {
    /// `LOCATIONSOURCE_IP`: the IP address.
    Ip,
    /// `LOCATIONSOURCE_WIFI`.
    WiFi,
    /// `LOCATIONSOURCE_CELL`: the cellular network.
    Cellular,
    /// `LOCATIONSOURCE_GNSS`: a satellite navigation system, such as GPS.
    Gnss,
}

impl LocationSource {
    /// The `source` field value.
    pub fn to_wire(self) -> u8 {
        match self {
            Self::Ip => 0x00,
            Self::WiFi => 0x01,
            Self::Cellular => 0x02,
            Self::Gnss => 0x03,
        }
    }
}

/// The part of a position only a version 2 server takes. The four fields travel together: each
/// one present requires the next (2.2.2.3), and a reader tells which are present only by position.
/// A device that knows its accuracy and not its speed or heading gives 0 for those.
///
/// Its `Debug` prints no value.
#[derive(Clone, Copy, PartialEq)]
pub struct PositionDetails {
    /// The speed in metres per second, 0 to 67,108,863.
    pub speed: f64,
    /// The heading in degrees, 0 to 360.
    pub heading: f64,
    /// The horizontal accuracy in metres, 0 to 67,108,863.
    pub horizontal_accuracy: f64,
    /// What the position was determined from.
    pub source: LocationSource,
}

/// A position of the client device (2.2.2.3).
///
/// Its `Debug` prints no value, so logging it does not disclose where the device is.
#[derive(Clone, Copy, PartialEq)]
pub struct Position {
    /// The latitude in degrees, -90 to 90. Five decimals reach the wire, and more below 67.
    pub latitude: f64,
    /// The longitude in degrees, -180 to 180. Five decimals reach the wire, and more below 67.
    pub longitude: f64,
    /// The altitude in metres, -536,870,911 to 536,870,911.
    pub altitude: i32,
    /// Speed, heading, horizontal accuracy and source, for a version 2 server.
    pub details: Option<PositionDetails>,
}

impl core::fmt::Debug for PositionDetails {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PositionDetails").finish_non_exhaustive()
    }
}

impl core::fmt::Debug for Position {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Position").finish_non_exhaustive()
    }
}

fn encode_pdu(pdu_type: u16, body: &[u8]) -> Vec<u8> {
    let len = HEADER_SIZE + body.len();
    let mut out = Vec::with_capacity(len);
    out.extend_from_slice(&pdu_type.to_le_bytes());
    let pdu_length = u32::try_from(len).expect("a body is at most 25 bytes");
    out.extend_from_slice(&pdu_length.to_le_bytes());
    out.extend_from_slice(body);
    out
}

/// The Client Ready PDU (2.2.2.2), with a `flags` field of zero.
pub fn encode_client_ready(protocol_version: u32) -> Vec<u8> {
    let mut body = protocol_version.to_le_bytes().to_vec();
    body.extend_from_slice(&0u32.to_le_bytes());
    encode_pdu(PDUTYPE_CLIENT_READY, &body)
}

fn push_packed(out: &mut Vec<u8>, sign_and_exponent: u8, magnitude: u32, first_byte_bits: u32) {
    let extra = (0..3u8)
        .find(|&extra| magnitude >> (first_byte_bits + 8 * u32::from(extra)) == 0)
        .unwrap_or(3);
    let bytes = magnitude.to_be_bytes();
    let first = 3 - usize::from(extra);
    out.push(extra << 6 | sign_and_exponent | bytes[first]);
    out.extend_from_slice(&bytes[first + 1..]);
}

fn push_signed_integer(
    out: &mut Vec<u8>,
    field: &'static str,
    value: i32,
) -> Result<(), EncodeError> {
    let magnitude = value.unsigned_abs();
    if magnitude > FOUR_BYTE_SIGNED_INTEGER_MAX {
        return Err(EncodeError::InvalidField {
            field,
            reason: "its magnitude takes more than 29 bits",
        });
    }
    push_packed(out, u8::from(value < 0) << 5, magnitude, 5);
    Ok(())
}

fn push_float(
    out: &mut Vec<u8>,
    field: &'static str,
    value: f64,
    range: core::ops::RangeInclusive<f64>,
) -> Result<(), EncodeError> {
    if !range.contains(&value) {
        return Err(EncodeError::InvalidField {
            field,
            reason: "it is not a number in the field's range",
        });
    }
    let scaled = |exponent: u8| (value.abs() * 10f64.powi(i32::from(exponent))).round();
    let mut exponent = FOUR_BYTE_FLOAT_MAX_EXPONENT;
    while exponent > 0 && scaled(exponent) > FOUR_BYTE_FLOAT_MAX {
        exponent -= 1;
    }
    #[expect(
        clippy::cast_possible_truncation,
        reason = "the range and the loop hold it to FOUR_BYTE_FLOAT_MAX, 26 bits, and it is rounded"
    )]
    let mut magnitude = scaled(exponent) as u32;
    while exponent > 0 && magnitude.is_multiple_of(10) {
        magnitude /= 10;
        exponent -= 1;
    }
    let negative = value < 0.0 && magnitude != 0;
    push_packed(out, u8::from(negative) << 5 | exponent << 2, magnitude, 2);
    Ok(())
}

/// The Base Location 3D PDU (2.2.2.3) for `position`, each number rounded to the nearest one its
/// field can carry.
///
/// Refused with [`EncodeError::InvalidField`], which names the field and not its value, when a
/// number is not finite or lies outside the range its field documents.
pub fn encode_base_location3d(position: &Position) -> Result<Vec<u8>, EncodeError> {
    let mut body = Vec::with_capacity(25);
    push_float(&mut body, "latitude", position.latitude, -90.0..=90.0)?;
    push_float(&mut body, "longitude", position.longitude, -180.0..=180.0)?;
    push_signed_integer(&mut body, "altitude", position.altitude)?;
    if let Some(details) = &position.details {
        push_float(&mut body, "speed", details.speed, 0.0..=FOUR_BYTE_FLOAT_MAX)?;
        push_float(&mut body, "heading", details.heading, 0.0..=360.0)?;
        push_float(
            &mut body,
            "horizontalAccuracy",
            details.horizontal_accuracy,
            0.0..=FOUR_BYTE_FLOAT_MAX,
        )?;
        body.push(details.source.to_wire());
    }
    Ok(encode_pdu(PDUTYPE_BASE_LOCATION3D, &body))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn hex(s: &str) -> Vec<u8> {
        s.split_ascii_whitespace()
            .map(|byte| u8::from_str_radix(byte, 16).unwrap())
            .collect()
    }

    #[test]
    fn a_server_ready_pdu_gives_its_version_with_or_without_flags() {
        for (message, protocol_version) in [
            ("01 00 0a 00 00 00 00 00 01 00", PROTOCOL_VERSION_100),
            ("01 00 0a 00 00 00 00 00 02 00", PROTOCOL_VERSION_200),
            (
                "01 00 0e 00 00 00 00 00 02 00 00 00 00 00",
                PROTOCOL_VERSION_200,
            ),
        ] {
            assert_eq!(
                ServerPdu::decode(&hex(message)),
                Ok(ServerPdu::Ready { protocol_version }),
                "{message}"
            );
        }
    }

    #[test]
    fn a_pdu_type_the_server_does_not_send_is_unknown_whatever_its_length() {
        for (message, pdu_type) in [
            ("02 00 0a 00 00 00 00 00 02 00", PDUTYPE_CLIENT_READY),
            ("03 00 ff ff ff ff", PDUTYPE_BASE_LOCATION3D),
            ("00 00 00 00 00 00", 0),
        ] {
            assert_eq!(
                ServerPdu::decode(&hex(message)),
                Ok(ServerPdu::Unknown { pdu_type }),
                "{message}"
            );
        }
    }

    #[test]
    fn a_server_ready_pdu_ends_at_its_length() {
        for inconsistent in [
            "01 00 05 00 00 00 00 00 02 00",
            "01 00 0b 00 00 00 00 00 02 00",
            "01 00 ff ff ff ff 00 00 02 00",
        ] {
            assert!(
                matches!(
                    ServerPdu::decode(&hex(inconsistent)),
                    Err(DecodeError::InvalidField { .. })
                ),
                "{inconsistent}"
            );
        }
        for short in [
            "01 00 06 00 00 00 00 00 02 00",
            "01 00 09 00 00 00 00 00 02 00",
            "01 00 0a",
        ] {
            assert!(
                matches!(
                    ServerPdu::decode(&hex(short)),
                    Err(DecodeError::NotEnoughBytes { .. })
                ),
                "{short}"
            );
        }
        assert_eq!(
            ServerPdu::decode(&hex("01 00 0a 00 00 00 00 00 02 00 aa bb")),
            Ok(ServerPdu::Ready {
                protocol_version: PROTOCOL_VERSION_200
            })
        );
    }

    #[test]
    fn a_client_ready_pdu_carries_the_version_and_no_flag() {
        assert_eq!(
            encode_client_ready(PROTOCOL_VERSION_200),
            hex("02 00 0e 00 00 00 00 00 02 00 00 00 00 00")
        );
    }

    const POINT_NEMO: Position = Position {
        latitude: -48.8767,
        longitude: -123.3933,
        altitude: 1234,
        details: None,
    };

    #[test]
    fn a_position_is_latitude_longitude_and_altitude() {
        assert_eq!(
            encode_base_location3d(&POINT_NEMO),
            Ok(hex("03 00 10 00 00 00 f0 07 75 3f f0 12 d4 0d 44 d2"))
        );
    }

    fn at(latitude: f64, longitude: f64, altitude: i32) -> Position {
        Position {
            latitude,
            longitude,
            altitude,
            details: None,
        }
    }

    #[test]
    fn a_number_keeps_the_decimals_its_field_can_carry() {
        for (value, bytes) in [
            (0.0, "00"),
            (-0.0, "00"),
            (-0.000_000_01, "00"),
            (2.0, "02"),
            (1.999_999_99, "02"),
            (1.5, "44 0f"),
            (12.345, "8c 30 39"),
            (0.123_456_7, "dc 12 d6 87"),
            (-0.123_456_74, "fc 12 d6 87"),
            (67.108_863, "db ff ff ff"),
            (67.108_863_6, "d4 66 66 66"),
            (89.123_456, "d4 87 fd da"),
        ] {
            let message = encode_base_location3d(&at(value, 0.0, 0)).unwrap();
            assert_eq!(message[6..message.len() - 2], hex(bytes), "{value}");
        }
        let message = encode_base_location3d(&at(0.0, -123.456_789, 0)).unwrap();
        assert_eq!(message[7..11], hex("f4 bc 61 4f"));
    }

    #[test]
    fn an_altitude_takes_as_many_bytes_as_it_needs() {
        for (altitude, bytes) in [
            (0, "00"),
            (-1, "21"),
            (31, "1f"),
            (32, "40 20"),
            (0x1FFF, "5f ff"),
            (0x2000, "80 20 00"),
            (0x1F_FFFF, "9f ff ff"),
            (0x20_0000, "c0 20 00 00"),
            (0x1FFF_FFFF, "df ff ff ff"),
            (-0x1FFF_FFFF, "ff ff ff ff"),
        ] {
            let message = encode_base_location3d(&at(0.0, 0.0, altitude)).unwrap();
            assert_eq!(message[8..], hex(bytes), "{altitude}");
        }
    }

    #[test]
    fn the_details_follow_the_altitude_in_order() {
        for (source, last) in [
            (LocationSource::Ip, 0),
            (LocationSource::WiFi, 1),
            (LocationSource::Cellular, 2),
            (LocationSource::Gnss, 3),
        ] {
            let position = Position {
                details: Some(PositionDetails {
                    speed: 1.5,
                    heading: 270.0,
                    horizontal_accuracy: 25.0,
                    source,
                }),
                ..POINT_NEMO
            };
            let mut expected =
                hex("03 00 17 00 00 00 f0 07 75 3f f0 12 d4 0d 44 d2 44 0f 41 0e 40 19");
            expected.push(last);
            assert_eq!(encode_base_location3d(&position), Ok(expected));
        }
    }

    fn refused_field(position: &Position) -> Option<&'static str> {
        match encode_base_location3d(position) {
            Err(EncodeError::InvalidField { field, .. }) => Some(field),
            Err(other) => panic!("{other:?}"),
            Ok(_) => None,
        }
    }

    fn moving(speed: f64, heading: f64, horizontal_accuracy: f64) -> Position {
        Position {
            details: Some(PositionDetails {
                speed,
                heading,
                horizontal_accuracy,
                source: LocationSource::Gnss,
            }),
            ..POINT_NEMO
        }
    }

    fn takes_only(field: &str, min: f64, max: f64, position: fn(f64) -> Position) {
        for taken in [min, max] {
            assert_eq!(refused_field(&position(taken)), None, "{field} {taken}");
        }
        for refused in [
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
            min - 0.001,
            max + 0.001,
        ] {
            assert_eq!(
                refused_field(&position(refused)),
                Some(field),
                "{field} {refused}"
            );
        }
    }

    #[test]
    fn a_number_outside_its_range_is_refused_by_name() {
        takes_only("latitude", -90.0, 90.0, |v| at(v, 0.0, 0));
        takes_only("longitude", -180.0, 180.0, |v| at(0.0, v, 0));
        takes_only("speed", 0.0, 67_108_863.0, |v| moving(v, 0.0, 0.0));
        takes_only("heading", 0.0, 360.0, |v| moving(0.0, v, 0.0));
        takes_only("horizontalAccuracy", 0.0, 67_108_863.0, |v| {
            moving(0.0, 0.0, v)
        });
        for altitude in [0x2000_0000, -0x2000_0000, i32::MAX, i32::MIN] {
            assert_eq!(refused_field(&at(0.0, 0.0, altitude)), Some("altitude"));
        }
    }

    #[test]
    fn a_debug_print_holds_no_coordinate() {
        let position = moving(1.5, 270.0, 25.0);
        assert_eq!(format!("{position:?}"), "Position { .. }");
        assert_eq!(
            format!("{:?}", position.details),
            "Some(PositionDetails { .. })"
        );
    }

    fn read_float(bytes: &[u8]) -> (f64, &[u8]) {
        let first = bytes[0];
        let (field, rest) = bytes.split_at(1 + usize::from(first >> 6));
        let digits = field[1..]
            .iter()
            .fold(u32::from(first & 0x03), |v, b| v << 8 | u32::from(*b));
        let value = f64::from(digits) / 10f64.powi(i32::from(first >> 2 & 0x07));
        (if first & 0x20 == 0 { value } else { -value }, rest)
    }

    fn read_signed_integer(bytes: &[u8]) -> (i32, &[u8]) {
        let first = bytes[0];
        let (field, rest) = bytes.split_at(1 + usize::from(first >> 6));
        let value = field[1..]
            .iter()
            .fold(i32::from(first & 0x1F), |v, b| v << 8 | i32::from(*b));
        (if first & 0x20 == 0 { value } else { -value }, rest)
    }

    fn rounding(value: f64) -> f64 {
        let decimals = (0..=7)
            .rev()
            .find(|e| (value.abs() * 10f64.powi(*e)).round() <= 67_108_863.0)
            .expect("the value is in range");
        0.5 / 10f64.powi(decimals) + 1e-8
    }

    proptest! {
        #[test]
        fn decode_never_panics(
            pdu_type in prop_oneof![Just(PDUTYPE_SERVER_READY), any::<u16>()],
            length in prop_oneof![0u32..32, any::<u32>()],
            body in proptest::collection::vec(any::<u8>(), 0..24),
            cut in 0usize..32,
        ) {
            let mut message = pdu_type.to_le_bytes().to_vec();
            message.extend_from_slice(&length.to_le_bytes());
            message.extend_from_slice(&body);
            message.truncate(cut);
            let _ = ServerPdu::decode(&message);
        }

        #[test]
        fn a_position_reads_back_by_the_specs_formulas(
            latitude in -90.0..=90.0f64,
            longitude in -180.0..=180.0f64,
            altitude in -0x1FFF_FFFF..=0x1FFF_FFFFi32,
            speed in prop_oneof![0.0..=100.0f64, 0.0..=67_108_863.0f64],
            heading in 0.0..=360.0f64,
            horizontal_accuracy in prop_oneof![0.0..=100.0f64, 0.0..=67_108_863.0f64],
        ) {
            let message = encode_base_location3d(&Position {
                latitude,
                longitude,
                altitude,
                details: Some(PositionDetails {
                    speed,
                    heading,
                    horizontal_accuracy,
                    source: LocationSource::WiFi,
                }),
            })
            .unwrap();
            prop_assert_eq!(&message[2..6], &(message.len() as u32).to_le_bytes());
            let mut rest = &message[6..];
            for expected in [latitude, longitude] {
                let (value, after) = read_float(rest);
                prop_assert!((value - expected).abs() <= rounding(expected), "{} {}", value, expected);
                rest = after;
            }
            let (value, mut rest) = read_signed_integer(rest);
            prop_assert_eq!(value, altitude);
            for expected in [speed, heading, horizontal_accuracy] {
                let (value, after) = read_float(rest);
                prop_assert!((value - expected).abs() <= rounding(expected), "{} {}", value, expected);
                rest = after;
            }
            prop_assert_eq!(rest, &[0x01]);
        }
    }
}
