//! BER (Basic Encoding Rules, X.690) primitives — the encoding T.125 uses for the MCS
//! Connect-Initial / Connect-Response PDUs. Only the shapes those two PDUs
//! need: APPLICATION and SEQUENCE constructed tags, INTEGER, BOOLEAN, ENUMERATED, and
//! OCTET STRING, with the definite short/long length forms.
//!
//! Wire-format reference: ironrdp-pdu `ber.rs` (the differential oracle) — byte-compatible by
//! construction, including its choice of length forms (1 byte ≤ 0x7F, `0x81` form ≤ 0xFF,
//! `0x82` form above).

use crate::cursor::ReadCursor;
use crate::error::{DecodeError, EncodeError, u16_length};

const CLASS_APPLICATION: u8 = 0x40;
const CLASS_UNIVERSAL: u8 = 0x00;
const PC_CONSTRUCT: u8 = 0x20;
const PC_PRIMITIVE: u8 = 0x00;
const TAG_MASK: u8 = 0x1F;

const TAG_BOOLEAN: u8 = 0x01;
const TAG_INTEGER: u8 = 0x02;
const TAG_OCTET_STRING: u8 = 0x04;
const TAG_ENUMERATED: u8 = 0x0A;
const TAG_SEQUENCE: u8 = 0x10;

/// Write a BER definite length (short form ≤ 0x7F, else `0x81`/`0x82` long forms).
pub fn write_length(out: &mut Vec<u8>, length: u16) {
    match u8::try_from(length) {
        Ok(short @ ..=0x7F) => out.push(short),
        Ok(long) => out.extend_from_slice(&[0x81, long]),
        Err(_) => {
            out.push(0x82);
            out.extend_from_slice(&length.to_be_bytes());
        }
    }
}

/// Read a BER definite length (short or 1/2-byte long form).
pub fn read_length(cur: &mut ReadCursor<'_>) -> Result<u16, DecodeError> {
    let byte = cur.read_u8()?;
    if byte & 0x80 != 0 {
        match byte & !0x80 {
            1 => Ok(u16::from(cur.read_u8()?)),
            2 => cur.read_u16_be(),
            _ => Err(DecodeError::InvalidField {
                field: "ber.length",
                reason: "length-of-length is not 1 or 2",
            }),
        }
    } else {
        Ok(u16::from(byte))
    }
}

/// Write a constructed APPLICATION tag (`[APPLICATION n]`) with the BER length of its contents.
/// Tag numbers above 0x1E use the two-byte high-tag-number form (Connect-Initial is 101).
pub fn write_application_tag(out: &mut Vec<u8>, tagnum: u8, length: u16) {
    if tagnum > 0x1E {
        out.push(CLASS_APPLICATION | PC_CONSTRUCT | TAG_MASK);
        out.push(tagnum);
    } else {
        out.push(CLASS_APPLICATION | PC_CONSTRUCT | (TAG_MASK & tagnum));
    }
    write_length(out, length);
}

/// Read a constructed APPLICATION tag, checking the tag number, returning the content length.
pub fn read_application_tag(cur: &mut ReadCursor<'_>, tagnum: u8) -> Result<u16, DecodeError> {
    let identifier = cur.read_u8()?;
    if tagnum > 0x1E {
        if identifier != CLASS_APPLICATION | PC_CONSTRUCT | TAG_MASK {
            return Err(DecodeError::InvalidField {
                field: "ber.application_tag",
                reason: "expected the high-tag-number APPLICATION identifier",
            });
        }
        if cur.read_u8()? != tagnum {
            return Err(DecodeError::InvalidField {
                field: "ber.application_tag",
                reason: "unexpected APPLICATION tag number",
            });
        }
    } else if identifier != CLASS_APPLICATION | PC_CONSTRUCT | (TAG_MASK & tagnum) {
        return Err(DecodeError::InvalidField {
            field: "ber.application_tag",
            reason: "unexpected APPLICATION identifier",
        });
    }
    read_length(cur)
}

/// Write a constructed SEQUENCE tag with the BER length of its contents.
pub fn write_sequence_tag(out: &mut Vec<u8>, length: u16) {
    out.push(CLASS_UNIVERSAL | PC_CONSTRUCT | TAG_SEQUENCE);
    write_length(out, length);
}

/// Read a constructed SEQUENCE tag, returning the content length.
pub fn read_sequence_tag(cur: &mut ReadCursor<'_>) -> Result<u16, DecodeError> {
    if cur.read_u8()? != CLASS_UNIVERSAL | PC_CONSTRUCT | TAG_SEQUENCE {
        return Err(DecodeError::InvalidField {
            field: "ber.sequence_tag",
            reason: "expected a constructed SEQUENCE identifier",
        });
    }
    read_length(cur)
}

/// Write an INTEGER in its minimal unsigned big-endian form (1–4 content bytes, matching the
/// oracle's thresholds: an extra leading byte appears when the high bit would be set).
pub fn write_integer(out: &mut Vec<u8>, value: u32) {
    out.push(CLASS_UNIVERSAL | PC_PRIMITIVE | TAG_INTEGER);
    let bytes = value.to_be_bytes();
    let (length, content) = match value {
        0..0x80 => (1, &bytes[3..]),
        0x80..0x8000 => (2, &bytes[2..]),
        0x8000..0x0080_0000 => (3, &bytes[1..]),
        _ => (4, &bytes[..]),
    };
    write_length(out, length);
    out.extend_from_slice(content);
}

/// Read an INTEGER of 1–4 content bytes as an unsigned value.
pub fn read_integer(cur: &mut ReadCursor<'_>) -> Result<u32, DecodeError> {
    if cur.read_u8()? != CLASS_UNIVERSAL | PC_PRIMITIVE | TAG_INTEGER {
        return Err(DecodeError::InvalidField {
            field: "ber.integer",
            reason: "expected an INTEGER identifier",
        });
    }
    let length = read_length(cur)?;
    match length {
        1 => Ok(u32::from(cur.read_u8()?)),
        2 => Ok(u32::from(cur.read_u16_be()?)),
        3 => {
            let hi = cur.read_u8()?;
            let lo = cur.read_u16_be()?;
            Ok((u32::from(hi) << 16) | u32::from(lo))
        }
        4 => cur.read_u32_be(),
        _ => Err(DecodeError::InvalidField {
            field: "ber.integer",
            reason: "INTEGER length is not 1–4 bytes",
        }),
    }
}

/// Write a BOOLEAN (`0xFF` true / `0x00` false, per the DER canonical values).
pub fn write_bool(out: &mut Vec<u8>, value: bool) {
    out.push(CLASS_UNIVERSAL | PC_PRIMITIVE | TAG_BOOLEAN);
    write_length(out, 1);
    out.push(if value { 0xFF } else { 0x00 });
}

/// Read a BOOLEAN.
pub fn read_bool(cur: &mut ReadCursor<'_>) -> Result<bool, DecodeError> {
    if cur.read_u8()? != CLASS_UNIVERSAL | PC_PRIMITIVE | TAG_BOOLEAN {
        return Err(DecodeError::InvalidField {
            field: "ber.boolean",
            reason: "expected a BOOLEAN identifier",
        });
    }
    if read_length(cur)? != 1 {
        return Err(DecodeError::InvalidField {
            field: "ber.boolean",
            reason: "BOOLEAN content is not 1 byte",
        });
    }
    Ok(cur.read_u8()? != 0)
}

/// Write an ENUMERATED with a single content byte.
pub fn write_enumerated(out: &mut Vec<u8>, value: u8) {
    out.push(CLASS_UNIVERSAL | PC_PRIMITIVE | TAG_ENUMERATED);
    write_length(out, 1);
    out.push(value);
}

/// Read an ENUMERATED, rejecting values at or above `count`.
pub fn read_enumerated(cur: &mut ReadCursor<'_>, count: u8) -> Result<u8, DecodeError> {
    if cur.read_u8()? != CLASS_UNIVERSAL | PC_PRIMITIVE | TAG_ENUMERATED {
        return Err(DecodeError::InvalidField {
            field: "ber.enumerated",
            reason: "expected an ENUMERATED identifier",
        });
    }
    if read_length(cur)? != 1 {
        return Err(DecodeError::InvalidField {
            field: "ber.enumerated",
            reason: "ENUMERATED content is not 1 byte",
        });
    }
    let v = cur.read_u8()?;
    if v >= count {
        return Err(DecodeError::InvalidField {
            field: "ber.enumerated",
            reason: "enumerated value outside the expected range",
        });
    }
    Ok(v)
}

/// Write an OCTET STRING tag + length (the contents follow separately).
pub fn write_octet_string_tag(out: &mut Vec<u8>, length: u16) {
    out.push(CLASS_UNIVERSAL | PC_PRIMITIVE | TAG_OCTET_STRING);
    write_length(out, length);
}

/// Write a complete OCTET STRING (tag, length, contents).
///
/// Refused with [`EncodeError::TooLong`] when `value` is longer than the 65535 bytes the
/// `0x82` length form carries; nothing is written then.
pub fn write_octet_string(out: &mut Vec<u8>, value: &[u8]) -> Result<(), EncodeError> {
    write_octet_string_tag(out, u16_length("ber.octet_string", value.len())?);
    out.extend_from_slice(value);
    Ok(())
}

/// Read an OCTET STRING tag, returning the content length (the caller reads the contents).
pub fn read_octet_string_tag(cur: &mut ReadCursor<'_>) -> Result<u16, DecodeError> {
    if cur.read_u8()? != CLASS_UNIVERSAL | PC_PRIMITIVE | TAG_OCTET_STRING {
        return Err(DecodeError::InvalidField {
            field: "ber.octet_string",
            reason: "expected an OCTET STRING identifier",
        });
    }
    read_length(cur)
}

/// Read a complete OCTET STRING, returning its contents.
pub fn read_octet_string<'a>(cur: &mut ReadCursor<'a>) -> Result<&'a [u8], DecodeError> {
    let length = read_octet_string_tag(cur)?;
    cur.read_slice(usize::from(length))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sequence_tag_uses_the_0x82_long_form_above_0xff() {
        // Mirrors the oracle's own unit vector: SEQUENCE of length 0x100.
        let mut out = Vec::new();
        write_sequence_tag(&mut out, 0x100);
        assert_eq!(out, vec![0x30, 0x82, 0x01, 0x00]);
        let mut cur = ReadCursor::new(&out, "t");
        assert_eq!(read_sequence_tag(&mut cur).unwrap(), 0x100);
    }

    #[test]
    fn application_tag_above_0x1e_uses_the_high_tag_number_form() {
        // Connect-Initial is [APPLICATION 101]: 0x7F 0x65 <length>.
        let mut out = Vec::new();
        write_application_tag(&mut out, 0x65, 0x0F);
        assert_eq!(out, vec![0x7F, 0x65, 0x0F]);
        let mut cur = ReadCursor::new(&out, "t");
        assert_eq!(read_application_tag(&mut cur, 0x65).unwrap(), 0x0F);
    }

    /// X.690 8.1.3: one octet to 127, else a count of the length octets with bit 8 set.
    #[test]
    fn a_length_takes_the_fewest_octets_that_hold_it() {
        for (length, octets) in [
            (0x7F, &[0x7F][..]),
            (0x80, &[0x81, 0x80]),
            (0xFF, &[0x81, 0xFF]),
            (0x100, &[0x82, 0x01, 0x00]),
        ] {
            let mut out = Vec::new();
            write_length(&mut out, length);
            assert_eq!(out, octets, "length {length:#X}");
        }
    }

    /// X.690 8.3: the fewest octets whose two's complement is the value, so one more where the
    /// high bit would read as a sign.
    #[test]
    fn an_integer_takes_the_fewest_octets_that_keep_it_positive() {
        for (value, octets) in [
            (0x7F, &[0x02, 1, 0x7F][..]),
            (0x80, &[0x02, 2, 0x00, 0x80]),
            (0x7FFF, &[0x02, 2, 0x7F, 0xFF]),
            (0x8000, &[0x02, 3, 0x00, 0x80, 0x00]),
            (0x007F_FFFF, &[0x02, 3, 0x7F, 0xFF, 0xFF]),
            (0x0080_0000, &[0x02, 4, 0x00, 0x80, 0x00, 0x00]),
        ] {
            let mut out = Vec::new();
            write_integer(&mut out, value);
            assert_eq!(out, octets, "value {value:#X}");
        }
    }

    #[test]
    fn integer_round_trips_across_its_width_thresholds() {
        for value in [
            0u32,
            0x7F,
            0x80,
            0x7FFF,
            0x8000,
            0x007F_FFFF,
            0x0080_0000,
            u32::MAX,
        ] {
            let mut out = Vec::new();
            write_integer(&mut out, value);
            let mut cur = ReadCursor::new(&out, "t");
            assert_eq!(read_integer(&mut cur).unwrap(), value, "value {value:#X}");
            assert_eq!(cur.remaining(), 0);
        }
    }

    #[test]
    fn bool_and_enumerated_and_octet_string_round_trip() {
        let mut out = Vec::new();
        write_bool(&mut out, true);
        write_enumerated(&mut out, 0);
        write_octet_string(&mut out, &[0x01]).unwrap();
        assert_eq!(
            out,
            vec![0x01, 0x01, 0xFF, 0x0A, 0x01, 0x00, 0x04, 0x01, 0x01]
        );

        let mut cur = ReadCursor::new(&out, "t");
        assert!(read_bool(&mut cur).unwrap());
        assert_eq!(read_enumerated(&mut cur, 16).unwrap(), 0);
        assert_eq!(read_octet_string(&mut cur).unwrap(), &[0x01]);
    }

    #[test]
    fn octet_string_past_65535_bytes_is_refused_and_writes_nothing() {
        let mut out = Vec::new();
        write_octet_string(&mut out, &vec![0xAB; 0xFFFF]).unwrap();
        assert_eq!(out[..4], [0x04, 0x82, 0xFF, 0xFF]);
        let mut cur = ReadCursor::new(&out, "t");
        assert_eq!(read_octet_string(&mut cur).unwrap().len(), 0xFFFF);

        let mut refused = Vec::new();
        assert_eq!(
            write_octet_string(&mut refused, &vec![0xAB; 0x1_0000]),
            Err(EncodeError::TooLong {
                field: "ber.octet_string",
                len: 0x1_0000,
                max: 0xFFFF,
            })
        );
        assert!(refused.is_empty());
    }
}
