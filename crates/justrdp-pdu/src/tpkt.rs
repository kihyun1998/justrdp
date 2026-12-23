//! TPKT framing (RFC 1006). A 4-byte header `[version=3, reserved=0, length_be(u16)]` prefixes
//! every slow-path RDP PDU; the length counts the header *plus* the payload.

use crate::cursor::ReadCursor;
use crate::error::{DecodeError, EncodeError, u16_length};

/// TPKT version byte — always 3 for RDP (RFC 1006 / TPKT over TCP).
const VERSION: u8 = 3;
/// Size of the TPKT header in bytes.
pub const HEADER_LEN: usize = 4;

/// Wrap `payload` in a TPKT frame: the 4-byte RFC 1006 header followed by the payload.
///
/// Refused with [`EncodeError::TooLong`] when the frame is past the 65535 bytes its 16-bit
/// length carries, so a payload of at most 65531 bytes.
pub fn encode(payload: &[u8]) -> Result<Vec<u8>, EncodeError> {
    let total = HEADER_LEN + payload.len();
    let mut framed = Vec::with_capacity(total);
    framed.extend_from_slice(&header(total)?);
    framed.extend_from_slice(payload);
    Ok(framed)
}

pub(crate) fn header(total: usize) -> Result<[u8; HEADER_LEN], EncodeError> {
    let [len_hi, len_lo] = u16_length("tpkt.length", total)?.to_be_bytes();
    Ok([VERSION, 0x00, len_hi, len_lo])
}

/// Read one TPKT frame from the front of `buf` and return its payload (the bytes after the
/// 4-byte header). The payload borrows `buf`; the whole frame occupies
/// `HEADER_LEN + payload.len()` bytes, which the caller consumes.
pub fn decode(buf: &[u8]) -> Result<&[u8], DecodeError> {
    let mut cur = ReadCursor::new(buf, "tpkt");
    if cur.read_u8()? != VERSION {
        return Err(DecodeError::InvalidField {
            field: "tpkt.version",
            reason: "expected 3",
        });
    }
    cur.read_u8()?; // reserved
    let total = cur.read_u16_be()? as usize;
    let payload_len = total
        .checked_sub(HEADER_LEN)
        .ok_or(DecodeError::InvalidField {
            field: "tpkt.length",
            reason: "shorter than the 4-byte header",
        })?;
    cur.read_slice(payload_len)
}

/// Peek the total length (header included) of the TPKT frame at the front of `buf`, without
/// consuming anything. Returns `NotEnoughBytes` while the 4-byte header is incomplete — the
/// sans-IO "wait for more" signal a frame-assembly loop keys off.
pub fn frame_len(buf: &[u8]) -> Result<usize, DecodeError> {
    let mut cur = ReadCursor::new(buf, "tpkt");
    if cur.read_u8()? != VERSION {
        return Err(DecodeError::InvalidField {
            field: "tpkt.version",
            reason: "expected 3",
        });
    }
    cur.read_u8()?; // reserved
    let total = cur.read_u16_be()? as usize;
    if total < HEADER_LEN {
        return Err(DecodeError::InvalidField {
            field: "tpkt.length",
            reason: "shorter than the 4-byte header",
        });
    }
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::DecodeError;
    use proptest::prelude::*;

    proptest! {
        // ADR-0008 / issue #97 — the no-panic robustness property for a server-controlled PDU
        // parser, added with this module's fuzz target (#200). `decode` reads the 4-byte TPKT
        // header and returns the body its `u16` length declares, so the length is server-supplied
        // and checked against a buffer the server also framed. Malformed bytes must surface as a
        // typed `DecodeError`, never a panic / overflow / OOB. Reaching the end without unwinding
        // IS the assertion; proptest shrinks any failure to a minimal counterexample.
        #![proptest_config(ProptestConfig::with_cases(2048))]
        #[test]
        fn decode_never_panics_on_arbitrary_input(
            buf in proptest::collection::vec(any::<u8>(), 0..=512),
        ) {
            let _ = decode(&buf);
        }

        // `frame_len` is a *second* parse of the same four bytes, not a helper `decode` calls, and
        // #230's completeness pass found it carrying neither artifact. The two disagree in shape
        // where it matters -- `decode` rejects a short frame with `checked_sub`, this one with an
        // explicit `total < HEADER_LEN` -- so a property on `decode` says nothing about it. It is
        // also the more-reached of the pair: `SessionStateMachine::process_bytes` and
        // `ConnectStateMachine::drain_frames` call it on *every* frame to size
        // `&rest[..frame_len]`, before `decode` sees anything.
        //
        // `frame_len_peeks_total_length_without_needing_the_payload` below already pins the
        // truncated-header case (measured: an unchecked read here turns that test red), so this is
        // not the first line of defence -- it is the input space between and beyond the three
        // vectors that test names.
        //
        // The generator is weighted rather than undirected, and that is measured rather than
        // stylistic: with plain `vec(any::<u8>(), 0..=512)` this property caught an unchecked
        // length read in **0 of 3** runs. `buf[0]` has to be the `VERSION` byte (1/256) *and* the
        // buffer has to end mid-header, which random bytes of a random length essentially never
        // do together. The `any::<u8>()` version arm keeps the reject branch driven.
        #[test]
        fn frame_len_never_panics_on_arbitrary_input(
            version in prop_oneof![3 => Just(VERSION), 1 => any::<u8>()],
            reserved in any::<u8>(),
            total in any::<u16>(),
            tail in proptest::collection::vec(any::<u8>(), 0..=64),
            truncate_to in prop_oneof![3 => Just(usize::MAX), 2 => 0usize..=6],
        ) {
            let mut buf = vec![version, reserved];
            buf.extend_from_slice(&total.to_be_bytes());
            buf.extend_from_slice(&tail);
            buf.truncate(truncate_to);
            let _ = frame_len(&buf);
            // `decode` re-parses the same four bytes with different arithmetic, so it costs
            // nothing to hand it the shapes this strategy reaches.
            let _ = decode(&buf);
        }
    }

    #[test]
    fn frame_len_peeks_total_length_without_needing_the_payload() {
        // Only the header has arrived; the frame totals 19 bytes.
        let header = [0x03, 0x00, 0x00, 0x13];
        assert_eq!(frame_len(&header).unwrap(), 19);
        // Fewer than 4 bytes: wait.
        assert!(matches!(
            frame_len(&header[..3]).unwrap_err(),
            DecodeError::NotEnoughBytes { .. }
        ));
        // A non-TPKT first byte is malformed, not a partial frame.
        assert!(matches!(
            frame_len(&[0x16, 0x03, 0x01, 0x00]).unwrap_err(),
            DecodeError::InvalidField { .. }
        ));
    }

    #[test]
    fn encode_wraps_payload_with_rfc1006_header() {
        let payload = [0xAA, 0xBB, 0xCC];
        let framed = encode(&payload).unwrap();
        // version=3, reserved=0, length=7 (4 header + 3 payload) big-endian, then payload.
        assert_eq!(framed, vec![0x03, 0x00, 0x00, 0x07, 0xAA, 0xBB, 0xCC]);
    }

    #[test]
    fn a_frame_past_its_16_bit_length_is_refused() {
        let most = vec![0xAB; 0xFFFF - HEADER_LEN];
        let framed = encode(&most).unwrap();
        assert_eq!(&framed[2..4], &[0xFF, 0xFF]);
        assert_eq!(decode(&framed).unwrap(), &most[..]);

        assert_eq!(
            encode(&[0xAB; 0x1_0000 - HEADER_LEN]).unwrap_err(),
            EncodeError::TooLong {
                field: "tpkt.length",
                len: 0x1_0000,
                max: 0xFFFF,
            }
        );
    }

    #[test]
    fn decode_extracts_payload_from_complete_frame() {
        let framed = [0x03, 0x00, 0x00, 0x07, 0xAA, 0xBB, 0xCC];
        let payload = decode(&framed).unwrap();
        assert_eq!(payload, &[0xAA, 0xBB, 0xCC]);
    }

    #[test]
    fn decode_reports_not_enough_bytes_for_partial_frame() {
        // The header declares a total length of 7, but only 5 bytes have arrived. The decoder
        // must signal NotEnoughBytes (the sans-IO "wait for more" signal), not panic. The exact
        // needed/got counts are an implementation detail of the cursor, so assert the variant.
        let partial = [0x03, 0x00, 0x00, 0x07, 0xAA];
        let err = decode(&partial).unwrap_err();
        assert!(matches!(
            err,
            DecodeError::NotEnoughBytes {
                context: "tpkt",
                ..
            }
        ));
    }
}
