//! Fast-path output framing (MS-RDPBCGR 2.2.9.1.2 `TS_FP_UPDATE_PDU`) — the compact transport
//! modern servers use for virtually all graphics. A fast-path PDU replaces the whole
//! TPKT/X.224/MCS/share stack with a 2–3 byte header; the update payloads inside are the same
//! structures the slow-path Update PDUs carry (bitmap/palette bodies decode with
//! [`crate::update`]).
//!
//! Demultiplexing: the first byte of a TPKT frame is always `0x03`, while a fast-path output
//! header has `action = 0` in its two low bits — `byte & 0x03 == 0` identifies fast-path.

use crate::cursor::ReadCursor;
use crate::error::{per_length, u16_length};
use crate::per;
use crate::{DecodeError, EncodeError};

/// `updateCode`: orders.
pub const FP_UPDATE_ORDERS: u8 = 0x0;
/// `updateCode`: bitmap update (a `TS_UPDATE_BITMAP_DATA` body).
pub const FP_UPDATE_BITMAP: u8 = 0x1;
/// `updateCode`: palette update (a `TS_UPDATE_PALETTE_DATA` body).
pub const FP_UPDATE_PALETTE: u8 = 0x2;
/// `updateCode`: synchronize (no payload).
pub const FP_UPDATE_SYNCHRONIZE: u8 = 0x3;
/// `updateCode`: surface commands (a `TS_FP_SURFCMDS` body, [`crate::surface_commands`]).
pub const FP_UPDATE_SURFCMDS: u8 = 0x4;
/// `updateCode`: hide the pointer (the fast-path form of SYSPTR_NULL).
pub const FP_UPDATE_PTR_NULL: u8 = 0x5;
/// `updateCode`: show the default pointer (the fast-path form of SYSPTR_DEFAULT).
pub const FP_UPDATE_PTR_DEFAULT: u8 = 0x6;
/// `updateCode`: server-set pointer position (`TS_FP_POINTERPOSATTRIBUTE`).
pub const FP_UPDATE_PTR_POSITION: u8 = 0x8;
/// `updateCode`: 24-bpp color pointer shape (`TS_FP_COLORPOINTERATTRIBUTE`).
pub const FP_UPDATE_COLOR_POINTER: u8 = 0x9;
/// `updateCode`: re-select a cached pointer (`TS_FP_CACHEDPOINTERATTRIBUTE`).
pub const FP_UPDATE_CACHED_POINTER: u8 = 0xA;
/// `updateCode`: variable-bpp pointer shape (`TS_FP_POINTERATTRIBUTE`).
pub const FP_UPDATE_NEW_POINTER: u8 = 0xB;
/// `updateCode`: large pointer shape (≤384×384; only sent if the client advertises the
/// Large Pointer capability, which this client does not. **Named, not handled** — this
/// constant has no reference site, so a server that sent one would fall to the dispatch's
/// catch-all with its cursor unread. The doc said "decoded-and-skipped" until #252, which
/// was wrong twice over; `FP_UPDATE_ORDERS` is the same shape and says nothing, which is the
/// honest form.
pub const FP_UPDATE_LARGE_POINTER: u8 = 0xC;

/// `fragmentation`: a complete update in one PDU.
pub const FP_FRAGMENT_SINGLE: u8 = 0x0;
/// `fragmentation`: the last fragment.
pub const FP_FRAGMENT_LAST: u8 = 0x1;
/// `fragmentation`: the first fragment.
pub const FP_FRAGMENT_FIRST: u8 = 0x2;
/// `fragmentation`: a middle fragment.
pub const FP_FRAGMENT_NEXT: u8 = 0x3;

/// True if `first_byte` opens a fast-path PDU rather than a TPKT frame.
pub fn is_fastpath(first_byte: u8) -> bool {
    first_byte & 0x03 == 0
}

/// The two flag bits of a fast-path header and the bytes after its length fields.
pub fn split_protected(frame: &[u8]) -> Result<(u8, &[u8]), DecodeError> {
    let mut cur = ReadCursor::new(frame, "fast-path pdu");
    let header = cur.read_u8()?;
    read_length(&mut cur)?;
    Ok((header >> 6, cur.read_slice(cur.remaining())?))
}

pub(crate) fn read_length(cur: &mut ReadCursor<'_>) -> Result<usize, DecodeError> {
    let length1 = cur.read_u8()?;
    if length1 & 0x80 == 0 {
        Ok(usize::from(length1))
    } else {
        Ok(usize::from(length1 & 0x7F) << 8 | usize::from(cur.read_u8()?))
    }
}

/// Total length of the fast-path PDU at the start of `buf` (header included), or
/// [`DecodeError::NotEnoughBytes`] while the 2–3 header bytes are still incomplete.
pub fn frame_len(buf: &[u8]) -> Result<usize, DecodeError> {
    if buf.first().is_some_and(|header| header & 0xC0 != 0) {
        // FASTPATH_OUTPUT_ENCRYPTED / SECURE_CHECKSUM: impossible under TLS security
        // (encryption level none) — the stream has desynced.
        return Err(DecodeError::InvalidField {
            field: "fpOutputHeader.flags",
            reason: "encrypted fast-path output under TLS transport security",
        });
    }
    frame_len_under_standard_security(buf)
}

/// [`frame_len`] for a session under Standard RDP Security, where the header's two flag bits may
/// be set.
pub fn frame_len_under_standard_security(buf: &[u8]) -> Result<usize, DecodeError> {
    let mut cur = ReadCursor::new(buf, "fast-path header");
    cur.read_u8()?;
    read_length(&mut cur)
}

/// One update section of a fast-path PDU (a whole update or one fragment of it).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FastPathUpdate<'a> {
    /// `updateCode` (`FP_UPDATE_*`).
    pub code: u8,
    /// `fragmentation` (`FP_FRAGMENT_*`).
    pub fragmentation: u8,
    /// `compressionFlags` (`[MS-RDPBCGR]` 2.2.9.1.2.1): the bulk compression type nibble plus
    /// `PACKET_*` flags, or 0 when the update header carries none. [`Self::data`] is still
    /// compressed; the session decompresses it.
    pub compression_flags: u8,
    /// The update bytes (the body of, e.g., a `TS_UPDATE_BITMAP_DATA` once reassembled).
    pub data: &'a [u8],
}

/// Split one complete fast-path PDU (as sized by [`frame_len`]) into its update sections.
pub fn decode_updates(frame: &[u8]) -> Result<Vec<FastPathUpdate<'_>>, DecodeError> {
    let mut cur = ReadCursor::new(frame, "fast-path pdu");
    cur.read_u8()?; // fpOutputHeader (validated by frame_len)
    read_length(&mut cur)?;
    let mut updates = Vec::new();
    while cur.remaining() > 0 {
        let update_header = cur.read_u8()?;
        let code = update_header & 0x0F;
        let fragmentation = update_header >> 4 & 0x03;
        let compression = update_header >> 6 & 0x03;
        // FASTPATH_OUTPUT_COMPRESSION_USED: a compressionFlags byte follows.
        let compression_flags = if compression & 0x02 != 0 {
            cur.read_u8()?
        } else {
            0
        };
        let size = cur.read_u16_le()? as usize;
        updates.push(FastPathUpdate {
            code,
            fragmentation,
            compression_flags,
            data: cur.read_slice(size)?,
        });
    }
    Ok(updates)
}

/// Encode a fast-path output PDU around already-encoded update sections (test/server use).
///
/// Refused with [`EncodeError::TooLong`] when an update is longer than its 16-bit `size` carries,
/// or when the PDU is longer than the 15-bit length of its header carries (0x7FFF bytes). An
/// update that does not fit is refused, not split into `FP_FRAGMENT_*` sections.
pub fn encode_pdu(updates: &[(u8, u8, &[u8])]) -> Result<Vec<u8>, EncodeError> {
    let mut body = Vec::new();
    for &(code, fragmentation, data) in updates {
        body.push(code & 0x0F | (fragmentation & 0x03) << 4);
        body.extend_from_slice(&u16_length("TS_FP_UPDATE.size", data.len())?.to_le_bytes());
        body.extend_from_slice(data);
    }
    let total = if 2 + body.len() <= 0x7F {
        2 + body.len()
    } else {
        3 + body.len()
    };
    let mut out = Vec::with_capacity(total);
    out.push(0x00); // action fast-path, no flags
    per::write_length(&mut out, per_length("TS_FP_UPDATE_PDU.length", total)?);
    out.extend_from_slice(&body);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        // ADR-0008 / issue #97 — the no-panic robustness property for a server-controlled PDU
        // parser. `decode_updates` splits a fast-path output frame into its update PDUs, every
        // length server-supplied, so the whole `frame` is the unbounded, attacker-controlled input.
        // Malformed bytes must surface as a typed `DecodeError`, never a panic / overflow / OOB.
        // Reaching the end without unwinding IS the assertion; proptest shrinks any failure to a
        // minimal counterexample.
        #![proptest_config(ProptestConfig::with_cases(2048))]
        #[test]
        fn decode_updates_never_panics_on_arbitrary_input(
            frame in proptest::collection::vec(any::<u8>(), 0..=512),
        ) {
            let _ = decode_updates(&frame);
        }

        // `frame_len` re-parses the same header `decode_updates` re-parses, and #230's
        // completeness pass found it driven by nothing at all -- measured, not inferred: an
        // unchecked read injected into its `length2` branch leaves the **entire workspace suite
        // green**, where the `tpkt` sibling at least has a hand-written test.
        //
        // The pair is also this repo's own ADR-0012 shape sitting in plain sight:
        // `decode_updates` opens with `cur.read_u8()?; // fpOutputHeader (validated by frame_len)`
        // -- a consumption site holding a guarantee a *different* call site established. That
        // comment is true of the session loop and says nothing about a caller reaching
        // `decode_updates` directly, which its own `pub` signature admits and its fuzz target
        // does on every input.
        //
        // `is_fastpath` is driven beside it because it is a `pub fn` over the same first byte the
        // session loop demuxes on (`SessionStateMachine::process_bytes`); it reads nothing, so it
        // is total by construction and costs one line to keep out of the uncovered enumeration.
        // Weighted for the same measured reason as `tpkt`'s sibling: undirected bytes caught an
        // unchecked `length2` read in **1 of 3** runs. The header byte must clear `0xC0`, the
        // first length byte must set its high bit to reach the two-byte form, and the buffer must
        // then end exactly there. The unweighted arms keep the encrypted-flags reject branch and
        // the one-byte length form driven.
        #[test]
        fn frame_len_never_panics_on_arbitrary_input(
            header in prop_oneof![3 => 0u8..=0x3F, 1 => any::<u8>()],
            length1 in prop_oneof![3 => 0x80u8..=0xFF, 1 => any::<u8>()],
            tail in proptest::collection::vec(any::<u8>(), 0..=64),
            truncate_to in prop_oneof![3 => Just(usize::MAX), 2 => 0usize..=4],
        ) {
            let mut buf = vec![header, length1];
            buf.extend_from_slice(&tail);
            buf.truncate(truncate_to);
            if let Some(&first) = buf.first() {
                let _ = is_fastpath(first);
            }
            let _ = frame_len(&buf);
            // `decode_updates` re-parses the same header, and its own comment says it is
            // "validated by frame_len" -- a guarantee held at a different call site (ADR-0012).
            // Driving both from one strategy is what makes that comment testable.
            let _ = decode_updates(&buf);
        }
    }

    proptest! {
        #[test]
        fn an_encoded_pdu_is_framed_to_its_own_length_or_refused(
            sections in proptest::collection::vec((0u8..=0x0F, 0u8..=3, 0usize..=12_000), 1..=4),
        ) {
            let bodies: Vec<Vec<u8>> = (0u8..)
                .zip(&sections)
                .map(|(fill, &(_, _, len))| vec![fill; len])
                .collect();
            let updates: Vec<(u8, u8, &[u8])> = sections
                .iter()
                .zip(&bodies)
                .map(|(&(code, fragmentation, _), body)| (code, fragmentation, body.as_slice()))
                .collect();
            let long_form_length = 3 + bodies.iter().map(|body| 3 + body.len()).sum::<usize>();
            match encode_pdu(&updates) {
                Ok(frame) => {
                    prop_assert!(long_form_length <= 0x7FFF);
                    prop_assert_eq!(frame_len(&frame), Ok(frame.len()));
                    let decoded = decode_updates(&frame).unwrap();
                    prop_assert_eq!(decoded.len(), updates.len());
                    for (got, &(code, fragmentation, data)) in decoded.iter().zip(&updates) {
                        prop_assert_eq!((got.code, got.fragmentation, got.data), (code, fragmentation, data));
                    }
                }
                Err(error) => prop_assert_eq!(
                    error,
                    EncodeError::TooLong {
                        field: "TS_FP_UPDATE_PDU.length",
                        len: long_form_length,
                        max: 0x7FFF,
                    }
                ),
            }
        }
    }

    #[test]
    fn a_pdu_of_exactly_0x7fff_bytes_encodes_and_one_byte_more_is_refused() {
        let fits = vec![0xCC; 0x7FFF - 6];
        let pdu = encode_pdu(&[(FP_UPDATE_BITMAP, FP_FRAGMENT_SINGLE, &fits)]).unwrap();
        assert_eq!(pdu.len(), 0x7FFF);
        assert_eq!(&pdu[1..3], &[0xFF, 0xFF]);
        assert_eq!(frame_len(&pdu), Ok(0x7FFF));
        assert_eq!(decode_updates(&pdu).unwrap()[0].data, &fits[..]);

        let over = vec![0xCC; 0x7FFF - 5];
        assert_eq!(
            encode_pdu(&[(FP_UPDATE_BITMAP, FP_FRAGMENT_SINGLE, &over)]),
            Err(EncodeError::TooLong {
                field: "TS_FP_UPDATE_PDU.length",
                len: 0x8000,
                max: 0x7FFF,
            })
        );
    }

    #[test]
    fn the_one_byte_length_ends_at_0x7f() {
        let short =
            encode_pdu(&[(FP_UPDATE_BITMAP, FP_FRAGMENT_SINGLE, &[0xCC; 0x7F - 5])]).unwrap();
        assert_eq!((short.len(), short[1]), (0x7F, 0x7F));
        assert_eq!(frame_len(&short), Ok(0x7F));
        let long =
            encode_pdu(&[(FP_UPDATE_BITMAP, FP_FRAGMENT_SINGLE, &[0xCC; 0x7F - 4])]).unwrap();
        assert_eq!((long.len(), &long[1..3]), (0x81, &[0x80, 0x81][..]));
        assert_eq!(frame_len(&long), Ok(0x81));
    }

    #[test]
    fn an_update_longer_than_its_size_field_is_refused_by_that_field() {
        let over = vec![0xCC; 0x1_0000];
        assert_eq!(
            encode_pdu(&[(FP_UPDATE_BITMAP, FP_FRAGMENT_SINGLE, &over)]),
            Err(EncodeError::TooLong {
                field: "TS_FP_UPDATE.size",
                len: 0x1_0000,
                max: 0xFFFF,
            })
        );
    }

    #[test]
    fn demux_distinguishes_tpkt_from_fastpath() {
        assert!(!is_fastpath(0x03)); // TPKT version byte
        assert!(is_fastpath(0x00));
        assert!(is_fastpath(0x04)); // action 0, some reserved bits set
    }

    #[test]
    fn short_and_long_lengths_round_trip() {
        let small = encode_pdu(&[(FP_UPDATE_BITMAP, FP_FRAGMENT_SINGLE, &[0xAA; 10])]).unwrap();
        assert_eq!(frame_len(&small).unwrap(), small.len());
        let updates = decode_updates(&small).unwrap();
        assert_eq!(updates.len(), 1);
        assert_eq!(updates[0].code, FP_UPDATE_BITMAP);
        assert_eq!(updates[0].data, &[0xAA; 10]);

        let big = encode_pdu(&[(FP_UPDATE_BITMAP, FP_FRAGMENT_SINGLE, &vec![0xBB; 500])]).unwrap();
        assert_eq!(frame_len(&big).unwrap(), big.len());
        let updates = decode_updates(&big).unwrap();
        assert_eq!(updates[0].data.len(), 500);
    }

    #[test]
    fn multiple_updates_in_one_pdu() {
        let pdu = encode_pdu(&[
            (FP_UPDATE_SYNCHRONIZE, FP_FRAGMENT_SINGLE, &[]),
            (FP_UPDATE_PALETTE, FP_FRAGMENT_SINGLE, &[1, 2, 3]),
        ])
        .unwrap();
        let updates = decode_updates(&pdu).unwrap();
        assert_eq!(updates.len(), 2);
        assert_eq!(updates[1].data, &[1, 2, 3]);
    }

    #[test]
    fn encrypted_output_has_a_length_under_standard_security_and_splits() {
        let frame = [0x80, 0x05, 1, 2, 3];
        assert_eq!(frame_len_under_standard_security(&frame), Ok(5));
        assert_eq!(split_protected(&frame), Ok((2, &[1u8, 2, 3][..])));
        let long = [0xC0, 0x80, 0x04, 9];
        assert_eq!(frame_len_under_standard_security(&long), Ok(4));
        assert_eq!(split_protected(&long), Ok((3, &[9u8][..])));
    }

    #[test]
    fn encrypted_output_is_rejected() {
        assert!(matches!(
            frame_len(&[0x80, 0x05]),
            Err(DecodeError::InvalidField { .. })
        ));
    }

    #[test]
    fn a_compressed_update_carries_its_flags_and_its_compressed_bytes() {
        // updateHeader with FASTPATH_OUTPUT_COMPRESSION_USED, compressionFlags 0x21
        // (PACKET_COMPRESSED | 64K), size 1, one compressed byte.
        let pdu = [0x00, 0x07, 0x81, 0x21, 0x01, 0x00, 0xFF];
        let updates = decode_updates(&pdu).unwrap();
        assert_eq!(updates.len(), 1);
        assert_eq!(updates[0].code, 1);
        assert_eq!(updates[0].compression_flags, 0x21);
        assert_eq!(updates[0].data, &[0xFF]);
        // Without the header bit there is no flags byte.
        let plain = decode_updates(&[0x00, 0x06, 0x01, 0x01, 0x00, 0xFF]).unwrap();
        assert_eq!(plain[0].compression_flags, 0);
        assert_eq!(plain[0].data, &[0xFF]);
    }
}
