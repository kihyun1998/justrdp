//! Static virtual channel framing (MS-RDPBCGR 2.2.6): every SVC message rides MCS send-data
//! on the channel's MCS ID, split into chunks of at most [`CHANNEL_CHUNK_LENGTH`] data bytes,
//! each prefixed with an 8-byte `CHANNEL_PDU_HEADER`. Chunk *reassembly* is stateful and
//! lives in the session machine (the fast-path fragment precedent); this module owns the pure
//! header codec and the outbound chunking.

use crate::cursor::ReadCursor;
use crate::error::{DecodeError, EncodeError, u32_length};

/// The default maximum size of one SVC chunk's `virtualChannelData`, **not counting** the
/// 8-byte header (MS-RDPBCGR 2.2.6.1 — clients/servers may negotiate more via the Virtual
/// Channel capset; justrdp advertises exactly this default).
pub const CHANNEL_CHUNK_LENGTH: usize = 1600;

/// This chunk is the first of its message (MS-RDPBCGR 2.2.6.1.1).
pub const CHANNEL_FLAG_FIRST: u32 = 0x0000_0001;
/// This chunk is the last of its message.
pub const CHANNEL_FLAG_LAST: u32 = 0x0000_0002;
/// The channel PDU header is visible to the endpoint (MS-RDPBCGR 2.2.6.1.1); set on every chunk
/// sent on a channel opened with `CHANNEL_OPTION_SHOW_PROTOCOL`, and on no other.
pub const CHANNEL_FLAG_SHOW_PROTOCOL: u32 = 0x0000_0010;
/// The chunk data is compressed (`CHANNEL_PACKET_COMPRESSED`). justrdp advertises
/// `VCCAPS_NO_COMPR`, so an inbound compressed chunk is a protocol violation.
pub const CHANNEL_FLAG_PACKET_COMPRESSED: u32 = 0x0020_0000;

/// `CHANNEL_PDU_HEADER` (MS-RDPBCGR 2.2.6.1.1) plus the chunk it frames. `length` is the
/// total length of the *whole message* across all of its chunks, repeated in every chunk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelChunk<'a> {
    /// Total uncompressed message length (all chunks).
    pub total_length: u32,
    /// `CHANNEL_FLAG_*` bits.
    pub flags: u32,
    /// This chunk's slice of the message.
    pub data: &'a [u8],
}

impl<'a> ChannelChunk<'a> {
    /// Decode one MCS-delivered SVC payload (header + chunk data).
    pub fn decode(payload: &'a [u8]) -> Result<Self, DecodeError> {
        let mut cur = ReadCursor::new(payload, "CHANNEL_PDU_HEADER");
        let total_length = cur.read_u32_le()?;
        let flags = cur.read_u32_le()?;
        let data = cur.read_slice(cur.remaining())?;
        Ok(Self {
            total_length,
            flags,
            data,
        })
    }
}

/// Split `message` into SVC chunk payloads (header + data each), FIRST/LAST flags set per
/// chunk and SHOW_PROTOCOL on none. Each returned payload holds at most [`CHANNEL_CHUNK_LENGTH`]
/// data bytes after its header and is ready to be wrapped in an MCS Send Data Request by a client,
/// or in a Send Data Indication ([`crate::mcs::encode_send_data_indication`]) by a host's test
/// server sending toward the client.
///
/// Refused with [`EncodeError::TooLong`] when `message` is longer than `u32::MAX` bytes, which
/// the 32-bit `length` every chunk's `CHANNEL_PDU_HEADER` repeats (2.2.6.1.1) cannot announce.
pub fn encode_chunks(message: &[u8]) -> Result<Vec<Vec<u8>>, EncodeError> {
    chunk_message(message, false)
}

/// [`encode_chunks`] for a channel opened with `CHANNEL_OPTION_SHOW_PROTOCOL`: SHOW_PROTOCOL on
/// every chunk, a single-chunk message included, and refused as [`encode_chunks`] is.
pub fn encode_chunks_show_protocol(message: &[u8]) -> Result<Vec<Vec<u8>>, EncodeError> {
    chunk_message(message, true)
}

fn chunk_message(message: &[u8], show: bool) -> Result<Vec<Vec<u8>>, EncodeError> {
    let total = channel_pdu_length(message.len())?;
    let mut chunks: Vec<&[u8]> = message.chunks(CHANNEL_CHUNK_LENGTH).collect();
    if chunks.is_empty() {
        chunks.push(&[]); // a zero-length message is still one (FIRST|LAST) chunk
    }
    let last = chunks.len() - 1;
    Ok(chunks
        .iter()
        .enumerate()
        .map(|(i, data)| {
            let mut flags = if show { CHANNEL_FLAG_SHOW_PROTOCOL } else { 0 };
            if i == 0 {
                flags |= CHANNEL_FLAG_FIRST;
            }
            if i == last {
                flags |= CHANNEL_FLAG_LAST;
            }
            let mut out = Vec::with_capacity(8 + data.len());
            out.extend_from_slice(&total.to_le_bytes());
            out.extend_from_slice(&flags.to_le_bytes());
            out.extend_from_slice(data);
            out
        })
        .collect())
}

pub(crate) fn channel_pdu_length(len: usize) -> Result<u32, EncodeError> {
    u32_length("CHANNEL_PDU_HEADER.length", len)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        // ADR-0008 / issue #97 — the no-panic robustness property for a server-controlled PDU
        // parser, added with this module's fuzz target (#200). `ChannelChunk::decode` reads the
        // channel PDU header whose `length` declares the size of a message reassembled across
        // *several* chunks, so a wrong value is not bounded by the current buffer — the
        // reassembly-length shape the untrusted-decode invariant names. Malformed bytes must
        // surface as a typed `DecodeError`, never a panic / overflow / OOB. Reaching the end
        // without unwinding IS the assertion.
        #![proptest_config(ProptestConfig::with_cases(2048))]
        #[test]
        fn decode_never_panics_on_arbitrary_input(
            payload in proptest::collection::vec(any::<u8>(), 0..=512),
        ) {
            let _ = ChannelChunk::decode(&payload);
        }
    }

    #[test]
    fn small_message_is_one_first_and_last_chunk() {
        let chunks = encode_chunks(&[0xAA, 0xBB]).unwrap();
        assert_eq!(chunks.len(), 1);
        let chunk = ChannelChunk::decode(&chunks[0]).unwrap();
        assert_eq!(chunk.total_length, 2);
        assert_eq!(chunk.flags, CHANNEL_FLAG_FIRST | CHANNEL_FLAG_LAST);
        assert_eq!(chunk.data, &[0xAA, 0xBB]);
    }

    #[test]
    fn large_message_chunks_at_the_channel_chunk_length() {
        let message = vec![7u8; 4000];
        let chunks = encode_chunks(&message).unwrap();
        assert_eq!(chunks.len(), 3); // 1600 + 1600 + 800 data bytes
        // `virtualChannelData` is at most CHANNEL_CHUNK_LENGTH bytes, the 8-byte header aside
        // (MS-RDPBCGR 2.2.6.1).
        let data: Vec<usize> = chunks.iter().map(|c| c.len() - 8).collect();
        assert_eq!(data, [1600, 1600, 800]);
        let decoded: Vec<ChannelChunk> = chunks
            .iter()
            .map(|c| ChannelChunk::decode(c).unwrap())
            .collect();
        // Without the channel option, no chunk shows the header, however many there are.
        assert_eq!(decoded[0].flags, CHANNEL_FLAG_FIRST);
        assert_eq!(decoded[1].flags, 0);
        assert_eq!(decoded[2].flags, CHANNEL_FLAG_LAST);
        assert!(decoded.iter().all(|c| c.total_length == 4000));
        let reassembled: Vec<u8> = decoded
            .iter()
            .flat_map(|c| c.data.iter().copied())
            .collect();
        assert_eq!(reassembled, message);
    }

    /// A channel opened with `CHANNEL_OPTION_SHOW_PROTOCOL` shows the header on every chunk,
    /// a single-chunk message included (`[MS-RDPERP]` 1.5 requires it of the RAIL channel).
    #[test]
    fn show_protocol_chunks_carry_the_flag_on_every_chunk() {
        let one = encode_chunks_show_protocol(&[0xAA]).unwrap();
        let flags = ChannelChunk::decode(&one[0]).unwrap().flags;
        assert_eq!(
            flags,
            CHANNEL_FLAG_FIRST | CHANNEL_FLAG_LAST | CHANNEL_FLAG_SHOW_PROTOCOL
        );
        let many = encode_chunks_show_protocol(&vec![7u8; 4000]).unwrap();
        assert_eq!(many.len(), 3);
        assert!(
            many.iter()
                .all(|c| ChannelChunk::decode(c).unwrap().flags & CHANNEL_FLAG_SHOW_PROTOCOL != 0)
        );
        // The data is chunked exactly as encode_chunks chunks it.
        let plain = encode_chunks(&vec![7u8; 4000]).unwrap();
        for (a, b) in many.iter().zip(&plain) {
            assert_eq!(a[8..], b[8..]);
        }
    }

    #[test]
    fn a_message_the_channel_pdu_header_cannot_announce_is_refused() {
        assert_eq!(channel_pdu_length(u32::MAX as usize), Ok(u32::MAX));
        #[cfg(target_pointer_width = "64")]
        assert_eq!(
            channel_pdu_length(u32::MAX as usize + 1),
            Err(EncodeError::TooLong {
                field: "CHANNEL_PDU_HEADER.length",
                len: u32::MAX as usize + 1,
                max: u32::MAX as usize,
            })
        );
    }

    #[test]
    fn truncated_header_is_a_typed_error() {
        assert!(matches!(
            ChannelChunk::decode(&[0x01, 0x02, 0x03]).unwrap_err(),
            DecodeError::NotEnoughBytes { .. }
        ));
    }
}
