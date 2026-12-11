//! Slow-path graphics Update PDUs (MS-RDPBCGR 2.2.9.1.1.3.1) — the Share Data PDU bodies
//! (`pduType2` = [`crate::share::PDU_TYPE2_UPDATE`]) that carry bitmap rectangles and palette
//! changes. These flow server → client: the client decodes them, and a host's test server encodes
//! the Bitmap Update ([`BitmapUpdate::encode`]).

use crate::cursor::ReadCursor;
use crate::error::u16_length;
use crate::{DecodeError, EncodeError};

/// `updateType`: orders (drawing orders — skipped until the orders epic).
pub const UPDATETYPE_ORDERS: u16 = 0x0000;
/// `updateType`: bitmap rectangles.
pub const UPDATETYPE_BITMAP: u16 = 0x0001;
/// `updateType`: palette.
pub const UPDATETYPE_PALETTE: u16 = 0x0002;
/// `updateType`: synchronize (no payload; a no-op for clients).
pub const UPDATETYPE_SYNCHRONIZE: u16 = 0x0003;

/// `TS_BITMAP_DATA.flags`: the bitmap data is compressed.
pub const BITMAP_COMPRESSION: u16 = 0x0001;
/// `TS_BITMAP_DATA.flags`: no `TS_CD_HEADER` precedes the compressed data (set by servers
/// when the client advertised `NO_BITMAP_COMPRESSION_HDR` in its General capability set).
pub const NO_BITMAP_COMPRESSION_HDR: u16 = 0x0400;

/// One bitmap rectangle (TS_BITMAP_DATA, 2.2.9.1.1.3.1.2.2). The destination rectangle is
/// inclusive (`right`/`bottom` are the last column/row); `width`/`height` are the dimensions
/// of the carried bitmap, which may overhang the destination by up to 3 pixels of padding on
/// the right/bottom (legacy 4-pixel alignment).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BitmapData {
    /// `destLeft`.
    pub left: u16,
    /// `destTop`.
    pub top: u16,
    /// `destRight` (inclusive).
    pub right: u16,
    /// `destBottom` (inclusive).
    pub bottom: u16,
    /// `width` of the carried bitmap.
    pub width: u16,
    /// `height` of the carried bitmap.
    pub height: u16,
    /// `bitsPerPixel` of the carried bitmap (8/15/16/24/32).
    pub bits_per_pixel: u16,
    /// True when [`BITMAP_COMPRESSION`] is set: 8–24 bpp data is interleaved RLE, 32 bpp is
    /// RDP6 planar (MS-RDPBCGR 2.2.9.1.1.3.1.2.2 `bitmapDataStream`).
    pub compressed: bool,
    /// The bitmap bytes (any `TS_CD_HEADER` already stripped — its fields are redundant).
    pub data: Vec<u8>,
}

fn size_refusal(width: u16, height: u16) -> Option<(&'static str, &'static str)> {
    (width == 0 || height == 0).then_some(("TS_BITMAP_DATA", "zero-sized bitmap rectangle"))
}

/// A decoded Bitmap Update (TS_UPDATE_BITMAP_DATA, 2.2.9.1.1.3.1.2.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BitmapUpdate {
    /// `rectangles`, in wire order (the server paints them first to last).
    pub rectangles: Vec<BitmapData>,
}

impl BitmapUpdate {
    /// Decode the body following the `updateType` field (which the caller has already read
    /// and matched against [`UPDATETYPE_BITMAP`]).
    pub fn decode(cur: &mut ReadCursor<'_>) -> Result<Self, DecodeError> {
        let count = cur.read_u16_le()? as usize;
        let mut rectangles = Vec::with_capacity(count.min(64));
        for _ in 0..count {
            let left = cur.read_u16_le()?;
            let top = cur.read_u16_le()?;
            let right = cur.read_u16_le()?;
            let bottom = cur.read_u16_le()?;
            let width = cur.read_u16_le()?;
            let height = cur.read_u16_le()?;
            let bits_per_pixel = cur.read_u16_le()?;
            let flags = cur.read_u16_le()?;
            let mut length = cur.read_u16_le()? as usize;

            let compressed = flags & BITMAP_COMPRESSION != 0;
            let mut main_body = None;
            if compressed && flags & NO_BITMAP_COMPRESSION_HDR == 0 {
                // TS_CD_HEADER (8 bytes): all four fields restate what the bitmap header
                // already says, so it is validated for size and dropped.
                if length < 8 {
                    return Err(DecodeError::InvalidField {
                        field: "TS_BITMAP_DATA.bitmapLength",
                        reason: "compressed data shorter than its TS_CD_HEADER",
                    });
                }
                cur.read_u16_le()?; // cbCompFirstRowSize (MUST be 0)
                main_body = Some(cur.read_u16_le()? as usize);
                cur.read_u16_le()?; // cbScanWidth
                cur.read_u16_le()?; // cbUncompressedSize
                length -= 8;
            }
            // Always consume the full bitmapLength from the cursor — a cbCompMainBodySize
            // smaller than the remaining bytes means trailing padding, which must not bleed
            // into the next rectangle's fields. The data itself is truncated to the body.
            let raw = cur.read_slice(length)?;
            let data = match main_body {
                Some(body) => raw[..body.min(raw.len())].to_vec(),
                None => raw.to_vec(),
            };
            if let Some((field, reason)) = size_refusal(width, height) {
                return Err(DecodeError::InvalidField { field, reason });
            }
            rectangles.push(BitmapData {
                left,
                top,
                right,
                bottom,
                width,
                height,
                bits_per_pixel,
                compressed,
                data,
            });
        }
        Ok(Self { rectangles })
    }
}

impl BitmapUpdate {
    /// Encode a whole `TS_UPDATE_BITMAP_DATA`, `updateType` ([`UPDATETYPE_BITMAP`]) included: the
    /// body of a fast-path Bitmap Update ([`crate::fastpath::FP_UPDATE_BITMAP`]) and of a slow-path
    /// one. A compressed rectangle is written with a `TS_CD_HEADER` when `compression_header` is
    /// set, and with [`NO_BITMAP_COMPRESSION_HDR`] otherwise; which one a client takes is announced
    /// by [`crate::capability::GENERAL_NO_BITMAP_COMPRESSION_HDR`] in its General capability set,
    /// so the choice is the host's. The header's fields are derived
    /// from the rectangle: `cbCompMainBodySize` is the data's length, `cbScanWidth` the width
    /// (`[MS-RDPBCGR]` 2.2.9.1.1.3.1.2.3: in pixels, divisible by 4), and `cbUncompressedSize`
    /// width × height × the bytes of `bitsPerPixel`.
    ///
    /// # Errors
    ///
    /// [`EncodeError::InvalidField`] for a rectangle [`Self::decode`] refuses (a zero width or
    /// height) and for a `TS_CD_HEADER` whose width is not divisible by 4;
    /// [`EncodeError::TooLong`] for more than 65535 rectangles or a length a 16-bit field cannot
    /// hold.
    pub fn encode(&self, compression_header: bool) -> Result<Vec<u8>, EncodeError> {
        let count = u16_length(
            "TS_UPDATE_BITMAP_DATA.numberRectangles",
            self.rectangles.len(),
        )?;
        let mut out = Vec::new();
        out.extend_from_slice(&UPDATETYPE_BITMAP.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        for rect in &self.rectangles {
            rect.encode_into(compression_header, &mut out)?;
        }
        Ok(out)
    }
}

impl BitmapData {
    fn encode_into(&self, compression_header: bool, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        if let Some((field, reason)) = size_refusal(self.width, self.height) {
            return Err(EncodeError::InvalidField { field, reason });
        }
        let header = if self.compressed && compression_header {
            Some(self.compression_header()?)
        } else {
            None
        };
        let flags = match (self.compressed, compression_header) {
            (false, _) => 0,
            (true, true) => BITMAP_COMPRESSION,
            (true, false) => BITMAP_COMPRESSION | NO_BITMAP_COMPRESSION_HDR,
        };
        let header_len = header.map_or(0, |h| h.len());
        let length = u16_length("TS_BITMAP_DATA.bitmapLength", header_len + self.data.len())?;
        for v in [
            self.left,
            self.top,
            self.right,
            self.bottom,
            self.width,
            self.height,
            self.bits_per_pixel,
            flags,
            length,
        ] {
            out.extend_from_slice(&v.to_le_bytes());
        }
        if let Some(header) = header {
            out.extend_from_slice(&header);
        }
        out.extend_from_slice(&self.data);
        Ok(())
    }

    fn compression_header(&self) -> Result<[u8; 8], EncodeError> {
        if !self.width.is_multiple_of(4) {
            return Err(EncodeError::InvalidField {
                field: "TS_CD_HEADER.cbScanWidth",
                reason: "the width of a compressed bitmap must be divisible by 4",
            });
        }
        let main_body = u16_length("TS_CD_HEADER.cbCompMainBodySize", self.data.len())?;
        let uncompressed = usize::from(self.width)
            .checked_mul(usize::from(self.height))
            .and_then(|pixels| pixels.checked_mul(usize::from(self.bits_per_pixel).div_ceil(8)))
            .unwrap_or(usize::MAX);
        let uncompressed = u16_length("TS_CD_HEADER.cbUncompressedSize", uncompressed)?;
        let mut header = [0u8; 8];
        header[2..4].copy_from_slice(&main_body.to_le_bytes());
        header[4..6].copy_from_slice(&self.width.to_le_bytes());
        header[6..8].copy_from_slice(&uncompressed.to_le_bytes());
        Ok(header)
    }
}

/// A decoded Palette Update (TS_UPDATE_PALETTE_DATA, 2.2.9.1.1.3.1.1): 256 RGB entries that
/// replace the current palette for subsequent 8-bpp bitmap data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaletteUpdate {
    /// `paletteEntries` as `[r, g, b]`.
    pub entries: [[u8; 3]; 256],
}

impl PaletteUpdate {
    /// Decode the body following the `updateType` field.
    pub fn decode(cur: &mut ReadCursor<'_>) -> Result<Self, DecodeError> {
        cur.read_u16_le()?; // pad2Octets
        let count = cur.read_u32_le()? as usize;
        if count != 256 {
            return Err(DecodeError::InvalidField {
                field: "TS_UPDATE_PALETTE_DATA.numberColors",
                reason: "palette updates must carry exactly 256 colors",
            });
        }
        let mut entries = [[0u8; 3]; 256];
        for entry in &mut entries {
            entry.copy_from_slice(cur.read_slice(3)?);
        }
        Ok(Self { entries })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    /// One `TS_BITMAP_DATA`, weighted into what the parser admits: flags on the compression
    /// combinations, `bitmapLength` and the dimensions small enough for the payload to back them,
    /// with an `any` arm on each so the reject branches stay driven.
    fn arb_rect() -> impl Strategy<Value = Vec<u8>> {
        let flags = prop_oneof![
            Just(0u16),
            Just(BITMAP_COMPRESSION),
            Just(BITMAP_COMPRESSION | NO_BITMAP_COMPRESSION_HDR),
            any::<u16>(),
        ];
        let small = || prop_oneof![3 => 0u16..4, 1 => any::<u16>()];
        let length = prop_oneof![3 => 0u16..24, 1 => any::<u16>()];
        (
            proptest::collection::vec(any::<u16>(), 4),
            small(),
            small(),
            any::<u16>(),
            flags,
            length,
            proptest::collection::vec(any::<u8>(), 0..=32),
        )
            .prop_map(|(bounds, width, height, bpp, flags, length, payload)| {
                let mut out = Vec::new();
                for v in bounds
                    .into_iter()
                    .chain([width, height, bpp, flags, length])
                {
                    out.extend_from_slice(&v.to_le_bytes());
                }
                out.extend_from_slice(&payload);
                out
            })
    }

    fn arb_bitmap_data() -> impl Strategy<Value = BitmapData> {
        (
            proptest::collection::vec(any::<u16>(), 4),
            (1u16..=16).prop_map(|w| w * 4),
            1u16..=64,
            proptest::sample::select(vec![8u16, 15, 16, 24, 32]),
            any::<bool>(),
            proptest::collection::vec(any::<u8>(), 0..=32),
        )
            .prop_map(
                |(bounds, width, height, bits_per_pixel, compressed, data)| BitmapData {
                    left: bounds[0],
                    top: bounds[1],
                    right: bounds[2],
                    bottom: bounds[3],
                    width,
                    height,
                    bits_per_pixel,
                    compressed,
                    data,
                },
            )
    }

    proptest! {
        // ADR-0008: the no-panic property for the two slow-path update bodies. Undirected bytes
        // would declare a rectangle count near 32768 and a `bitmapLength` past the input, so the
        // bitmap generator builds rectangles field by field; the palette one is weighted onto
        // the exact 256 its `numberColors` gate admits.
        #![proptest_config(ProptestConfig::with_cases(2048))]
        #[test]
        fn bitmap_update_decode_never_panics_on_arbitrary_input(
            count in prop_oneof![3 => 0u16..4, 1 => any::<u16>()],
            rects in proptest::collection::vec(arb_rect(), 0..4),
            cut in any::<prop::sample::Index>(),
        ) {
            let mut body = count.to_le_bytes().to_vec();
            for rect in rects {
                body.extend_from_slice(&rect);
            }
            body.truncate(cut.index(body.len() + 1));
            let _ = BitmapUpdate::decode(&mut ReadCursor::new(&body, "proptest bitmap update"));
        }

        #[test]
        fn bitmap_update_round_trips(
            rectangles in proptest::collection::vec(arb_bitmap_data(), 0..4),
            compression_header in any::<bool>(),
        ) {
            let update = BitmapUpdate { rectangles };
            let body = update.encode(compression_header).unwrap();
            let mut cur = ReadCursor::new(&body, "proptest bitmap update round trip");
            prop_assert_eq!(cur.read_u16_le().unwrap(), UPDATETYPE_BITMAP);
            prop_assert_eq!(BitmapUpdate::decode(&mut cur).unwrap(), update);
            prop_assert_eq!(cur.remaining(), 0);
        }

        #[test]
        fn palette_update_decode_never_panics_on_arbitrary_input(
            count in prop_oneof![3 => Just(256u32), 1 => any::<u32>()],
            entries in proptest::collection::vec(any::<u8>(), 0..=800),
        ) {
            let mut body = vec![0u8, 0];
            body.extend_from_slice(&count.to_le_bytes());
            body.extend_from_slice(&entries);
            let _ = PaletteUpdate::decode(&mut ReadCursor::new(&body, "proptest palette update"));
        }
    }

    fn rect_bytes(flags: u16, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        for v in [0u16, 0, 3, 1, 4, 2, 16, flags, payload.len() as u16] {
            out.extend_from_slice(&v.to_le_bytes());
        }
        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn bitmap_update_without_compression_header() {
        let mut body = 1u16.to_le_bytes().to_vec(); // numberRectangles
        body.extend_from_slice(&rect_bytes(
            BITMAP_COMPRESSION | NO_BITMAP_COMPRESSION_HDR,
            &[0xAA; 10],
        ));
        let mut cur = ReadCursor::new(&body, "test");
        let update = BitmapUpdate::decode(&mut cur).unwrap();
        assert_eq!(cur.remaining(), 0);
        let rect = &update.rectangles[0];
        assert_eq!((rect.right, rect.bottom), (3, 1));
        assert_eq!((rect.width, rect.height, rect.bits_per_pixel), (4, 2, 16));
        assert!(rect.compressed);
        assert_eq!(rect.data, vec![0xAA; 10]);
    }

    #[test]
    fn bitmap_update_strips_the_cd_header() {
        // TS_CD_HEADER: firstRow 0, mainBody 6, scanWidth 8, uncompressed 16 — then 6 bytes.
        let mut payload = Vec::new();
        for v in [0u16, 6, 8, 16] {
            payload.extend_from_slice(&v.to_le_bytes());
        }
        payload.extend_from_slice(&[1, 2, 3, 4, 5, 6]);
        let mut body = 1u16.to_le_bytes().to_vec();
        body.extend_from_slice(&rect_bytes(BITMAP_COMPRESSION, &payload));
        let mut cur = ReadCursor::new(&body, "test");
        let update = BitmapUpdate::decode(&mut cur).unwrap();
        assert_eq!(update.rectangles[0].data, vec![1, 2, 3, 4, 5, 6]);
    }

    #[test]
    fn cd_header_trailing_padding_does_not_desync_the_next_rectangle() {
        // Rect 1: bitmapLength 16 = 8 (CD header) + 5 body + 3 pad; mainBody says 5.
        let mut payload = Vec::new();
        for v in [0u16, 5, 8, 16] {
            payload.extend_from_slice(&v.to_le_bytes());
        }
        payload.extend_from_slice(&[1, 2, 3, 4, 5]); // body
        payload.extend_from_slice(&[0xEE; 3]); // trailing pad
        let mut body = 2u16.to_le_bytes().to_vec();
        body.extend_from_slice(&rect_bytes(BITMAP_COMPRESSION, &payload));
        body.extend_from_slice(&rect_bytes(0, &[9, 9, 9]));
        let mut cur = ReadCursor::new(&body, "test");
        let update = BitmapUpdate::decode(&mut cur).unwrap();
        assert_eq!(cur.remaining(), 0);
        assert_eq!(update.rectangles.len(), 2);
        // Body truncated to mainBody, padding consumed — the second rect parses intact.
        assert_eq!(update.rectangles[0].data, vec![1, 2, 3, 4, 5]);
        assert_eq!(update.rectangles[1].data, vec![9, 9, 9]);
        assert_eq!(update.rectangles[1].bits_per_pixel, 16);
    }

    #[test]
    fn uncompressed_rectangle_keeps_raw_bytes() {
        let mut body = 1u16.to_le_bytes().to_vec();
        body.extend_from_slice(&rect_bytes(0, &[7; 16]));
        let mut cur = ReadCursor::new(&body, "test");
        let update = BitmapUpdate::decode(&mut cur).unwrap();
        assert!(!update.rectangles[0].compressed);
        assert_eq!(update.rectangles[0].data.len(), 16);
    }

    fn u16_at(body: &[u8], at: usize) -> u16 {
        u16::from_le_bytes([body[at], body[at + 1]])
    }

    fn rect(width: u16, compressed: bool, data: &[u8]) -> BitmapData {
        BitmapData {
            left: 0,
            top: 0,
            right: width - 1,
            bottom: 1,
            width,
            height: 2,
            bits_per_pixel: 32,
            compressed,
            data: data.to_vec(),
        }
    }

    #[test]
    fn a_compressed_rectangle_carries_a_cd_header_derived_from_its_size() {
        let update = BitmapUpdate {
            rectangles: vec![rect(4, true, &[1, 2, 3])],
        };
        let body = update.encode(true).unwrap();
        let (update_type, rectangle_count) = (u16_at(&body, 0), u16_at(&body, 2));
        assert_eq!((update_type, rectangle_count), (UPDATETYPE_BITMAP, 1));
        let (flags, bitmap_length) = (u16_at(&body, 18), u16_at(&body, 20));
        assert_eq!((flags, bitmap_length), (BITMAP_COMPRESSION, 8 + 3));
        let cd_header = [22, 24, 26, 28].map(|at| u16_at(&body, at));
        let (first_row, main_body, scan_width, uncompressed) = (0, 3, 4, 4 * 2 * 4);
        assert_eq!(cd_header, [first_row, main_body, scan_width, uncompressed]);
        assert_eq!(&body[30..], &[1, 2, 3]);

        let mut high_color = rect(4, true, &[1]);
        high_color.bits_per_pixel = 15;
        let body = BitmapUpdate {
            rectangles: vec![high_color],
        }
        .encode(true)
        .unwrap();
        let two_bytes_for_15_bits = 2;
        assert_eq!(u16_at(&body, 28), 4 * 2 * two_bytes_for_15_bits);

        let bare = update.encode(false).unwrap();
        assert_eq!(
            &bare[18..20],
            &(BITMAP_COMPRESSION | NO_BITMAP_COMPRESSION_HDR).to_le_bytes()
        );
        assert_eq!(&bare[20..], &[3, 0, 1, 2, 3]);
    }

    #[test]
    fn an_uncompressed_rectangle_never_carries_a_cd_header() {
        let body = BitmapUpdate {
            rectangles: vec![rect(3, false, &[7; 24])],
        }
        .encode(true)
        .unwrap();
        let (flags, bitmap_length) = (u16_at(&body, 18), u16_at(&body, 20));
        assert_eq!((flags, bitmap_length), (0, 24));
        assert_eq!(body.len(), 22 + 24);
    }

    #[test]
    fn the_encoder_refuses_what_the_wire_cannot_carry() {
        let refused = |rect: BitmapData, header| {
            BitmapUpdate {
                rectangles: vec![rect],
            }
            .encode(header)
            .unwrap_err()
        };
        let mut empty = rect(4, false, &[]);
        empty.height = 0;
        assert!(matches!(
            refused(empty, true),
            EncodeError::InvalidField {
                field: "TS_BITMAP_DATA",
                ..
            }
        ));
        assert!(matches!(
            refused(rect(6, true, &[0]), true),
            EncodeError::InvalidField {
                field: "TS_CD_HEADER.cbScanWidth",
                ..
            }
        ));
        assert!(
            BitmapUpdate {
                rectangles: vec![rect(6, true, &[0])]
            }
            .encode(false)
            .is_ok()
        );
        let mut big = rect(128, true, &[0]);
        big.height = 128;
        assert!(matches!(
            refused(big, true),
            EncodeError::TooLong {
                field: "TS_CD_HEADER.cbUncompressedSize",
                len: 65536,
                ..
            }
        ));
        let mut largest = rect(65532, true, &[0]);
        largest.height = u16::MAX;
        assert!(matches!(
            refused(largest, true),
            EncodeError::TooLong {
                field: "TS_CD_HEADER.cbUncompressedSize",
                ..
            }
        ));
        assert!(matches!(
            refused(rect(4, false, &vec![0; 65536]), true),
            EncodeError::TooLong {
                field: "TS_BITMAP_DATA.bitmapLength",
                ..
            }
        ));
        assert!(matches!(
            refused(rect(4, true, &vec![0; 65530]), true),
            EncodeError::TooLong {
                field: "TS_BITMAP_DATA.bitmapLength",
                len: 65538,
                ..
            }
        ));
    }

    #[test]
    fn palette_update_decodes_256_entries() {
        let mut body = 0u16.to_le_bytes().to_vec();
        body.extend_from_slice(&256u32.to_le_bytes());
        for i in 0..256usize {
            body.extend_from_slice(&[i as u8, 1, 2]);
        }
        let mut cur = ReadCursor::new(&body, "test");
        let palette = PaletteUpdate::decode(&mut cur).unwrap();
        assert_eq!(palette.entries[0], [0, 1, 2]);
        assert_eq!(palette.entries[255], [255, 1, 2]);
    }

    #[test]
    fn malformed_updates_are_typed_errors() {
        // Palette with the wrong color count.
        let mut body = 0u16.to_le_bytes().to_vec();
        body.extend_from_slice(&16u32.to_le_bytes());
        let mut cur = ReadCursor::new(&body, "test");
        assert!(matches!(
            PaletteUpdate::decode(&mut cur),
            Err(DecodeError::InvalidField { .. })
        ));
        // Bitmap rectangle whose length overruns the buffer.
        let mut body = 1u16.to_le_bytes().to_vec();
        let mut rect = rect_bytes(0, &[1, 2, 3]);
        rect.truncate(rect.len() - 2); // cut payload short
        body.extend_from_slice(&rect);
        let mut cur = ReadCursor::new(&body, "test");
        assert!(BitmapUpdate::decode(&mut cur).is_err());
    }
}
