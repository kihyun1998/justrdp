//! RDP6 planar bitmap decompression and compression (`RDP6_BITMAP_STREAM`, MS-RDPEGDI
//! 2.2.2.5.1 / algorithm 3.1.9) — the format 32-bpp slow-path bitmap data uses.
//!
//! The stream is one header byte, then color planes: an optional alpha plane, a full-resolution
//! luma/red plane, and two chroma/green/blue planes (optionally subsampled 2×2). Each plane is
//! either raw or RLE-compressed with the RDP6 scheme: scanline segments of raw bytes plus a
//! run of the last byte, and every scanline after the first stores **deltas** to the line
//! above (zigzag-folded into unsigned bytes). With a color-loss level > 0 the planes are
//! AYCoCg and pass through an inverse color transform; MS-RDPEGDI 3.1.9.1.2 swaps the R and B
//! planes when no alpha plane is present.
//!
//! Output is BGR24 in the stream's own scanline order — the same byte order and (bottom-up)
//! orientation slow-path 24-bpp bitmap data carries, so one color seam serves both.
//! [`compress`] takes that same layout and writes the ARGB definition only.
//!
//! Self-owned (ADR-0003 phase 2 from the start); `ironrdp-graphics::rdp6` is the differential
//! oracle, never a dependency.

/// Why a planar stream could not be decompressed or compressed. Malformed input is always a
/// typed error, never a panic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlanarError {
    /// `width` or `height` is zero.
    EmptyImage,
    /// A `width × height`-derived buffer size overflows `usize` on this target — only reachable on
    /// a **32-bit** target (notably **wasm32**, a stated reach goal — ADR-0002 amendment / #100),
    /// where the `usize` params can make `width × height` (or the ×3 BGR output) exceed `u32::MAX`.
    /// Returned instead of a debug panic / release wrap. Sibling of the pointer guard (#151 / #155).
    ///
    /// **It covers two ceilings, not one (#263)**: a `checked_mul` stops at `usize::MAX` while
    /// `Vec` refuses above `isize::MAX`, so the `full_size * 3` reservation had the same 2 GiB
    /// gap the sibling decoders were measured in. Closed here on the **contract rather than on
    /// a reproduction**, which is the honest description: two probes on `i686-pc-windows-msvc`
    /// hit an earlier guard (`TruncatedInput` on the raw path, `InvalidSegment` on the RLE
    /// path), and reaching the reservation needs three ~720 MB plane allocations to succeed
    /// first, marginal in a 32-bit address space. `full_size` narrows through
    /// `crate::allocatable` regardless — the family gets one answer whether or not each
    /// member's band was individually reached. See
    /// [the invariant].
    ///
    /// [the invariant]: https://github.com/kihyun1998/justrdp/blob/master/docs/map/invariant/decoder-dimension-overflow-32bit.md
    DimensionsOverflow {
        /// The requested width.
        width: usize,
        /// The requested height.
        height: usize,
    },
    /// The stream ended inside a header, segment, or plane.
    TruncatedInput,
    /// An RLE segment is malformed (zero control byte, or a segment overrunning its scanline).
    InvalidSegment,
    /// [`compress`]'s input is not `width × height` BGR24 pixels.
    WrongInputLength {
        /// `width × height × 3`.
        expected: usize,
        /// The input's length.
        actual: usize,
    },
}

impl core::fmt::Display for PlanarError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            PlanarError::EmptyImage => write!(f, "empty image (zero width or height)"),
            PlanarError::DimensionsOverflow { width, height } => {
                write!(f, "{width}x{height} pixels overflow usize on this target")
            }
            PlanarError::TruncatedInput => write!(f, "planar stream ended early"),
            PlanarError::InvalidSegment => write!(f, "malformed RDP6 RLE segment"),
            PlanarError::WrongInputLength { expected, actual } => {
                write!(
                    f,
                    "{actual} bytes of BGR24 where the image needs {expected}"
                )
            }
        }
    }
}

impl core::error::Error for PlanarError {}

/// `RDP6_BITMAP_STREAM` header bits.
const HEADER_CLL_MASK: u8 = 0x07;
const HEADER_CS: u8 = 0x08;
const HEADER_RLE: u8 = 0x10;
const HEADER_NA: u8 = 0x20;

/// Decompress an RDP6 planar stream into `width × height` BGR24 pixels (scanlines in stream
/// order; see the module docs for orientation).
pub fn decompress(src: &[u8], width: usize, height: usize) -> Result<Vec<u8>, PlanarError> {
    if width == 0 || height == 0 {
        return Err(PlanarError::EmptyImage);
    }
    let header = *src.first().ok_or(PlanarError::TruncatedInput)?;
    let body = &src[1..];

    let cll = header & HEADER_CLL_MASK;
    let use_alpha = header & HEADER_NA == 0;
    let rle = header & HEADER_RLE != 0;
    // Chroma subsampling only applies to the AYCoCg definition (CLL > 0).
    let subsampled = cll > 0 && header & HEADER_CS != 0;

    let (chroma_w, chroma_h) = if subsampled {
        (width.div_ceil(2), height.div_ceil(2))
    } else {
        (width, height)
    };
    // width/height are usize, so on a 32-bit target a caller can make width × height exceed usize
    // (#155). Guard it once here; chroma_size ≤ full_size, so it needs no separate check.
    let full_size = width
        .checked_mul(height)
        .and_then(crate::allocatable)
        .ok_or(PlanarError::DimensionsOverflow { width, height })?;
    let chroma_size = chroma_w * chroma_h;

    // Decode the three color planes (the alpha plane is decoded only to advance the cursor —
    // slow-path bitmaps carry no meaningful alpha).
    let mut plane0 = vec![0u8; full_size];
    let mut plane1 = vec![0u8; chroma_size];
    let mut plane2 = vec![0u8; chroma_size];
    if rle {
        let mut pos = 0usize;
        if use_alpha {
            let mut alpha = vec![0u8; full_size];
            pos += decode_rle_plane(&body[pos.min(body.len())..], &mut alpha, width, height)?;
        }
        pos += decode_rle_plane(&body[pos.min(body.len())..], &mut plane0, width, height)?;
        pos += decode_rle_plane(
            &body[pos.min(body.len())..],
            &mut plane1,
            chroma_w,
            chroma_h,
        )?;
        decode_rle_plane(
            &body[pos.min(body.len())..],
            &mut plane2,
            chroma_w,
            chroma_h,
        )?;
    } else {
        let alpha_size = if use_alpha { full_size } else { 0 };
        // Raw planes are stored back to back; a single pad byte may trail the stream. The sum can
        // itself overflow on 32-bit even when each term fit (#155), so accumulate it checked.
        let needed = chroma_size
            .checked_mul(2)
            .and_then(|c2| c2.checked_add(alpha_size))
            .and_then(|s| s.checked_add(full_size))
            .ok_or(PlanarError::DimensionsOverflow { width, height })?;
        if body.len() < needed {
            return Err(PlanarError::TruncatedInput);
        }
        plane0.copy_from_slice(&body[alpha_size..alpha_size + full_size]);
        let p1 = alpha_size + full_size;
        plane1.copy_from_slice(&body[p1..p1 + chroma_size]);
        plane2.copy_from_slice(&body[p1 + chroma_size..p1 + 2 * chroma_size]);
    }

    // Reassemble to BGR24. full_size fit above, but full_size × 3 can still overflow on 32-bit
    // (reachable only if the full_size plane allocations above succeeded first) — check it (#155).
    let out_cap = full_size
        .checked_mul(3)
        .ok_or(PlanarError::DimensionsOverflow { width, height })?;
    let mut out = Vec::with_capacity(out_cap);
    if cll == 0 {
        // ARGB definition: planes are literally R, G, B.
        for i in 0..full_size {
            out.extend_from_slice(&[plane2[i], plane1[i], plane0[i]]);
        }
    } else {
        // AYCoCg definition: inverse transform with color-loss correction. The CLL counts the
        // bits dropped from the chroma components; shifting by CLL-1 (instead of CLL then
        // halving) folds the matrix's /2 into the restoration.
        let shift = cll - 1;
        for row in 0..height {
            let chroma_row = if subsampled { row / 2 } else { row };
            for col in 0..width {
                let chroma_col = if subsampled { col / 2 } else { col };
                let y = plane0[row * width + col] as i16;
                let chroma_idx = chroma_row * chroma_w + chroma_col;
                let co = (plane1[chroma_idx] << shift) as i8 as i16;
                let cg = (plane2[chroma_idx] << shift) as i8 as i16;

                let t = y - cg;
                let r = (t + co).clamp(0, 255) as u8;
                let g = (y + cg).clamp(0, 255) as u8;
                let b = (t - co).clamp(0, 255) as u8;
                // MS-RDPEGDI 3.1.9.1.2: without an alpha plane the R and B planes arrive
                // swapped, so the "r" we computed is the blue channel and vice versa.
                if use_alpha {
                    out.extend_from_slice(&[b, g, r]);
                } else {
                    out.extend_from_slice(&[r, g, b]);
                }
            }
        }
    }
    Ok(out)
}

/// Compress `width × height` BGR24 pixels (scanlines in stream order, as [`decompress`]
/// returns them) into an RDP6 planar stream: the ARGB definition (CLL 0) with no alpha plane and
/// no subsampling, the R, G and B planes RLE-compressed when `rle` is set and raw with the
/// trailing pad byte otherwise.
///
/// An RLE stream is at most `1 + 3 × height × (width + width / 15 + 1)` bytes, the capacity
/// reserved before any plane is written; a raw stream is `3 × width × height + 2`. Where that
/// size is past what this target can allocate the result is [`PlanarError::DimensionsOverflow`].
pub fn compress(
    bgr: &[u8],
    width: usize,
    height: usize,
    rle: bool,
) -> Result<Vec<u8>, PlanarError> {
    if width == 0 || height == 0 {
        return Err(PlanarError::EmptyImage);
    }
    let overflow = || PlanarError::DimensionsOverflow { width, height };
    let expected = width
        .checked_mul(height)
        .and_then(|pixels| pixels.checked_mul(3))
        .ok_or_else(overflow)?;
    if bgr.len() != expected {
        return Err(PlanarError::WrongInputLength {
            expected,
            actual: bgr.len(),
        });
    }
    // MS-RDPEGDI 2.2.2.5.1: the ARGB planes go red, green, blue; BGR24 holds them at 2, 1, 0.
    let channels = [2, 1, 0];
    let mut out;
    if rle {
        let capacity = rle_capacity(width, height).ok_or_else(overflow)?;
        out = Vec::with_capacity(capacity);
        out.push(HEADER_NA | HEADER_RLE);
        let mut above = vec![0u8; width];
        let mut line = vec![0u8; width];
        for channel in channels {
            compress_rle_plane(bgr, channel, &mut above, &mut line, &mut out);
        }
    } else {
        let capacity = expected
            .checked_add(2)
            .and_then(crate::allocatable)
            .ok_or_else(overflow)?;
        out = Vec::with_capacity(capacity);
        out.push(HEADER_NA);
        for channel in channels {
            out.extend(bgr.iter().skip(channel).step_by(3));
        }
        out.push(0);
    }
    Ok(out)
}

fn rle_capacity(width: usize, height: usize) -> Option<usize> {
    width
        .checked_add(width / 15 + 1)
        .and_then(|line| line.checked_mul(height))
        .and_then(|plane| plane.checked_mul(3))
        .and_then(|planes| planes.checked_add(1))
        .and_then(crate::allocatable)
}

/// RLE-compress one plane of `bgr`, the inverse of [`decode_rle_plane`]: the first scanline
/// as is, every later one as zigzag-folded deltas to the line above.
fn compress_rle_plane(
    bgr: &[u8],
    channel: usize,
    above: &mut [u8],
    line: &mut [u8],
    out: &mut Vec<u8>,
) {
    for (row, pixels) in bgr.chunks_exact(line.len() * 3).enumerate() {
        for ((value, prior), pixel) in line
            .iter_mut()
            .zip(above.iter_mut())
            .zip(pixels.as_chunks::<3>().0)
        {
            let current = pixel[channel];
            *value = if row == 0 {
                current
            } else {
                fold_delta(current.wrapping_sub(*prior))
            };
            *prior = current;
        }
        compress_rle_scanline(line, out);
    }
}

/// MS-RDPEGDI 3.1.9.2.1's delta encoding, which [`unfold_delta`] reverses.
fn fold_delta(delta: u8) -> u8 {
    if delta < 128 {
        delta << 1
    } else {
        ((255 - delta) << 1) + 1
    }
}

fn unfold_delta(folded: u8) -> u8 {
    if folded % 2 == 1 {
        255 - (folded >> 1)
    } else {
        folded >> 1
    }
}

/// Write one scanline as RDP6 RLE segments. A run repeats the last raw byte of the scanline,
/// zero before the first, so a run of it is written as a run-only segment and any other run of
/// three or more rides on the segment holding the raw byte it repeats.
fn compress_rle_scanline(line: &[u8], out: &mut Vec<u8>) {
    let run_of = |value: u8, from: usize, cap: usize| {
        line[from..]
            .iter()
            .take(cap)
            .take_while(|&&byte| byte == value)
            .count()
    };
    let mut col = 0;
    let mut last = 0u8;
    while col < line.len() {
        let run = run_of(last, col, 47);
        if run >= 3 {
            let control = match run {
                32.. => ((run - 32) << 4) | 2,
                16.. => ((run - 16) << 4) | 1,
                _ => run,
            };
            out.push(control as u8);
            col += run;
            continue;
        }
        let mut raw = 0;
        let mut tail = 0;
        while raw < 15 && col + raw < line.len() {
            raw += 1;
            tail = run_of(line[col + raw - 1], col + raw, 15);
            if tail >= 3 {
                break;
            }
        }
        let run = if tail >= 3 { tail } else { 0 };
        out.push(((raw << 4) | run) as u8);
        out.extend_from_slice(&line[col..col + raw]);
        last = line[col + raw - 1];
        col += raw + run;
    }
}

/// Decode one RLE-compressed plane, returning the number of source bytes consumed.
///
/// Each scanline is segments of `[control][raw bytes…]` where the control byte's high nibble
/// counts raw bytes and the low nibble a run of the last byte (1 → run 16+raw, raw 0;
/// 2 → run 32+raw, raw 0). Scanlines after the first hold zigzag-folded deltas to the line
/// above.
fn decode_rle_plane(
    src: &[u8],
    dst: &mut [u8],
    width: usize,
    height: usize,
) -> Result<usize, PlanarError> {
    let mut pos = 0usize;
    for row in 0..height {
        let mut col = 0usize;
        let mut last = 0u8;
        while col < width {
            let control = *src.get(pos).ok_or(PlanarError::TruncatedInput)?;
            pos += 1;
            if control == 0 {
                return Err(PlanarError::InvalidSegment);
            }
            let run_field = (control & 0x0F) as usize;
            let raw_field = (control >> 4) as usize;
            let (run, raw) = match run_field {
                1 => (16 + raw_field, 0),
                2 => (32 + raw_field, 0),
                run => (run, raw_field),
            };
            if col + raw + run > width {
                return Err(PlanarError::InvalidSegment);
            }
            if src.len() - pos < raw {
                return Err(PlanarError::TruncatedInput);
            }
            let out_base = row * width + col;
            dst[out_base..out_base + raw].copy_from_slice(&src[pos..pos + raw]);
            pos += raw;
            if raw > 0 {
                last = dst[out_base + raw - 1];
            }
            dst[out_base + raw..out_base + raw + run].fill(last);
            col += raw + run;
        }
        if row > 0 {
            // Resolve the deltas against the (already-resolved) line above.
            let (above, current) = dst.split_at_mut(row * width);
            let above = &above[(row - 1) * width..];
            for (value, &above_value) in current[..width].iter_mut().zip(above.iter()) {
                *value = above_value.wrapping_add(unfold_delta(*value));
            }
        }
    }
    Ok(pos)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    // Dimensions whose product overflows `usize` are a typed error, never a panic or wrap (#155,
    // sibling of #151). Only reachable on a 32-bit `usize`: 100_000 × 100_000 = 1e10 > u32::MAX but
    // fits 64-bit — hence the target gate. The `width × height` guard fires before any plane is
    // allocated, so no giant allocation is attempted. Proven on i686-pc-windows-msvc.
    #[cfg(target_pointer_width = "32")]
    #[test]
    fn overflowing_dimensions_are_a_typed_error_not_a_panic() {
        assert_eq!(
            decompress(&[0x00], 100_000, 100_000),
            Err(PlanarError::DimensionsOverflow {
                width: 100_000,
                height: 100_000,
            })
        );
    }

    proptest! {
        // ADR-0008 / issue #97 — the no-panic robustness property. `PlanarError`'s contract says
        // "malformed input is always a typed error, never a panic"; this asserts that contract
        // across the whole input space, not just the hand-picked vectors below. The planar `src`
        // is the unbounded, attacker-controlled blob (header byte + plane data), so it is fully
        // arbitrary; width/height are bounded as a **budget trade**. The old wording — "they
        // arrive from fixed u16 `TS_BITMAP_DATA` header fields, never the stream" — is retracted
        // twice over (#263, ADR-0008 amendment 2026-08-31): a header field *is* the stream, and
        // `decompress` takes `usize`, so its signature carries no `u16` bound at all. Not widened
        // here: three plane allocations of `width * height` each precede the interesting
        // arithmetic, so an unbounded arm buys allocation time rather than coverage. Reaching the end without unwinding IS the assertion —
        // proptest fails (and shrinks to a minimal counterexample) on any panic / arithmetic
        // overflow / OOB. This is not hypothetical: FreeRDP's RDP6 planar decoder took an OOB
        // read here (CVE-2024-32458, `planar_skip_plane_rle`).
        #![proptest_config(ProptestConfig::with_cases(2048))]
        #[test]
        fn decompress_never_panics_on_arbitrary_input(
            width in 0usize..=64,
            height in 0usize..=64,
            src in proptest::collection::vec(any::<u8>(), 0..=512),
        ) {
            let _ = decompress(&src, width, height);
        }
    }

    #[cfg(target_pointer_width = "32")]
    #[test]
    fn compress_refuses_dimensions_past_usize_as_a_typed_error() {
        for (width, height) in [(100_000, 100_000), (40_000, 40_000)] {
            assert_eq!(
                compress(&[], width, height, true),
                Err(PlanarError::DimensionsOverflow { width, height })
            );
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(1024))]
        #[test]
        fn compress_then_decompress_gives_back_the_pixels(
            (width, height, rle, bgr) in (1usize..=100, 1usize..=8, any::<bool>())
                .prop_flat_map(|(width, height, rle)| {
                    let len = width * height * 3;
                    let runs = proptest::collection::vec((any::<u8>(), 1usize..=150), 1..=40)
                        .prop_map(move |runs| {
                            let mut bytes: Vec<u8> = runs
                                .into_iter()
                                .flat_map(|(value, count)| std::iter::repeat_n(value, count))
                                .collect();
                            bytes.resize(len, 0);
                            bytes
                        });
                    (
                        Just(width),
                        Just(height),
                        Just(rle),
                        prop_oneof![
                            proptest::collection::vec(any::<u8>(), len),
                            proptest::collection::vec(0u8..=1, len),
                            runs,
                        ],
                    )
                }),
        ) {
            let stream = compress(&bgr, width, height, rle).unwrap();
            if rle {
                prop_assert!(stream.len() <= rle_capacity(width, height).unwrap());
            }
            prop_assert_eq!(decompress(&stream, width, height), Ok(bgr));
        }
    }

    #[test]
    fn unfold_delta_reverses_fold_delta() {
        for delta in 0..=255 {
            assert_eq!(unfold_delta(fold_delta(delta)), delta, "delta {delta}");
        }
    }

    #[track_caller]
    fn assert_gray_planes_encode_as(plane: &[u8], width: usize, segments: &[u8]) {
        let gray: Vec<u8> = plane.iter().flat_map(|&v| [v, v, v]).collect();
        let mut expected = vec![HEADER_NA | HEADER_RLE];
        for _ in 0..3 {
            expected.extend_from_slice(segments);
        }
        assert_eq!(
            compress(&gray, width, plane.len() / width, true),
            Ok(expected),
            "{width}-wide plane"
        );
    }

    #[test]
    fn rle_planes_encode_as_the_spec_examples() {
        // MS-RDPEGDI 3.1.9.2 (AAAABBCCCCCD), 3.1.9.2.1 (three scanlines) and 3.1.9.2.2 (100 × A).
        let cases: [(&[u8], usize, &[u8]); 3] = [
            (
                b"AAAABBCCCCCD",
                12,
                &[0x13, b'A', 0x34, b'B', b'B', b'C', 0x10, b'D'],
            ),
            (
                &[
                    255, 255, 255, 255, 254, 253, 254, 192, 132, 96, 75, 25, 253, 140, 62, 14, 135,
                    193,
                ],
                6,
                &[
                    0x13, 0xFF, 0x20, 0xFE, 0xFD, 0x60, 0x01, 0x7D, 0xF5, 0xC2, 0x9A, 0x38, 0x60,
                    0x01, 0x67, 0x8B, 0xA3, 0x78, 0xAF,
                ],
            ),
            (&[b'A'; 100], 100, &[0x1F, b'A', 0xF2, 0x52]),
        ];
        for (plane, width, segments) in cases {
            assert_gray_planes_encode_as(plane, width, segments);
        }
    }

    #[test]
    fn a_run_shorter_than_three_stays_raw_and_a_run_of_32_takes_the_long_form() {
        // MS-RDPEGDI 3.1.9.2 ("BB is too short to be a RUN") and 2.2.2.5.1.2 (nRunLength 2).
        let cases: [(&[u8], &[u8]); 5] = [
            (&[0; 2], &[0x20, 0, 0]),
            (&[0; 3], &[0x03]),
            (b"ABBB", &[0x40, b'A', b'B', b'B', b'B']),
            (b"ABCDEFGHIJKLMNOOO", b"\xF0ABCDEFGHIJKLMNO\x20OO"),
            (&[b'A'; 48], &[0x1F, b'A', 0x02]),
        ];
        for (plane, segments) in cases {
            assert_gray_planes_encode_as(plane, plane.len(), segments);
        }
    }

    #[test]
    fn raw_planes_go_red_green_blue_then_a_pad_byte() {
        assert_eq!(
            compress(&[5, 3, 1, 6, 4, 2], 2, 1, false),
            Ok(vec![HEADER_NA, 1, 2, 3, 4, 5, 6, 0])
        );
    }

    #[test]
    fn compress_refuses_what_it_cannot_encode() {
        assert_eq!(compress(&[], 0, 1, true), Err(PlanarError::EmptyImage));
        assert_eq!(compress(&[], 1, 0, false), Err(PlanarError::EmptyImage));
        assert_eq!(
            compress(&[1, 2, 3, 4, 5], 2, 1, true),
            Err(PlanarError::WrongInputLength {
                expected: 6,
                actual: 5
            })
        );
        assert_eq!(
            compress(&[0; 9], 2, 1, false),
            Err(PlanarError::WrongInputLength {
                expected: 6,
                actual: 9
            })
        );
    }

    #[test]
    fn raw_argb_planes_reassemble_to_bgr() {
        // 2×1, no alpha (NA set), no RLE, CLL 0 → planes R, G, B raw + 1 pad byte.
        let src = [
            HEADER_NA, // header: raw ARGB without alpha
            1, 2, // R plane
            3, 4, // G plane
            5, 6, // B plane
            0, // pad
        ];
        let out = decompress(&src, 2, 1).unwrap();
        assert_eq!(out, [5, 3, 1, 6, 4, 2]); // BGR per pixel
    }

    #[test]
    fn rle_run_and_raw_segments() {
        // 4×2 single-logical-plane exercise via ARGB (decode three identical planes).
        // Plane scanline 1: control 0x13 → raw 1 (value 9), run 3 → 9,9,9,9.
        // Scanline 2: control 0x13 raw 1 (delta 2 → +1), run 3 → 10,10,10,10.
        let plane = [0x13, 9, 0x13, 2];
        let mut src = vec![HEADER_NA | HEADER_RLE];
        src.extend_from_slice(&plane); // R
        src.extend_from_slice(&plane); // G
        src.extend_from_slice(&plane); // B
        let out = decompress(&src, 4, 2).unwrap();
        assert_eq!(&out[..3], &[9, 9, 9]);
        assert_eq!(&out[12..15], &[10, 10, 10]);
        assert_eq!(out.len(), 4 * 2 * 3);
    }

    #[test]
    fn delta_unfolding_is_zigzag() {
        // Odd delta 1 → 255 - 0 = 255 ≡ -1; even delta 2 → +1.
        // Plane: row 1 raw 100; row 2 delta 1 → 99.
        let plane = [0x10, 100, 0x10, 1];
        let mut src = vec![HEADER_NA | HEADER_RLE];
        for _ in 0..3 {
            src.extend_from_slice(&plane);
        }
        let out = decompress(&src, 1, 2).unwrap();
        assert_eq!(out, [100, 100, 100, 99, 99, 99]);
    }

    #[test]
    fn aycocg_identity_luma_with_unit_cll() {
        // CLL 1, no subsampling, no alpha, raw: Y = 128, Co = Cg = 0 → gray 128 everywhere.
        let mut src = vec![HEADER_NA | 0x01];
        src.extend_from_slice(&[128, 128]); // Y plane (2×1)
        src.extend_from_slice(&[0, 0]); // Co
        src.extend_from_slice(&[0, 0]); // Cg
        src.push(0); // pad
        let out = decompress(&src, 2, 1).unwrap();
        assert_eq!(out, [128, 128, 128, 128, 128, 128]);
    }

    #[test]
    fn subsampled_chroma_upsamples_nearest() {
        // CLL 1 + CS, 2×2: Y full-res 4 values, chroma planes 1×1.
        let mut src = vec![HEADER_NA | HEADER_CS | 0x01];
        src.extend_from_slice(&[10, 20, 30, 40]); // Y
        src.push(0); // Co (1×1)
        src.push(0); // Cg (1×1)
        src.push(0); // pad
        let out = decompress(&src, 2, 2).unwrap();
        // Co=Cg=0 → gray of each Y.
        assert_eq!(out, [10, 10, 10, 20, 20, 20, 30, 30, 30, 40, 40, 40]);
    }

    #[test]
    fn malformed_streams_yield_typed_errors() {
        assert_eq!(decompress(&[], 1, 1), Err(PlanarError::TruncatedInput));
        // RLE control byte 0 is invalid.
        assert_eq!(
            decompress(&[HEADER_NA | HEADER_RLE, 0x00], 1, 1),
            Err(PlanarError::InvalidSegment)
        );
        // Segment overruns its scanline: raw 2 on a 1-wide plane.
        assert_eq!(
            decompress(&[HEADER_NA | HEADER_RLE, 0x20, 1, 2], 1, 1),
            Err(PlanarError::InvalidSegment)
        );
        // Raw mode short of a full plane set.
        assert_eq!(
            decompress(&[HEADER_NA, 1, 2], 2, 1),
            Err(PlanarError::TruncatedInput)
        );
    }
}
