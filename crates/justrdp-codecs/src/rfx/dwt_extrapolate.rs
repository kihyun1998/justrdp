//! Inverse **reduce-extrapolate** DWT (`RFX_DWT_REDUCE_EXTRAPOLATE`) — the three-level 5/3
//! reconstruction RemoteFX **Progressive** uses, and the one every region in the real-server
//! corpus asks for (52 of 52, #194).
//!
//! # Why this is a second transform and not [`super::dwt`] with different offsets
//!
//! The sibling module is the classic WireToSurface1 inverse DWT, where each level splits an
//! `n`-sample line into two halves of `n/2`. Reduce-extrapolate splits it into
//! `low = (n + 2) / 2` and `high = n - low` — one *extra* lowpass sample, extrapolated — so
//! 64 → 33/31, 33 → 17/16, 17 → 9/8. Three consequences, and only the first is the one the
//! epic originally recorded:
//!
//! 1. **Every subband offset and length changes**, not only `LL3`
//!    ([`super::quant::BANDS_EXTRAPOLATE`]).
//! 2. **The lifting steps change.** With unequal counts the synthesis cannot mirror at both
//!    ends, so the tail of each line takes one of two shapes depending on whether the line
//!    length was odd or even.
//! 3. **The taps saturate where the classic ones wrap.** FreeRDP's `clampi16`
//!    (`progressive.c:591-598`) against [`super::dwt`]'s deliberate 16-bit truncation. On a
//!    tap that overflows the two differ by ~65536, so this is not a detail that washes out.
//!
//! Transcribed from `progressive_rfx_idwt_x` / `_y` / `progressive_rfx_dwt_2d_decode_block`
//! (`progressive.c:600-807`), because ADR-0003's byte-exactness ranking names the oracle
//! *with FreeRDP as the tie-break* and ADR-0011 / #194 disqualify the oracle
//! for Progressive. `ironrdp-graphics::dwt_extrapolate` is a stage-boundary cross-check only
//! (ADR-0007), never the definition.
//!
//! # The band-count branch, and why one of FreeRDP's three tail arms is unreachable
//!
//! FreeRDP's line tail has three arms, selected by `nLowCount` against `nHighCount`. Only two
//! are reachable at the three levels this decoder runs, and the derivation is short:
//! `low = (n + 2) / 2` and `high = n - low`, so for even `n`, `low = high + 2`, and for odd
//! `n`, `low = high + 1`. `low <= high` is therefore false for every `n >= 2`, and the levels
//! are `n = 64` (even), `n = 33` and `n = 17` (odd). The unreachable arm is omitted rather
//! than transcribed-and-never-exercised.
//!
//! **The derivation is about the formula above, not about FreeRDP's.** FreeRDP parameterizes
//! the same split through `progressive_rfx_get_band_l_count` / `_h_count`
//! (`progressive.c:744-755`), which agree with `(n + 2) / 2` at every level it runs but
//! **diverge at level 7**: `L = (64 >> 7) + 1 = 1` and `H = (64 + 64) >> 7 = 1`, so `low <= high`
//! and the omitted arm *would* be reachable. Nothing runs level 7 — a 64-sample tile has three
//! — so the claim holds where it is used; it would stop holding if a deeper transform were
//! added using FreeRDP's band-count formulas rather than these.

use super::quant::{BANDS_EXTRAPOLATE, COMPONENT_LEN};

const LINE: usize = 64;

/// Low-pass sample count for an `n`-sample line under reduce-extrapolate — the extra
/// (extrapolated) sample is what the mode is named for.
const fn low_count(n: usize) -> usize {
    (n + 2) / 2
}

/// High-pass sample count: whatever the low-pass half did not take.
const fn high_count(n: usize) -> usize {
    n - low_count(n)
}

/// Saturating narrow to `i16` — FreeRDP's `clampi16` (`progressive.c:591-598`).
///
/// Deliberately **not** [`super::dwt`]'s `trunc16`, which wraps. The classic transform's wrap
/// is load-bearing there (it matches every interoperable WireToSurface1 decoder); here the
/// reference saturates, and the two disagree by a full `u16` on any tap that overflows.
#[expect(
    clippy::cast_possible_truncation,
    reason = "the value is bounded to i16's range on the branch above the cast"
)]
fn clamp16(value: i32) -> i16 {
    if value < i16::MIN as i32 {
        i16::MIN
    } else if value > i16::MAX as i32 {
        i16::MAX
    } else {
        value as i16
    }
}

/// Reconstruct one 64×64 component in place from its reduce-extrapolate subbands. `temp` is
/// caller-provided scratch, reused across the three components of a tile.
///
/// The level offsets are read out of [`BANDS_EXTRAPOLATE`] rather than written a second time:
/// a level's block begins at its `HL` band, so level 3 starts at `HL3` and level 2 at `HL2`.
/// One table, three readers (here, the dequantizer, and the upgrade walk in
/// [`super::srl`]).
pub fn decode(buffer: &mut [i16], temp: &mut [i16]) {
    debug_assert_eq!(buffer.len(), COMPONENT_LEN);
    debug_assert!(temp.len() >= COMPONENT_LEN);

    let (l1, h1) = (low_count(64), high_count(64));
    let (l2, h2) = (low_count(l1), high_count(l1));
    let (l3, h3) = (low_count(l2), high_count(l2));

    // Inner level first: each level's output *is* the next one's lowpass band.
    decode_block(&mut buffer[BANDS_EXTRAPOLATE[6].0..], temp, l3, h3);
    decode_block(&mut buffer[BANDS_EXTRAPOLATE[3].0..], temp, l2, h2);
    decode_block(buffer, temp, l1, h1);
}

fn decode_block(buffer: &mut [i16], temp: &mut [i16], band_l: usize, band_h: usize) {
    let line = band_l + band_h;
    let (l_temp, h_temp) = temp[..line * line].split_at_mut(band_l * line);

    {
        let (hl, rest) = buffer.split_at(band_h * band_l);
        let (lh, rest) = rest.split_at(band_l * band_h);
        let (hh, ll) = rest.split_at(band_h * band_h);
        idwt_x(ll, hl, l_temp, band_l, band_h);
        idwt_x(lh, hh, h_temp, band_l, band_h);
    }
    idwt_y(l_temp, h_temp, buffer, band_l, band_h);
}

fn idwt_x(low: &[i16], high: &[i16], dst: &mut [i16], band_l: usize, band_h: usize) {
    let mut taps = [0i16; LINE];
    let mut evens = [0i16; LINE];
    let mut odds = [0i16; LINE];
    for ((low, high), dst) in low
        .chunks_exact(band_l)
        .zip(high.chunks_exact(band_h))
        .zip(dst.chunks_exact_mut(band_l + band_h))
    {
        taps[0] = high[0];
        taps[1..=band_h].copy_from_slice(high);
        taps[band_h + 1] = if band_l == band_h + 1 {
            high[band_h - 1]
        } else {
            0
        };
        evens[..band_l].copy_from_slice(low);
        lift_evens(
            &mut evens[..=band_h],
            &low[..=band_h],
            &taps[..=band_h],
            &taps[1..band_h + 2],
        );
        lift_odds(
            &mut odds[..band_l - 1],
            &evens[..band_l - 1],
            &evens[1..band_l],
            &taps[1..band_l],
        );
        let (pairs, last) = dst.as_chunks_mut::<2>();
        for ((pair, &even), &odd) in pairs.iter_mut().zip(&evens).zip(&odds) {
            *pair = [even, odd];
        }
        if let [last] = last {
            *last = evens[band_h];
        }
    }
}

fn idwt_y(low: &[i16], high: &[i16], dst: &mut [i16], band_l: usize, band_h: usize) {
    let line = band_l + band_h;
    let low_row = |row: usize| &low[row * line..][..line];
    let high_row = |row: usize| &high[row * line..][..line];
    let zero_row = &[0i16; LINE][..line];
    let tail = if band_l == band_h + 1 {
        high_row(band_h - 1)
    } else {
        zero_row
    };

    for row in 0..=band_h {
        let above = high_row(row.saturating_sub(1));
        let below = if row < band_h { high_row(row) } else { tail };
        lift_evens(
            &mut dst[2 * row * line..][..line],
            low_row(row),
            above,
            below,
        );
    }
    for row in 0..band_l - 1 {
        let (above, rest) = dst[2 * row * line..].split_at_mut(line);
        let (odd, rest) = rest.split_at_mut(line);
        let (below, high) = if row < band_h {
            (&rest[..line], high_row(row))
        } else {
            (low_row(row + 1), zero_row)
        };
        lift_odds(odd, above, below, high);
    }
}

fn lift_evens(dst: &mut [i16], low: &[i16], before: &[i16], after: &[i16]) {
    for (((dst, &low), &before), &after) in dst.iter_mut().zip(low).zip(before).zip(after) {
        *dst = clamp16(i32::from(low) - (i32::from(before) + i32::from(after)) / 2);
    }
}

fn lift_odds(dst: &mut [i16], before: &[i16], after: &[i16], high: &[i16]) {
    for (((dst, &before), &after), &high) in dst.iter_mut().zip(before).zip(after).zip(high) {
        *dst = clamp16((i32::from(before) + i32::from(after)) / 2 + 2 * i32::from(high));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn reference_line(low: &[i16], high: &[i16]) -> Vec<i16> {
        let mut line = Vec::with_capacity(low.len() + high.len());
        let mut h0 = i32::from(high[0]);
        let mut x0 = clamp16(i32::from(low[0]) - h0);
        for (&l, &h) in low[1..].iter().zip(&high[1..]) {
            let h1 = i32::from(h);
            let x2 = clamp16(i32::from(l) - (h0 + h1) / 2);
            line.push(x0);
            line.push(clamp16((i32::from(x0) + i32::from(x2)) / 2 + 2 * h0));
            (x0, h0) = (x2, h1);
        }
        let odd_length = low.len() == high.len() + 1;
        let last_tap = if odd_length { h0 } else { h0 / 2 };
        let x2 = clamp16(i32::from(low[high.len()]) - last_tap);
        line.push(x0);
        line.push(clamp16((i32::from(x0) + i32::from(x2)) / 2 + 2 * h0));
        line.push(x2);
        if !odd_length {
            let extrapolated = i32::from(low[high.len() + 1]);
            line.push(clamp16((i32::from(x2) + extrapolated) / 2));
        }
        line
    }

    fn reference_decode(buffer: &mut [i16]) {
        for (offset, l, h) in [(3807, 9, 8), (3007, 17, 16), (0, 33, 31)] {
            let block = &mut buffer[offset..];
            let n = l + h;
            let (hl, rest) = block.split_at(h * l);
            let (lh, rest) = rest.split_at(l * h);
            let (hh, ll) = rest.split_at(h * h);
            let rows: Vec<Vec<i16>> = ll
                .chunks(l)
                .zip(hl.chunks(h))
                .chain(lh.chunks(l).zip(hh.chunks(h)))
                .map(|(low, high)| reference_line(low, high))
                .collect();
            for x in 0..n {
                let column: Vec<i16> = rows.iter().map(|row| row[x]).collect();
                let (low, high) = column.split_at(l);
                for (y, v) in reference_line(low, high).into_iter().enumerate() {
                    block[y * n + x] = v;
                }
            }
        }
    }

    fn coefficient() -> impl Strategy<Value = i16> {
        prop_oneof![
            4 => -512i16..=512,
            2 => any::<i16>(),
            1 => Just(i16::MIN),
            1 => Just(i16::MAX),
        ]
    }

    proptest! {
        #[test]
        fn a_tile_matches_the_sample_by_sample_transform(
            spectrum in proptest::collection::vec(coefficient(), COMPONENT_LEN),
        ) {
            let mut expected = spectrum.clone();
            reference_decode(&mut expected);
            let mut ours = spectrum;
            decode(&mut ours, &mut vec![0x5555; COMPONENT_LEN]);
            prop_assert!(ours == expected);
        }
    }

    /// The derivation the module doc rests on: **this module's** split never produces
    /// `low <= high`, so the omitted tail arm cannot be reached at any level driven through
    /// `low_count`/`high_count`. It is *not* a statement about FreeRDP's band-count formulas,
    /// which give `L == H` at level 7 — see the module doc.
    #[test]
    fn the_line_split_never_reaches_freerdps_third_tail_arm() {
        for n in 2..=1024usize {
            let (low, high) = (low_count(n), high_count(n));
            assert_eq!(low + high, n, "the split must be exhaustive for n = {n}");
            assert!(
                low > high,
                "low <= high at n = {n} would need the omitted arm"
            );
            let expected = if n.is_multiple_of(2) { 2 } else { 1 };
            assert_eq!(low - high, expected, "unexpected tail shape at n = {n}");
        }
    }

    /// The three levels' geometry lines up with the band table the dequantizer and the
    /// upgrade walk read — a level's block starts at its `HL` band and its output is exactly
    /// the next level's lowpass.
    #[test]
    fn the_level_geometry_agrees_with_the_band_table() {
        let (l1, h1) = (low_count(64), high_count(64));
        let (l2, h2) = (low_count(l1), high_count(l1));
        let (l3, h3) = (low_count(l2), high_count(l2));
        assert_eq!(((l1, h1), (l2, h2), (l3, h3)), ((33, 31), (17, 16), (9, 8)));

        // level 3: HL3 LH3 HH3 LL3 at the table's offsets, output 17x17 filling to the end
        assert_eq!(BANDS_EXTRAPOLATE[6], (3807, h3 * l3));
        assert_eq!(BANDS_EXTRAPOLATE[7], (3807 + h3 * l3, l3 * h3));
        assert_eq!(BANDS_EXTRAPOLATE[8], (3807 + 2 * h3 * l3, h3 * h3));
        assert_eq!(
            BANDS_EXTRAPOLATE[9],
            (3807 + 2 * h3 * l3 + h3 * h3, l3 * l3)
        );
        assert_eq!(3807 + (l3 + h3) * (l3 + h3), COMPONENT_LEN);

        // level 2's output is level 1's lowpass band, and level 3's is level 2's
        assert_eq!(
            BANDS_EXTRAPOLATE[3].0 + (l2 + h2) * (l2 + h2),
            COMPONENT_LEN
        );
        assert_eq!(BANDS_EXTRAPOLATE[3].0, 3007);
        assert_eq!((l1 + h1) * (l1 + h1), COMPONENT_LEN);
    }

    #[test]
    fn an_all_zero_spectrum_reconstructs_to_an_all_zero_tile() {
        let mut buffer = vec![0i16; COMPONENT_LEN];
        let mut temp = vec![0i16; COMPONENT_LEN];
        decode(&mut buffer, &mut temp);
        assert!(buffer.iter().all(|&v| v == 0));
    }

    /// A constant lowpass with every highpass band at zero must synthesize a constant tile:
    /// the lifting's highpass taps all see zero, so each output collapses to its lowpass
    /// sample. This is the cheapest end-to-end check that the three levels chain — it fails
    /// if any level reads or writes the wrong window.
    #[test]
    fn a_pure_dc_spectrum_reconstructs_to_a_flat_tile() {
        let mut buffer = vec![0i16; COMPONENT_LEN];
        let (offset, length) = BANDS_EXTRAPOLATE[9];
        for v in &mut buffer[offset..offset + length] {
            *v = 100;
        }
        let mut temp = vec![0i16; COMPONENT_LEN];
        decode(&mut buffer, &mut temp);
        assert!(
            buffer.iter().all(|&v| v == 100),
            "DC-only spectrum must stay flat, got {:?}…",
            &buffer[..8]
        );
    }

    /// The tap arithmetic saturates rather than wrapping — the one behaviour that separates
    /// this transform from [`super::dwt`] at the same input. A lowpass of `i16::MIN` against
    /// a highpass of `i16::MAX` overflows the even tap by more than a full `i16`.
    #[test]
    fn an_overflowing_tap_saturates_where_the_classic_transform_wraps() {
        assert_eq!(clamp16(i32::from(i16::MIN) - i32::from(i16::MAX)), i16::MIN);
        assert_eq!(clamp16(i32::from(i16::MAX) * 4), i16::MAX);

        let mut ours = vec![0i16; COMPONENT_LEN];
        ours[BANDS_EXTRAPOLATE[9].0] = i16::MIN;
        ours[BANDS_EXTRAPOLATE[8].0] = i16::MAX;
        let mut temp = vec![0i16; COMPONENT_LEN];
        decode(&mut ours, &mut temp);
        // Saturation keeps every output inside the range by construction; the value that
        // matters is that the corner did not wrap around to a large positive number.
        assert!(
            ours[0] < 0,
            "the saturating tap must stay negative, got {}",
            ours[0]
        );
    }
}
