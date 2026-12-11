//! Controlling Server Graphics Output (`[MS-RDPBCGR]` 2.2.11): the Refresh Rect PDU, the
//! Share Data body of [`crate::share::PDU_TYPE2_REFRESH_RECT`], and the Suppress Output PDU,
//! the body of [`crate::share::PDU_TYPE2_SUPPRESS_OUTPUT`]. A server announces each in its
//! General capability set (`refreshRectSupport` / `suppressOutputSupport`, 2.2.7.1.1).
//!
//! Both PDUs are client-to-server: the client encodes both, and a host's test server decodes the
//! Refresh Rect ([`decode_refresh_rect`]).

use crate::DecodeError;
use crate::cursor::ReadCursor;

/// Inclusive Rectangle (`TS_RECTANGLE16`, 2.2.11.1): `right` and `bottom` are the last
/// column and row inside the rectangle, not one past it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InclusiveRect {
    /// `left`.
    pub left: u16,
    /// `top`.
    pub top: u16,
    /// `right` (inclusive).
    pub right: u16,
    /// `bottom` (inclusive).
    pub bottom: u16,
}

impl InclusiveRect {
    fn write(&self, out: &mut Vec<u8>) {
        for v in [self.left, self.top, self.right, self.bottom] {
            out.extend_from_slice(&v.to_le_bytes());
        }
    }

    fn read(cur: &mut ReadCursor<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            left: cur.read_u16_le()?,
            top: cur.read_u16_le()?,
            right: cur.read_u16_le()?,
            bottom: cur.read_u16_le()?,
        })
    }
}

/// `allowDisplayUpdates`: `SUPPRESS_DISPLAY_UPDATES` (2.2.11.3.1).
pub const SUPPRESS_DISPLAY_UPDATES: u8 = 0x00;
/// `allowDisplayUpdates`: `ALLOW_DISPLAY_UPDATES` (2.2.11.3.1).
pub const ALLOW_DISPLAY_UPDATES: u8 = 0x01;

/// Encode a Refresh Rect PDU body (`TS_REFRESH_RECT_PDU`, 2.2.11.2.1): `numberOfAreas`,
/// three zero pad bytes, then `areasToRefresh`. `None` when `areas` holds more than the 255
/// rectangles `numberOfAreas` can count.
pub fn encode_refresh_rect(areas: &[InclusiveRect]) -> Option<Vec<u8>> {
    let count = u8::try_from(areas.len()).ok()?;
    let mut out = Vec::with_capacity(4 + areas.len() * 8);
    out.push(count);
    out.extend_from_slice(&[0; 3]);
    for area in areas {
        area.write(&mut out);
    }
    Some(out)
}

/// Decode a Refresh Rect PDU body (`TS_REFRESH_RECT_PDU`, 2.2.11.2.1), the pair of
/// [`encode_refresh_rect`]: `numberOfAreas` rectangles after three pad bytes, whose values are not
/// checked.
pub fn decode_refresh_rect(cur: &mut ReadCursor<'_>) -> Result<Vec<InclusiveRect>, DecodeError> {
    let count = cur.read_u8()?;
    let _pad3_octets = cur.read_slice(3)?;
    (0..count).map(|_| InclusiveRect::read(cur)).collect()
}

/// Encode a Suppress Output PDU body (`TS_SUPPRESS_OUTPUT_PDU`, 2.2.11.3.1). `None` suppresses
/// display updates; `Some(desktop)` allows them, and `desktop` is the `desktopRect` that
/// 2.2.11.3.1 carries only then.
pub fn encode_suppress_output(desktop: Option<InclusiveRect>) -> Vec<u8> {
    let mut out = Vec::with_capacity(12);
    match desktop {
        None => {
            out.push(SUPPRESS_DISPLAY_UPDATES);
            out.extend_from_slice(&[0; 3]);
        }
        Some(rect) => {
            out.push(ALLOW_DISPLAY_UPDATES);
            out.extend_from_slice(&[0; 3]);
            rect.write(&mut out);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn arb_rect() -> impl Strategy<Value = InclusiveRect> {
        (any::<u16>(), any::<u16>(), any::<u16>(), any::<u16>()).prop_map(
            |(left, top, right, bottom)| InclusiveRect {
                left,
                top,
                right,
                bottom,
            },
        )
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(2048))]
        #[test]
        fn decode_refresh_rect_never_panics_on_arbitrary_input(
            count in prop_oneof![3 => 0u8..=8, 1 => any::<u8>()],
            rest in proptest::collection::vec(any::<u8>(), 0..=80),
        ) {
            let mut body = vec![count];
            body.extend_from_slice(&rest);
            let _ = decode_refresh_rect(&mut ReadCursor::new(&body, "proptest refresh rect"));
        }

        #[test]
        fn refresh_rect_round_trips(areas in proptest::collection::vec(arb_rect(), 0..=255)) {
            let body = encode_refresh_rect(&areas).unwrap();
            let mut cur = ReadCursor::new(&body, "proptest refresh rect round trip");
            prop_assert_eq!(decode_refresh_rect(&mut cur).unwrap(), areas);
            prop_assert_eq!(cur.remaining(), 0);
        }
    }

    #[test]
    fn refresh_rect_is_count_pad_then_inclusive_rectangles() {
        let areas = [
            InclusiveRect {
                left: 0,
                top: 0,
                right: 1023,
                bottom: 767,
            },
            InclusiveRect {
                left: 0x0102,
                top: 0x0304,
                right: 0x0506,
                bottom: 0x0708,
            },
        ];
        assert_eq!(
            encode_refresh_rect(&areas).unwrap(),
            [
                0x02, 0x00, 0x00, 0x00, // numberOfAreas 2, pad3Octects
                0x00, 0x00, 0x00, 0x00, 0xFF, 0x03, 0xFF, 0x02, // 0,0 – 1023,767
                0x02, 0x01, 0x04, 0x03, 0x06, 0x05, 0x08, 0x07, // little-endian fields
            ]
        );
    }

    #[test]
    fn refresh_rect_counts_at_most_255_areas() {
        let area = InclusiveRect {
            left: 0,
            top: 0,
            right: 0,
            bottom: 0,
        };
        let body = encode_refresh_rect(&[area; 255]).expect("255 fits numberOfAreas");
        assert_eq!((body[0], body.len()), (255, 4 + 255 * 8));
        assert_eq!(encode_refresh_rect(&[area; 256]), None);
    }

    #[test]
    fn a_refresh_rect_decodes_the_count_skips_the_pad_and_reads_inclusive_rectangles() {
        let count_and_unchecked_pad = [0x01, 0xEE, 0xEE, 0xEE];
        let little_endian_rect = [0x02, 0x01, 0x04, 0x03, 0x06, 0x05, 0x08, 0x07];
        let past_the_body = [0x99];
        let body = [
            count_and_unchecked_pad.as_slice(),
            &little_endian_rect,
            &past_the_body,
        ]
        .concat();
        let mut cur = ReadCursor::new(&body, "test");
        assert_eq!(
            decode_refresh_rect(&mut cur).unwrap(),
            [InclusiveRect {
                left: 0x0102,
                top: 0x0304,
                right: 0x0506,
                bottom: 0x0708,
            }]
        );
        assert_eq!(cur.remaining(), 1);
    }

    #[test]
    fn a_refresh_rect_shorter_than_its_count_is_a_typed_error() {
        let mut body = encode_refresh_rect(
            &[InclusiveRect {
                left: 0,
                top: 0,
                right: 1,
                bottom: 1,
            }; 2],
        )
        .unwrap();
        body.pop();
        let mut cur = ReadCursor::new(&body, "test");
        assert!(matches!(
            decode_refresh_rect(&mut cur),
            Err(DecodeError::NotEnoughBytes { .. })
        ));
        let mut cur = ReadCursor::new(&[0x00, 0x00], "test");
        assert!(matches!(
            decode_refresh_rect(&mut cur),
            Err(DecodeError::NotEnoughBytes { .. })
        ));
    }

    #[test]
    fn suppress_carries_no_desktop_rect() {
        assert_eq!(encode_suppress_output(None), [0x00, 0x00, 0x00, 0x00]);
    }

    #[test]
    fn allow_carries_the_desktop_rect() {
        let desktop = InclusiveRect {
            left: 0,
            top: 0,
            right: 1919,
            bottom: 1079,
        };
        assert_eq!(
            encode_suppress_output(Some(desktop)),
            [
                0x01, 0x00, 0x00, 0x00, // ALLOW_DISPLAY_UPDATES, pad3Octets
                0x00, 0x00, 0x00, 0x00, 0x7F, 0x07, 0x37, 0x04, // 0,0 – 1919,1079
            ]
        );
    }
}
