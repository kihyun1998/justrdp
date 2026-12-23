//! The part of CBOR (RFC 8949) the WebAuthn channel uses: integers, byte and text strings, arrays,
//! maps and booleans, all of definite length. Everything else is refused, apart from floats and
//! simple values inside an item that is skipped.
//!
//! The reader takes bytes a server chose. A declared length is compared with the bytes that are
//! there and never sizes an allocation, and [`Reader::skip`] follows at most [`MAX_DEPTH`] nested
//! items.

use crate::error::DecodeError;
use zeroize::Zeroizing;

pub(crate) const MAX_DEPTH: usize = 16;

const UNSIGNED: u8 = 0;
const NEGATIVE: u8 = 1;
const BYTES: u8 = 2;
const TEXT: u8 = 3;
const ARRAY: u8 = 4;
const MAP: u8 = 5;
const SIMPLE: u8 = 7;
const FALSE: u8 = 0xF4;
const TRUE: u8 = 0xF5;

pub(crate) struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    pub(crate) fn new(rest: &'a [u8]) -> Self {
        Self { rest }
    }

    fn take(&mut self, field: &'static str, len: u64) -> Result<&'a [u8], DecodeError> {
        let len = usize::try_from(len).unwrap_or(usize::MAX);
        let (taken, rest) = self
            .rest
            .split_at_checked(len)
            .ok_or(DecodeError::NotEnoughBytes {
                context: field,
                needed: len,
                got: self.rest.len(),
            })?;
        self.rest = rest;
        Ok(taken)
    }

    fn head(&mut self, field: &'static str) -> Result<(u8, u64), DecodeError> {
        let initial = self.take(field, 1)?[0];
        let argument = match initial & 0x1F {
            info @ 0..=23 => u64::from(info),
            info @ 24..=27 => self
                .take(field, 1 << (info - 24))?
                .iter()
                .fold(0, |value, &byte| value << 8 | u64::from(byte)),
            _ => {
                return Err(DecodeError::InvalidField {
                    field,
                    reason: "a CBOR item of indefinite length or of a reserved form",
                });
            }
        };
        Ok((initial >> 5, argument))
    }

    fn expect(&mut self, field: &'static str, major: u8) -> Result<u64, DecodeError> {
        match self.head(field)? {
            (found, argument) if found == major => Ok(argument),
            _ => Err(DecodeError::InvalidField {
                field,
                reason: "a CBOR item of another type",
            }),
        }
    }

    fn at(&self, major: u8) -> bool {
        self.rest
            .first()
            .is_some_and(|initial| initial >> 5 == major)
    }

    pub(crate) fn at_unsigned(&self) -> bool {
        self.at(UNSIGNED)
    }

    pub(crate) fn unsigned(&mut self, field: &'static str) -> Result<u64, DecodeError> {
        self.expect(field, UNSIGNED)
    }

    pub(crate) fn unsigned32(&mut self, field: &'static str) -> Result<u32, DecodeError> {
        u32::try_from(self.unsigned(field)?).map_err(|_| DecodeError::InvalidField {
            field,
            reason: "larger than 32 bits",
        })
    }

    pub(crate) fn integer(&mut self, field: &'static str) -> Result<i64, DecodeError> {
        let (major, argument) = self.head(field)?;
        let magnitude = i64::try_from(argument).map_err(|_| DecodeError::InvalidField {
            field,
            reason: "larger than 64 bits",
        })?;
        match major {
            UNSIGNED => Ok(magnitude),
            NEGATIVE => Ok(-1 - magnitude),
            _ => Err(DecodeError::InvalidField {
                field,
                reason: "a CBOR item of another type",
            }),
        }
    }

    pub(crate) fn bytes(&mut self, field: &'static str) -> Result<&'a [u8], DecodeError> {
        let len = self.expect(field, BYTES)?;
        self.take(field, len)
    }

    pub(crate) fn text(&mut self, field: &'static str) -> Result<&'a str, DecodeError> {
        let len = self.expect(field, TEXT)?;
        core::str::from_utf8(self.take(field, len)?).map_err(|_| DecodeError::InvalidField {
            field,
            reason: "text that is not UTF-8",
        })
    }

    pub(crate) fn bool(&mut self, field: &'static str) -> Result<bool, DecodeError> {
        match self.take(field, 1)?[0] {
            FALSE => Ok(false),
            TRUE => Ok(true),
            _ => Err(DecodeError::InvalidField {
                field,
                reason: "a CBOR item of another type",
            }),
        }
    }

    pub(crate) fn array(&mut self, field: &'static str) -> Result<u64, DecodeError> {
        self.expect(field, ARRAY)
    }

    pub(crate) fn map(&mut self, field: &'static str) -> Result<u64, DecodeError> {
        self.expect(field, MAP)
    }

    pub(crate) fn text_key(&mut self, field: &'static str) -> Result<Option<&'a str>, DecodeError> {
        if self.at(TEXT) {
            return self.text(field).map(Some);
        }
        self.skip(field)?;
        Ok(None)
    }

    pub(crate) fn unsigned_key(&mut self, field: &'static str) -> Result<Option<u64>, DecodeError> {
        if self.at_unsigned() {
            return self.unsigned(field).map(Some);
        }
        self.skip(field)?;
        Ok(None)
    }

    pub(crate) fn skip(&mut self, field: &'static str) -> Result<(), DecodeError> {
        self.skip_within(field, MAX_DEPTH)
    }

    fn skip_within(&mut self, field: &'static str, depth: usize) -> Result<(), DecodeError> {
        let Some(depth) = depth.checked_sub(1) else {
            return Err(DecodeError::InvalidField {
                field,
                reason: "CBOR items nested too deep",
            });
        };
        let (major, argument) = self.head(field)?;
        match major {
            UNSIGNED | NEGATIVE | SIMPLE => {}
            BYTES | TEXT => {
                self.take(field, argument)?;
            }
            ARRAY => {
                for _ in 0..argument {
                    self.skip_within(field, depth)?;
                }
            }
            MAP => {
                for _ in 0..argument {
                    self.skip_within(field, depth)?;
                    self.skip_within(field, depth)?;
                }
            }
            _ => {
                return Err(DecodeError::InvalidField {
                    field,
                    reason: "a CBOR tag",
                });
            }
        }
        Ok(())
    }

    pub(crate) fn item(&mut self, field: &'static str) -> Result<&'a [u8], DecodeError> {
        let start = self.rest;
        self.skip(field)?;
        Ok(&start[..start.len() - self.rest.len()])
    }

    pub(crate) fn end(&self, field: &'static str) -> Result<(), DecodeError> {
        if self.rest.is_empty() {
            return Ok(());
        }
        Err(DecodeError::InvalidField {
            field,
            reason: "bytes after its end",
        })
    }
}

pub(crate) fn is_one_map(bytes: &[u8]) -> bool {
    let mut reader = Reader::new(bytes);
    reader.at(MAP) && reader.skip("map").is_ok() && reader.end("map").is_ok()
}

#[derive(Default)]
pub(crate) struct Writer {
    out: Zeroizing<Vec<u8>>,
}

impl Writer {
    pub(crate) fn raw(&mut self, bytes: &[u8]) {
        let len = self.out.len() + bytes.len();
        if len > self.out.capacity() {
            let mut grown = Zeroizing::new(Vec::with_capacity(len.max(2 * self.out.capacity())));
            grown.extend_from_slice(&self.out);
            self.out = grown;
        }
        self.out.extend_from_slice(bytes);
    }

    fn head(&mut self, major: u8, argument: u64) {
        let bytes = argument.to_be_bytes();
        let (info, width) = match argument {
            0..=23 => {
                self.raw(&[major << 5 | bytes[7]]);
                return;
            }
            24..=0xFF => (24, 1),
            0x100..=0xFFFF => (25, 2),
            0x1_0000..=0xFFFF_FFFF => (26, 4),
            _ => (27, 8),
        };
        self.raw(&[major << 5 | info]);
        self.raw(&bytes[8 - width..]);
    }

    pub(crate) fn unsigned(&mut self, value: impl Into<u64>) {
        self.head(UNSIGNED, value.into());
    }

    pub(crate) fn integer(&mut self, value: i64) {
        match u64::try_from(value) {
            Ok(value) => self.head(UNSIGNED, value),
            Err(_) => self.head(NEGATIVE, value.unsigned_abs() - 1),
        }
    }

    pub(crate) fn bytes(&mut self, value: &[u8]) {
        self.head(BYTES, value.len() as u64);
        self.raw(value);
    }

    pub(crate) fn text(&mut self, value: &str) {
        self.head(TEXT, value.len() as u64);
        self.raw(value.as_bytes());
    }

    pub(crate) fn bool(&mut self, value: bool) {
        self.raw(&[if value { TRUE } else { FALSE }]);
    }

    pub(crate) fn array(&mut self, len: usize) {
        self.head(ARRAY, len as u64);
    }

    pub(crate) fn map(&mut self, entries: impl FnOnce(&mut Entries<'_>)) {
        let head = self.out.len();
        self.head(MAP, 0);
        let mut map = Entries {
            writer: self,
            count: 0,
        };
        entries(&mut map);
        let count = map.count;
        assert!(count < 24, "a map this module writes has few keys");
        self.out[head] |= count;
    }

    pub(crate) fn finish(self) -> Zeroizing<Vec<u8>> {
        self.out
    }
}

pub(crate) struct Entries<'a> {
    writer: &'a mut Writer,
    count: u8,
}

impl Entries<'_> {
    pub(crate) fn text(&mut self, key: &str) -> &mut Writer {
        self.count += 1;
        self.writer.text(key);
        self.writer
    }

    pub(crate) fn unsigned(&mut self, key: u8) -> &mut Writer {
        self.count += 1;
        self.writer.unsigned(key);
        self.writer
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(hex: &str) -> Vec<u8> {
        hex.as_bytes()
            .chunks(2)
            .map(|pair| u8::from_str_radix(core::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    const RFC_8949_INTEGERS: &[(i64, &str)] = &[
        (0, "00"),
        (1, "01"),
        (10, "0a"),
        (23, "17"),
        (24, "1818"),
        (25, "1819"),
        (100, "1864"),
        (1000, "1903e8"),
        (1_000_000, "1a000f4240"),
        (1_000_000_000_000, "1b000000e8d4a51000"),
        (-1, "20"),
        (-10, "29"),
        (-100, "3863"),
        (-1000, "3903e7"),
    ];

    #[test]
    fn integers_read_and_write_as_rfc_8949_appendix_a_lists_them() {
        for &(value, hex) in RFC_8949_INTEGERS {
            let bytes = unhex(hex);
            let mut reader = Reader::new(&bytes);
            assert_eq!(reader.integer("n"), Ok(value), "{hex}");
            assert_eq!(reader.end("n"), Ok(()), "{hex}");
            let mut writer = Writer::default();
            writer.integer(value);
            assert_eq!(*writer.finish(), bytes, "{value}");
        }
        for (value, hex) in [
            (0xFF_u64, "18ff"),
            (0x100, "190100"),
            (0xFFFF, "19ffff"),
            (0x1_0000, "1a00010000"),
            (0xFFFF_FFFF, "1affffffff"),
            (0x1_0000_0000, "1b0000000100000000"),
            (u64::MAX, "1bffffffffffffffff"),
        ] {
            let bytes = unhex(hex);
            assert_eq!(Reader::new(&bytes).unsigned("n"), Ok(value), "{hex}");
            let mut writer = Writer::default();
            writer.unsigned(value);
            assert_eq!(*writer.finish(), bytes, "{value}");
        }
    }

    #[test]
    fn an_integer_wider_than_its_field_is_refused() {
        assert!(
            Reader::new(&unhex("1b0000000100000000"))
                .unsigned32("n")
                .is_err()
        );
        assert_eq!(
            Reader::new(&unhex("1affffffff")).unsigned32("n"),
            Ok(u32::MAX)
        );
        assert!(
            Reader::new(&unhex("1b8000000000000000"))
                .integer("n")
                .is_err()
        );
        assert_eq!(
            Reader::new(&unhex("3b7fffffffffffffff")).integer("n"),
            Ok(i64::MIN)
        );
    }

    #[test]
    fn strings_and_maps_write_as_rfc_8949_appendix_a_lists_them() {
        let mut writer = Writer::default();
        writer.map(|map| {
            map.text("a").text("A");
            map.unsigned(2).bytes(&[1, 2, 3, 4]);
            map.text("c").bool(true);
            map.text("d").bool(false);
            map.text("e").array(2);
        });
        writer.integer(1);
        writer.text("\u{fc}");
        assert_eq!(
            *writer.finish(),
            unhex("a5616161410244010203046163f56164f46165820162c3bc")
        );
    }

    #[test]
    fn a_skipped_item_ends_where_it_ends() {
        for hex in [
            "00",
            "3903e7",
            "4401020304",
            "6449455446",
            "8301820203820405",
            "a26161016162820203",
            "f4",
            "f6",
            "f0",
            "f8ff",
            "f93c00",
            "fa47c35000",
            "fb3ff199999999999a",
            "80",
            "a0",
        ] {
            let mut bytes = unhex(hex);
            bytes.push(0x17);
            let mut reader = Reader::new(&bytes);
            assert_eq!(reader.item("item"), Ok(&bytes[..bytes.len() - 1]), "{hex}");
            assert_eq!(reader.unsigned("next"), Ok(23), "{hex}");
        }
    }

    #[test]
    fn what_the_channel_does_not_use_is_refused() {
        for hex in [
            "5f42010243030405ff",
            "7f657374726561646d696e67ff",
            "9fff",
            "bfff",
            "ff",
            "1c",
            "c11a514b67b0",
            "d9d9f700",
        ] {
            assert!(
                matches!(
                    Reader::new(&unhex(hex)).skip("item"),
                    Err(DecodeError::InvalidField { field: "item", .. })
                ),
                "{hex}"
            );
        }
    }

    #[test]
    fn a_length_past_the_end_is_an_error_whatever_it_claims() {
        for hex in [
            "",
            "18",
            "4401",
            "5bffffffffffffffff",
            "7bffffffffffffffff00",
            "9bffffffffffffffff00",
            "bbffffffffffffffff0000",
            "81",
        ] {
            assert!(
                matches!(
                    Reader::new(&unhex(hex)).skip("item"),
                    Err(DecodeError::NotEnoughBytes {
                        context: "item",
                        ..
                    })
                ),
                "{hex}"
            );
        }
    }

    #[test]
    fn nesting_is_followed_to_its_limit_and_no_further() {
        let nested = |arrays: usize| [vec![0x81; arrays], vec![0x00]].concat();
        assert_eq!(Reader::new(&nested(MAX_DEPTH - 1)).skip("item"), Ok(()));
        for arrays in [MAX_DEPTH, 1 << 20] {
            assert_eq!(
                Reader::new(&nested(arrays)).skip("item"),
                Err(DecodeError::InvalidField {
                    field: "item",
                    reason: "CBOR items nested too deep",
                })
            );
        }
    }

    #[test]
    fn a_typed_read_refuses_another_type() {
        for hex in ["f4", "20", "41ff", "61ff", "80", "a0"] {
            assert!(Reader::new(&unhex(hex)).unsigned("n").is_err(), "{hex}");
        }
        for hex in ["00", "20", "41ff", "80", "a0", "f4"] {
            assert!(Reader::new(&unhex(hex)).text("n").is_err(), "{hex}");
        }
        assert!(Reader::new(&unhex("61ff")).text("n").is_err(), "not UTF-8");
        for hex in ["00", "f6", "f7", "f90015", "f815"] {
            assert!(Reader::new(&unhex(hex)).bool("n").is_err(), "{hex}");
        }
        assert!(!is_one_map(&unhex("80")));
        assert!(!is_one_map(&unhex("a000")));
        assert!(!is_one_map(&unhex("a1")));
        assert!(!is_one_map(&[]));
        assert!(is_one_map(&unhex("a0")));
    }
}
