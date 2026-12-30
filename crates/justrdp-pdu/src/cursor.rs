//! `ReadCursor` — a zero-copy, position-tracking reader over a byte slice. Every
//! read is length-checked and returns [`DecodeError::NotEnoughBytes`] on underflow rather than
//! panicking, so partial frames surface as the sans-IO "wait for more bytes" signal. Little-endian
//! is the default (RDP's wire default); big-endian variants carry the `_be` suffix.
//!
//! Read-side only for now, apart from the string and counted-bytes writers beside the readers;
//! `WriteCursor` and the object-safe `Encode`/`Decode` traits arrive when an encoding path
//! needs them.

use crate::error::{DecodeError, EncodeError, u16_length};
use zeroize::Zeroizing;

/// A cursor reading forward through `buf`, tagging underflow errors with `context`.
#[derive(Debug, Clone)]
pub struct ReadCursor<'a> {
    buf: &'a [u8],
    pos: usize,
    context: &'static str,
}

impl<'a> ReadCursor<'a> {
    /// Create a cursor over `buf`. `context` labels any `NotEnoughBytes` error (e.g. the PDU name).
    pub fn new(buf: &'a [u8], context: &'static str) -> Self {
        Self {
            buf,
            pos: 0,
            context,
        }
    }

    /// The number of bytes already consumed.
    pub fn position(&self) -> usize {
        self.pos
    }

    /// The number of bytes left to read.
    pub fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    /// Ensure at least `size` bytes remain, or return `NotEnoughBytes`.
    fn ensure(&self, size: usize) -> Result<(), DecodeError> {
        if self.remaining() < size {
            return Err(DecodeError::NotEnoughBytes {
                context: self.context,
                needed: size,
                got: self.remaining(),
            });
        }
        Ok(())
    }

    /// Read one byte, advancing the cursor.
    pub fn read_u8(&mut self) -> Result<u8, DecodeError> {
        self.ensure(1)?;
        let v = self.buf[self.pos];
        self.pos += 1;
        Ok(v)
    }

    /// Read a little-endian `u16`, advancing the cursor 2 bytes.
    pub fn read_u16_le(&mut self) -> Result<u16, DecodeError> {
        self.ensure(2)?;
        let v = u16::from_le_bytes([self.buf[self.pos], self.buf[self.pos + 1]]);
        self.pos += 2;
        Ok(v)
    }

    /// Read a big-endian `u16`, advancing the cursor 2 bytes.
    pub fn read_u16_be(&mut self) -> Result<u16, DecodeError> {
        self.ensure(2)?;
        let v = u16::from_be_bytes([self.buf[self.pos], self.buf[self.pos + 1]]);
        self.pos += 2;
        Ok(v)
    }

    /// Read a little-endian `u32`, advancing the cursor 4 bytes.
    pub fn read_u32_le(&mut self) -> Result<u32, DecodeError> {
        self.ensure(4)?;
        let v = u32::from_le_bytes([
            self.buf[self.pos],
            self.buf[self.pos + 1],
            self.buf[self.pos + 2],
            self.buf[self.pos + 3],
        ]);
        self.pos += 4;
        Ok(v)
    }

    pub(crate) fn read_u64_le(&mut self) -> Result<u64, DecodeError> {
        self.ensure(8)?;
        let mut bytes = [0; 8];
        bytes.copy_from_slice(&self.buf[self.pos..self.pos + 8]);
        self.pos += 8;
        Ok(u64::from_le_bytes(bytes))
    }

    /// Read a big-endian `u32`, advancing the cursor 4 bytes.
    pub fn read_u32_be(&mut self) -> Result<u32, DecodeError> {
        self.ensure(4)?;
        let v = u32::from_be_bytes([
            self.buf[self.pos],
            self.buf[self.pos + 1],
            self.buf[self.pos + 2],
            self.buf[self.pos + 3],
        ]);
        self.pos += 4;
        Ok(v)
    }

    /// Read the next `len` bytes as a borrowed slice, advancing the cursor.
    pub fn read_slice(&mut self, len: usize) -> Result<&'a [u8], DecodeError> {
        self.ensure(len)?;
        let s = &self.buf[self.pos..self.pos + len];
        self.pos += len;
        Ok(s)
    }

    /// Return the next byte without advancing the cursor.
    pub fn peek_u8(&self) -> Result<u8, DecodeError> {
        self.ensure(1)?;
        Ok(self.buf[self.pos])
    }
}

pub(crate) fn counted_body<'a>(
    message: &'a [u8],
    header_size: usize,
    length: usize,
    field: &'static str,
) -> Result<&'a [u8], DecodeError> {
    message
        .get(header_size..length)
        .ok_or(DecodeError::InvalidField {
            field,
            reason: "length does not cover the header or exceeds the message",
        })
}

/// Decode UTF-16LE bytes up to the first null unit. A trailing odd byte is dropped, and an
/// unpaired surrogate becomes U+FFFD — neither is a decode failure, because every caller is
/// reading a name a server chose and no PDU's framing depends on the result.
pub(crate) fn utf16_string(bytes: &[u8]) -> String {
    utf16_chars(bytes).collect()
}

pub(crate) fn utf16_secret(bytes: &[u8]) -> Zeroizing<String> {
    const MAX_UTF8_BYTES_PER_UNIT: usize = 3;
    let mut text = Zeroizing::new(String::with_capacity(
        bytes.len() / 2 * MAX_UTF8_BYTES_PER_UNIT,
    ));
    text.extend(utf16_chars(bytes));
    text
}

fn utf16_chars(bytes: &[u8]) -> impl Iterator<Item = char> {
    let (pairs, _odd_trailing_byte) = bytes.as_chunks::<2>();
    let units = pairs.iter().copied().map(u16::from_le_bytes);
    char::decode_utf16(units.take_while(|&unit| unit != 0))
        .map(|unit| unit.unwrap_or(char::REPLACEMENT_CHARACTER))
}

pub(crate) fn read_utf16_fixed(
    cur: &mut ReadCursor<'_>,
    total: usize,
) -> Result<String, DecodeError> {
    Ok(utf16_string(cur.read_slice(total)?))
}

pub(crate) fn put_utf16_fixed(
    out: &mut Vec<u8>,
    field: &'static str,
    s: &str,
    total: usize,
) -> Result<(), EncodeError> {
    let max = total / 2 - 1;
    let len = s.encode_utf16().count();
    if len > max {
        return Err(EncodeError::TooLong { field, len, max });
    }
    let written = put_utf16_nul(out, field, s)?;
    out.extend(std::iter::repeat_n(0u8, total - written - 2));
    Ok(())
}

pub(crate) fn put_utf16_nul(
    out: &mut Vec<u8>,
    field: &'static str,
    s: &str,
) -> Result<usize, EncodeError> {
    refuse_nul(field, s)?;
    let start = out.len();
    for unit in s.encode_utf16() {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    let len = out.len() - start;
    out.extend_from_slice(&[0, 0]);
    Ok(len)
}

pub(crate) fn put_counted(
    out: &mut Vec<u8>,
    field: &'static str,
    bytes: &[u8],
) -> Result<(), EncodeError> {
    out.extend_from_slice(&u16_length(field, bytes.len())?.to_le_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

pub(crate) fn put_ansi_fixed(
    out: &mut Vec<u8>,
    field: &'static str,
    s: &str,
    total: usize,
) -> Result<(), EncodeError> {
    let max = total - 1;
    if s.len() > max {
        return Err(EncodeError::TooLong {
            field,
            len: s.len(),
            max,
        });
    }
    let written = put_ansi_nul(out, field, s)?;
    out.extend(std::iter::repeat_n(0u8, total - written - 1));
    Ok(())
}

pub(crate) fn put_ansi_nul(
    out: &mut Vec<u8>,
    field: &'static str,
    s: &str,
) -> Result<usize, EncodeError> {
    refuse_nul(field, s)?;
    out.extend_from_slice(s.as_bytes());
    out.push(0);
    Ok(s.len())
}

pub(crate) const HOLDS_NUL: &str = "holds U+0000, which the decoder reads as the string's end";

pub(crate) fn refuse_nul(field: &'static str, s: &str) -> Result<(), EncodeError> {
    if s.contains('\0') {
        return Err(EncodeError::InvalidField {
            field,
            reason: HOLDS_NUL,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_counted_body_lies_between_the_header_and_the_length_it_declares() {
        let message = [1, 2, 3, 4, 5];
        for (length, body) in [(2, &message[2..2]), (4, &[3, 4]), (5, &[3, 4, 5])] {
            assert_eq!(counted_body(&message, 2, length, "f"), Ok(body), "{length}");
        }
        for length in [0, 1, 6, u32::MAX as usize] {
            assert!(
                matches!(
                    counted_body(&message, 2, length, "f"),
                    Err(DecodeError::InvalidField { field: "f", .. })
                ),
                "{length}"
            );
        }
    }

    #[test]
    fn read_u64_le_reads_eight_bytes_or_none() {
        let mut c = ReadCursor::new(&[8, 7, 6, 5, 4, 3, 2, 1, 9], "t");
        assert_eq!(c.read_u64_le(), Ok(0x0102_0304_0506_0708));
        assert!(c.read_u64_le().is_err());
        assert_eq!(c.position(), 8);
    }

    #[test]
    fn read_u32_le_reads_four_bytes() {
        let mut c = ReadCursor::new(&[0x0B, 0x00, 0x00, 0x00], "t");
        assert_eq!(c.read_u32_le().unwrap(), 0x0000_000B);
        assert!(matches!(
            c.read_u32_le().unwrap_err(),
            DecodeError::NotEnoughBytes {
                needed: 4,
                got: 0,
                ..
            }
        ));
    }

    #[test]
    fn read_slice_borrows_bytes_and_advances() {
        let mut c = ReadCursor::new(&[0xAA, 0xBB, 0xCC, 0xDD], "t");
        assert_eq!(c.read_slice(3).unwrap(), &[0xAA, 0xBB, 0xCC]);
        assert_eq!(c.position(), 3);
        assert!(matches!(
            c.read_slice(2).unwrap_err(),
            DecodeError::NotEnoughBytes {
                needed: 2,
                got: 1,
                ..
            }
        ));
    }

    #[test]
    fn peek_u8_reads_without_advancing() {
        let mut c = ReadCursor::new(&[0xD0, 0xE0], "t");
        assert_eq!(c.peek_u8().unwrap(), 0xD0);
        assert_eq!(c.position(), 0);
        assert_eq!(c.read_u8().unwrap(), 0xD0);
        let empty = ReadCursor::new(&[], "t");
        assert!(matches!(
            empty.peek_u8().unwrap_err(),
            DecodeError::NotEnoughBytes {
                needed: 1,
                got: 0,
                ..
            }
        ));
    }

    #[test]
    fn read_u16_le_and_be_read_in_their_byte_orders() {
        let mut c = ReadCursor::new(&[0x01, 0x02, 0x03, 0x04], "t");
        assert_eq!(c.read_u16_le().unwrap(), 0x0201);
        assert_eq!(c.read_u16_be().unwrap(), 0x0304);
        assert!(matches!(
            c.read_u16_le().unwrap_err(),
            DecodeError::NotEnoughBytes {
                needed: 2,
                got: 0,
                ..
            }
        ));
    }

    #[test]
    fn read_u8_returns_each_byte_then_underflows() {
        let mut c = ReadCursor::new(&[0xAB, 0xCD], "test");
        assert_eq!(c.read_u8().unwrap(), 0xAB);
        assert_eq!(c.position(), 1);
        assert_eq!(c.read_u8().unwrap(), 0xCD);
        assert_eq!(c.position(), 2);
        assert_eq!(c.remaining(), 0);
        assert_eq!(
            c.read_u8().unwrap_err(),
            DecodeError::NotEnoughBytes {
                context: "test",
                needed: 1,
                got: 0,
            }
        );
    }

    #[test]
    fn a_fixed_width_string_holding_u0000_is_refused() {
        let mut out = Vec::new();
        put_utf16_fixed(&mut out, "f", "a.b", 8).unwrap();
        assert_eq!(out.len(), 8);
        let mut cur = ReadCursor::new(&out, "t");
        assert_eq!(read_utf16_fixed(&mut cur, 8).unwrap(), "a.b");

        for s in ["a\0b", "\0", "ab\0"] {
            let mut out = Vec::new();
            assert_eq!(
                put_utf16_fixed(&mut out, "f", s, 8),
                Err(EncodeError::InvalidField {
                    field: "f",
                    reason: "holds U+0000, which the decoder reads as the string's end",
                }),
                "{s:?}"
            );
            assert!(out.is_empty(), "{s:?}");
        }
    }

    #[test]
    fn a_nul_terminated_string_holding_u0000_is_refused_and_writes_nothing() {
        let mut out = vec![0xEE];
        assert_eq!(put_utf16_nul(&mut out, "f", "a.b"), Ok(6));
        assert_eq!(out, [0xEE, b'a', 0, b'.', 0, b'b', 0, 0, 0]);
        assert_eq!(utf16_string(&out[1..]), "a.b");

        for s in ["a\0b", "\0", "ab\0"] {
            let mut out = vec![0xEE];
            assert_eq!(
                put_utf16_nul(&mut out, "f", s),
                Err(EncodeError::InvalidField {
                    field: "f",
                    reason: "holds U+0000, which the decoder reads as the string's end",
                }),
                "{s:?}"
            );
            assert_eq!(out, [0xEE], "{s:?}");
        }
    }

    #[test]
    fn a_fixed_width_ansi_string_past_its_field_or_holding_u0000_is_refused_and_writes_nothing() {
        let mut out = vec![0xEE];
        put_ansi_fixed(&mut out, "f", "a.b", 5).unwrap();
        assert_eq!(out, [0xEE, b'a', b'.', b'b', 0, 0]);
        let mut out = Vec::new();
        put_ansi_fixed(&mut out, "f", "abcd", 5).unwrap();
        assert_eq!(out, *b"abcd\0");

        let mut out = vec![0xEE];
        assert_eq!(
            put_ansi_fixed(&mut out, "f", "abcde", 5),
            Err(EncodeError::TooLong {
                field: "f",
                len: 5,
                max: 4,
            })
        );
        assert_eq!(out, [0xEE]);
        for s in ["a\0b", "\0", "ab\0"] {
            let mut out = vec![0xEE];
            assert_eq!(
                put_ansi_fixed(&mut out, "f", s, 5),
                Err(EncodeError::InvalidField {
                    field: "f",
                    reason: "holds U+0000, which the decoder reads as the string's end",
                }),
                "{s:?}"
            );
            assert_eq!(out, [0xEE], "{s:?}");
        }
    }

    #[test]
    fn an_ansi_nul_terminated_string_holding_u0000_is_refused_and_writes_nothing() {
        let mut out = vec![0xEE];
        assert_eq!(put_ansi_nul(&mut out, "f", "a.b"), Ok(3));
        assert_eq!(out, [0xEE, b'a', b'.', b'b', 0]);

        for s in ["a\0b", "\0", "ab\0"] {
            let mut out = vec![0xEE];
            assert_eq!(
                put_ansi_nul(&mut out, "f", s),
                Err(EncodeError::InvalidField {
                    field: "f",
                    reason: "holds U+0000, which the decoder reads as the string's end",
                }),
                "{s:?}"
            );
            assert_eq!(out, [0xEE], "{s:?}");
        }
    }
}
