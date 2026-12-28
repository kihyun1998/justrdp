//! Typed decode and encode errors for the wire layer. Kept deliberately small — variants are
//! added as PDUs that need them are implemented, not speculatively.

/// An error raised while decoding bytes into a typed PDU.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodeError {
    /// The buffer is shorter than the frame requires — the caller should read more and retry.
    /// This is the sans-IO "partial frame" signal, not a fatal error.
    NotEnoughBytes {
        /// What we were trying to decode when we ran out.
        context: &'static str,
        /// Bytes required to make progress.
        needed: usize,
        /// Bytes actually available.
        got: usize,
    },
    /// A field held a value outside its valid range.
    InvalidField {
        /// The field that failed validation.
        field: &'static str,
        /// Why it was rejected.
        reason: &'static str,
    },
}

impl core::fmt::Display for DecodeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            DecodeError::NotEnoughBytes {
                context,
                needed,
                got,
            } => write!(
                f,
                "not enough bytes decoding {context}: need {needed}, have {got}"
            ),
            DecodeError::InvalidField { field, reason } => {
                write!(f, "invalid field {field}: {reason}")
            }
        }
    }
}

impl core::error::Error for DecodeError {}

/// An error raised while encoding a PDU whose field the wire format cannot carry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EncodeError {
    /// `field` holds `len` units and its length prefix, count or fixed width admits at most `max`.
    TooLong {
        /// The field that cannot carry it.
        field: &'static str,
        /// The field's length.
        len: usize,
        /// The largest length the field admits.
        max: usize,
    },
    /// `field` is a constrained integer whose `value` is below the `base` it is written as an
    /// offset from.
    BelowBase {
        /// The constrained integer.
        field: &'static str,
        /// The value given.
        value: u16,
        /// The lower bound of its range.
        base: u16,
    },
    /// `field` holds a value the wire format refuses: one the decoder of that PDU would refuse
    /// too, or would read back as another value.
    InvalidField {
        /// The field whose value is refused.
        field: &'static str,
        /// Why it is refused.
        reason: &'static str,
    },
    /// [`crate::tsgu::Packet::Other`] was given a `packetType` that module decodes into its own
    /// variant.
    ParsedType {
        /// The `packetType`.
        packet_type: u16,
    },
}

impl core::fmt::Display for EncodeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            EncodeError::TooLong { field, len, max } => {
                write!(f, "{field} is {len} long, and its field admits {max}")
            }
            EncodeError::BelowBase { field, value, base } => {
                write!(f, "{field} is {value}, below its base {base}")
            }
            EncodeError::InvalidField { field, reason } => write!(f, "invalid {field}: {reason}"),
            EncodeError::ParsedType { packet_type } => write!(
                f,
                "packet type {packet_type:#x} has its own variant and cannot be sent as Other"
            ),
        }
    }
}

impl core::error::Error for EncodeError {}

pub(crate) fn per_length(field: &'static str, len: usize) -> Result<u16, EncodeError> {
    length_up_to(field, len, usize::from(crate::per::MAX_LENGTH))
}

pub(crate) fn u16_length(field: &'static str, len: usize) -> Result<u16, EncodeError> {
    u16::try_from(len).map_err(|_| EncodeError::TooLong {
        field,
        len,
        max: usize::from(u16::MAX),
    })
}

pub(crate) fn u32_length(field: &'static str, len: usize) -> Result<u32, EncodeError> {
    length_up_to(field, len, u32::MAX as usize)
}

pub(crate) fn length_up_to<T: TryFrom<usize>>(
    field: &'static str,
    len: usize,
    max: usize,
) -> Result<T, EncodeError> {
    T::try_from(len)
        .ok()
        .filter(|_| len <= max)
        .ok_or(EncodeError::TooLong { field, len, max })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn u32_length_refuses_one_past_u32() {
        assert_eq!(u32_length("f", u32::MAX as usize), Ok(u32::MAX));
        #[cfg(target_pointer_width = "64")]
        assert_eq!(
            u32_length("f", u32::MAX as usize + 1),
            Err(EncodeError::TooLong {
                field: "f",
                len: u32::MAX as usize + 1,
                max: u32::MAX as usize,
            })
        );
    }
}
