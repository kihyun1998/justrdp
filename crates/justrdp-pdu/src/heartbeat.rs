//! Server Heartbeat PDU (`[MS-RDPBCGR]` 2.2.16.1): what a server sends on the message channel, behind
//! a security header flagged [`crate::client_info::SEC_HEARTBEAT`], to a client that set
//! [`crate::gcc::ClientEarlyCapabilityFlags::SUPPORT_HEART_BEAT_PDU`].

use crate::DecodeError;
use crate::cursor::ReadCursor;

/// One Heartbeat PDU, as the server sent it. It says the server is alive, how often it means to say
/// so, and how many missed ones it takes for a dead connection. The spec lets the client ignore both
/// counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Heartbeat {
    /// `period`: the seconds between Heartbeat PDUs. What the servers measured really keep is on
    /// [`crate::gcc::ClientEarlyCapabilityFlags::SUPPORT_HEART_BEAT_PDU`].
    pub period_secs: u8,
    /// `count1`: how many missed heartbeats should make the client warn its user.
    pub warning_count: u8,
    /// `count2`: how many more, after that warning, should make it reconnect.
    pub reconnect_count: u8,
}

impl Heartbeat {
    /// Decode the four bytes after the security header.
    pub fn decode(cur: &mut ReadCursor<'_>) -> Result<Self, DecodeError> {
        cur.read_u8()?;
        Ok(Self {
            period_secs: cur.read_u8()?,
            warning_count: cur.read_u8()?,
            reconnect_count: cur.read_u8()?,
        })
    }

    /// The four bytes after the security header.
    pub fn encode(&self) -> [u8; 4] {
        [
            0,
            self.period_secs,
            self.warning_count,
            self.reconnect_count,
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn heartbeat(body: &[u8]) -> Result<Heartbeat, DecodeError> {
        Heartbeat::decode(&mut ReadCursor::new(body, "test"))
    }

    /// The bodies WS2019 and Windows 11 sent (#773).
    #[test]
    fn the_period_comes_first_and_the_two_counts_after_it() {
        for (body, reconnect_count) in [([0, 1, 8, 8], 8), ([0, 1, 8, 12], 12)] {
            let sent = Heartbeat {
                period_secs: 1,
                warning_count: 8,
                reconnect_count,
            };
            assert_eq!(heartbeat(&body), Ok(sent));
            assert_eq!(sent.encode(), body);
        }
    }

    /// `reserved` MUST be zero, and FreeRDP 3.32.1 and ironrdp-pdu 0.11 skip it.
    #[test]
    fn a_reserved_byte_that_is_not_zero_is_not_an_error() {
        assert_eq!(heartbeat(&[0xFF, 1, 2, 3]), heartbeat(&[0, 1, 2, 3]));
    }

    #[test]
    fn a_body_cut_short_is_refused() {
        for len in 0..4 {
            assert!(
                matches!(
                    heartbeat(&[0, 1, 8, 8][..len]),
                    Err(DecodeError::NotEnoughBytes { .. })
                ),
                "cut to {len}"
            );
        }
    }

    proptest! {
        // ADR-0008.
        #![proptest_config(ProptestConfig::with_cases(2048))]
        #[test]
        fn decode_never_panics_on_arbitrary_input(
            data in proptest::collection::vec(any::<u8>(), 0..=8),
        ) {
            let _ = heartbeat(&data);
        }

        #[test]
        fn a_heartbeat_round_trips(
            (period_secs, warning_count, reconnect_count) in any::<(u8, u8, u8)>(),
        ) {
            let sent = Heartbeat { period_secs, warning_count, reconnect_count };
            prop_assert_eq!(heartbeat(&sent.encode()), Ok(sent));
        }
    }
}
