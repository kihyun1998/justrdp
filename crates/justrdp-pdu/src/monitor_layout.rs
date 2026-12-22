//! Monitor Layout PDU (`[MS-RDPBCGR]` 2.2.12.1): the monitors of the session on the server, the
//! Share Data body of [`crate::share::PDU_TYPE2_MONITOR_LAYOUT`]. A server sends it only to a
//! client that set
//! [`SUPPORT_MONITOR_LAYOUT_PDU`](crate::gcc::ClientEarlyCapabilityFlags::SUPPORT_MONITOR_LAYOUT_PDU)
//! (3.3.5.12.1).
//!
//! Decode only: justrdp is a client and this PDU is server-to-client.

use crate::DecodeError;
use crate::cursor::ReadCursor;
use crate::gcc::{MonitorDef, read_monitor_defs};

/// The Monitor Layout PDU's body, as sent: every edge relative to the primary monitor's top-left
/// corner, the right and bottom edges inclusive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MonitorLayoutPdu {
    /// `monitorDefArray`.
    pub monitors: Vec<MonitorDef>,
}

impl MonitorLayoutPdu {
    /// Decode the Share Data body. 2.2.12.1 states no most `monitorCount`, unlike the client's
    /// 2.2.1.3.6, so the bytes are the bound, as in FreeRDP 3.32.1
    /// (`rdp_recv_monitor_layout_pdu`).
    pub fn decode(cur: &mut ReadCursor<'_>) -> Result<Self, DecodeError> {
        let count = cur.read_u32_le()?;
        Ok(Self {
            monitors: read_monitor_defs(cur, count as usize)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gcc::MonitorFlags;
    use proptest::prelude::*;

    const LEFT_OF_THE_PRIMARY_WS2019_SENT: [u8; 44] = [
        0x02, 0x00, 0x00, 0x00, 0xe0, 0xfc, 0xff, 0xff, 0xc8, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff,
        0xff, 0x1f, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0xff, 0x04, 0x00, 0x00, 0xff, 0x03, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
    ];

    fn decode(body: &[u8]) -> Result<MonitorLayoutPdu, DecodeError> {
        MonitorLayoutPdu::decode(&mut ReadCursor::new(body, "test"))
    }

    proptest! {
        // ADR-0008: the no-panic property for a server-controlled parser.
        #![proptest_config(ProptestConfig::with_cases(2048))]
        #[test]
        fn decode_never_panics_on_arbitrary_input(
            count in prop_oneof![0u32..=20, any::<u32>()],
            rest in proptest::collection::vec(any::<u8>(), 0..=420),
        ) {
            let mut body = count.to_le_bytes().to_vec();
            body.extend_from_slice(&rest);
            let decoded = decode(&body);
            prop_assert_eq!(decoded.is_ok(), rest.len() as u64 >= u64::from(count) * 20);
            if let Ok(pdu) = decoded {
                prop_assert_eq!(pdu.monitors.len(), count as usize);
            }
            let _ = decode(&rest);
        }
    }

    #[test]
    fn the_layout_a_server_sent_decodes() {
        assert_eq!(
            decode(&LEFT_OF_THE_PRIMARY_WS2019_SENT).unwrap().monitors,
            [
                MonitorDef {
                    left: -800,
                    top: 200,
                    right: -1,
                    bottom: 799,
                    flags: MonitorFlags::empty(),
                },
                MonitorDef {
                    left: 0,
                    top: 0,
                    right: 1279,
                    bottom: 1023,
                    flags: MonitorFlags::PRIMARY,
                },
            ]
        );
    }

    #[test]
    fn a_truncated_body_is_a_typed_error() {
        for len in 0..LEFT_OF_THE_PRIMARY_WS2019_SENT.len() {
            assert!(
                matches!(
                    decode(&LEFT_OF_THE_PRIMARY_WS2019_SENT[..len]),
                    Err(DecodeError::NotEnoughBytes { .. })
                ),
                "a {len}-byte body must not decode"
            );
        }
    }

    #[test]
    fn more_monitors_than_a_client_may_ask_for_decode() {
        let mut body = 17u32.to_le_bytes().to_vec();
        body.extend(LEFT_OF_THE_PRIMARY_WS2019_SENT[4..24].repeat(17));
        assert_eq!(decode(&body).unwrap().monitors.len(), 17);
    }
}
