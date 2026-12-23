#![no_main]
//! Fuzz the location channel (#20): the `[MS-RDPEL]` PDU parser and the helper that drives it.
//! Sibling of location's `decode_never_panics` proptest.

use justrdp::location::{LocationRedirection, LocationSource, Position, PositionDetails};
use libfuzzer_sys::fuzz_target;

const POINT_NEMO: Position = Position {
    latitude: -48.8767,
    longitude: -123.3933,
    altitude: 1234,
    details: Some(PositionDetails {
        speed: 1.5,
        heading: 270.0,
        horizontal_accuracy: 25.0,
        source: LocationSource::Gnss,
    }),
};

fuzz_target!(|data: &[u8]| {
    let _ = justrdp_pdu::location::ServerPdu::decode(data);
    let mut location = LocationRedirection::new();
    let mut ready = false;
    let mut rest = data;
    while let [lo, hi, tail @ ..] = rest {
        let len = usize::from(u16::from_le_bytes([*lo, *hi])).min(tail.len());
        let (message, next) = tail.split_at(len);
        ready |= !location.process(message).is_empty();
        assert_eq!(location.update(&POINT_NEMO).is_ok(), ready);
        rest = next;
    }
});
