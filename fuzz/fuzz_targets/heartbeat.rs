#![no_main]
//! Fuzz the Heartbeat PDU parser (issue #773). Sibling of heartbeat's
//! `decode_never_panics_on_arbitrary_input` proptest.

use justrdp_pdu::cursor::ReadCursor;
use justrdp_pdu::heartbeat::Heartbeat;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = Heartbeat::decode(&mut ReadCursor::new(data, "fuzz heartbeat"));
});
