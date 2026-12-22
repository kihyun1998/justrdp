#![no_main]
//! Fuzz the Monitor Layout PDU parser (issue #766). Sibling of monitor_layout's
//! `decode_never_panics_on_arbitrary_input` proptest.

use justrdp_pdu::cursor::ReadCursor;
use justrdp_pdu::monitor_layout::MonitorLayoutPdu;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut cur = ReadCursor::new(data, "fuzz monitor-layout");
    let _ = MonitorLayoutPdu::decode(&mut cur);
});
