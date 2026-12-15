#![no_main]
//! Fuzz the TS_DEMAND_ACTIVE and TS_CONFIRM_ACTIVE capability parsers (issues #99, #687).

use justrdp_pdu::capability::{ConfirmActive, DemandActive};
use justrdp_pdu::cursor::ReadCursor;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut cur = ReadCursor::new(data, "fuzz demand-active");
    let _ = DemandActive::decode(&mut cur);

    let mut cur = ReadCursor::new(data, "fuzz confirm-active");
    let _ = ConfirmActive::decode(&mut cur);
});
