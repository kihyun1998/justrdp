#![no_main]
use justrdp_pdu::cursor::ReadCursor;
use justrdp_pdu::input::{decode_fastpath_input, KeyboardIndicators};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut cur = ReadCursor::new(data, "fuzz keyboard indicators");
    let _ = KeyboardIndicators::decode(&mut cur);

    let _ = decode_fastpath_input(data);
});
