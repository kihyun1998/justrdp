#![no_main]
use justrdp_pdu::cursor::ReadCursor;
use justrdp_pdu::output_control::decode_refresh_rect;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut cur = ReadCursor::new(data, "fuzz refresh rect");
    let _ = decode_refresh_rect(&mut cur);
});
