#![no_main]
use justrdp_pdu::autodetect::{AutoDetectRequest, BandwidthMeasureResults, RttMeasureResponse};
use justrdp_pdu::cursor::ReadCursor;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = AutoDetectRequest::decode(&mut ReadCursor::new(data, "fuzz auto-detect request"));
    let _ = RttMeasureResponse::decode(&mut ReadCursor::new(data, "fuzz rtt measure response"));
    let _ = BandwidthMeasureResults::decode(&mut ReadCursor::new(
        data,
        "fuzz bandwidth measure results",
    ));
});
