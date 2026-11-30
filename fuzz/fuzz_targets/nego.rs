#![no_main]
//! Fuzz the RDP negotiation response and request (issue #200). Sibling of nego's
//! `neg_response_decode_never_panics_on_arbitrary_input` and `neg_request_decode_*` proptests.
//!
//! `NegResponse::decode` reads the server's answer to the negotiation request out of the
//! Connection-Confirm variable part — the PDU that decides which security protocol the whole
//! session then uses, parsed before any of it is authenticated. `NegRequest::decode` reads the
//! client's request out of the Connection-Request variable part in a relay host (ADR-0021).

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = justrdp_pdu::nego::NegResponse::decode(data);
    let _ = justrdp_pdu::nego::NegRequest::decode(data);
});
