#![no_main]
//! Fuzz the server's two RDSTLS PDUs (issue #821). Sibling of rdstls's
//! `decode_never_panics_on_arbitrary_input` proptest. Every input goes to both.

use justrdp_pdu::rdstls::{AuthenticationResponse, Capabilities};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = Capabilities::decode(data);
    let _ = AuthenticationResponse::decode(data);
});
