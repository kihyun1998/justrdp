#![no_main]
//! Fuzz the EGFX PDU parsers (issue #99). Siblings of egfx's `decode_all_never_panics`,
//! `decode_client_all_never_panics_on_arbitrary_input` and
//! `avc420_decode_never_panics_on_arbitrary_input` proptests.
//! `decode_all` walks an arbitrary number of RDPGFX_* blocks out of one payload, every length
//! server-supplied — so the whole input is the attacker-controlled surface. `decode_client_all`
//! walks what a client sends, and `Avc420BitmapStream::decode` reads a region count off the wire,
//! for a host's test server (ADR-0021 Amendment, #689).

use justrdp_pdu::egfx;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = egfx::decode_all(data);
    let _ = egfx::decode_client_all(data);
    let _ = egfx::Avc420BitmapStream::decode(data);
});
