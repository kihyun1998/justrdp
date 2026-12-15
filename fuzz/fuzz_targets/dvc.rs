#![no_main]
//! Fuzz the dynamic virtual channel PDU parsers (issue #200). Siblings of dvc's
//! `decode_never_panics_on_arbitrary_input` and `client_decode_never_panics_on_arbitrary_input`
//! proptests.
//!
//! `DvcMessage::decode` splits a DRDYNVC PDU whose command nibble selects the layout and whose
//! `cbId`/`Len` fields size the fields that follow — a variable-width header where the widths
//! themselves come off the wire. It is the layer EGFX rides, so everything the graphics pipeline
//! sees is framed by this. `DvcClientMessage::decode` reads the same header from a client, for a
//! host's test server (ADR-0021 Amendment, #689).

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = justrdp_pdu::dvc::DvcMessage::decode(data);
    let _ = justrdp_pdu::dvc::DvcClientMessage::decode(data);
});
