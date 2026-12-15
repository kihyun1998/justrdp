#![no_main]
//! Fuzz the display-control PDU parsers (issue #200). Siblings of displaycontrol's
//! `decode_never_panics_on_arbitrary_input` and `client_decode_never_panics_on_arbitrary_input`
//! proptests.
//!
//! `DisplayControlPdu::decode` reads a type/length header and then a server-declared *count* of
//! monitor layout entries — a count that multiplies into a size, which is the arithmetic half of
//! the untrusted-decode class rather than the plain-length half. `DisplayControlClientPdu::decode`
//! reads a client's Monitor Layout and its `NumMonitors`, for a host's test server (ADR-0021
//! Amendment, #689).
//!
//! Measured the weakest bootstrapper of this family (#200): undirected bytes reach 16.5% of its
//! regions and 1 of its 4 functions, against 34-49% for the flatter connect-sequence headers. If
//! any target in this batch turns out to want a seed corpus, it is this one.

use justrdp_pdu::displaycontrol::{DisplayControlClientPdu, DisplayControlPdu};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = DisplayControlPdu::decode(data);
    let _ = DisplayControlClientPdu::decode(data);
});
