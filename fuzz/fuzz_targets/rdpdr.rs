#![no_main]
//! Fuzz the device redirection PDU parser (#336). Sibling of rdpdr's
//! `decode_never_panics_on_arbitrary_input` proptest.
//!
//! `RdpdrPdu::decode` reads an `RDPDR_HEADER`, then fixed fields, a Core Capability Request
//! whose sets are each read to a server-declared `CapabilityLength`, a Printer Cachedata whose
//! names and settings are as long as the server's length fields say (#787), or a Device Control
//! Request whose input is as long as its `InputBufferLength` says. `SerialRequest::decode` then
//! reads that input by the request's control code (#422).

use justrdp_pdu::rdpdr::{serial::SerialRequest, IoBody, IoRequest, RdpdrPdu};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(RdpdrPdu::IoRequest(IoRequest {
        body: Ok(IoBody::DeviceControl { code, input, .. }),
        ..
    })) = RdpdrPdu::decode(data)
    {
        let _ = SerialRequest::decode(code, &input);
    }
});
