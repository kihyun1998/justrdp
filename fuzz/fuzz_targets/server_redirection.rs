#![no_main]
//! Fuzz the Server Redirection packet and the Enhanced Security PDU around it (issue #820). Sibling
//! of server_redirection's no-panic proptests. Every input goes to both entry points, so the share
//! control header guards no field from the mutator.

use justrdp_pdu::server_redirection::ServerRedirection;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = ServerRedirection::decode(data);
    let _ = ServerRedirection::decode_enhanced(data);
});
