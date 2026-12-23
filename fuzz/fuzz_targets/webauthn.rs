#![no_main]
//! Fuzz the WebAuthn channel (#746): the `[MS-RDPEWA]` request parser with the CBOR reader under
//! it, and the helper that drives it. Sibling of webauthn's `decode_never_panics` proptests.
//!
//! The input is read as a run of messages, each a channel byte, a little-endian `u16` length and
//! that many bytes, and fed to one helper. The host's side is played too: a request on an even
//! channel is answered at once, with the message's own bytes as the authenticator's answer to a
//! ceremony, after a zero status on every other such channel, and one on an odd channel waits, so a
//! later cancel can find it.

use justrdp::webauthn::{WebAuthnError, WebAuthnEvent, WebAuthnRedirection};
use justrdp_pdu::webauthn::{
    Ceremony, Command, DeviceInfo, Outcome, Request, Response, HRESULT_CANCELLED,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = Request::decode(data);
    let mut webauthn = WebAuthnRedirection::new();
    let mut rest = data;
    while let [channel, lo, hi, tail @ ..] = rest {
        let len = usize::from(u16::from_le_bytes([*lo, *hi])).min(tail.len());
        let (message, next) = tail.split_at(len);
        for event in webauthn.process(*channel, message.to_vec()) {
            let WebAuthnEvent::Request {
                channel, request, ..
            } = event
            else {
                continue;
            };
            if channel % 2 == 1 {
                continue;
            }
            if let Command::MakeCredential(_) | Command::GetAssertion(_) = request.command {
                let status: &[u8] = if channel % 4 == 0 { &[0] } else { &[] };
                let answer = Response::Ceremony(Box::new(Ceremony {
                    device: DeviceInfo::default(),
                    outcome: Outcome::Ctap([status, message].concat().into()),
                }));
                match webauthn.respond(channel, &answer) {
                    Ok(_) => continue,
                    Err(WebAuthnError::Answer(_)) => {}
                    Err(error) => panic!("the request waits: {error}"),
                }
            }
            assert!(webauthn
                .respond(channel, &Response::Failed(HRESULT_CANCELLED))
                .is_ok());
        }
        if channel % 4 == 3 {
            webauthn.closed(*channel);
        }
        rest = next;
    }
});
