#![no_main]
//! Fuzz the RD Gateway client sequence (#613). Sibling of
//! `receive_never_panics_and_never_buffers_past_the_limit` in `justrdp::gateway`.
//!
//! `GatewayStateMachine::receive` frames the gateway's bytes into packets by `packetLength`,
//! decodes each with `tsgu::Packet::decode_with_unread` and acts on it by stage. The first input byte picks
//! what arrives first, so the arms behind it are reached: the four responses of the sequence
//! (the open channel), a handshake response and a tunnel response with a consent message (the
//! pending consent answer), or a handshake response alone (the pending cookie). It also picks how
//! the rest is split across reads. A cookie answer and a consent answer follow every read, the
//! client's own keep-alive some of them, and its close a few, so that reads arrive while it waits for
//! the gateway's response.

use justrdp::gateway::{GatewayConfig, GatewayStateMachine, PaaCookie};
use justrdp_pdu::tsgu::{
    ChannelResponse, HandshakeResponse, Packet, TunnelAuthResponse, TunnelResponse, UnicodeString,
};
use libfuzzer_sys::fuzz_target;

fn handshake_response() -> Vec<u8> {
    Packet::HandshakeResponse(HandshakeResponse {
        error_code: 0,
        ver_major: 1,
        ver_minor: 0,
        server_version: 0,
        extended_auth: 2,
    })
    .encode()
    .expect("a fixed-size response encodes")
}

fn opening_responses() -> Vec<u8> {
    let packets = [
        Packet::TunnelResponse(TunnelResponse {
            server_version: 0,
            status_code: 0,
            tunnel_id: Some(1),
            caps_flags: Some(2),
            soh_request: None,
            consent_msg: None,
        }),
        Packet::TunnelAuthResponse(TunnelAuthResponse {
            error_code: 0,
            redir_flags: Some(0),
            idle_timeout: Some(0),
            soh_response: None,
        }),
        Packet::ChannelResponse(ChannelResponse {
            error_code: 0,
            channel_id: Some(1),
            udp_port: None,
            authn_cookie: None,
        }),
    ];
    packets
        .iter()
        .flat_map(|packet| packet.encode().expect("fixed-size responses encode"))
        .collect()
}

fn consent_response() -> Vec<u8> {
    Packet::TunnelResponse(TunnelResponse {
        server_version: 0,
        status_code: 0,
        tunnel_id: Some(1),
        caps_flags: Some(4),
        soh_request: None,
        consent_msg: Some(UnicodeString::from_str_nul("consent").unwrap()),
    })
    .encode()
    .expect("a short response encodes")
}

fn cookie() -> PaaCookie {
    PaaCookie::from_token("cookie").unwrap()
}

fuzz_target!(|data: &[u8]| {
    let Some((&shape, rest)) = data.split_first() else {
        return;
    };
    let config = GatewayConfig {
        target_host: "target".to_string(),
        target_port: 3389,
        client_name: "client".to_string(),
        takes_reauthentication: shape & 4 != 0,
    };
    for machine in [
        GatewayStateMachine::new(config.clone()),
        GatewayStateMachine::without_cookie(config),
    ] {
        drive(machine.expect("a short config encodes"), shape, rest);
    }
});

fn drive(mut machine: GatewayStateMachine, shape: u8, rest: &[u8]) {
    machine.start();
    if shape & 3 != 0 {
        let _ = machine.receive(&handshake_response());
    }
    match shape & 3 {
        1 => {
            let _ = machine.supply_cookie(cookie());
            let _ = machine.receive(&opening_responses());
            assert!(machine.is_open());
        }
        2 => {
            let _ = machine.supply_cookie(cookie());
            let _ = machine.receive(&consent_response());
        }
        _ => {}
    }
    for read in rest.chunks(usize::from(shape >> 2) + 1) {
        let _ = machine.receive(read);
        let _ = if read[0] % 8 != 0 {
            machine.supply_cookie(cookie())
        } else {
            machine.decline_cookie()
        };
        let _ = if read.len() % 2 == 0 {
            machine.accept_consent()
        } else {
            machine.decline_consent()
        };
        let _ = machine.send(read);
        if read[0] % 4 == 0 {
            let _ = machine.keep_alive();
        }
        if read[0] % 16 == 1 {
            let _ = machine.close();
        }
    }
    let _ = machine.close();
}
