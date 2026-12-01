//! Differential oracle (ADR-0001 / ADR-0003): decode/encode the same X.224 negotiation PDUs with
//! both `justrdp-pdu` and `ironrdp-pdu` and assert the parsed protocol fields agree. This guards
//! our hand-rolled TPKT/X.224/NEG wire code against an independently-written reference.

use justrdp_pdu::nego::{NegRequest, NegResponse, SecurityProtocol};
use justrdp_pdu::{gcc, mcs};

use ironrdp_pdu::decode as ironrdp_decode;
use ironrdp_pdu::encode_vec as ironrdp_encode_vec;
use ironrdp_pdu::gcc as iron_gcc;
use ironrdp_pdu::mcs as iron_mcs;
use ironrdp_pdu::nego::{
    ConnectionConfirm as IronConfirm, ConnectionRequest as IronRequest,
    SecurityProtocol as IronProtocol,
};
use ironrdp_pdu::x224::X224;

/// Build a full Connection Request frame (TPKT + X.224 CR + RDP_NEG_REQ) the way justrdp emits it.
fn our_connection_request(protocols: SecurityProtocol) -> Vec<u8> {
    let neg = NegRequest::new(protocols).encode();
    let tpdu = justrdp_pdu::x224::encode_connection_request(&neg).unwrap();
    justrdp_pdu::tpkt::encode(&tpdu)
}

/// Build a Connection Confirm frame (TPKT + X.224 CC + RDP_NEG_RSP) selecting `selected`.
fn confirm_frame(selected: SecurityProtocol) -> Vec<u8> {
    let [s0, s1, s2, s3] = selected.bits().to_le_bytes();
    let mut cc = vec![0x0E, 0xD0, 0x00, 0x00, 0x00, 0x00, 0x00];
    cc.extend_from_slice(&[0x02, 0x00, 0x08, 0x00, s0, s1, s2, s3]);
    justrdp_pdu::tpkt::encode(&cc)
}

#[test]
fn our_connection_request_decodes_identically_in_ironrdp() {
    let protocols = SecurityProtocol::SSL | SecurityProtocol::HYBRID | SecurityProtocol::HYBRID_EX;
    let frame = our_connection_request(protocols);

    // ironrdp parses the bytes justrdp produced; the advertised protocol bitmask must match.
    let parsed: X224<IronRequest> = ironrdp_decode(&frame).expect("ironrdp decodes our CR");
    let expected = IronProtocol::SSL | IronProtocol::HYBRID | IronProtocol::HYBRID_EX;
    assert_eq!(parsed.0.protocol, expected);
    assert_eq!(parsed.0.protocol.bits(), protocols.bits());
}

/// `RDP_NEG_CORRELATION_INFO` (`[MS-RDPBCGR]` 2.2.1.1.2): ironrdp decodes the correlation info
/// justrdp writes after the request, and its encoder writes the same bytes for the same fields.
#[test]
fn our_correlation_info_decodes_identically_in_ironrdp() {
    let id = [
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xF0,
        0x01,
    ];
    let protocols = SecurityProtocol::SSL | SecurityProtocol::HYBRID | SecurityProtocol::HYBRID_EX;
    let neg = NegRequest {
        correlation_id: Some(id),
        ..NegRequest::new(protocols)
    };
    let frame = justrdp_pdu::tpkt::encode(
        &justrdp_pdu::x224::encode_connection_request(&neg.encode()).unwrap(),
    );

    let parsed: X224<IronRequest> = ironrdp_decode(&frame).expect("ironrdp decodes our CR");
    assert_eq!(parsed.0.protocol.bits(), protocols.bits());
    assert!(
        parsed
            .0
            .flags
            .contains(ironrdp_pdu::nego::RequestFlags::CORRELATION_INFO_PRESENT)
    );
    assert_eq!(
        parsed.0.correlation_info.map(|info| info.correlation_id),
        Some(id)
    );

    let theirs = ironrdp_encode_vec(&X224(IronRequest {
        nego_data: None,
        flags: ironrdp_pdu::nego::RequestFlags::empty(),
        protocol: IronProtocol::from_bits_retain(protocols.bits()),
        correlation_info: Some(ironrdp_pdu::nego::CorrelationInfo { correlation_id: id }),
    }))
    .unwrap();
    assert_eq!(frame, theirs);
}

#[test]
fn connection_confirm_selected_protocol_matches_ironrdp() {
    // HYBRID_EX (0x08) — the protocol the real test VM selected.
    let frame = confirm_frame(SecurityProtocol::HYBRID_EX);

    // justrdp decode.
    let ours = {
        let tpdu = justrdp_pdu::tpkt::decode(&frame).unwrap();
        let variable = justrdp_pdu::x224::decode_connection_confirm(tpdu).unwrap();
        NegResponse::decode(variable).unwrap()
    };

    // ironrdp decode.
    let theirs: X224<IronConfirm> = ironrdp_decode(&frame).expect("ironrdp decodes the CC");

    match (ours, theirs.0) {
        (NegResponse::Selected(ours_proto), IronConfirm::Response { protocol, .. }) => {
            assert_eq!(
                ours_proto.bits(),
                protocol.bits(),
                "selected protocol differs"
            );
        }
        (ours, theirs) => panic!("decode shape mismatch: justrdp={ours:?}, ironrdp={theirs:?}"),
    }
}

/// A representative client GCC block set: distinctive values in every caller-policy field so a
/// byte-offset slip shows up as a field mismatch on the other side.
fn our_gcc_blocks() -> gcc::ClientGccBlocks {
    gcc::ClientGccBlocks {
        core: gcc::ClientCoreData {
            version: gcc::RDP_VERSION_10_12,
            desktop_width: 1920,
            desktop_height: 1080,
            keyboard_layout: 0x0412,
            client_build: 23456,
            client_name: "DIFFTEST".to_string(),
            keyboard_type: gcc::KEYBOARD_TYPE_IBM_ENHANCED,
            keyboard_subtype: 3,
            keyboard_functional_keys_count: 12,
            ime_file_name: String::new(),
            post_beta2_color_depth: gcc::COLOR_DEPTH_8BPP,
            client_product_id: 1,
            serial_number: 0,
            high_color_depth: gcc::HIGH_COLOR_DEPTH_24BPP,
            supported_color_depths: gcc::SUPPORTED_COLOR_DEPTH_24BPP
                | gcc::SUPPORTED_COLOR_DEPTH_16BPP
                | gcc::SUPPORTED_COLOR_DEPTH_32BPP,
            // All twelve early-capability flags set — the caller-controlled EGFX gate included.
            early_capability_flags: gcc::ClientEarlyCapabilityFlags::from_bits(0x0FFF),
            dig_product_id: String::new(),
            connection_type: gcc::CONNECTION_TYPE_LAN,
            server_selected_protocol: SecurityProtocol::HYBRID_EX,
        },
        security: gcc::ClientSecurityData::default(),
        network: gcc::ClientNetworkData {
            channels: vec![
                gcc::ChannelDef::new("cliprdr", gcc::CHANNEL_OPTION_INITIALIZED).unwrap(),
                gcc::ChannelDef::new("drdynvc", gcc::CHANNEL_OPTION_INITIALIZED).unwrap(),
            ],
        },
    }
}

#[test]
fn our_connect_initial_decodes_identically_in_ironrdp() {
    // justrdp encodes the full MCS Connect-Initial (BER + T.124 PER wrapper + GCC blocks);
    // ironrdp must parse back every caller-policy field bit-for-bit.
    let body = mcs::encode_connect_initial(&our_gcc_blocks());

    let parsed: iron_mcs::ConnectInitial =
        ironrdp_decode(&body).expect("ironrdp decodes our Connect-Initial");

    let gcc_blocks = parsed.conference_create_request.gcc_blocks();
    let core = &gcc_blocks.core;
    assert_eq!(core.version.0, gcc::RDP_VERSION_10_12);
    assert_eq!(core.desktop_width, 1920);
    assert_eq!(core.desktop_height, 1080);
    assert_eq!(core.keyboard_layout, 0x0412);
    assert_eq!(core.client_build, 23456);
    assert_eq!(core.client_name, "DIFFTEST");
    let optional = &core.optional_data;
    assert_eq!(
        optional.early_capability_flags.unwrap().bits(),
        0x0FFF,
        "earlyCapabilityFlags must reach the wire verbatim — the EGFX gate (ADR-0017)"
    );
    assert_eq!(
        optional.server_selected_protocol.unwrap().bits(),
        SecurityProtocol::HYBRID_EX.bits()
    );
    assert_eq!(optional.high_color_depth.unwrap() as u16, 0x0018);

    let channels = gcc_blocks.network.as_ref().unwrap();
    let names: Vec<_> = channels
        .channels
        .iter()
        .map(|c| c.name.as_str().unwrap().to_string())
        .collect();
    assert_eq!(names, vec!["cliprdr", "drdynvc"]);

    assert_eq!(parsed.calling_domain_selector, vec![0x01]);
    assert!(parsed.upward_flag);
    assert_eq!(parsed.target_parameters.max_mcs_pdu_size, 65535);
}

/// Build a realistic server Connect-Response with ironrdp's encoder.
fn iron_connect_response(skip_channel_join: bool) -> Vec<u8> {
    let flags = if skip_channel_join {
        iron_gcc::ServerEarlyCapabilityFlags::SKIP_CHANNELJOIN_SUPPORTED
    } else {
        iron_gcc::ServerEarlyCapabilityFlags::empty()
    };
    let blocks = iron_gcc::ServerGccBlocks {
        core: iron_gcc::ServerCoreData {
            version: iron_gcc::RdpVersion::V10_12,
            optional_data: iron_gcc::ServerCoreOptionalData {
                client_requested_protocols: Some(IronProtocol::HYBRID_EX),
                early_capability_flags: Some(flags),
            },
        },
        network: iron_gcc::ServerNetworkData {
            io_channel: 1003,
            channel_ids: vec![1004, 1005],
        },
        security: iron_gcc::ServerSecurityData::no_security(),
        message_channel: None,
        multi_transport_channel: None,
    };
    let response = iron_mcs::ConnectResponse {
        conference_create_response: iron_gcc::ConferenceCreateResponse::new(1002, blocks)
            .expect("blocks fit"),
        called_connect_id: 0,
        domain_parameters: iron_mcs::DomainParameters::target(),
    };
    ironrdp_encode_vec(&response).expect("ironrdp encodes the Connect-Response")
}

#[test]
fn ironrdp_connect_response_decodes_identically_in_justrdp() {
    let bytes = iron_connect_response(true);

    let ours = mcs::decode_connect_response(&bytes).expect("justrdp decodes their response");

    assert_eq!(ours.result, 0);
    assert_eq!(ours.conference.node_id, 1002);
    let blocks = &ours.conference.blocks;
    assert_eq!(blocks.network.io_channel, 1003);
    assert_eq!(blocks.network.channel_ids, vec![1004, 1005]);
    assert!(
        blocks
            .core
            .early_capability_flags
            .unwrap()
            .contains(gcc::ServerEarlyCapabilityFlags::SKIP_CHANNELJOIN_SUPPORTED)
    );
    assert_eq!(
        blocks.core.client_requested_protocols.unwrap().bits(),
        SecurityProtocol::HYBRID_EX.bits()
    );
    assert_eq!(blocks.security.encryption_method, 0);
    assert_eq!(blocks.security.encryption_level, 0);
}

#[test]
fn ironrdp_attach_user_and_channel_join_confirms_decode_in_justrdp() {
    // ironrdp encodes the full TPKT + X.224 DT + MCS frames; justrdp peels each layer with its
    // own code and decodes the confirms.
    let attach = ironrdp_encode_vec(&X224(iron_mcs::AttachUserConfirm {
        result: 0,
        initiator_id: 1007,
    }))
    .unwrap();
    let payload = justrdp_pdu::tpkt::decode(&attach).unwrap();
    let mcs_body = justrdp_pdu::x224::decode_data(payload).unwrap();
    let confirm = mcs::AttachUserConfirm::decode(mcs_body).unwrap();
    assert_eq!(confirm.result, 0);
    assert_eq!(confirm.initiator_id, 1007);

    let join = ironrdp_encode_vec(&X224(iron_mcs::ChannelJoinConfirm {
        result: 0,
        initiator_id: 1007,
        requested_channel_id: 1004,
        channel_id: 1004,
    }))
    .unwrap();
    let payload = justrdp_pdu::tpkt::decode(&join).unwrap();
    let mcs_body = justrdp_pdu::x224::decode_data(payload).unwrap();
    let confirm = mcs::ChannelJoinConfirm::decode(mcs_body).unwrap();
    assert_eq!(confirm.result, 0);
    assert_eq!(confirm.initiator_id, 1007);
    assert_eq!(confirm.requested_channel_id, 1004);
    assert_eq!(confirm.channel_id, 1004);
}

#[test]
fn our_erect_domain_and_channel_join_requests_decode_in_ironrdp() {
    // Wrap our raw MCS bytes in TPKT + X.224 DT and let ironrdp's full X224<McsMessage>
    // decoder parse them.
    let erect = justrdp_pdu::tpkt::encode(&justrdp_pdu::x224::encode_data(
        &mcs::encode_erect_domain_request(),
    ));
    let parsed: X224<iron_mcs::McsMessage<'_>> =
        ironrdp_decode(&erect).expect("ironrdp decodes our ErectDomainRequest");
    assert!(matches!(
        parsed.0,
        iron_mcs::McsMessage::ErectDomainRequest(iron_mcs::ErectDomainPdu {
            sub_height: 0,
            sub_interval: 0,
        })
    ));

    let join = justrdp_pdu::tpkt::encode(&justrdp_pdu::x224::encode_data(
        &mcs::encode_channel_join_request(1007, 1003).unwrap(),
    ));
    let parsed: X224<iron_mcs::McsMessage<'_>> =
        ironrdp_decode(&join).expect("ironrdp decodes our ChannelJoinRequest");
    match parsed.0 {
        iron_mcs::McsMessage::ChannelJoinRequest(req) => {
            assert_eq!(req.initiator_id, 1007);
            assert_eq!(req.channel_id, 1003);
        }
        other => panic!("expected ChannelJoinRequest, got {other:?}"),
    }
}

#[test]
fn our_client_info_pdu_decodes_identically_in_ironrdp() {
    use justrdp_pdu::client_info as ci;

    // Distinctive values in every caller-policy field so byte-offset slips surface as field
    // mismatches in the oracle's parse.
    let ours = ci::ClientInfo {
        code_page: 0,
        flags: ci::ClientInfoFlags::MOUSE
            | ci::ClientInfoFlags::AUTOLOGON
            | ci::ClientInfoFlags::LOGON_NOTIFY
            | ci::ClientInfoFlags::LOGON_ERRORS
            | ci::ClientInfoFlags::MOUSE_HAS_WHEEL,
        domain: "WORKGROUP".to_string(),
        username: "rdptest".to_string(),
        password: String::new(),
        alternate_shell: String::new(),
        work_dir: String::new(),
        extra: ci::ExtendedClientInfo {
            address_family: ci::ADDRESS_FAMILY_INET,
            address: "192.168.0.10".to_string(),
            dir: "C:/justrdp".to_string(),
            timezone: ci::TimezoneInfo {
                bias: -540,
                standard_name: "Korea Standard Time".to_string(),
                standard_bias: 0,
                daylight_name: "Korea Daylight Time".to_string(),
                daylight_bias: -60,
            },
            session_id: 7,
            performance_flags: 0x0000_0107,
            reconnect_cookie: None,
        },
    };
    let bytes = ours.encode();

    let theirs: ironrdp_pdu::rdp::ClientInfoPdu =
        ironrdp_decode(&bytes).expect("ironrdp decodes our Client Info PDU");

    use ironrdp_pdu::rdp::client_info as iron_ci;
    assert!(
        theirs
            .security_header
            .flags
            .contains(ironrdp_pdu::rdp::headers::BasicSecurityHeaderFlags::INFO_PKT)
    );
    let info = &theirs.client_info;
    assert_eq!(info.credentials.username, "rdptest");
    assert_eq!(info.credentials.domain.as_deref(), Some("WORKGROUP"));
    assert_eq!(info.credentials.password, "");
    assert!(
        info.password_cookie.is_none(),
        "the Password field is empty, not opaque bytes"
    );
    assert_eq!(
        info.flags.bits() & !iron_ci::ClientInfoFlags::all().bits(),
        0,
        "a flag bit ironrdp-pdu does not define"
    );
    assert!(info.flags.contains(
        iron_ci::ClientInfoFlags::MOUSE
            | iron_ci::ClientInfoFlags::AUTOLOGON
            | iron_ci::ClientInfoFlags::UNICODE
            | iron_ci::ClientInfoFlags::LOGON_NOTIFY
            | iron_ci::ClientInfoFlags::LOGON_ERRORS
            | iron_ci::ClientInfoFlags::MOUSE_HAS_WHEEL
    ));
    assert_eq!(info.extra_info.address_family, iron_ci::AddressFamily::INET);
    assert_eq!(info.extra_info.address, "192.168.0.10");
    assert_eq!(info.extra_info.dir, "C:/justrdp");
    let tz = info
        .extra_info
        .optional_data
        .timezone()
        .expect("timezone present");
    assert_eq!(tz.bias, -540);
    assert_eq!(tz.standard_name, "Korea Standard Time");
    assert_eq!(tz.daylight_bias, -60);
    assert_eq!(
        tz.standard_date.0, None,
        "zeroed SYSTEMTIME reads back as absent"
    );
    assert_eq!(info.extra_info.optional_data.session_id(), Some(7));
    assert_eq!(
        info.extra_info.optional_data.performance_flags(),
        iron_ci::PerformanceFlags::from_bits(0x0000_0107)
    );
    assert_eq!(info.extra_info.optional_data.reconnect_cookie(), None);
}

/// Issue #306: a present `ARC_CS_PRIVATE_PACKET` frames as ironrdp reads it — 28 bytes after a
/// `cbAutoReconnectCookie` of 28, in 2.2.4.3's field order.
#[test]
fn our_client_auto_reconnect_cookie_decodes_in_ironrdp() {
    use justrdp_pdu::client_info as ci;

    let cookie = ci::ClientAutoReconnect {
        version: 1,
        logon_id: 48,
        security_verifier: [0x5A; 16],
    };
    let ours = ci::ClientInfo {
        code_page: 0,
        flags: ci::ClientInfoFlags::MOUSE,
        domain: String::new(),
        username: "u".to_string(),
        password: String::new(),
        alternate_shell: String::new(),
        work_dir: String::new(),
        extra: ci::ExtendedClientInfo {
            address_family: ci::ADDRESS_FAMILY_INET,
            address: String::new(),
            dir: String::new(),
            timezone: ci::TimezoneInfo::utc(),
            session_id: 0,
            performance_flags: 0,
            reconnect_cookie: Some(cookie),
        },
    };
    let theirs: ironrdp_pdu::rdp::ClientInfoPdu =
        ironrdp_decode(&ours.encode()).expect("ironrdp decodes our Client Info PDU");
    let mut want = [0u8; 28];
    want[0] = 28;
    want[4] = 1;
    want[8] = 48;
    want[12..].fill(0x5A);
    assert_eq!(
        theirs
            .client_info
            .extra_info
            .optional_data
            .reconnect_cookie(),
        Some(&want)
    );
}

#[test]
fn our_send_data_request_decodes_in_ironrdp_with_the_client_info_payload() {
    use justrdp_pdu::client_info as ci;

    let info = ci::ClientInfo {
        code_page: 0,
        flags: ci::ClientInfoFlags::MOUSE,
        domain: String::new(),
        username: "u".to_string(),
        password: String::new(),
        alternate_shell: String::new(),
        work_dir: String::new(),
        extra: ci::ExtendedClientInfo {
            address_family: ci::ADDRESS_FAMILY_INET,
            address: String::new(),
            dir: String::new(),
            timezone: ci::TimezoneInfo::utc(),
            session_id: 0,
            performance_flags: 0,
            reconnect_cookie: None,
        },
    };
    let payload = info.encode();
    let frame = justrdp_pdu::tpkt::encode(&justrdp_pdu::x224::encode_data(
        &mcs::encode_send_data_request(1007, 1003, &payload).unwrap(),
    ));

    let parsed: X224<iron_mcs::McsMessage<'_>> =
        ironrdp_decode(&frame).expect("ironrdp decodes our SendDataRequest");
    match parsed.0 {
        iron_mcs::McsMessage::SendDataRequest(req) => {
            assert_eq!(req.initiator_id, 1007);
            assert_eq!(req.channel_id, 1003);
            assert_eq!(req.user_data.as_ref(), payload.as_slice());
            // The carried payload itself parses as a Client Info PDU.
            let inner: ironrdp_pdu::rdp::ClientInfoPdu =
                ironrdp_decode(req.user_data.as_ref()).expect("payload is a Client Info PDU");
            assert_eq!(inner.client_info.credentials.username, "u");
        }
        other => panic!("expected SendDataRequest, got {other:?}"),
    }
}

// ─────────────────────── Refresh Rect / Suppress Output (2.2.11, #438) ───────────────────────

mod output_control {
    use ironrdp_pdu::decode as ironrdp_decode;
    use ironrdp_pdu::encode_vec as ironrdp_encode_vec;
    use ironrdp_pdu::geometry::InclusiveRectangle as IronRect;
    use ironrdp_pdu::rdp::refresh_rectangle::RefreshRectanglePdu;
    use ironrdp_pdu::rdp::suppress_output::SuppressOutputPdu;
    use justrdp_pdu::output_control::{InclusiveRect, encode_refresh_rect, encode_suppress_output};

    fn iron(r: InclusiveRect) -> IronRect {
        IronRect {
            left: r.left,
            top: r.top,
            right: r.right,
            bottom: r.bottom,
        }
    }

    const A: InclusiveRect = InclusiveRect {
        left: 10,
        top: 20,
        right: 309,
        bottom: 219,
    };
    const B: InclusiveRect = InclusiveRect {
        left: 0x0102,
        top: 0x0304,
        right: 0x0506,
        bottom: 0x0708,
    };

    #[test]
    fn ironrdp_decodes_our_refresh_rect() {
        let ours = encode_refresh_rect(&[A, B]).unwrap();
        let theirs: RefreshRectanglePdu = ironrdp_decode(&ours).expect("ironrdp decodes it");
        assert_eq!(theirs.areas_to_refresh, vec![iron(A), iron(B)]);
    }

    #[test]
    fn ironrdp_decodes_our_suppress_and_allow() {
        let suppress: SuppressOutputPdu =
            ironrdp_decode(&encode_suppress_output(None)).expect("ironrdp decodes suppress");
        assert_eq!(suppress.desktop_rect, None);
        let allow: SuppressOutputPdu =
            ironrdp_decode(&encode_suppress_output(Some(A))).expect("ironrdp decodes allow");
        assert_eq!(allow.desktop_rect, Some(iron(A)));
    }

    #[test]
    fn our_bytes_equal_ironrdps_encoder() {
        let theirs = ironrdp_encode_vec(&RefreshRectanglePdu {
            areas_to_refresh: vec![iron(A), iron(B)],
        })
        .unwrap();
        assert_eq!(encode_refresh_rect(&[A, B]).unwrap(), theirs);
        for desktop in [None, Some(A)] {
            let theirs = ironrdp_encode_vec(&SuppressOutputPdu {
                desktop_rect: desktop.map(iron),
            })
            .unwrap();
            assert_eq!(encode_suppress_output(desktop), theirs, "{desktop:?}");
        }
    }
}
