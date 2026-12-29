//! Differential oracle (ADR-0001 / ADR-0003): decode/encode the same X.224 negotiation PDUs with
//! both `justrdp-pdu` and `ironrdp-pdu` and assert the parsed protocol fields agree. This guards
//! our hand-rolled TPKT/X.224/NEG wire code against an independently-written reference.

use justrdp_pdu::cursor::ReadCursor;
use justrdp_pdu::nego::{NegRequest, NegResponse, SecurityProtocol};
use justrdp_pdu::{autodetect, client_info, gcc, heartbeat, mcs, rdstls};

use ironrdp_pdu::decode as ironrdp_decode;
use ironrdp_pdu::encode_vec as ironrdp_encode_vec;
use ironrdp_pdu::gcc as iron_gcc;
use ironrdp_pdu::mcs as iron_mcs;
use ironrdp_pdu::nego::{
    ConnectionConfirm as IronConfirm, ConnectionRequest as IronRequest,
    SecurityProtocol as IronProtocol,
};
use ironrdp_pdu::rdp::autodetect as iron_autodetect;
use ironrdp_pdu::rdp::headers::{BasicSecurityHeader, BasicSecurityHeaderFlags};
use ironrdp_pdu::rdp::heartbeat::HeartbeatPdu;
use ironrdp_pdu::x224::X224;

/// Build a full Connection Request frame (TPKT + X.224 CR + RDP_NEG_REQ) the way justrdp emits it.
fn our_connection_request(protocols: SecurityProtocol) -> Vec<u8> {
    let neg = NegRequest::new(protocols).encode();
    let tpdu = justrdp_pdu::x224::encode_connection_request(&neg).unwrap();
    justrdp_pdu::tpkt::encode(&tpdu).unwrap()
}

/// Build a Connection Confirm frame (TPKT + X.224 CC + RDP_NEG_RSP) selecting `selected`.
fn confirm_frame(selected: SecurityProtocol) -> Vec<u8> {
    let [s0, s1, s2, s3] = selected.bits().to_le_bytes();
    let mut cc = vec![0x0E, 0xD0, 0x00, 0x00, 0x00, 0x00, 0x00];
    cc.extend_from_slice(&[0x02, 0x1f, 0x08, 0x00, s0, s1, s2, s3]);
    justrdp_pdu::tpkt::encode(&cc).unwrap()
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

/// Restricted Admin mode's two flags (`[MS-RDPBCGR]` 2.2.1.1.1, 2.2.1.2.1): ironrdp reads each by
/// its name from the bytes justrdp writes.
#[test]
fn our_restricted_admin_flags_decode_identically_in_ironrdp() {
    use ironrdp_pdu::nego::{RequestFlags, ResponseFlags};
    use justrdp_pdu::nego;

    let neg = NegRequest {
        flags: nego::RESTRICTED_ADMIN_MODE_REQUIRED,
        ..NegRequest::new(SecurityProtocol::HYBRID)
    };
    let frame = justrdp_pdu::tpkt::encode(
        &justrdp_pdu::x224::encode_connection_request(&neg.encode()).unwrap(),
    )
    .unwrap();
    let parsed: X224<IronRequest> = ironrdp_decode(&frame).expect("ironrdp decodes our CR");
    assert_eq!(parsed.0.flags, RequestFlags::RESTRICTED_ADMIN_MODE_REQUIRED);

    let rsp = nego::encode_neg_rsp(
        SecurityProtocol::HYBRID,
        nego::RESTRICTED_ADMIN_MODE_SUPPORTED,
    );
    let frame =
        justrdp_pdu::tpkt::encode(&justrdp_pdu::x224::encode_connection_confirm(&rsp).unwrap())
            .unwrap();
    let parsed: X224<IronConfirm> = ironrdp_decode(&frame).expect("ironrdp decodes our CC");
    let IronConfirm::Response { flags, .. } = parsed.0 else {
        panic!("not a response: {:?}", parsed.0)
    };
    assert_eq!(flags, ResponseFlags::RESTRICTED_ADMIN_MODE_SUPPORTED);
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
    )
    .unwrap();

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
        (
            NegResponse::Selected {
                protocol: ours_proto,
                flags: ours_flags,
            },
            IronConfirm::Response { protocol, flags },
        ) => {
            assert_eq!(
                ours_proto.bits(),
                protocol.bits(),
                "selected protocol differs"
            );
            assert_eq!(ours_flags, 0x1f);
            assert_eq!(ours_flags, flags.bits(), "flags differ");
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
            dpi: None,
        },
        cluster: None,
        security: gcc::ClientSecurityData::default(),
        network: gcc::ClientNetworkData {
            channels: vec![
                gcc::ChannelDef::new("cliprdr", gcc::CHANNEL_OPTION_INITIALIZED).unwrap(),
                gcc::ChannelDef::new("drdynvc", gcc::CHANNEL_OPTION_INITIALIZED).unwrap(),
            ],
        },
        monitor: None,
        message_channel: false,
        multi_transport_flags: None,
        monitor_extended: None,
    }
}

#[test]
fn our_connect_initial_decodes_identically_in_ironrdp() {
    // justrdp encodes the full MCS Connect-Initial (BER + T.124 PER wrapper + GCC blocks);
    // ironrdp must parse back every caller-policy field bit-for-bit.
    let body = mcs::encode_connect_initial(&our_gcc_blocks()).unwrap();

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

#[test]
fn our_connect_initial_with_the_dpi_tail_decodes_identically_in_ironrdp() {
    let mut blocks = our_gcc_blocks();
    blocks.core.dpi = Some(gcc::DesktopDpi {
        physical_width: 0x0102_0304,
        physical_height: 0x0506_0708,
        orientation: Some(gcc::DesktopOrientation {
            degrees: 0x0E0F,
            scale: Some(gcc::DesktopScale {
                desktop_scale_factor: 0x0A0B_0C0D,
                device_scale_factor: 0x1112_1314,
            }),
        }),
    });
    let body = mcs::encode_connect_initial(&blocks).unwrap();

    let parsed: iron_mcs::ConnectInitial =
        ironrdp_decode(&body).expect("ironrdp decodes our Connect-Initial");
    let optional = &parsed
        .conference_create_request
        .gcc_blocks()
        .core
        .optional_data;
    assert_eq!(optional.desktop_physical_width, Some(0x0102_0304));
    assert_eq!(optional.desktop_physical_height, Some(0x0506_0708));
    assert_eq!(optional.desktop_orientation, Some(0x0E0F));
    assert_eq!(optional.desktop_scale_factor, Some(0x0A0B_0C0D));
    assert_eq!(optional.device_scale_factor, Some(0x1112_1314));
    assert_eq!(
        optional.server_selected_protocol.unwrap().bits(),
        SecurityProtocol::HYBRID_EX.bits(),
        "the chain before the tail is unchanged"
    );
}

/// The Client Cluster Data mstsc `/admin` sends (flags `0x17`: `REDIRECTION_SUPPORTED`, version 6,
/// `REDIRECTED_SESSIONID_FIELD_VALID`) decodes in ironrdp as the same flags, version and id.
#[test]
fn our_cluster_block_decodes_identically_in_ironrdp() {
    let blocks = gcc::ClientGccBlocks {
        cluster: Some(gcc::ClientClusterData {
            flags: gcc::ClusterFlags::from_bits(0x17),
            redirected_session_id: 0x0102_0304,
        }),
        ..our_gcc_blocks()
    };
    let body = mcs::encode_connect_initial(&blocks).unwrap();
    let parsed: iron_mcs::ConnectInitial =
        ironrdp_decode(&body).expect("ironrdp decodes our Connect-Initial");
    let cluster = parsed
        .conference_create_request
        .gcc_blocks()
        .cluster
        .clone()
        .expect("ironrdp reads a Cluster block");
    assert_eq!(
        cluster.flags,
        iron_gcc::RedirectionFlags::REDIRECTION_SUPPORTED
            | iron_gcc::RedirectionFlags::REDIRECTED_SESSION_FIELD_VALID
    );
    assert_eq!(
        cluster.redirection_version,
        iron_gcc::RedirectionVersion::V6
    );
    assert_eq!(cluster.redirected_session_id, 0x0102_0304);
    assert!(
        parsed
            .conference_create_request
            .gcc_blocks()
            .network
            .is_some(),
        "the blocks after the Cluster block still parse"
    );
}

/// ironrdp's encoder writes a Cluster block body our decoder reads as the same fields.
#[test]
fn ironrdp_cluster_block_decodes_identically_in_justrdp() {
    let theirs = ironrdp_encode_vec(&iron_gcc::ClientClusterData {
        flags: iron_gcc::RedirectionFlags::REDIRECTED_SESSION_FIELD_VALID,
        redirection_version: iron_gcc::RedirectionVersion::V1,
        redirected_session_id: 0,
    })
    .unwrap();
    let ours = gcc::ClientClusterData::decode(&theirs).unwrap();
    assert_eq!(
        ours,
        gcc::ClientClusterData {
            flags: gcc::ClusterFlags::REDIRECTED_SESSION_ID_FIELD_VALID,
            redirected_session_id: 0,
        }
    );
    let mut body = Vec::new();
    ours.encode_into(&mut body);
    assert_eq!(body, theirs);
}

/// The RTT Measure Request and Response (`[MS-RDPBCGR]` 2.2.14.1.1, 2.2.14.2.1): each side reads
/// what the other writes, and both write the same bytes.
#[test]
fn the_rtt_measure_pdus_agree_with_ironrdp() {
    for sequence_number in [0, 1, 0x1234, u16::MAX] {
        for connect_time in [false, true] {
            let ours = autodetect::RttMeasureRequest {
                sequence_number,
                connect_time,
            };
            let theirs = if connect_time {
                iron_autodetect::AutoDetectRequest::rtt_connect_time(sequence_number)
            } else {
                iron_autodetect::AutoDetectRequest::rtt_continuous(sequence_number)
            };
            let bytes = ironrdp_encode_vec(&theirs).unwrap();
            assert_eq!(ours.encode().as_slice(), bytes);
            assert_eq!(
                autodetect::AutoDetectRequest::decode(&mut ReadCursor::new(&bytes, "test")),
                Ok(autodetect::AutoDetectRequest::RttMeasure(ours))
            );
        }
        let ours = autodetect::RttMeasureResponse { sequence_number };
        let theirs = iron_autodetect::AutoDetectResponse::RttResponse { sequence_number };
        assert_eq!(
            ironrdp_decode::<iron_autodetect::AutoDetectResponse>(&ours.encode()).unwrap(),
            theirs
        );
        let bytes = ironrdp_encode_vec(&theirs).unwrap();
        assert_eq!(
            autodetect::RttMeasureResponse::decode(&mut ReadCursor::new(&bytes, "test")),
            Ok(ours)
        );
    }
}

/// The Bandwidth Measure Start, Payload, Stop and Results (`[MS-RDPBCGR]` 2.2.14.1.2 to 2.2.14.1.4,
/// 2.2.14.2.2): each side reads what the other writes, and both write the same bytes.
#[test]
fn the_bandwidth_measure_pdus_agree_with_ironrdp() {
    use iron_autodetect::AutoDetectRequest as Theirs;
    fn agree(theirs: &Theirs, ours: autodetect::AutoDetectRequest<'_>, our_bytes: &[u8]) {
        assert_eq!(our_bytes, ironrdp_encode_vec(theirs).unwrap());
        assert_eq!(&ironrdp_decode::<Theirs>(our_bytes).unwrap(), theirs);
        assert_eq!(
            autodetect::AutoDetectRequest::decode(&mut ReadCursor::new(our_bytes, "test")),
            Ok(ours)
        );
    }
    for sequence_number in [0, 1, 0x1234, u16::MAX] {
        for connect_time in [false, true] {
            let start = autodetect::BandwidthMeasureStart {
                sequence_number,
                connect_time,
            };
            let theirs = if connect_time {
                Theirs::bw_start_connect_time(sequence_number)
            } else {
                Theirs::bw_start_continuous(sequence_number)
            };
            agree(
                &theirs,
                autodetect::AutoDetectRequest::BandwidthMeasureStart(start),
                &start.encode(),
            );

            let ours = autodetect::BandwidthMeasureResults {
                sequence_number,
                connect_time,
                time_delta_ms: 0x0102_0304,
                byte_count: 0xA0B0_C0D0,
            };
            let theirs = iron_autodetect::AutoDetectResponse::BandwidthMeasureResults {
                sequence_number,
                response_type: if connect_time {
                    iron_autodetect::BW_RESULTS_CONNECT_TIME
                } else {
                    iron_autodetect::BW_RESULTS_CONTINUOUS
                },
                time_delta_ms: ours.time_delta_ms,
                byte_count: ours.byte_count,
            };
            let bytes = ironrdp_encode_vec(&theirs).unwrap();
            assert_eq!(ours.encode().as_slice(), bytes);
            assert_eq!(
                autodetect::BandwidthMeasureResults::decode(&mut ReadCursor::new(&bytes, "test")),
                Ok(ours)
            );
        }
        for payload in [&[0xAA][..], &[0x55; 4096]] {
            let load = autodetect::BandwidthMeasurePayload {
                sequence_number,
                payload,
            };
            agree(
                &Theirs::bw_payload(sequence_number, payload.to_vec()),
                autodetect::AutoDetectRequest::BandwidthMeasurePayload(load),
                &load.encode().unwrap(),
            );
            let stop = autodetect::BandwidthMeasureStop {
                sequence_number,
                payload: Some(payload),
            };
            agree(
                &Theirs::bw_stop_connect_time(sequence_number, payload.to_vec()),
                autodetect::AutoDetectRequest::BandwidthMeasureStop(stop),
                &stop.encode().unwrap(),
            );
        }
        let stop = autodetect::BandwidthMeasureStop {
            sequence_number,
            payload: None,
        };
        agree(
            &Theirs::bw_stop_continuous(sequence_number),
            autodetect::AutoDetectRequest::BandwidthMeasureStop(stop),
            &stop.encode().unwrap(),
        );
    }
}

/// The Network Characteristics Result (`[MS-RDPBCGR]` 2.2.14.1.5) in its three forms: ironrdp reads
/// the fields we wrote and no other, and writes the same bytes.
#[test]
fn the_network_characteristics_result_agrees_with_ironrdp() {
    use iron_autodetect::AutoDetectRequest as Theirs;
    for (request_type, base_rtt_ms, bandwidth_kbps) in [
        (iron_autodetect::NETCHAR_RESULT_RTT, Some(0x0102_0304), None),
        (
            iron_autodetect::NETCHAR_RESULT_BW_RTT,
            None,
            Some(0xA0B0_C0D0),
        ),
        (
            iron_autodetect::NETCHAR_RESULT_ALL,
            Some(0x0102_0304),
            Some(0xA0B0_C0D0),
        ),
    ] {
        let ours = autodetect::NetworkCharacteristicsResult {
            sequence_number: 0x1234,
            base_rtt_ms,
            bandwidth_kbps,
            average_rtt_ms: 0x1122_3344,
        };
        let theirs = Theirs::NetworkCharacteristicsResult {
            sequence_number: 0x1234,
            request_type,
            base_rtt_ms,
            bandwidth_kbps,
            average_rtt_ms: 0x1122_3344,
        };
        let bytes = ironrdp_encode_vec(&theirs).unwrap();
        assert_eq!(ours.encode().unwrap(), bytes);
        assert_eq!(ironrdp_decode::<Theirs>(&bytes).unwrap(), theirs);
        assert_eq!(
            autodetect::AutoDetectRequest::decode(&mut ReadCursor::new(&bytes, "test")),
            Ok(autodetect::AutoDetectRequest::NetworkCharacteristicsResult(
                ours
            ))
        );
    }
}

/// The Heartbeat PDU (`[MS-RDPBCGR]` 2.2.16.1) behind its security header: ironrdp writes the bytes
/// we do and reads each field we wrote into the same place.
#[test]
fn the_heartbeat_agrees_with_ironrdp() {
    let ours = heartbeat::Heartbeat {
        period_secs: 5,
        warning_count: 2,
        reconnect_count: 3,
    };
    let theirs = HeartbeatPdu {
        security_header: BasicSecurityHeader {
            flags: BasicSecurityHeaderFlags::HEARTBEAT,
        },
        period: 5,
        count1: 2,
        count2: 3,
    };
    let mut bytes = Vec::new();
    client_info::encode_basic_security_header(&mut bytes, client_info::SEC_HEARTBEAT);
    bytes.extend_from_slice(&ours.encode());
    assert_eq!(ironrdp_encode_vec(&theirs).unwrap(), bytes);
    assert_eq!(ironrdp_decode::<HeartbeatPdu>(&bytes).unwrap(), theirs);
    assert_eq!(
        heartbeat::Heartbeat::decode(&mut ReadCursor::new(&bytes[4..], "test")),
        Ok(ours)
    );
}

/// The Client Message Channel Data (`[MS-RDPBCGR]` 2.2.1.3.7): ironrdp reads the block only when it
/// is sent, writes the same body, and our decoder reads what ironrdp wrote.
#[test]
fn our_message_channel_block_decodes_identically_in_ironrdp() {
    for message_channel in [false, true] {
        let blocks = gcc::ClientGccBlocks {
            message_channel,
            ..our_gcc_blocks()
        };
        let body = mcs::encode_connect_initial(&blocks).unwrap();
        let parsed: iron_mcs::ConnectInitial =
            ironrdp_decode(&body).expect("ironrdp decodes our Connect-Initial");
        let theirs = parsed.conference_create_request.gcc_blocks();
        assert_eq!(theirs.message_channel.is_some(), message_channel);
        assert_eq!(
            ironrdp_encode_vec(theirs).unwrap(),
            blocks.encode().unwrap()
        );
    }
}

/// The Client Multitransport Channel Data (`[MS-RDPBCGR]` 2.2.1.3.8): ironrdp reads the flags we
/// wrote, a bit the spec does not name included, and writes the same blocks in the same order.
#[test]
fn our_multitransport_block_decodes_identically_in_ironrdp() {
    for multi_transport_flags in [None, Some(0), Some(0x305), Some(0x8000_0000)] {
        let blocks = gcc::ClientGccBlocks {
            message_channel: true,
            multi_transport_flags,
            ..our_gcc_blocks()
        };
        let body = mcs::encode_connect_initial(&blocks).unwrap();
        let parsed: iron_mcs::ConnectInitial =
            ironrdp_decode(&body).expect("ironrdp decodes our Connect-Initial");
        let theirs = parsed.conference_create_request.gcc_blocks();
        assert_eq!(
            theirs
                .multi_transport_channel
                .as_ref()
                .map(|data| data.flags.bits()),
            multi_transport_flags
        );
        assert_eq!(
            ironrdp_encode_vec(theirs).unwrap(),
            blocks.encode().unwrap()
        );
    }
}

/// The Client Monitor Data and Client Monitor Extended Data (`[MS-RDPBCGR]` 2.2.1.3.6, 2.2.1.3.10)
/// decode in ironrdp as the same monitors and attributes, in order, and ironrdp's encoder writes
/// the bodies ours writes for the same fields.
#[test]
fn our_monitor_blocks_decode_identically_in_ironrdp() {
    let blocks = gcc::ClientGccBlocks {
        monitor: Some(gcc::ClientMonitorData {
            monitors: vec![
                gcc::MonitorDef {
                    left: 0,
                    top: 0,
                    right: 1919,
                    bottom: 1079,
                    flags: gcc::MonitorFlags::PRIMARY,
                },
                gcc::MonitorDef {
                    left: -1280,
                    top: 56,
                    right: -1,
                    bottom: 1079,
                    flags: gcc::MonitorFlags::empty(),
                },
            ],
        }),
        monitor_extended: Some(gcc::ClientMonitorExtendedData {
            attributes: vec![
                gcc::MonitorAttributes {
                    physical_width: 527,
                    physical_height: 296,
                    orientation: 0,
                    desktop_scale_factor: 150,
                    device_scale_factor: 140,
                },
                gcc::MonitorAttributes {
                    physical_width: 340,
                    physical_height: 270,
                    orientation: 270,
                    desktop_scale_factor: 100,
                    device_scale_factor: 100,
                },
            ],
        }),
        ..our_gcc_blocks()
    };
    let body = mcs::encode_connect_initial(&blocks).unwrap();
    let parsed: iron_mcs::ConnectInitial =
        ironrdp_decode(&body).expect("ironrdp decodes our Connect-Initial");
    let theirs = parsed.conference_create_request.gcc_blocks();
    let monitors = &theirs
        .monitor
        .as_ref()
        .expect("ironrdp reads a Monitor block")
        .monitors;
    let expected = &blocks.monitor.as_ref().unwrap().monitors;
    assert_eq!(monitors.len(), expected.len());
    for (theirs, ours) in monitors.iter().zip(expected) {
        assert_eq!(
            (
                theirs.left,
                theirs.top,
                theirs.right,
                theirs.bottom,
                theirs.flags.bits()
            ),
            (
                ours.left,
                ours.top,
                ours.right,
                ours.bottom,
                ours.flags.bits()
            )
        );
    }
    let extended = &theirs
        .monitor_extended
        .as_ref()
        .expect("ironrdp reads a Monitor Extended block")
        .extended_monitors_info;
    let expected = &blocks.monitor_extended.as_ref().unwrap().attributes;
    assert_eq!(extended.len(), expected.len());
    for (theirs, ours) in extended.iter().zip(expected) {
        assert_eq!(
            (
                theirs.physical_width,
                theirs.physical_height,
                u32::from(theirs.orientation.as_u16()),
                theirs.desktop_scale_factor,
                theirs.device_scale_factor,
            ),
            (
                ours.physical_width,
                ours.physical_height,
                ours.orientation,
                ours.desktop_scale_factor,
                ours.device_scale_factor,
            )
        );
    }

    let mut ours = Vec::new();
    blocks
        .monitor
        .as_ref()
        .unwrap()
        .encode_into(&mut ours)
        .unwrap();
    assert_eq!(
        ironrdp_encode_vec(theirs.monitor.as_ref().unwrap()).unwrap(),
        ours
    );
    let mut ours = Vec::new();
    blocks
        .monitor_extended
        .as_ref()
        .unwrap()
        .encode_into(&mut ours)
        .unwrap();
    assert_eq!(
        ironrdp_encode_vec(theirs.monitor_extended.as_ref().unwrap()).unwrap(),
        ours
    );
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
    ))
    .unwrap();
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
    ))
    .unwrap();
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
        password: Default::default(),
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
    let bytes = ours.encode().unwrap();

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
        security_verifier: Box::new([0x5A; 16].into()),
    };
    let ours = ci::ClientInfo {
        code_page: 0,
        flags: ci::ClientInfoFlags::MOUSE,
        domain: String::new(),
        username: "u".to_string(),
        password: Default::default(),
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
        ironrdp_decode(&ours.encode().unwrap()).expect("ironrdp decodes our Client Info PDU");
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
        password: Default::default(),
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
    let payload = info.encode().unwrap();
    let frame = justrdp_pdu::tpkt::encode(&justrdp_pdu::x224::encode_data(
        &mcs::encode_send_data_request(1007, 1003, &payload).unwrap(),
    ))
    .unwrap();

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

mod server_session {
    use ironrdp_pdu::bitmap::Compression;
    use ironrdp_pdu::fast_path::{FastPathHeader, FastPathUpdate, FastPathUpdatePdu};
    use ironrdp_pdu::pointer::PointerUpdateData;
    use ironrdp_pdu::rdp::headers::{ShareControlHeader, ShareControlPdu, ShareDataPdu};
    use ironrdp_pdu::{ReadCursor, decode as ironrdp_decode, decode_cursor, encode_vec};
    use justrdp_pdu::{errinfo, fastpath, pointer, share, update};

    const SOURCE: u16 = 1002;
    const SHARE_ID: u32 = 0x0001_03EA;

    fn iron_share(frame: &[u8]) -> ShareControlHeader {
        let header: ShareControlHeader = ironrdp_decode(frame).expect("ironrdp decodes it");
        assert_eq!((header.pdu_source, header.share_id), (SOURCE, SHARE_ID));
        header
    }

    fn iron_share_data(frame: &[u8]) -> ShareDataPdu {
        match iron_share(frame).share_control_pdu {
            ShareControlPdu::Data(data) => data.share_data_pdu,
            other => panic!("expected a Share Data PDU, got {other:?}"),
        }
    }

    fn iron_fast_path(frame: &[u8]) -> FastPathUpdate<'_> {
        let mut cur = ReadCursor::new(frame);
        let header: FastPathHeader = decode_cursor(&mut cur).expect("ironrdp decodes the header");
        assert_eq!(header.data_length, cur.len());
        let pdu: FastPathUpdatePdu<'_> =
            decode_cursor(&mut cur).expect("ironrdp decodes the update");
        assert!(cur.is_empty());
        FastPathUpdate::decode_with_code(pdu.data, pdu.update_code)
            .expect("ironrdp decodes the body")
    }

    #[test]
    fn ironrdp_decodes_our_shutdown_denied() {
        let frame = share::encode_share_data(
            SOURCE,
            SHARE_ID,
            share::STREAM_LOW,
            share::PDU_TYPE2_SHUTDOWN_DENIED,
            &[],
        )
        .unwrap();
        assert!(matches!(
            iron_share_data(&frame),
            ShareDataPdu::ShutdownDenied
        ));
    }

    #[test]
    fn ironrdp_decodes_our_set_error_info() {
        let (logoff_by_user, idle_timeout, no_license) = (0x0000_000C, 0x0000_0003, 0x0000_0102);
        let (server_shutdown, server_reboot) = (0x0000_0019, 0x0000_001A);
        for code in [
            logoff_by_user,
            idle_timeout,
            no_license,
            server_shutdown,
            server_reboot,
        ] {
            let body = errinfo::encode_set_error_info(errinfo::ErrorInfo::from_u32(code));
            let frame = share::encode_share_data(
                SOURCE,
                SHARE_ID,
                share::STREAM_LOW,
                share::PDU_TYPE2_SET_ERROR_INFO,
                &body,
            )
            .unwrap();
            match iron_share_data(&frame) {
                // ironrdp keeps its code-to-u32 mapping private; its encoder writes the code back.
                ShareDataPdu::ServerSetErrorInfo(pdu) => {
                    assert_eq!(encode_vec(&pdu).unwrap(), code.to_le_bytes())
                }
                other => panic!("expected Set Error Info, got {other:?}"),
            }
        }
    }

    #[test]
    fn ironrdp_decodes_our_deactivate_all() {
        let frame = share::encode_deactivate_all(SOURCE, SHARE_ID).unwrap();
        assert!(matches!(
            iron_share(&frame).share_control_pdu,
            ShareControlPdu::ServerDeactivateAll(_)
        ));
    }

    #[test]
    fn ironrdp_decodes_our_fast_path_bitmap_update() {
        let compressed = update::BitmapData {
            left: 64,
            top: 0,
            right: 127,
            bottom: 63,
            width: 64,
            height: 64,
            bits_per_pixel: 32,
            compressed: true,
            data: vec![0x5A; 37],
        };
        let plain = update::BitmapData {
            left: 0,
            top: 64,
            right: 3,
            bottom: 65,
            width: 4,
            height: 2,
            bits_per_pixel: 16,
            compressed: false,
            data: vec![0xC3; 16],
        };
        let rectangles = vec![compressed.clone(), plain.clone()];
        for header in [true, false] {
            let body = update::BitmapUpdate {
                rectangles: rectangles.clone(),
            }
            .encode(header)
            .unwrap();
            let frame = fastpath::encode_pdu(&[(
                fastpath::FP_UPDATE_BITMAP,
                fastpath::FP_FRAGMENT_SINGLE,
                &body,
            )])
            .unwrap();
            let FastPathUpdate::Bitmap(bitmap) = iron_fast_path(&frame) else {
                panic!("expected a bitmap update");
            };
            let [c, u] = &bitmap.rectangles[..] else {
                panic!("expected two rectangles, got {}", bitmap.rectangles.len());
            };
            let r = &c.rectangle;
            assert_eq!((r.left, r.top, r.right, r.bottom), (64, 0, 127, 63));
            assert_eq!((c.width, c.height, c.bits_per_pixel), (64, 64, 32));
            if header {
                assert_eq!(c.compression_flags, Compression::BITMAP_COMPRESSION);
                let cd = c.compressed_data_header.as_ref().expect("a TS_CD_HEADER");
                assert_eq!(
                    (cd.main_body_size, cd.scan_width, cd.uncompressed_size),
                    (37, 64, 64 * 64 * 4)
                );
            } else {
                assert_eq!(
                    c.compression_flags,
                    Compression::BITMAP_COMPRESSION | Compression::NO_BITMAP_COMPRESSION_HDR
                );
                assert_eq!(c.compressed_data_header, None);
            }
            assert_eq!(c.bitmap_data, &compressed.data[..]);
            let r = &u.rectangle;
            assert_eq!((r.left, r.top, r.right, r.bottom), (0, 64, 3, 65));
            assert_eq!((u.width, u.height, u.bits_per_pixel), (4, 2, 16));
            assert_eq!(u.compression_flags, Compression::empty());
            assert_eq!(u.compressed_data_header, None);
            assert_eq!(u.bitmap_data, &plain.data[..]);
        }
    }

    #[test]
    fn ironrdp_decodes_our_fast_path_pointer_updates() {
        let hidden = fastpath::encode_pdu(&[(
            fastpath::FP_UPDATE_PTR_NULL,
            fastpath::FP_FRAGMENT_SINGLE,
            &[],
        )])
        .unwrap();
        assert!(matches!(
            iron_fast_path(&hidden),
            FastPathUpdate::Pointer(PointerUpdateData::SetHidden)
        ));
        let default = fastpath::encode_pdu(&[(
            fastpath::FP_UPDATE_PTR_DEFAULT,
            fastpath::FP_FRAGMENT_SINGLE,
            &[],
        )])
        .unwrap();
        assert!(matches!(
            iron_fast_path(&default),
            FastPathUpdate::Pointer(PointerUpdateData::SetDefault)
        ));

        let (xor_scan_line, padded_and_scan_line) = (2 * 4, 2);
        let color = pointer::ColorPointerAttribute {
            cache_index: 3,
            hot_spot: (1, 0),
            width: 2,
            height: 2,
            xor_mask: (0..2 * xor_scan_line).collect(),
            and_mask: [[0x80, 0], [0x40, 0]].concat(),
        };
        assert_eq!(color.and_mask.len(), 2 * padded_and_scan_line);
        let body = pointer::encode_pointer_attribute(32, &color).unwrap();
        let new = fastpath::encode_pdu(&[(
            fastpath::FP_UPDATE_NEW_POINTER,
            fastpath::FP_FRAGMENT_SINGLE,
            &body,
        )])
        .unwrap();
        let FastPathUpdate::Pointer(PointerUpdateData::New(attribute)) = iron_fast_path(&new)
        else {
            panic!("expected a new pointer");
        };
        assert_eq!(attribute.xor_bpp, 32);
        let shape = attribute.color_pointer;
        assert_eq!(shape.cache_index, 3);
        assert_eq!((shape.hot_spot.x, shape.hot_spot.y), (1, 0));
        assert_eq!((shape.width, shape.height), (2, 2));
        assert_eq!(shape.xor_mask, &color.xor_mask[..]);
        assert_eq!(shape.and_mask, &color.and_mask[..]);
    }
}

mod server_dynamic_channels {
    use ironrdp_displaycontrol::pdu::DisplayControlPdu as IronDisplayControlPdu;
    use ironrdp_dvc::pdu::{CapabilitiesRequestPdu, CapsVersion, DrdynvcDataPdu, DrdynvcServerPdu};
    use ironrdp_egfx::pdu::{
        Avc420BitmapStream as IronAvc420, CapabilitySet as IronCapabilitySet, Codec1Type,
        Codec2Type, GfxPdu, PixelFormat, QuantQuality, Timestamp,
    };
    use ironrdp_pdu::decode as ironrdp_decode;
    use ironrdp_pdu::geometry::ExclusiveRectangle;
    use justrdp_pdu::{displaycontrol, dvc, egfx, gcc};

    fn iron_dvc(pdu: &[u8]) -> DrdynvcServerPdu {
        ironrdp_decode(pdu).expect("ironrdp decodes it")
    }

    fn iron_gfx(pdu: &[u8]) -> GfxPdu {
        ironrdp_decode(pdu).expect("ironrdp decodes it")
    }

    #[test]
    fn ironrdp_decodes_our_dvc_capabilities_request() {
        let charges = [0x0102, 0x0304, 0x0506, 0x0708];
        for (ours, theirs) in [
            (
                dvc::CapsRequest::Version1,
                CapabilitiesRequestPdu::new(CapsVersion::V1, None),
            ),
            (
                dvc::CapsRequest::Version2 {
                    priority_charges: charges,
                },
                CapabilitiesRequestPdu::new(CapsVersion::V2, Some(charges)),
            ),
            (
                dvc::CapsRequest::Version3 {
                    priority_charges: charges,
                },
                CapabilitiesRequestPdu::new(CapsVersion::V3, Some(charges)),
            ),
        ] {
            let pdu = dvc::encode_capabilities_request(ours);
            assert_eq!(
                iron_dvc(&pdu),
                DrdynvcServerPdu::Capabilities(theirs),
                "{ours:?}"
            );
        }
    }

    #[test]
    fn ironrdp_decodes_our_dvc_create_request() {
        for channel_id in [7, 0x1234, 0x0102_0304] {
            for name in [displaycontrol::CHANNEL_NAME, egfx::CHANNEL_NAME] {
                let pdu = dvc::encode_create_request(channel_id, name).unwrap();
                let DrdynvcServerPdu::Create(create) = iron_dvc(&pdu) else {
                    panic!("expected a Create Request");
                };
                assert_eq!(
                    (create.channel_id(), create.channel_name()),
                    (channel_id, name)
                );
            }
        }
    }

    #[test]
    fn ironrdp_decodes_our_dvc_data_toward_the_client() {
        let message: Vec<u8> = (0..dvc::MAX_DATA_CHUNK * 2 + 3).map(|i| i as u8).collect();
        for channel_id in [7, 0x0102_0304] {
            let mut reassembled = Vec::new();
            for (i, pdu) in dvc::encode_data(channel_id, &message)
                .unwrap()
                .iter()
                .enumerate()
            {
                let DrdynvcServerPdu::Data(data) = iron_dvc(pdu) else {
                    panic!("expected a data PDU");
                };
                assert_eq!(data.channel_id(), channel_id);
                match data {
                    DrdynvcDataPdu::DataFirst(first) => {
                        assert_eq!(i, 0);
                        assert_eq!(first.length() as usize, message.len());
                        reassembled.extend_from_slice(first.data());
                    }
                    DrdynvcDataPdu::Data(next) => reassembled.extend_from_slice(next.data()),
                    other => panic!("unexpected {other:?}"),
                }
            }
            assert_eq!(reassembled, message);
        }
    }

    #[test]
    fn ironrdp_decodes_our_display_control_caps() {
        let caps = displaycontrol::Caps {
            max_num_monitors: 16,
            max_monitor_area_factor_a: 3840,
            max_monitor_area_factor_b: 2160,
        };
        let IronDisplayControlPdu::Caps(theirs) =
            ironrdp_decode(&displaycontrol::encode_caps(&caps)).expect("ironrdp decodes it")
        else {
            panic!("expected Caps");
        };
        assert_eq!(theirs.max_num_monitors(), 16);
        assert_eq!(theirs.max_monitor_area(), 16 * 3840 * 2160);
    }

    #[test]
    fn ironrdp_decodes_our_egfx_caps_confirm() {
        let flags = egfx::CapSet::Flags {
            version: egfx::CAPVERSION_104,
            flags: egfx::CAPS_FLAG_AVC_DISABLED | egfx::CAPS_FLAG_SMALL_CACHE,
        };
        for (ours, theirs) in [
            (
                flags,
                IronCapabilitySet::V10_4 {
                    flags: ironrdp_egfx::pdu::CapabilitiesV104Flags::AVC_DISABLED
                        | ironrdp_egfx::pdu::CapabilitiesV104Flags::SMALL_CACHE,
                },
            ),
            (egfx::CapSet::Version101, IronCapabilitySet::V10_1),
        ] {
            let GfxPdu::CapabilitiesConfirm(confirm) =
                iron_gfx(&egfx::encode_caps_confirm(ours).unwrap())
            else {
                panic!("expected Caps Confirm");
            };
            assert_eq!(confirm.0.parsed().unwrap(), Some(theirs));
        }
    }

    #[test]
    fn ironrdp_decodes_our_egfx_reset_graphics() {
        let monitors = [
            gcc::MonitorDef {
                left: 0,
                top: 0,
                right: 1279,
                bottom: 1023,
                flags: gcc::MonitorFlags::PRIMARY,
            },
            gcc::MonitorDef {
                left: -1024,
                top: 16,
                right: -1,
                bottom: 783,
                flags: gcc::MonitorFlags::empty(),
            },
        ];
        for monitors in [&monitors[..], &[]] {
            let pdu = egfx::encode_reset_graphics(2304, 1024, monitors).unwrap();
            let GfxPdu::ResetGraphics(reset) = iron_gfx(&pdu) else {
                panic!("expected Reset Graphics");
            };
            assert_eq!((reset.width, reset.height), (2304, 1024));
            let theirs: Vec<_> = reset
                .monitors
                .iter()
                .map(|m| (m.left, m.top, m.right, m.bottom, m.flags.bits()))
                .collect();
            let ours: Vec<_> = monitors
                .iter()
                .map(|m| (m.left, m.top, m.right, m.bottom, m.flags.bits()))
                .collect();
            assert_eq!(theirs, ours);
        }
    }

    #[test]
    fn ironrdp_decodes_our_egfx_surface_and_frame_pdus() {
        let GfxPdu::CreateSurface(create) = iron_gfx(&egfx::encode_create_surface(
            3,
            1280,
            1024,
            egfx::PIXEL_FORMAT_ARGB_8888,
        )) else {
            panic!("expected Create Surface");
        };
        assert_eq!(
            (
                create.surface_id,
                create.width,
                create.height,
                create.pixel_format
            ),
            (3, 1280, 1024, PixelFormat::ARgb)
        );

        let GfxPdu::MapSurfaceToOutput(map) =
            iron_gfx(&egfx::encode_map_surface_to_output(3, 0x0102_0304, 768))
        else {
            panic!("expected Map Surface to Output");
        };
        assert_eq!(
            (map.surface_id, map.output_origin_x, map.output_origin_y),
            (3, 0x0102_0304, 768)
        );

        let (milliseconds, seconds, minutes, hours) = (999u32, 59u32, 58u32, 1000u32);
        let timestamp = milliseconds | seconds << 10 | minutes << 16 | hours << 22;
        let GfxPdu::StartFrame(start) = iron_gfx(&egfx::encode_start_frame(timestamp, 0x00FF_0000))
        else {
            panic!("expected Start Frame");
        };
        assert_eq!(start.frame_id, 0x00FF_0000);
        assert_eq!(
            start.timestamp,
            Timestamp {
                milliseconds: 999,
                seconds: 59,
                minutes: 58,
                hours: 1000,
            }
        );

        let GfxPdu::EndFrame(end) = iron_gfx(&egfx::encode_end_frame(0x00FF_0000)) else {
            panic!("expected End Frame");
        };
        assert_eq!(end.frame_id, 0x00FF_0000);
    }

    #[test]
    fn ironrdp_decodes_our_egfx_wire_to_surface_1_uncompressed_and_avc420() {
        let rect = egfx::Rect16 {
            left: 100,
            top: 100,
            right: 116,
            bottom: 116,
        };
        let pixels: Vec<u8> = (0..16 * 16 * 4).map(|i| i as u8).collect();
        let pdu = egfx::encode_wire_to_surface_1(
            7,
            egfx::CODECID_UNCOMPRESSED,
            egfx::PIXEL_FORMAT_XRGB_8888,
            rect,
            &pixels,
        )
        .unwrap();
        let GfxPdu::WireToSurface1(wts) = iron_gfx(&pdu) else {
            panic!("expected WireToSurface1");
        };
        assert_eq!(
            (wts.surface_id, wts.codec_id, wts.pixel_format),
            (7, Codec1Type::Uncompressed, PixelFormat::XRgb)
        );
        assert_eq!(
            wts.destination_rectangle,
            ExclusiveRectangle {
                left: 100,
                top: 100,
                right: 116,
                bottom: 116,
            }
        );
        assert_eq!(wts.bitmap_data, pixels);

        let bitstream = [0, 0, 0, 1, 0x67, 0x42, 0x00, 0x1E];
        let region = |quantization_parameter, progressive, quality| egfx::Avc420Region {
            rect: egfx::Rect16 {
                left: 0,
                top: 0,
                right: 64,
                bottom: 64,
            },
            quantization_parameter,
            progressive,
            quality,
        };
        let stream = egfx::Avc420BitmapStream {
            regions: vec![region(22, false, 100), region(63, true, 0)],
            bitstream: &bitstream,
        };
        let pdu = egfx::encode_wire_to_surface_1(
            7,
            egfx::CODECID_AVC420,
            egfx::PIXEL_FORMAT_XRGB_8888,
            stream.regions[0].rect,
            &stream.encode().unwrap(),
        )
        .unwrap();
        let GfxPdu::WireToSurface1(wts) = iron_gfx(&pdu) else {
            panic!("expected WireToSurface1");
        };
        assert_eq!(wts.codec_id, Codec1Type::Avc420);
        let theirs: IronAvc420<'_> = ironrdp_decode(&wts.bitmap_data).expect("ironrdp decodes it");
        let whole = ExclusiveRectangle {
            left: 0,
            top: 0,
            right: 64,
            bottom: 64,
        };
        assert_eq!(theirs.rectangles, vec![whole.clone(), whole]);
        assert_eq!(
            theirs.quant_qual_vals,
            vec![
                QuantQuality {
                    quantization_parameter: 22,
                    progressive: false,
                    quality: 100,
                },
                QuantQuality {
                    quantization_parameter: 63,
                    progressive: true,
                    quality: 0,
                },
            ]
        );
        assert_eq!(theirs.data, &bitstream);
    }

    #[test]
    fn ironrdp_decodes_our_egfx_wire_to_surface_2() {
        for bitmap_data in [&[][..], &[0xC0, 0xCC, 0x0C, 0, 0, 0][..]] {
            let pdu = egfx::encode_wire_to_surface_2(
                7,
                egfx::CODECID_CAPROGRESSIVE,
                0x0102_0304,
                egfx::PIXEL_FORMAT_XRGB_8888,
                bitmap_data,
            )
            .unwrap();
            let GfxPdu::WireToSurface2(wts) = iron_gfx(&pdu) else {
                panic!("expected WireToSurface2");
            };
            assert_eq!(
                (
                    wts.surface_id,
                    wts.codec_id,
                    wts.codec_context_id,
                    wts.pixel_format
                ),
                (
                    7,
                    Codec2Type::RemoteFxProgressive,
                    0x0102_0304,
                    PixelFormat::XRgb
                )
            );
            assert_eq!(wts.bitmap_data, bitmap_data);
        }
    }
}

mod server_connect {
    use ironrdp_pdu::decode as ironrdp_decode;
    use ironrdp_pdu::gcc as iron_gcc;
    use ironrdp_pdu::mcs as iron_mcs;
    use ironrdp_pdu::x224::X224;
    use justrdp_pdu::nego::SecurityProtocol;
    use justrdp_pdu::{gcc, mcs, tpkt, x224};

    fn blocks(encrypted: bool) -> gcc::ServerGccBlocks {
        gcc::ServerGccBlocks {
            core: gcc::ServerCoreData {
                version: gcc::RDP_VERSION_10_12,
                client_requested_protocols: Some(SecurityProtocol::HYBRID_EX),
                early_capability_flags: Some(
                    gcc::ServerEarlyCapabilityFlags::SKIP_CHANNELJOIN_SUPPORTED,
                ),
            },
            network: gcc::ServerNetworkData {
                io_channel: 1003,
                channel_ids: vec![1004, 1005, 1006],
            },
            security: if encrypted {
                gcc::ServerSecurityData {
                    encryption_method: 0x0000_0002,
                    encryption_level: 2,
                    server_random: vec![0x5A; 32],
                    server_certificate: vec![0xC3; 40],
                }
            } else {
                gcc::ServerSecurityData::default()
            },
            message_channel_id: Some(1007),
            multi_transport_flags: Some(0x0000_0101),
        }
    }

    #[test]
    fn ironrdp_decodes_our_connect_response() {
        for encrypted in [false, true] {
            let ours = mcs::encode_connect_response(&mcs::ConnectResponse {
                result: 0,
                called_connect_id: 7,
                domain_parameters: mcs::DomainParameters::target(),
                conference: gcc::ConferenceCreateResponse {
                    node_id: 1002,
                    blocks: blocks(encrypted),
                },
            })
            .unwrap();
            let theirs: iron_mcs::ConnectResponse =
                ironrdp_decode(&ours).expect("ironrdp decodes our Connect-Response");
            assert_eq!(theirs.called_connect_id, 7);
            assert_eq!(
                theirs.domain_parameters,
                iron_mcs::DomainParameters::target()
            );
            let gcc = theirs.conference_create_response.gcc_blocks();
            assert_eq!(gcc.core.version, iron_gcc::RdpVersion::V10_12);
            assert_eq!(
                gcc.core
                    .optional_data
                    .client_requested_protocols
                    .map(|p| p.bits()),
                Some(SecurityProtocol::HYBRID_EX.bits())
            );
            assert_eq!(
                gcc.core.optional_data.early_capability_flags,
                Some(iron_gcc::ServerEarlyCapabilityFlags::SKIP_CHANNELJOIN_SUPPORTED)
            );
            assert_eq!(gcc.network.io_channel, 1003);
            assert_eq!(gcc.network.channel_ids, vec![1004, 1005, 1006]);
            assert_eq!(
                gcc.message_channel
                    .as_ref()
                    .map(|m| m.mcs_message_channel_id),
                Some(1007)
            );
            assert_eq!(
                gcc.multi_transport_channel.as_ref().map(|m| m.flags.bits()),
                Some(0x0000_0101)
            );
            let security = &gcc.security;
            if encrypted {
                assert_eq!(
                    security.encryption_method,
                    iron_gcc::EncryptionMethod::BIT_128
                );
                assert_eq!(
                    security.encryption_level,
                    iron_gcc::EncryptionLevel::ClientCompatible
                );
                assert_eq!(security.server_random, Some([0x5A; 32]));
                assert_eq!(security.server_cert, vec![0xC3; 40]);
            } else {
                assert_eq!(*security, iron_gcc::ServerSecurityData::no_security());
            }
        }
    }

    #[test]
    fn ironrdp_decodes_our_attach_user_and_channel_join_confirms() {
        let frame = |body: Vec<u8>| tpkt::encode(&x224::encode_data(&body)).unwrap();
        let attach = frame(
            mcs::AttachUserConfirm {
                result: 0,
                initiator_id: 1007,
            }
            .encode()
            .unwrap(),
        );
        let parsed: X224<iron_mcs::McsMessage<'_>> =
            ironrdp_decode(&attach).expect("ironrdp decodes our Attach User Confirm");
        assert_eq!(
            parsed.0,
            iron_mcs::McsMessage::AttachUserConfirm(iron_mcs::AttachUserConfirm {
                result: 0,
                initiator_id: 1007,
            })
        );

        let join = frame(
            mcs::ChannelJoinConfirm {
                result: 3,
                initiator_id: 1007,
                requested_channel_id: 1004,
                channel_id: 1005,
            }
            .encode()
            .unwrap(),
        );
        let parsed: X224<iron_mcs::McsMessage<'_>> =
            ironrdp_decode(&join).expect("ironrdp decodes our Channel Join Confirm");
        assert_eq!(
            parsed.0,
            iron_mcs::McsMessage::ChannelJoinConfirm(iron_mcs::ChannelJoinConfirm {
                result: 3,
                initiator_id: 1007,
                requested_channel_id: 1004,
                channel_id: 1005,
            })
        );
    }
}

/// The RDSTLS PDUs (`[MS-RDPBCGR]` 2.2.17): ironrdp reads the request justrdp writes, and justrdp
/// reads the server's two that ironrdp writes.
#[test]
fn the_rdstls_pdus_agree_with_ironrdp() {
    use ironrdp_pdu::rdp::rdstls as iron;

    let ours = rdstls::PasswordRequest {
        redirection_guid: b"Z\0w\0=\0=\0",
        user_name: "ab\\c가😀",
        domain: "",
        password: &[0x00, 0xD8, 0xFF, 0x00],
    };
    let theirs: iron::RdstlsPasswordAuthenticationRequest =
        ironrdp_decode(&ours.encode().unwrap()).expect("ironrdp decodes our request");
    assert_eq!(theirs.redirection_guid, ours.redirection_guid);
    assert_eq!(theirs.username, ours.user_name);
    assert_eq!(theirs.domain, ours.domain);
    assert_eq!(theirs.password, ours.password);

    let bytes = ironrdp_encode_vec(&iron::RdstlsCapabilities {
        supported_versions: 3,
    })
    .unwrap();
    assert_eq!(bytes.len(), rdstls::CAPABILITIES_LEN);
    assert_eq!(
        rdstls::Capabilities::decode(&bytes),
        Ok(rdstls::Capabilities {
            supported_versions: 3
        })
    );

    for (theirs, ours) in [
        (
            iron::RdstlsResultCode::SUCCESS,
            rdstls::RdstlsResultCode::SUCCESS,
        ),
        (
            iron::RdstlsResultCode::ACCESS_DENIED,
            rdstls::RdstlsResultCode::ACCESS_DENIED,
        ),
        (
            iron::RdstlsResultCode::LOGON_FAILURE,
            rdstls::RdstlsResultCode::LOGON_FAILURE,
        ),
        (
            iron::RdstlsResultCode::INVALID_LOGON_HOURS,
            rdstls::RdstlsResultCode::INVALID_LOGON_HOURS,
        ),
        (
            iron::RdstlsResultCode::PASSWORD_EXPIRED,
            rdstls::RdstlsResultCode::PASSWORD_EXPIRED,
        ),
        (
            iron::RdstlsResultCode::ACCOUNT_DISABLED,
            rdstls::RdstlsResultCode::ACCOUNT_DISABLED,
        ),
        (
            iron::RdstlsResultCode::PASSWORD_MUST_CHANGE,
            rdstls::RdstlsResultCode::PASSWORD_MUST_CHANGE,
        ),
        (
            iron::RdstlsResultCode::ACCOUNT_LOCKED_OUT,
            rdstls::RdstlsResultCode::ACCOUNT_LOCKED_OUT,
        ),
    ] {
        let bytes = ironrdp_encode_vec(&iron::RdstlsAuthenticationResponse {
            result_code: theirs,
        })
        .unwrap();
        assert_eq!(bytes.len(), rdstls::AUTHENTICATION_RESPONSE_LEN);
        assert_eq!(
            rdstls::AuthenticationResponse::decode(&bytes),
            Ok(rdstls::AuthenticationResponse { result: ours })
        );
    }
}
