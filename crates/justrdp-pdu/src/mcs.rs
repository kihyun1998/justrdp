//! T.125 MCS PDUs: the BER-encoded Connect-Initial / Connect-Response pair
//! carrying the GCC conference payloads ([`crate::gcc`]), and the ALIGNED-PER domain PDUs that
//! follow them — Erect Domain, Attach User, Channel Join and Send Data. The core encodes what a
//! client sends and decodes what a server sends; a relay host decodes the Connect-Initial and the
//! Send Data Request and encodes the Send Data Indication (ADR-0021).
//!
//! All of these ride inside an X.224 Data TPDU ([`crate::x224::encode_data`]) inside a TPKT
//! frame. This module produces and consumes the MCS payload only.
//!
//! Wire-format reference: ironrdp-pdu `mcs.rs` (the differential oracle).

use crate::cursor::ReadCursor;
use crate::error::DecodeError;
use crate::gcc::{
    ClientGccBlocks, ConferenceCreateResponse, decode_conference_create_request,
    encode_conference_create_request,
};
use crate::{ber, per};

/// `[APPLICATION 101]` — Connect-Initial.
const TAG_CONNECT_INITIAL: u8 = 101;
/// `[APPLICATION 102]` — Connect-Response.
const TAG_CONNECT_RESPONSE: u8 = 102;

/// The base every T.125 UserId is offset from in PER (`UserId ::= INTEGER (1001..65535)`).
pub const USER_CHANNEL_BASE: u16 = 1001;
/// The MCS I/O (global) channel servers conventionally assign.
pub const IO_CHANNEL_ID: u16 = 1003;
/// The `Result ::= ENUMERATED` cardinality (rt-successful = 0 … rt-user-rejected = 15).
const RESULT_ENUM_COUNT: u8 = 16;

/// DomainMCSPDU CHOICE indices (the application tag in the top 6 bits of the first byte).
const CHOICE_ERECT_DOMAIN: u8 = 1;
const CHOICE_ATTACH_USER_REQUEST: u8 = 10;
const CHOICE_ATTACH_USER_CONFIRM: u8 = 11;
const CHOICE_CHANNEL_JOIN_REQUEST: u8 = 14;
const CHOICE_CHANNEL_JOIN_CONFIRM: u8 = 15;
const CHOICE_SEND_DATA_REQUEST: u8 = 25;
const CHOICE_SEND_DATA_INDICATION: u8 = 26;

/// The `dataPriority` (high) + `segmentation` (begin|end) byte of a Send Data Request and a Send
/// Data Indication (MS-RDPBCGR 4.1.10, 4.1.11) — a fixed protocol value.
const SEND_DATA_PRIORITY_AND_SEGMENTATION: u8 = 0x70;

/// T.125 DomainParameters. The three parameter sets in the Connect-Initial are fixed
/// protocol-shaped values (every RDP client sends the same shapes); they carry no caller policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainParameters {
    pub max_channel_ids: u32,
    pub max_user_ids: u32,
    pub max_token_ids: u32,
    pub num_priorities: u32,
    pub min_throughput: u32,
    pub max_height: u32,
    pub max_mcs_pdu_size: u32,
    pub protocol_version: u32,
}

impl DomainParameters {
    /// The `targetParameters` every RDP client requests.
    pub fn target() -> Self {
        Self {
            max_channel_ids: 34,
            max_user_ids: 2,
            max_token_ids: 0,
            num_priorities: 1,
            min_throughput: 0,
            max_height: 1,
            max_mcs_pdu_size: 65535,
            protocol_version: 2,
        }
    }

    /// The `minimumParameters` floor.
    pub fn min() -> Self {
        Self {
            max_channel_ids: 1,
            max_user_ids: 1,
            max_token_ids: 1,
            num_priorities: 1,
            min_throughput: 0,
            max_height: 1,
            max_mcs_pdu_size: 1056,
            protocol_version: 2,
        }
    }

    /// The `maximumParameters` ceiling.
    pub fn max() -> Self {
        Self {
            max_channel_ids: 65535,
            max_user_ids: 64535,
            max_token_ids: 65535,
            num_priorities: 1,
            min_throughput: 0,
            max_height: 1,
            max_mcs_pdu_size: 65535,
            protocol_version: 2,
        }
    }

    /// Append the BER SEQUENCE to `out`.
    fn encode_into(&self, out: &mut Vec<u8>) {
        let mut body = Vec::with_capacity(32);
        ber::write_integer(&mut body, self.max_channel_ids);
        ber::write_integer(&mut body, self.max_user_ids);
        ber::write_integer(&mut body, self.max_token_ids);
        ber::write_integer(&mut body, self.num_priorities);
        ber::write_integer(&mut body, self.min_throughput);
        ber::write_integer(&mut body, self.max_height);
        ber::write_integer(&mut body, self.max_mcs_pdu_size);
        ber::write_integer(&mut body, self.protocol_version);
        ber::write_sequence_tag(out, body.len() as u16);
        out.extend_from_slice(&body);
    }

    /// Decode the BER SEQUENCE.
    fn decode(cur: &mut ReadCursor<'_>) -> Result<Self, DecodeError> {
        ber::read_sequence_tag(cur)?;
        Ok(Self {
            max_channel_ids: ber::read_integer(cur)?,
            max_user_ids: ber::read_integer(cur)?,
            max_token_ids: ber::read_integer(cur)?,
            num_priorities: ber::read_integer(cur)?,
            min_throughput: ber::read_integer(cur)?,
            max_height: ber::read_integer(cur)?,
            max_mcs_pdu_size: ber::read_integer(cur)?,
            protocol_version: ber::read_integer(cur)?,
        })
    }
}

/// Encode an MCS Connect-Initial carrying `blocks` as its GCC Conference Create Request
/// payload. Returns the BER body; the caller wraps it in an X.224 Data TPDU + TPKT.
///
/// The domain selectors, upward flag, and parameter sets are the fixed values every RDP client
/// sends (protocol shape, not policy — the caller-controlled surface is entirely in `blocks`).
pub fn encode_connect_initial(blocks: &ClientGccBlocks) -> Vec<u8> {
    let user_data = encode_conference_create_request(blocks);

    let mut fields = Vec::with_capacity(user_data.len() + 64);
    ber::write_octet_string(&mut fields, &[0x01]); // callingDomainSelector
    ber::write_octet_string(&mut fields, &[0x01]); // calledDomainSelector
    ber::write_bool(&mut fields, true); // upwardFlag
    DomainParameters::target().encode_into(&mut fields);
    DomainParameters::min().encode_into(&mut fields);
    DomainParameters::max().encode_into(&mut fields);
    ber::write_octet_string(&mut fields, &user_data);

    let mut out = Vec::with_capacity(fields.len() + 5);
    ber::write_application_tag(&mut out, TAG_CONNECT_INITIAL, fields.len() as u16);
    out.extend_from_slice(&fields);
    out
}

/// Decode an MCS Connect-Initial from its BER body (the X.224 Data TPDU payload) and return the
/// client's GCC blocks: a relay host reads it from the client it serves (ADR-0021). The
/// `[APPLICATION 101]` length must cover the body exactly. The domain selectors, the upward flag
/// and the three parameter sets are read and not kept, the inverse of [`encode_connect_initial`],
/// which writes fixed values for them.
pub fn decode_connect_initial(body: &[u8]) -> Result<ClientGccBlocks, DecodeError> {
    let mut outer = ReadCursor::new(body, "mcs connect initial");
    let length = usize::from(ber::read_application_tag(&mut outer, TAG_CONNECT_INITIAL)?);
    let fields = outer.read_slice(length)?;
    if outer.remaining() != 0 {
        return Err(DecodeError::InvalidField {
            field: "mcs.connect_initial",
            reason: "bytes after the Connect-Initial",
        });
    }
    let mut cur = ReadCursor::new(fields, "mcs connect initial");
    let _calling_domain_selector = ber::read_octet_string(&mut cur)?;
    let _called_domain_selector = ber::read_octet_string(&mut cur)?;
    let _upward_flag = ber::read_bool(&mut cur)?;
    let _target_parameters = DomainParameters::decode(&mut cur)?;
    let _minimum_parameters = DomainParameters::decode(&mut cur)?;
    let _maximum_parameters = DomainParameters::decode(&mut cur)?;
    decode_conference_create_request(ber::read_octet_string(&mut cur)?)
}

/// A decoded MCS Connect-Response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectResponse {
    /// `result` (0 = rt-successful).
    pub result: u8,
    /// `calledConnectId`.
    pub called_connect_id: u32,
    /// The domain parameters the server settled on.
    pub domain_parameters: DomainParameters,
    /// The GCC Conference Create Response with the server's settings blocks.
    pub conference: ConferenceCreateResponse,
}

/// Decode an MCS Connect-Response from its BER body (the X.224 Data TPDU payload).
pub fn decode_connect_response(body: &[u8]) -> Result<ConnectResponse, DecodeError> {
    let mut cur = ReadCursor::new(body, "mcs connect response");
    ber::read_application_tag(&mut cur, TAG_CONNECT_RESPONSE)?;
    let result = ber::read_enumerated(&mut cur, RESULT_ENUM_COUNT)?;
    let called_connect_id = ber::read_integer(&mut cur)?;
    let domain_parameters = DomainParameters::decode(&mut cur)?;
    let user_data_len = ber::read_octet_string_tag(&mut cur)? as usize;
    let user_data = cur.read_slice(user_data_len)?;
    if cur.remaining() != 0 {
        return Err(DecodeError::InvalidField {
            field: "ConnectResponse",
            reason: "bytes after the user data",
        });
    }
    let conference = ConferenceCreateResponse::decode(user_data)?;
    Ok(ConnectResponse {
        result,
        called_connect_id,
        domain_parameters,
        conference,
    })
}

/// Encode an Erect Domain Request (`subHeight` = 0, `subInterval` = 0 — the values every RDP
/// client sends).
pub fn encode_erect_domain_request() -> Vec<u8> {
    let mut out = Vec::with_capacity(5);
    per::write_choice(&mut out, CHOICE_ERECT_DOMAIN << 2);
    per::write_u32(&mut out, 0); // subHeight
    per::write_u32(&mut out, 0); // subInterval
    out
}

/// Encode an Attach User Request (a bare CHOICE byte).
pub fn encode_attach_user_request() -> Vec<u8> {
    vec![CHOICE_ATTACH_USER_REQUEST << 2]
}

/// A decoded Attach User Confirm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttachUserConfirm {
    /// `result` (0 = rt-successful).
    pub result: u8,
    /// The user channel ID the server assigned (the `initiator` for all later requests).
    pub initiator_id: u16,
}

/// Read and verify a DomainMCSPDU choice byte, returning it (low option bits included).
fn read_domain_choice(
    cur: &mut ReadCursor<'_>,
    expected: u8,
    name: &'static str,
) -> Result<(), DecodeError> {
    let choice = per::read_choice(cur)?;
    if choice >> 2 != expected {
        return Err(DecodeError::InvalidField {
            field: name,
            reason: "unexpected DomainMCSPDU choice",
        });
    }
    Ok(())
}

impl AttachUserConfirm {
    /// Decode from the MCS payload of an X.224 Data TPDU.
    pub fn decode(body: &[u8]) -> Result<Self, DecodeError> {
        let mut cur = ReadCursor::new(body, "attach user confirm");
        read_domain_choice(&mut cur, CHOICE_ATTACH_USER_CONFIRM, "AttachUserConfirm")?;
        let result = per::read_enum(&mut cur, RESULT_ENUM_COUNT)?;
        let initiator_id = per::read_u16(&mut cur, USER_CHANNEL_BASE)?;
        Ok(Self {
            result,
            initiator_id,
        })
    }
}

/// Encode a Channel Join Request for `channel_id` on behalf of `initiator_id`.
pub fn encode_channel_join_request(initiator_id: u16, channel_id: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(5);
    per::write_choice(&mut out, CHOICE_CHANNEL_JOIN_REQUEST << 2);
    per::write_u16(&mut out, initiator_id, USER_CHANNEL_BASE)
        .expect("initiator is a server-assigned UserId >= 1001");
    per::write_u16(&mut out, channel_id, 0).expect("base 0 cannot underflow");
    out
}

/// Encode a Send Data Request: `user_data` sent by `initiator_id` on `channel_id` (e.g. the
/// Client Info PDU on the I/O channel). The PER length determinant caps `user_data` at 16383
/// bytes — far above any connect-time payload; larger PDUs need MCS segmentation (a later
/// slice, if ever needed).
pub fn encode_send_data_request(initiator_id: u16, channel_id: u16, user_data: &[u8]) -> Vec<u8> {
    encode_send_data(
        CHOICE_SEND_DATA_REQUEST,
        initiator_id,
        channel_id,
        user_data,
    )
}

/// Encode a Send Data Indication: `user_data` from `initiator_id` on `channel_id`, the
/// server-to-client channel data a relay host writes to the client it serves (ADR-0021). The PER
/// length determinant caps `user_data` at 16383 bytes, as for [`encode_send_data_request`].
///
/// # Panics
///
/// If `initiator_id` is below 1001, the T.125 UserId floor.
pub fn encode_send_data_indication(
    initiator_id: u16,
    channel_id: u16,
    user_data: &[u8],
) -> Vec<u8> {
    encode_send_data(
        CHOICE_SEND_DATA_INDICATION,
        initiator_id,
        channel_id,
        user_data,
    )
}

fn encode_send_data(choice: u8, initiator_id: u16, channel_id: u16, user_data: &[u8]) -> Vec<u8> {
    debug_assert!(user_data.len() <= 0x3FFF, "PER length determinant overflow");
    let mut out = Vec::with_capacity(8 + user_data.len());
    per::write_choice(&mut out, choice << 2);
    per::write_u16(&mut out, initiator_id, USER_CHANNEL_BASE)
        .expect("initiator is a T.125 UserId >= 1001");
    per::write_u16(&mut out, channel_id, 0).expect("base 0 cannot underflow");
    out.push(SEND_DATA_PRIORITY_AND_SEGMENTATION);
    per::write_length(&mut out, user_data.len() as u16);
    out.extend_from_slice(user_data);
    out
}

/// A decoded Send Data Request — client-to-server channel data, as a relay host reads it from the
/// client it serves (ADR-0021). The PER length must cover the user data exactly. Borrows the user
/// data from the input frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SendDataRequest<'a> {
    /// The sending user channel ID.
    pub initiator_id: u16,
    /// The MCS channel the data was sent on.
    pub channel_id: u16,
    /// The carried payload (e.g. a security header + Client Info PDU).
    pub user_data: &'a [u8],
}

impl<'a> SendDataRequest<'a> {
    /// Decode from the MCS payload of an X.224 Data TPDU.
    pub fn decode(body: &'a [u8]) -> Result<Self, DecodeError> {
        let (initiator_id, channel_id, length, mut cur) = read_send_data_header(
            body,
            "send data request",
            CHOICE_SEND_DATA_REQUEST,
            "SendDataRequest",
        )?;
        let user_data = cur.read_slice(length)?;
        if cur.remaining() != 0 {
            return Err(DecodeError::InvalidField {
                field: "SendDataRequest",
                reason: "bytes after the user data",
            });
        }
        Ok(Self {
            initiator_id,
            channel_id,
            user_data,
        })
    }
}

fn read_send_data_header<'a>(
    body: &'a [u8],
    context: &'static str,
    choice: u8,
    name: &'static str,
) -> Result<(u16, u16, usize, ReadCursor<'a>), DecodeError> {
    let mut cur = ReadCursor::new(body, context);
    read_domain_choice(&mut cur, choice, name)?;
    let initiator_id = per::read_u16(&mut cur, USER_CHANNEL_BASE)?;
    let channel_id = per::read_u16(&mut cur, 0)?;
    let _priority_and_segmentation = cur.read_u8()?;
    let length = usize::from(per::read_length(&mut cur)?);
    Ok((initiator_id, channel_id, length, cur))
}

/// A decoded Send Data Indication — server-to-client channel data (licensing PDUs, Share Data,
/// static channel traffic). Borrows the user data from the input frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SendDataIndication<'a> {
    /// The sending user channel ID.
    pub initiator_id: u16,
    /// The MCS channel the data arrived on.
    pub channel_id: u16,
    /// The carried payload (e.g. a security header + licensing PDU).
    pub user_data: &'a [u8],
}

impl<'a> SendDataIndication<'a> {
    /// Decode from the MCS payload of an X.224 Data TPDU.
    pub fn decode(body: &'a [u8]) -> Result<Self, DecodeError> {
        let (initiator_id, channel_id, length, mut cur) = read_send_data_header(
            body,
            "send data indication",
            CHOICE_SEND_DATA_INDICATION,
            "SendDataIndication",
        )?;
        let user_data = cur.read_slice(length)?;
        if cur.remaining() != 0 {
            return Err(DecodeError::InvalidField {
                field: "SendDataIndication",
                reason: "bytes after the user data",
            });
        }
        Ok(Self {
            initiator_id,
            channel_id,
            user_data,
        })
    }
}

/// A decoded Channel Join Confirm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChannelJoinConfirm {
    /// `result` (0 = rt-successful).
    pub result: u8,
    /// The requesting user channel ID, echoed back.
    pub initiator_id: u16,
    /// The channel ID the client asked to join.
    pub requested_channel_id: u16,
    /// The channel ID actually joined.
    pub channel_id: u16,
}

impl ChannelJoinConfirm {
    /// Decode from the MCS payload of an X.224 Data TPDU.
    pub fn decode(body: &[u8]) -> Result<Self, DecodeError> {
        let mut cur = ReadCursor::new(body, "channel join confirm");
        read_domain_choice(&mut cur, CHOICE_CHANNEL_JOIN_CONFIRM, "ChannelJoinConfirm")?;
        let result = per::read_enum(&mut cur, RESULT_ENUM_COUNT)?;
        let initiator_id = per::read_u16(&mut cur, USER_CHANNEL_BASE)?;
        let requested_channel_id = per::read_u16(&mut cur, 0)?;
        let channel_id = per::read_u16(&mut cur, 0)?;
        Ok(Self {
            result,
            initiator_id,
            requested_channel_id,
            channel_id,
        })
    }
}

/// T.125 `reason`: the domain itself disconnected.
pub const RN_DOMAIN_DISCONNECTED: u8 = 0;
/// T.125 `reason`: the provider (server) initiated the disconnect.
pub const RN_PROVIDER_INITIATED: u8 = 1;
/// T.125 `reason`: a token was purged.
pub const RN_TOKEN_PURGED: u8 = 2;
/// T.125 `reason`: the user requested the disconnect.
pub const RN_USER_REQUESTED: u8 = 3;
/// T.125 `reason`: a channel was purged.
pub const RN_CHANNEL_PURGED: u8 = 4;

const CHOICE_DISCONNECT_PROVIDER_ULTIMATUM: u8 = 8;

/// A decoded MCS Disconnect Provider Ultimatum (T.125): the server's last MCS word before it
/// closes the connection. The 3-bit PER ENUMERATED `reason` straddles the byte boundary —
/// its top two bits ride the CHOICE byte's low bits, the last bit is the next byte's MSB.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DisconnectProviderUltimatum {
    /// The `reason` (`RN_*`); values above 4 are out of the T.125 enumeration but preserved
    /// rather than rejected (the disconnect itself is the signal that matters).
    pub reason: u8,
}

impl DisconnectProviderUltimatum {
    /// True if `body` (the MCS payload of an X.224 Data TPDU) opens with the
    /// disconnect-provider-ultimatum CHOICE — the cheap pre-test the connect machine and the
    /// session loop make before decoding the PDU they expect.
    pub fn matches(body: &[u8]) -> bool {
        body.first()
            .is_some_and(|b| b >> 2 == CHOICE_DISCONNECT_PROVIDER_ULTIMATUM)
    }

    /// Decode from the MCS payload of an X.224 Data TPDU.
    pub fn decode(body: &[u8]) -> Result<Self, DecodeError> {
        let mut cur = ReadCursor::new(body, "disconnect provider ultimatum");
        let b1 = cur.read_u8()?;
        if b1 >> 2 != CHOICE_DISCONNECT_PROVIDER_ULTIMATUM {
            return Err(DecodeError::InvalidField {
                field: "DisconnectProviderUltimatum",
                reason: "unexpected DomainMCSPDU choice",
            });
        }
        let b2 = cur.read_u8()?;
        Ok(Self {
            reason: (b1 & 0x03) << 1 | b2 >> 7,
        })
    }
}

/// Encode a Disconnect Provider Ultimatum (client-initiated orderly close, and the test peer).
pub fn encode_disconnect_provider_ultimatum(reason: u8) -> Vec<u8> {
    vec![
        CHOICE_DISCONNECT_PROVIDER_ULTIMATUM << 2 | reason >> 1 & 0x03,
        (reason & 0x01) << 7,
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        // ADR-0008 / issue #97 — the no-panic robustness property for a server-controlled PDU
        // parser. `decode_connect_response` parses the BER-encoded MCS Connect-Response the server
        // sends, including the nested GCC blocks, every length server-supplied — so the whole
        // `body` is the unbounded, attacker-controlled input. Malformed bytes must surface as a
        // typed `DecodeError`, never a panic / overflow / OOB. Reaching the end without unwinding
        // IS the assertion; proptest shrinks any failure to a minimal counterexample.
        #![proptest_config(ProptestConfig::with_cases(2048))]
        #[test]
        fn decode_connect_response_never_panics_on_arbitrary_input(
            body in proptest::collection::vec(any::<u8>(), 0..=512),
        ) {
            let _ = decode_connect_response(&body);
        }

        // The four PER `DomainMCSPDU` parsers, added with this module's fuzz target (#203).
        // Shallower than the BER path above -- each is a choice byte plus two or three PER
        // integers -- but every one of them is `pub` over bytes an X.224 Data TPDU carried, and
        // `SendDataIndication` reads a PER length determinant that sizes the slice it hands to
        // the session loop, which is the reassembly-length shape the untrusted-decode invariant
        // names.
        #[test]
        fn attach_user_confirm_decode_never_panics_on_arbitrary_input(
            body in proptest::collection::vec(any::<u8>(), 0..=512),
        ) {
            let _ = AttachUserConfirm::decode(&body);
        }

        #[test]
        fn send_data_indication_decode_never_panics_on_arbitrary_input(
            body in proptest::collection::vec(any::<u8>(), 0..=512),
        ) {
            let _ = SendDataIndication::decode(&body);
        }

        #[test]
        fn decode_connect_initial_never_panics_on_arbitrary_input(
            body in proptest::collection::vec(any::<u8>(), 0..=512),
        ) {
            let _ = decode_connect_initial(&body);
        }

        #[test]
        fn connect_initial_round_trips(blocks in crate::gcc::arb_client_gcc_blocks()) {
            prop_assert_eq!(
                decode_connect_initial(&encode_connect_initial(&blocks)),
                Ok(blocks)
            );
        }

        #[test]
        fn send_data_round_trips(
            initiator_id in USER_CHANNEL_BASE..=u16::MAX,
            channel_id in any::<u16>(),
            user_data in proptest::collection::vec(any::<u8>(), 0..=1024),
        ) {
            let request = encode_send_data_request(initiator_id, channel_id, &user_data);
            prop_assert_eq!(
                SendDataRequest::decode(&request),
                Ok(SendDataRequest { initiator_id, channel_id, user_data: &user_data })
            );
            let indication = encode_send_data_indication(initiator_id, channel_id, &user_data);
            prop_assert_eq!(
                SendDataIndication::decode(&indication),
                Ok(SendDataIndication { initiator_id, channel_id, user_data: &user_data })
            );
        }

        #[test]
        fn send_data_request_decode_never_panics_on_arbitrary_input(
            body in proptest::collection::vec(any::<u8>(), 0..=512),
        ) {
            let _ = SendDataRequest::decode(&body);
        }

        #[test]
        fn channel_join_confirm_decode_never_panics_on_arbitrary_input(
            body in proptest::collection::vec(any::<u8>(), 0..=512),
        ) {
            let _ = ChannelJoinConfirm::decode(&body);
        }

        // `matches` is driven beside `decode` because it is the connect machine's and the session
        // loop's pre-test: it is a
        // separate `pub fn` over the same server bytes, so a property on `decode` alone leaves it
        // undriven on a surface the invariant's derivation enumerates.
        #[test]
        fn disconnect_provider_ultimatum_decode_never_panics_on_arbitrary_input(
            body in proptest::collection::vec(any::<u8>(), 0..=512),
        ) {
            let _ = DisconnectProviderUltimatum::matches(&body);
            let _ = DisconnectProviderUltimatum::decode(&body);
        }
    }

    #[test]
    fn disconnect_provider_ultimatum_round_trips() {
        let frame = encode_disconnect_provider_ultimatum(RN_PROVIDER_INITIATED);
        assert!(DisconnectProviderUltimatum::matches(&frame));
        let dpum = DisconnectProviderUltimatum::decode(&frame).unwrap();
        assert_eq!(dpum.reason, RN_PROVIDER_INITIATED);
    }

    #[test]
    fn dpum_round_trips_all_five_t125_reasons() {
        // The T.125 `Reason` ENUMERATED is 3 bits (5 values), straddling b1[1:0] + b2[7] under the
        // 6-bit DomainMCSPDU CHOICE tag. RN_CHANNEL_PURGED (4) is the ONLY value whose MSB (bit 2)
        // is set, so it is the single case that distinguishes our correct 3-bit decode
        // (`(b1 & 0x03) << 1 | b2 >> 7`) from a naive 2-bit read (FreeRDP's `b1 & 0x01`, which
        // decodes 4 as 0 — a benign quirk, but ours is the spec-correct one, matching ironrdp).
        // Narrowing our mask to 0x01 passes every other test; this one pins it (#159).
        for reason in [
            RN_DOMAIN_DISCONNECTED,
            RN_PROVIDER_INITIATED,
            RN_TOKEN_PURGED,
            RN_USER_REQUESTED,
            RN_CHANNEL_PURGED,
        ] {
            let frame = encode_disconnect_provider_ultimatum(reason);
            assert!(
                DisconnectProviderUltimatum::matches(&frame),
                "reason {reason}"
            );
            let dpum = DisconnectProviderUltimatum::decode(&frame).unwrap();
            assert_eq!(dpum.reason, reason, "reason {reason} must round-trip");
        }
    }

    #[test]
    fn dpum_decodes_the_canonical_user_requested_bytes() {
        // The textbook DPum frame: b1 = (8 << 2) | (3 >> 1) = 0x21, b2 = (3 & 1) << 7 = 0x80
        // — choice 8 (disconnect-provider-ultimatum), reason rn-user-requested(3). The 3-bit
        // PER ENUMERATED straddles the byte boundary; these two bytes pin the split.
        let dpum = DisconnectProviderUltimatum::decode(&[0x21, 0x80]).unwrap();
        assert_eq!(dpum.reason, RN_USER_REQUESTED);
    }

    #[test]
    fn dpum_does_not_match_other_domain_pdus() {
        // A Send Data Indication must not be mistaken for a disconnect.
        let sdi = [CHOICE_SEND_DATA_INDICATION << 2, 0x00, 0x06, 0x03, 0xEB];
        assert!(!DisconnectProviderUltimatum::matches(&sdi));
        assert!(DisconnectProviderUltimatum::decode(&sdi).is_err());
        // And a truncated DPum (one byte) is a typed error, not a panic.
        assert!(DisconnectProviderUltimatum::decode(&[0x21]).is_err());
    }

    #[test]
    fn erect_domain_request_matches_the_canonical_bytes() {
        // CHOICE 1<<2, then PER INTEGER 0 twice (length 1, value 0).
        assert_eq!(
            encode_erect_domain_request(),
            vec![0x04, 0x01, 0x00, 0x01, 0x00]
        );
    }

    #[test]
    fn attach_user_request_is_a_bare_choice_byte() {
        assert_eq!(encode_attach_user_request(), vec![0x28]);
    }

    #[test]
    fn channel_join_request_offsets_the_initiator_from_1001() {
        // initiator 1007 → 6; channel 1003 raw.
        assert_eq!(
            encode_channel_join_request(1007, 1003),
            vec![0x38, 0x00, 0x06, 0x03, 0xEB]
        );
    }

    #[test]
    fn attach_user_confirm_decodes_result_and_initiator() {
        // 0x2E = (11 << 2) | 2 (initiator present), result 0, initiator offset 6 → 1007.
        let confirm = AttachUserConfirm::decode(&[0x2E, 0x00, 0x00, 0x06]).unwrap();
        assert_eq!(
            confirm,
            AttachUserConfirm {
                result: 0,
                initiator_id: 1007,
            }
        );
    }

    #[test]
    fn channel_join_confirm_decodes_all_four_fields() {
        // 0x3E = (15 << 2) | 2, result 0, initiator 1007, requested 1003, joined 1003.
        let confirm =
            ChannelJoinConfirm::decode(&[0x3E, 0x00, 0x00, 0x06, 0x03, 0xEB, 0x03, 0xEB]).unwrap();
        assert_eq!(
            confirm,
            ChannelJoinConfirm {
                result: 0,
                initiator_id: 1007,
                requested_channel_id: 1003,
                channel_id: 1003,
            }
        );
    }

    #[test]
    fn wrong_domain_choice_is_rejected() {
        // An AttachUserConfirm fed to the ChannelJoinConfirm decoder must fail on the choice.
        let err = ChannelJoinConfirm::decode(&[0x2E, 0x00, 0x00, 0x06]).unwrap_err();
        assert!(matches!(err, DecodeError::InvalidField { .. }));
    }

    fn client_blocks() -> ClientGccBlocks {
        ClientGccBlocks {
            core: crate::gcc::ClientCoreData::default(),
            security: crate::gcc::ClientSecurityData::default(),
            network: crate::gcc::ClientNetworkData {
                channels: vec![crate::gcc::ChannelDef::new("cliprdr", 0x8000_0000).unwrap()],
            },
        }
    }

    #[test]
    fn decode_connect_initial_reads_what_the_encoder_writes() {
        let blocks = client_blocks();
        assert_eq!(
            decode_connect_initial(&encode_connect_initial(&blocks)),
            Ok(blocks)
        );
    }

    #[test]
    fn a_truncated_connect_initial_is_a_decode_error() {
        let body = encode_connect_initial(&client_blocks());
        for len in 0..body.len() {
            assert!(
                decode_connect_initial(&body[..len]).is_err(),
                "a {len}-byte prefix decoded"
            );
        }
    }

    #[test]
    fn a_connect_response_is_not_a_connect_initial() {
        let mut body = encode_connect_initial(&client_blocks());
        body[1] = TAG_CONNECT_RESPONSE;
        assert_eq!(
            decode_connect_initial(&body),
            Err(DecodeError::InvalidField {
                field: "ber.application_tag",
                reason: "unexpected APPLICATION tag number",
            })
        );
    }

    #[test]
    fn send_data_request_decode_reads_initiator_channel_and_user_data() {
        let body = [0x64, 0x00, 0x06, 0x03, 0xEB, 0x70, 0x02, 0xAA, 0xBB];
        assert_eq!(
            SendDataRequest::decode(&body),
            Ok(SendDataRequest {
                initiator_id: 1007,
                channel_id: 1003,
                user_data: &[0xAA, 0xBB],
            })
        );
        assert_eq!(
            SendDataRequest::decode(&encode_send_data_request(1007, 1003, &[0xAA, 0xBB])),
            SendDataRequest::decode(&body)
        );
    }

    #[test]
    fn a_send_data_request_whose_length_disagrees_with_its_user_data_is_a_decode_error() {
        let truncated = [0x64, 0x00, 0x06, 0x03, 0xEB, 0x70, 0x02, 0xAA];
        assert!(matches!(
            SendDataRequest::decode(&truncated),
            Err(DecodeError::NotEnoughBytes { .. })
        ));
        let overlong = [0x64, 0x00, 0x06, 0x03, 0xEB, 0x70, 0x01, 0xAA, 0xBB];
        assert_eq!(
            SendDataRequest::decode(&overlong),
            Err(DecodeError::InvalidField {
                field: "SendDataRequest",
                reason: "bytes after the user data",
            })
        );
    }

    #[test]
    fn a_truncated_send_data_indication_is_a_decode_error() {
        let truncated = [0x68, 0x00, 0x01, 0x03, 0xEB, 0x70, 0x02, 0xAA];
        assert!(matches!(
            SendDataIndication::decode(&truncated),
            Err(DecodeError::NotEnoughBytes { .. })
        ));
    }

    #[test]
    fn a_send_data_indication_with_bytes_after_its_user_data_is_a_decode_error() {
        let surplus = [0x68, 0x00, 0x01, 0x03, 0xEB, 0x70, 0x01, 0xAA, 0xBB];
        assert_eq!(
            SendDataIndication::decode(&surplus),
            Err(DecodeError::InvalidField {
                field: "SendDataIndication",
                reason: "bytes after the user data",
            })
        );
    }

    #[test]
    fn a_connect_initial_whose_length_disagrees_with_its_body_is_a_decode_error() {
        let good = encode_connect_initial(&client_blocks());
        assert_eq!(&good[..3], &[0x7F, 0x65, 0x82]);
        let mut overlong = good.clone();
        overlong[3..5].copy_from_slice(&[0xFF, 0xFF]);
        assert!(matches!(
            decode_connect_initial(&overlong),
            Err(DecodeError::NotEnoughBytes { .. })
        ));
        let mut trailing = good.clone();
        trailing.push(0x00);
        assert_eq!(
            decode_connect_initial(&trailing),
            Err(DecodeError::InvalidField {
                field: "mcs.connect_initial",
                reason: "bytes after the Connect-Initial",
            })
        );
    }

    #[test]
    fn send_data_request_and_indication_refuse_each_other() {
        let request = encode_send_data_request(1007, 1003, &[0xAA]);
        let indication = encode_send_data_indication(1002, 1003, &[0xAA]);
        assert_eq!(indication[0], CHOICE_SEND_DATA_INDICATION << 2);
        assert!(matches!(
            SendDataIndication::decode(&request),
            Err(DecodeError::InvalidField {
                field: "SendDataIndication",
                ..
            })
        ));
        assert!(matches!(
            SendDataRequest::decode(&indication),
            Err(DecodeError::InvalidField {
                field: "SendDataRequest",
                ..
            })
        ));
    }

    #[test]
    fn domain_parameters_round_trip_through_ber() {
        for params in [
            DomainParameters::target(),
            DomainParameters::min(),
            DomainParameters::max(),
        ] {
            let mut out = Vec::new();
            params.encode_into(&mut out);
            let mut cur = ReadCursor::new(&out, "t");
            assert_eq!(DomainParameters::decode(&mut cur).unwrap(), params);
            assert_eq!(cur.remaining(), 0);
        }
    }
}
