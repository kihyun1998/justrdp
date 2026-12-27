//! T.125 MCS PDUs: the BER-encoded Connect-Initial / Connect-Response pair
//! carrying the GCC conference payloads ([`crate::gcc`]), and the ALIGNED-PER domain PDUs that
//! follow them — Erect Domain, Attach User, Channel Join and Send Data. The core encodes what a
//! client sends and decodes what a server sends; a relay host decodes the Connect-Initial and the
//! Send Data Request and encodes the Send Data Indication (ADR-0021), and a host's test server
//! also encodes the Connect-Response and the two confirms and decodes the three requests.
//!
//! All of these ride inside an X.224 Data TPDU ([`crate::x224::encode_data`]) inside a TPKT
//! frame. This module produces and consumes the MCS payload only, but for
//! [`encode_send_data_request_frame`].
//!
//! Wire-format reference: ironrdp-pdu `mcs.rs` (the differential oracle).

use crate::cursor::ReadCursor;
use crate::error::{DecodeError, EncodeError, u16_length};
use crate::gcc::{
    ClientGccBlocks, ConferenceCreateResponse, decode_conference_create_request,
    encode_conference_create_request,
};
use crate::{ber, per, tpkt, x224};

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

/// The CHOICE byte's preamble bit for a confirm's one OPTIONAL field: the Attach User Confirm's
/// `initiator` and the Channel Join Confirm's `channelId`, which these encoders always write.
const OPTIONAL_FIELD_PRESENT: u8 = 0x02;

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
        let length =
            u16::try_from(body.len()).expect("eight INTEGERs of at most 6 bytes are 48 bytes");
        ber::write_sequence_tag(out, length);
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
///
/// Refused as [`encode_conference_create_request`] refuses: with [`EncodeError::TooLong`] when
/// `blocks` are longer than the Conference Create Request carries.
pub fn encode_connect_initial(blocks: &ClientGccBlocks) -> Result<Vec<u8>, EncodeError> {
    let user_data = encode_conference_create_request(blocks)?;

    let mut fields = Vec::with_capacity(user_data.len() + 64);
    ber::write_octet_string(&mut fields, &[0x01])?; // callingDomainSelector
    ber::write_octet_string(&mut fields, &[0x01])?; // calledDomainSelector
    ber::write_bool(&mut fields, true); // upwardFlag
    DomainParameters::target().encode_into(&mut fields);
    DomainParameters::min().encode_into(&mut fields);
    DomainParameters::max().encode_into(&mut fields);
    ber::write_octet_string(&mut fields, &user_data)?;

    let mut out = Vec::with_capacity(fields.len() + 5);
    ber::write_application_tag(
        &mut out,
        TAG_CONNECT_INITIAL,
        u16_length("Connect-Initial", fields.len())?,
    );
    out.extend_from_slice(&fields);
    Ok(out)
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

/// Encode an MCS Connect-Response — what a host's test server writes to its client (ADR-0021's
/// 2026-12-09 amendment). Returns the BER body; the caller wraps it in an X.224 Data TPDU + TPKT.
///
/// Refused as [`ConferenceCreateResponse::encode`] refuses, and with
/// [`EncodeError::InvalidField`] when `result` is past the 16 values of the T.125 `Result`.
pub fn encode_connect_response(response: &ConnectResponse) -> Result<Vec<u8>, EncodeError> {
    check_result("Connect-Response.result", response.result)?;
    let user_data = response.conference.encode()?;

    let mut fields = Vec::with_capacity(user_data.len() + 40);
    ber::write_enumerated(&mut fields, response.result);
    ber::write_integer(&mut fields, response.called_connect_id);
    response.domain_parameters.encode_into(&mut fields);
    ber::write_octet_string(&mut fields, &user_data)?;

    let mut out = Vec::with_capacity(fields.len() + 5);
    ber::write_application_tag(
        &mut out,
        TAG_CONNECT_RESPONSE,
        u16_length("Connect-Response", fields.len())?,
    );
    out.extend_from_slice(&fields);
    Ok(out)
}

fn check_result(field: &'static str, result: u8) -> Result<(), EncodeError> {
    if result >= RESULT_ENUM_COUNT {
        return Err(EncodeError::InvalidField {
            field,
            reason: "past the 16 values of the T.125 Result enumeration",
        });
    }
    Ok(())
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

/// A decoded Erect Domain Request, as a host's test server reads it from its client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ErectDomainRequest {
    /// `subHeight` (0 from every RDP client).
    pub sub_height: u32,
    /// `subInterval` (0 from every RDP client).
    pub sub_interval: u32,
}

impl ErectDomainRequest {
    /// Decode from the MCS payload of an X.224 Data TPDU.
    pub fn decode(body: &[u8]) -> Result<Self, DecodeError> {
        let mut cur = ReadCursor::new(body, "erect domain request");
        read_domain_choice(&mut cur, CHOICE_ERECT_DOMAIN, "ErectDomainRequest")?;
        Ok(Self {
            sub_height: per::read_u32(&mut cur)?,
            sub_interval: per::read_u32(&mut cur)?,
        })
    }
}

/// A decoded Attach User Request, as a host's test server reads it from its client: T.125 gives
/// it no fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttachUserRequest;

impl AttachUserRequest {
    /// Decode from the MCS payload of an X.224 Data TPDU.
    pub fn decode(body: &[u8]) -> Result<Self, DecodeError> {
        let mut cur = ReadCursor::new(body, "attach user request");
        read_domain_choice(&mut cur, CHOICE_ATTACH_USER_REQUEST, "AttachUserRequest")?;
        Ok(Self)
    }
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

    /// Encode the MCS payload, `initiator` present — what a host's test server writes.
    ///
    /// Refused with [`EncodeError::InvalidField`] when `result` is past the 16 values of the
    /// T.125 `Result`, and with [`EncodeError::BelowBase`] when `initiator_id` is below
    /// [`USER_CHANNEL_BASE`].
    pub fn encode(&self) -> Result<Vec<u8>, EncodeError> {
        check_result("AttachUserConfirm.result", self.result)?;
        let mut out = Vec::with_capacity(4);
        per::write_choice(
            &mut out,
            CHOICE_ATTACH_USER_CONFIRM << 2 | OPTIONAL_FIELD_PRESENT,
        );
        per::write_enum(&mut out, self.result);
        per::write_u16(
            &mut out,
            self.initiator_id,
            USER_CHANNEL_BASE,
            "AttachUserConfirm.initiator",
        )?;
        Ok(out)
    }
}

/// Encode a Channel Join Request for `channel_id` on behalf of `initiator_id`.
///
/// # Errors
///
/// [`EncodeError::BelowBase`] when `initiator_id` is below [`USER_CHANNEL_BASE`], the T.125
/// UserId floor.
pub fn encode_channel_join_request(
    initiator_id: u16,
    channel_id: u16,
) -> Result<Vec<u8>, EncodeError> {
    let mut out = Vec::with_capacity(5);
    per::write_choice(&mut out, CHOICE_CHANNEL_JOIN_REQUEST << 2);
    per::write_u16(
        &mut out,
        initiator_id,
        USER_CHANNEL_BASE,
        "ChannelJoinRequest.initiator",
    )?;
    per::write_u16(&mut out, channel_id, 0, "ChannelJoinRequest.channelId")
        .expect("base 0 cannot underflow");
    Ok(out)
}

/// A decoded Channel Join Request, as a host's test server reads it from its client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChannelJoinRequest {
    /// The requesting user channel ID.
    pub initiator_id: u16,
    /// The channel ID to join.
    pub channel_id: u16,
}

impl ChannelJoinRequest {
    /// Decode from the MCS payload of an X.224 Data TPDU.
    pub fn decode(body: &[u8]) -> Result<Self, DecodeError> {
        let mut cur = ReadCursor::new(body, "channel join request");
        read_domain_choice(&mut cur, CHOICE_CHANNEL_JOIN_REQUEST, "ChannelJoinRequest")?;
        Ok(Self {
            initiator_id: per::read_u16(&mut cur, USER_CHANNEL_BASE)?,
            channel_id: per::read_u16(&mut cur, 0)?,
        })
    }
}

/// Encode a Send Data Request: `user_data` sent by `initiator_id` on `channel_id` (e.g. the
/// Client Info PDU on the I/O channel). Larger user data needs MCS segmentation, which is not
/// built.
///
/// # Errors
///
/// [`EncodeError::TooLong`] when `user_data` is over [`per::MAX_LENGTH`] (0x7FFF) bytes, the
/// range of the PER length determinant; [`EncodeError::BelowBase`] when `initiator_id` is below
/// [`USER_CHANNEL_BASE`], the T.125 UserId floor.
pub fn encode_send_data_request(
    initiator_id: u16,
    channel_id: u16,
    user_data: &[u8],
) -> Result<Vec<u8>, EncodeError> {
    let mut out = Vec::with_capacity(MAX_SEND_DATA_HEADER_LEN + user_data.len());
    write_send_data_request(&mut out, initiator_id, channel_id, user_data)?;
    Ok(out)
}

/// [`encode_send_data_request`] as the whole frame that goes on the wire, in its X.224 Data TPDU
/// and TPKT header. It is built in one buffer, so `user_data` is copied once.
///
/// # Errors
///
/// As for [`encode_send_data_request`].
pub fn encode_send_data_request_frame(
    initiator_id: u16,
    channel_id: u16,
    user_data: &[u8],
) -> Result<Vec<u8>, EncodeError> {
    let mut frame = Vec::with_capacity(
        tpkt::HEADER_LEN + x224::DATA_HEADER.len() + MAX_SEND_DATA_HEADER_LEN + user_data.len(),
    );
    frame.extend_from_slice(&[0; tpkt::HEADER_LEN]);
    frame.extend_from_slice(&x224::DATA_HEADER);
    write_send_data_request(&mut frame, initiator_id, channel_id, user_data)?;
    let header = tpkt::header(frame.len())?;
    frame[..tpkt::HEADER_LEN].copy_from_slice(&header);
    Ok(frame)
}

fn write_send_data_request(
    out: &mut Vec<u8>,
    initiator_id: u16,
    channel_id: u16,
    user_data: &[u8],
) -> Result<(), EncodeError> {
    write_send_data(
        out,
        CHOICE_SEND_DATA_REQUEST,
        [
            "SendDataRequest.initiator",
            "SendDataRequest.channelId",
            "SendDataRequest.userData",
        ],
        initiator_id,
        channel_id,
        user_data,
    )
}

const MAX_SEND_DATA_HEADER_LEN: usize = 8;

/// Encode a Send Data Indication: `user_data` from `initiator_id` on `channel_id`, the
/// server-to-client channel data a relay host or a host's test server writes to its client
/// (ADR-0021).
///
/// # Errors
///
/// As for [`encode_send_data_request`]: [`EncodeError::TooLong`] when `user_data` is over
/// [`per::MAX_LENGTH`] (0x7FFF) bytes, [`EncodeError::BelowBase`] when `initiator_id` is below
/// [`USER_CHANNEL_BASE`].
pub fn encode_send_data_indication(
    initiator_id: u16,
    channel_id: u16,
    user_data: &[u8],
) -> Result<Vec<u8>, EncodeError> {
    let mut out = Vec::with_capacity(MAX_SEND_DATA_HEADER_LEN + user_data.len());
    write_send_data(
        &mut out,
        CHOICE_SEND_DATA_INDICATION,
        [
            "SendDataIndication.initiator",
            "SendDataIndication.channelId",
            "SendDataIndication.userData",
        ],
        initiator_id,
        channel_id,
        user_data,
    )?;
    Ok(out)
}

fn write_send_data(
    out: &mut Vec<u8>,
    choice: u8,
    [initiator_field, channel_field, user_data_field]: [&'static str; 3],
    initiator_id: u16,
    channel_id: u16,
    user_data: &[u8],
) -> Result<(), EncodeError> {
    per::write_choice(out, choice << 2);
    per::write_u16(out, initiator_id, USER_CHANNEL_BASE, initiator_field)?;
    per::write_u16(out, channel_id, 0, channel_field).expect("base 0 cannot underflow");
    out.push(SEND_DATA_PRIORITY_AND_SEGMENTATION);
    per::write_length(out, user_data_field, user_data.len())?;
    out.extend_from_slice(user_data);
    Ok(())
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

    /// Encode the MCS payload, `channelId` present — what a host's test server writes.
    ///
    /// Refused with [`EncodeError::InvalidField`] when `result` is past the 16 values of the
    /// T.125 `Result`, and with [`EncodeError::BelowBase`] when `initiator_id` is below
    /// [`USER_CHANNEL_BASE`].
    pub fn encode(&self) -> Result<Vec<u8>, EncodeError> {
        check_result("ChannelJoinConfirm.result", self.result)?;
        let mut out = Vec::with_capacity(8);
        per::write_choice(
            &mut out,
            CHOICE_CHANNEL_JOIN_CONFIRM << 2 | OPTIONAL_FIELD_PRESENT,
        );
        per::write_enum(&mut out, self.result);
        per::write_u16(
            &mut out,
            self.initiator_id,
            USER_CHANNEL_BASE,
            "ChannelJoinConfirm.initiator",
        )?;
        per::write_u16(
            &mut out,
            self.requested_channel_id,
            0,
            "ChannelJoinConfirm.requested",
        )
        .expect("base 0 cannot underflow");
        per::write_u16(&mut out, self.channel_id, 0, "ChannelJoinConfirm.channelId")
            .expect("base 0 cannot underflow");
        Ok(out)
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
                decode_connect_initial(&encode_connect_initial(&blocks).unwrap()),
                Ok(blocks)
            );
        }

        #[test]
        fn send_data_round_trips(
            initiator_id in USER_CHANNEL_BASE..=u16::MAX,
            channel_id in any::<u16>(),
            user_data in proptest::collection::vec(any::<u8>(), 0..=1024),
        ) {
            let request = encode_send_data_request(initiator_id, channel_id, &user_data).unwrap();
            prop_assert_eq!(
                SendDataRequest::decode(&request),
                Ok(SendDataRequest { initiator_id, channel_id, user_data: &user_data })
            );
            prop_assert_eq!(
                encode_send_data_request_frame(initiator_id, channel_id, &user_data),
                tpkt::encode(&x224::encode_data(&request))
            );
            let indication =
                encode_send_data_indication(initiator_id, channel_id, &user_data).unwrap();
            prop_assert_eq!(
                SendDataIndication::decode(&indication),
                Ok(SendDataIndication { initiator_id, channel_id, user_data: &user_data })
            );
        }

        #[test]
        fn send_data_refuses_user_data_past_the_per_length_range(
            initiator_id in USER_CHANNEL_BASE..=u16::MAX,
            channel_id in any::<u16>(),
            len in 0x8000usize..=0x2_0000,
        ) {
            let user_data = vec![0; len];
            prop_assert_eq!(
                encode_send_data_request_frame(initiator_id, channel_id, &user_data),
                encode_send_data_request(initiator_id, channel_id, &user_data)
            );
            prop_assert_eq!(
                encode_send_data_request(initiator_id, channel_id, &user_data),
                Err(EncodeError::TooLong { field: "SendDataRequest.userData", len, max: 0x7FFF })
            );
            prop_assert_eq!(
                encode_send_data_indication(initiator_id, channel_id, &user_data),
                Err(EncodeError::TooLong { field: "SendDataIndication.userData", len, max: 0x7FFF })
            );
        }

        #[test]
        fn send_data_refuses_an_initiator_below_its_base(
            initiator_id in 0..USER_CHANNEL_BASE,
            channel_id in any::<u16>(),
            user_data in proptest::collection::vec(any::<u8>(), 0..=64),
        ) {
            let below = |field| Err(EncodeError::BelowBase {
                field,
                value: initiator_id,
                base: USER_CHANNEL_BASE,
            });
            prop_assert_eq!(
                encode_send_data_request(initiator_id, channel_id, &user_data),
                below("SendDataRequest.initiator")
            );
            prop_assert_eq!(
                encode_send_data_indication(initiator_id, channel_id, &user_data),
                below("SendDataIndication.initiator")
            );
        }

        #[test]
        fn send_data_request_decode_never_panics_on_arbitrary_input(
            body in proptest::collection::vec(any::<u8>(), 0..=512),
        ) {
            let _ = SendDataRequest::decode(&body);
        }

        #[test]
        fn connect_response_round_trips(
            result in 0..RESULT_ENUM_COUNT,
            called_connect_id in any::<u32>(),
            params in proptest::array::uniform8(any::<u32>()),
            node_id in 1001..=u16::MAX,
            blocks in crate::gcc::arb_server_gcc_blocks(),
        ) {
            let [a, b, c, d, e, f, g, h] = params;
            let response = ConnectResponse {
                result,
                called_connect_id,
                domain_parameters: DomainParameters {
                    max_channel_ids: a,
                    max_user_ids: b,
                    max_token_ids: c,
                    num_priorities: d,
                    min_throughput: e,
                    max_height: f,
                    max_mcs_pdu_size: g,
                    protocol_version: h,
                },
                conference: ConferenceCreateResponse { node_id, blocks },
            };
            prop_assert_eq!(
                decode_connect_response(&encode_connect_response(&response).unwrap()),
                Ok(response)
            );
        }

        #[test]
        fn attach_user_and_channel_join_confirms_round_trip(
            result in 0..RESULT_ENUM_COUNT,
            initiator_id in USER_CHANNEL_BASE..=u16::MAX,
            requested_channel_id in any::<u16>(),
            channel_id in any::<u16>(),
        ) {
            let attach = AttachUserConfirm { result, initiator_id };
            prop_assert_eq!(AttachUserConfirm::decode(&attach.encode().unwrap()), Ok(attach));
            let join = ChannelJoinConfirm { result, initiator_id, requested_channel_id, channel_id };
            prop_assert_eq!(ChannelJoinConfirm::decode(&join.encode().unwrap()), Ok(join));
        }

        #[test]
        fn the_client_requests_round_trip(
            initiator_id in USER_CHANNEL_BASE..=u16::MAX,
            channel_id in any::<u16>(),
        ) {
            prop_assert_eq!(
                ErectDomainRequest::decode(&encode_erect_domain_request()),
                Ok(ErectDomainRequest { sub_height: 0, sub_interval: 0 })
            );
            prop_assert_eq!(
                AttachUserRequest::decode(&encode_attach_user_request()),
                Ok(AttachUserRequest)
            );
            prop_assert_eq!(
                ChannelJoinRequest::decode(
                    &encode_channel_join_request(initiator_id, channel_id).unwrap()
                ),
                Ok(ChannelJoinRequest { initiator_id, channel_id })
            );
        }

        #[test]
        fn client_request_decode_never_panics_on_arbitrary_input(
            choice in prop_oneof![
                any::<u8>(),
                Just(CHOICE_ERECT_DOMAIN << 2),
                Just(CHOICE_ATTACH_USER_REQUEST << 2),
                Just(CHOICE_CHANNEL_JOIN_REQUEST << 2),
            ],
            tail in proptest::collection::vec(any::<u8>(), 0..=16),
        ) {
            let body: Vec<u8> = std::iter::once(choice).chain(tail).collect();
            let _ = ErectDomainRequest::decode(&body);
            let _ = AttachUserRequest::decode(&body);
            let _ = ChannelJoinRequest::decode(&body);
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
            encode_channel_join_request(1007, 1003).unwrap(),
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
    fn the_confirms_write_the_bytes_their_decode_tests_read() {
        let attach = AttachUserConfirm {
            result: 0,
            initiator_id: 1007,
        };
        assert_eq!(attach.encode().unwrap(), [0x2E, 0x00, 0x00, 0x06]);
        let join = ChannelJoinConfirm {
            result: 0,
            initiator_id: 1007,
            requested_channel_id: 1003,
            channel_id: 1003,
        };
        assert_eq!(
            join.encode().unwrap(),
            [0x3E, 0x00, 0x00, 0x06, 0x03, 0xEB, 0x03, 0xEB]
        );
    }

    #[test]
    fn the_server_encoders_refuse_a_result_past_the_t125_enumeration() {
        let refused = |field| {
            Err(EncodeError::InvalidField {
                field,
                reason: "past the 16 values of the T.125 Result enumeration",
            })
        };
        assert_eq!(
            AttachUserConfirm {
                result: 16,
                initiator_id: 1007,
            }
            .encode(),
            refused("AttachUserConfirm.result")
        );
        assert_eq!(
            ChannelJoinConfirm {
                result: 16,
                initiator_id: 1007,
                requested_channel_id: 1003,
                channel_id: 1003,
            }
            .encode(),
            refused("ChannelJoinConfirm.result")
        );
        let response = ConnectResponse {
            result: 16,
            called_connect_id: 0,
            domain_parameters: DomainParameters::target(),
            conference: ConferenceCreateResponse {
                node_id: 1002,
                blocks: crate::gcc::server_blocks_with_channel_ids(2),
            },
        };
        assert_eq!(
            encode_connect_response(&response),
            refused("Connect-Response.result")
        );
    }

    #[test]
    fn the_confirms_refuse_an_initiator_below_1001() {
        let below = |field| {
            Err(EncodeError::BelowBase {
                field,
                value: 1000,
                base: 1001,
            })
        };
        assert_eq!(
            AttachUserConfirm {
                result: 0,
                initiator_id: 1000,
            }
            .encode(),
            below("AttachUserConfirm.initiator")
        );
        assert_eq!(
            ChannelJoinConfirm {
                result: 0,
                initiator_id: 1000,
                requested_channel_id: 1003,
                channel_id: 1003,
            }
            .encode(),
            below("ChannelJoinConfirm.initiator")
        );
    }

    #[test]
    fn the_client_requests_decode_their_canonical_bytes() {
        assert_eq!(
            ErectDomainRequest::decode(&[0x04, 0x01, 0x00, 0x01, 0x00]),
            Ok(ErectDomainRequest {
                sub_height: 0,
                sub_interval: 0,
            })
        );
        assert_eq!(AttachUserRequest::decode(&[0x28]), Ok(AttachUserRequest));
        assert_eq!(
            ChannelJoinRequest::decode(&[0x38, 0x00, 0x06, 0x03, 0xEB]),
            Ok(ChannelJoinRequest {
                initiator_id: 1007,
                channel_id: 1003,
            })
        );
        assert!(matches!(
            ChannelJoinRequest::decode(&[0x28]),
            Err(DecodeError::InvalidField {
                field: "ChannelJoinRequest",
                ..
            })
        ));
        assert!(matches!(
            AttachUserRequest::decode(&[0x38, 0x00, 0x06, 0x03, 0xEB]),
            Err(DecodeError::InvalidField {
                field: "AttachUserRequest",
                ..
            })
        ));
        assert!(matches!(
            ErectDomainRequest::decode(&[0x04, 0x01, 0x00, 0x01]),
            Err(DecodeError::NotEnoughBytes { .. })
        ));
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
            cluster: None,
            security: crate::gcc::ClientSecurityData::default(),
            network: crate::gcc::ClientNetworkData {
                channels: vec![crate::gcc::ChannelDef::new("cliprdr", 0x8000_0000).unwrap()],
            },
            monitor: None,
            message_channel: false,
            multi_transport_flags: None,
            monitor_extended: None,
        }
    }

    #[test]
    fn decode_connect_initial_reads_what_the_encoder_writes() {
        let blocks = client_blocks();
        assert_eq!(
            decode_connect_initial(&encode_connect_initial(&blocks).unwrap()),
            Ok(blocks)
        );
    }

    #[test]
    fn a_connect_initial_whose_blocks_pass_the_conference_create_request_is_refused() {
        use crate::gcc::{
            blocks_with_channels, connect_pdu_len, most_channels_within_the_connect_pdu_length,
        };
        let fits = most_channels_within_the_connect_pdu_length();
        let (most, one_more) = (blocks_with_channels(fits), blocks_with_channels(fits + 1));

        let body = encode_connect_initial(&most).unwrap();
        let user_data = encode_conference_create_request(&most).unwrap();
        assert!(body.ends_with(&user_data));
        assert_eq!(
            encode_connect_initial(&one_more),
            Err(EncodeError::TooLong {
                field: "ConnectData.connectPDU",
                len: connect_pdu_len(&one_more),
                max: 0x7FFF,
            })
        );
    }

    #[test]
    fn a_truncated_connect_initial_is_a_decode_error() {
        let body = encode_connect_initial(&client_blocks()).unwrap();
        for len in 0..body.len() {
            assert!(
                decode_connect_initial(&body[..len]).is_err(),
                "a {len}-byte prefix decoded"
            );
        }
    }

    #[test]
    fn a_connect_response_is_not_a_connect_initial() {
        let mut body = encode_connect_initial(&client_blocks()).unwrap();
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
            SendDataRequest::decode(&encode_send_data_request(1007, 1003, &[0xAA, 0xBB]).unwrap()),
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
        let good = encode_connect_initial(&client_blocks()).unwrap();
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
        let request = encode_send_data_request(1007, 1003, &[0xAA]).unwrap();
        let indication = encode_send_data_indication(1002, 1003, &[0xAA]).unwrap();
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
    fn send_data_of_0x7fff_bytes_round_trips() {
        let user_data = vec![0xA5; 0x7FFF];
        let request = encode_send_data_request(1007, 1003, &user_data).unwrap();
        assert_eq!(&request[6..8], &[0xFF, 0xFF]);
        assert_eq!(request.len(), 8 + 0x7FFF);
        assert_eq!(
            SendDataRequest::decode(&request),
            Ok(SendDataRequest {
                initiator_id: 1007,
                channel_id: 1003,
                user_data: &user_data,
            })
        );
        let indication = encode_send_data_indication(1002, 1003, &user_data).unwrap();
        assert_eq!(&indication[6..8], &[0xFF, 0xFF]);
        assert_eq!(
            SendDataIndication::decode(&indication),
            Ok(SendDataIndication {
                initiator_id: 1002,
                channel_id: 1003,
                user_data: &user_data,
            })
        );
    }

    #[test]
    fn send_data_over_0x7fff_bytes_is_too_long() {
        for len in [0x8000, 0x10005] {
            let user_data = vec![0; len];
            assert_eq!(
                encode_send_data_request(1007, 1003, &user_data),
                Err(EncodeError::TooLong {
                    field: "SendDataRequest.userData",
                    len,
                    max: 0x7FFF,
                })
            );
            assert_eq!(
                encode_send_data_indication(1002, 1003, &user_data),
                Err(EncodeError::TooLong {
                    field: "SendDataIndication.userData",
                    len,
                    max: 0x7FFF,
                })
            );
        }
    }

    #[test]
    fn send_data_from_initiator_1000_is_refused() {
        let below = |field| {
            Err(EncodeError::BelowBase {
                field,
                value: 1000,
                base: 1001,
            })
        };
        assert_eq!(
            encode_send_data_request(1000, 1003, &[0xAA]),
            below("SendDataRequest.initiator")
        );
        assert_eq!(
            encode_send_data_indication(1000, 1003, &[0xAA]),
            below("SendDataIndication.initiator")
        );
    }

    #[test]
    fn a_channel_join_from_initiator_1000_is_refused() {
        assert_eq!(
            encode_channel_join_request(1000, 1003),
            Err(EncodeError::BelowBase {
                field: "ChannelJoinRequest.initiator",
                value: 1000,
                base: 1001,
            })
        );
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

    mod spec_vectors {
        use crate::gcc::{ChannelDef, ClientCoreData, ClientEarlyCapabilityFlags, ClientGccBlocks};
        use crate::gcc::{ClientClusterData, ClientNetworkData, ClientSecurityData, ClusterFlags};
        use crate::mcs::{self, SendDataIndication, SendDataRequest};
        use crate::nego::SecurityProtocol;
        use crate::{tpkt, x224};

        const CONNECT_INITIAL_4_1_3: [u8; 416] = [
            0x03, 0x00, 0x01, 0xa0, 0x02, 0xf0, 0x80, 0x7f, 0x65, 0x82, 0x01, 0x94, 0x04, 0x01,
            0x01, 0x04, 0x01, 0x01, 0x01, 0x01, 0xff, 0x30, 0x19, 0x02, 0x01, 0x22, 0x02, 0x01,
            0x02, 0x02, 0x01, 0x00, 0x02, 0x01, 0x01, 0x02, 0x01, 0x00, 0x02, 0x01, 0x01, 0x02,
            0x02, 0xff, 0xff, 0x02, 0x01, 0x02, 0x30, 0x19, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01,
            0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x02, 0x01, 0x00, 0x02, 0x01, 0x01, 0x02, 0x02,
            0x04, 0x20, 0x02, 0x01, 0x02, 0x30, 0x1c, 0x02, 0x02, 0xff, 0xff, 0x02, 0x02, 0xfc,
            0x17, 0x02, 0x02, 0xff, 0xff, 0x02, 0x01, 0x01, 0x02, 0x01, 0x00, 0x02, 0x01, 0x01,
            0x02, 0x02, 0xff, 0xff, 0x02, 0x01, 0x02, 0x04, 0x82, 0x01, 0x33, 0x00, 0x05, 0x00,
            0x14, 0x7c, 0x00, 0x01, 0x81, 0x2a, 0x00, 0x08, 0x00, 0x10, 0x00, 0x01, 0xc0, 0x00,
            0x44, 0x75, 0x63, 0x61, 0x81, 0x1c, 0x01, 0xc0, 0xd8, 0x00, 0x04, 0x00, 0x08, 0x00,
            0x00, 0x05, 0x00, 0x04, 0x01, 0xca, 0x03, 0xaa, 0x09, 0x04, 0x00, 0x00, 0xce, 0x0e,
            0x00, 0x00, 0x45, 0x00, 0x4c, 0x00, 0x54, 0x00, 0x4f, 0x00, 0x4e, 0x00, 0x53, 0x00,
            0x2d, 0x00, 0x44, 0x00, 0x45, 0x00, 0x56, 0x00, 0x32, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x0c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0xca,
            0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x18, 0x00, 0x07, 0x00, 0x01, 0x00, 0x36, 0x00,
            0x39, 0x00, 0x37, 0x00, 0x31, 0x00, 0x32, 0x00, 0x2d, 0x00, 0x37, 0x00, 0x38, 0x00,
            0x33, 0x00, 0x2d, 0x00, 0x30, 0x00, 0x33, 0x00, 0x35, 0x00, 0x37, 0x00, 0x39, 0x00,
            0x37, 0x00, 0x34, 0x00, 0x2d, 0x00, 0x34, 0x00, 0x32, 0x00, 0x37, 0x00, 0x31, 0x00,
            0x34, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0xc0,
            0x0c, 0x00, 0x0d, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0xc0, 0x0c, 0x00,
            0x1b, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0xc0, 0x2c, 0x00, 0x03, 0x00,
            0x00, 0x00, 0x72, 0x64, 0x70, 0x64, 0x72, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80, 0x80,
            0x63, 0x6c, 0x69, 0x70, 0x72, 0x64, 0x72, 0x00, 0x00, 0x00, 0xa0, 0xc0, 0x72, 0x64,
            0x70, 0x73, 0x6e, 0x64, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0,
        ];
        const CLIENT_INFO_4_1_10: [u8; 427] = [
            0x03, 0x00, 0x01, 0xab, 0x02, 0xf0, 0x80, 0x64, 0x00, 0x06, 0x03, 0xeb, 0x70, 0x81,
            0x9c, 0x48, 0x00, 0x00, 0x00, 0x45, 0xca, 0x46, 0xfa, 0x5e, 0xa7, 0xbe, 0xbc, 0x74,
            0x21, 0xd3, 0x65, 0xe9, 0xba, 0x76, 0x12, 0x7c, 0x55, 0x4b, 0x9d, 0x84, 0x3b, 0x3e,
            0x07, 0x29, 0x20, 0x73, 0x25, 0x7b, 0xe6, 0x9a, 0xbb, 0xe8, 0x41, 0x8a, 0xa0, 0x69,
            0x3f, 0x26, 0x9a, 0xcd, 0xbc, 0xa6, 0x03, 0x27, 0xf5, 0xce, 0xbb, 0xa8, 0xc2, 0xff,
            0x0f, 0x38, 0xa3, 0xbf, 0x74, 0x81, 0xac, 0xcb, 0xc9, 0x08, 0x49, 0x0a, 0x43, 0xcf,
            0x91, 0x31, 0x36, 0xcd, 0xba, 0x3d, 0x16, 0x4f, 0x11, 0xd7, 0x69, 0x12, 0xc8, 0xe9,
            0x57, 0xc0, 0xb8, 0x0f, 0xc4, 0x72, 0x66, 0x79, 0xbd, 0x86, 0xba, 0x30, 0x60, 0x76,
            0xb4, 0xcd, 0x52, 0x5e, 0x79, 0x8e, 0x88, 0x95, 0xf0, 0x9a, 0x43, 0x20, 0xd9, 0x96,
            0x74, 0x1d, 0x5c, 0x8a, 0x9a, 0xe3, 0x8a, 0x5d, 0xd2, 0x55, 0x17, 0x8c, 0xf2, 0x66,
            0x6b, 0x3f, 0x3d, 0x3a, 0xe3, 0x2a, 0xd4, 0xff, 0xd5, 0x11, 0x30, 0x30, 0xe2, 0xff,
            0xe2, 0xe4, 0x11, 0x0c, 0x7f, 0x6a, 0x1e, 0xa3, 0xf4, 0x2f, 0xdd, 0x4f, 0x89, 0x8c,
            0xc0, 0xca, 0xd3, 0x8a, 0x49, 0xd7, 0x00, 0xd9, 0x09, 0x40, 0xab, 0x79, 0x1a, 0x72,
            0xf9, 0x89, 0x42, 0xaf, 0x20, 0xaa, 0x50, 0xc7, 0xcd, 0xd0, 0xb8, 0x1e, 0xab, 0xd3,
            0xeb, 0x10, 0x01, 0x82, 0x68, 0x9f, 0xf5, 0xc9, 0x05, 0xfe, 0x20, 0xbb, 0x7c, 0x68,
            0xb4, 0x72, 0xcd, 0x37, 0x53, 0xdf, 0x43, 0x0a, 0x6d, 0xde, 0xcb, 0xbe, 0x5f, 0x80,
            0x05, 0x1e, 0xb8, 0xf3, 0x5d, 0x04, 0x0c, 0xc6, 0x66, 0x3b, 0x39, 0x5f, 0x5d, 0xa2,
            0xda, 0xb9, 0xea, 0xc9, 0xda, 0xba, 0x7c, 0x9d, 0x4e, 0x4a, 0x4f, 0x4a, 0x16, 0x04,
            0xea, 0x4e, 0x23, 0xd3, 0x6d, 0x2c, 0x2b, 0x42, 0x58, 0x19, 0x69, 0x10, 0x23, 0xd4,
            0xe1, 0xaf, 0x46, 0x34, 0xfc, 0x23, 0x81, 0x59, 0x54, 0x65, 0x5f, 0x6c, 0x67, 0x57,
            0x14, 0x62, 0x57, 0x94, 0xf1, 0x81, 0x86, 0x00, 0xfe, 0x1c, 0x27, 0xf6, 0x76, 0xe2,
            0x00, 0xea, 0xc5, 0xf7, 0xb5, 0xe9, 0xb2, 0xad, 0xef, 0x7f, 0x87, 0x8b, 0x8a, 0xb0,
            0xd3, 0x1e, 0x43, 0x54, 0x4b, 0xab, 0xf6, 0xba, 0x7f, 0x5a, 0xb9, 0xe5, 0x2d, 0x5f,
            0x81, 0xab, 0x2a, 0x15, 0xc4, 0x97, 0xbc, 0xd3, 0x92, 0x9a, 0xda, 0xbe, 0x8a, 0xb0,
            0xfb, 0xa4, 0x1a, 0xa0, 0x96, 0x26, 0x86, 0x23, 0x10, 0x1b, 0x21, 0x0a, 0x91, 0x05,
            0x22, 0x4d, 0x6c, 0x4d, 0x01, 0x4c, 0x84, 0xf3, 0x50, 0x56, 0x4f, 0x3a, 0xe4, 0xc0,
            0x24, 0xbf, 0x35, 0xf6, 0xf5, 0x8b, 0x3f, 0x20, 0x55, 0x98, 0x91, 0x05, 0x4d, 0xee,
            0x46, 0x95, 0x44, 0x6d, 0x06, 0x33, 0x42, 0x1f, 0x9f, 0x84, 0x91, 0xe7, 0xc5, 0x9f,
            0x04, 0x11, 0xde, 0xcf, 0xa5, 0x07, 0x5f, 0x27, 0xdd, 0xc0, 0xac, 0xb1, 0xa7, 0x98,
            0x9d, 0x6d, 0x79, 0x00, 0x70, 0x33, 0xbf, 0x4e, 0x16, 0x23, 0x57, 0xf5, 0xc7, 0x88,
            0x82, 0xd1, 0xc6, 0xa3, 0xb4, 0x0b, 0x29,
        ];
        const LICENSE_ERROR_4_1_11: [u8; 42] = [
            0x03, 0x00, 0x00, 0x2a, 0x02, 0xf0, 0x80, 0x68, 0x00, 0x01, 0x03, 0xeb, 0x70, 0x1c,
            0x88, 0x02, 0x02, 0x03, 0x8d, 0x43, 0x9a, 0xab, 0xd5, 0x2a, 0x31, 0x39, 0x62, 0x4d,
            0xc1, 0xec, 0x0d, 0x99, 0x88, 0xe6, 0xda, 0xab, 0x2c, 0x02, 0x72, 0x4d, 0x49, 0x90,
        ];

        fn mcs_payload(frame: &[u8]) -> &[u8] {
            x224::decode_data(tpkt::decode(frame).unwrap()).unwrap()
        }

        #[test]
        fn the_4_1_3_connect_initial_decodes_to_the_client_blocks_its_annotation_names() {
            let channel = |name, options| ChannelDef::new(name, options).unwrap();
            let expected = ClientGccBlocks {
                core: ClientCoreData {
                    version: 0x0008_0004,
                    desktop_width: 1280,
                    desktop_height: 1024,
                    keyboard_layout: 0x409,
                    client_build: 3790,
                    // The annotation says ELTONS-TEST2; the dump's bytes spell ELTONS-DEV2.
                    client_name: "ELTONS-DEV2".to_string(),
                    keyboard_type: 4,
                    keyboard_subtype: 0,
                    keyboard_functional_keys_count: 12,
                    ime_file_name: String::new(),
                    post_beta2_color_depth: 0xca01,
                    client_product_id: 1,
                    serial_number: 0,
                    high_color_depth: 24,
                    supported_color_depths: 0x07,
                    early_capability_flags: ClientEarlyCapabilityFlags::from_bits(0x0001),
                    dig_product_id: "69712-783-0357974-42714".to_string(),
                    connection_type: 0,
                    server_selected_protocol: SecurityProtocol::from_bits(0),
                    dpi: None,
                },
                // 0x0D: REDIRECTION_SUPPORTED and redirection version 4; no session id asked.
                cluster: Some(ClientClusterData {
                    flags: ClusterFlags::from_bits(0x0000_000d),
                    redirected_session_id: 0,
                }),
                security: ClientSecurityData {
                    encryption_methods: 0x1b,
                    ext_encryption_methods: 0,
                },
                network: ClientNetworkData {
                    channels: vec![
                        channel("rdpdr", 0x8080_0000),
                        channel("cliprdr", 0xc0a0_0000),
                        channel("rdpsnd", 0xc000_0000),
                    ],
                },
                monitor: None,
                message_channel: false,
                multi_transport_flags: None,
                monitor_extended: None,
            };
            assert_eq!(
                mcs::decode_connect_initial(mcs_payload(&CONNECT_INITIAL_4_1_3)),
                Ok(expected)
            );
        }

        #[test]
        fn a_core_without_the_dpi_tail_encodes_the_4_1_3_core_block_byte_for_byte() {
            let blocks = mcs::decode_connect_initial(mcs_payload(&CONNECT_INITIAL_4_1_3)).unwrap();
            assert_eq!(blocks.core.dpi, None);
            let mut body = Vec::new();
            blocks.core.encode_into(&mut body).unwrap();
            let header = [0x01, 0xc0, 0xd8, 0x00];
            let at = CONNECT_INITIAL_4_1_3
                .windows(4)
                .position(|w| w == header)
                .expect("4.1.3 carries a 216-byte Core block");
            assert_eq!(body, CONNECT_INITIAL_4_1_3[at + 4..at + 216]);
        }

        #[test]
        fn the_4_1_3_client_blocks_re_encode_byte_for_byte() {
            let blocks = mcs::decode_connect_initial(mcs_payload(&CONNECT_INITIAL_4_1_3)).unwrap();
            let at = CONNECT_INITIAL_4_1_3
                .windows(4)
                .position(|w| w == [0x01, 0xc0, 0xd8, 0x00])
                .expect("4.1.3 carries a 216-byte Core block");
            assert_eq!(
                blocks.encode().unwrap(),
                CONNECT_INITIAL_4_1_3[at..],
                "Core, Cluster, Security and Network, in the example's order"
            );
        }

        #[test]
        fn the_4_1_10_send_data_request_carries_the_client_info_pdu() {
            let request = SendDataRequest::decode(mcs_payload(&CLIENT_INFO_4_1_10)).unwrap();
            assert_eq!(request.initiator_id, 1007);
            assert_eq!(request.channel_id, 1003);
            assert_eq!(request.user_data.len(), 412);
            assert_eq!(request.user_data, &CLIENT_INFO_4_1_10[15..]);
        }

        #[test]
        fn the_4_1_11_send_data_indication_is_what_the_encoder_writes() {
            let user_data = &LICENSE_ERROR_4_1_11[14..];
            assert_eq!(user_data.len(), 28);
            let body = mcs::encode_send_data_indication(1002, 1003, user_data).unwrap();
            assert_eq!(body, mcs_payload(&LICENSE_ERROR_4_1_11));
            assert_eq!(
                SendDataIndication::decode(&body),
                Ok(SendDataIndication {
                    initiator_id: 1002,
                    channel_id: 1003,
                    user_data,
                })
            );
        }
    }
}
