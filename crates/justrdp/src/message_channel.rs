//! The MCS message channel (`[MS-RDPBCGR]` 2.2.1.3.7), whose PDUs open with a basic security
//! header, under TLS too, and are named by its flags. The connect and the session read it alike.

use std::borrow::Cow;

use justrdp_pdu::DecodeError;
use justrdp_pdu::autodetect::{AutoDetectRequest, RttMeasureResponse};
use justrdp_pdu::client_info::{
    SEC_AUTODETECT_REQ, SEC_AUTODETECT_RSP, decode_basic_security_header,
    encode_basic_security_header,
};
use justrdp_pdu::cursor::ReadCursor;
use justrdp_security::standard::{StandardSecurity, StandardSecurityError};

use crate::connect::send_data_frame;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum MessageChannelError {
    Decode(DecodeError),
    StandardSecurity(StandardSecurityError),
}

impl From<DecodeError> for MessageChannelError {
    fn from(error: DecodeError) -> Self {
        Self::Decode(error)
    }
}

/// The frame that answers one server PDU, sent by `initiator` on `channel_id`. `None` for a PDU
/// that needs no answer or that the core does not read.
pub(crate) fn answer(
    user_data: &[u8],
    initiator: u16,
    channel_id: u16,
    mut security: Option<&mut StandardSecurity>,
) -> Result<Option<Vec<u8>>, MessageChannelError> {
    let (flags, body) = match security.as_deref_mut() {
        Some(security) => {
            let pdu = security
                .unprotect_slow_path(user_data)
                .map_err(MessageChannelError::StandardSecurity)?;
            (pdu.flags, Cow::Owned(pdu.payload))
        }
        None => {
            let mut cur = ReadCursor::new(user_data, "message channel pdu");
            let flags = decode_basic_security_header(&mut cur)?;
            (flags, Cow::Borrowed(cur.read_slice(cur.remaining())?))
        }
    };
    if flags & SEC_AUTODETECT_REQ == 0 {
        tracing::debug!(target: "rdp_message_channel", flags, "message channel PDU ignored");
        return Ok(None);
    }
    let request = AutoDetectRequest::decode(&mut ReadCursor::new(&body, "auto-detect request"))?;
    let sequence_number = match request {
        AutoDetectRequest::RttMeasure(request) => request.sequence_number,
        AutoDetectRequest::Other {
            sequence_number,
            request_type,
        } => {
            tracing::debug!(
                target: "rdp_autodetect",
                sequence_number,
                request_type = format_args!("{request_type:#06x}"),
                "auto-detect request ignored"
            );
            return Ok(None);
        }
    };
    tracing::debug!(target: "rdp_autodetect", sequence_number, "RTT Measure Request answered");
    let response = RttMeasureResponse { sequence_number }.encode();
    let user_data = match security {
        Some(security) => security.protect_slow_path(SEC_AUTODETECT_RSP, &response),
        None => {
            let mut out = Vec::with_capacity(4 + response.len());
            encode_basic_security_header(&mut out, SEC_AUTODETECT_RSP);
            out.extend_from_slice(&response);
            out
        }
    };
    let frame = send_data_frame(initiator, channel_id, &user_data).expect(
        "an RTT Measure Response is fixed-size, and the server assigned the user channel id, \
         decoded at or above the 1001 base",
    );
    Ok(Some(frame))
}

/// The server's RTT Measure Request with its security header, as captured from WS2019 but for the
/// sequence number and type (#770).
#[cfg(test)]
pub(crate) fn rtt_request(sequence_number: u8, request_type: [u8; 2]) -> [u8; 10] {
    let [t0, t1] = request_type;
    [0x00, 0x10, 0, 0, 0x06, 0x00, sequence_number, 0, t0, t1]
}

/// A Heartbeat PDU with its security header (`[MS-RDPBCGR]` 2.2.16.1).
#[cfg(test)]
pub(crate) const HEARTBEAT: [u8; 8] = [0x00, 0x40, 0, 0, 0, 1, 8, 8];

/// The answer to an RTT Measure Request as FreeRDP 3.33.1 sent it to WS2019 (#770), but for the
/// user, the channel and the sequence number: a Send Data Request on the message channel,
/// `SEC_AUTODETECT_RSP`, and the RTT Measure Response.
#[cfg(test)]
pub(crate) fn rtt_answer_frame(user: u16, channel_id: u16, sequence_number: u8) -> Vec<u8> {
    let [u0, u1] = (user - 1001).to_be_bytes();
    let [c0, c1] = channel_id.to_be_bytes();
    let tpkt_and_x224 = [0x03, 0x00, 0x00, 0x18, 0x02, 0xF0, 0x80];
    let send_data_request = [0x64, u0, u1, c0, c1, 0x70, 0x0A];
    let security_header = [0x00, 0x20, 0x00, 0x00];
    let response = [0x06, 0x01, sequence_number, 0x00, 0x00, 0x00];
    [
        &tpkt_and_x224[..],
        &send_data_request,
        &security_header,
        &response,
    ]
    .concat()
}

/// A cut security header, a cut request, and an RTT Measure Request whose `headerLength` is not 6,
/// each with the error it decodes to.
#[cfg(test)]
pub(crate) fn malformed_pdus() -> [(&'static [u8], DecodeError); 3] {
    [
        (
            &[0x00, 0x10, 0],
            DecodeError::NotEnoughBytes {
                context: "message channel pdu",
                needed: 2,
                got: 1,
            },
        ),
        (
            &[0x00, 0x10, 0, 0, 0x06, 0x00, 1, 0, 0x01],
            DecodeError::NotEnoughBytes {
                context: "auto-detect request",
                needed: 2,
                got: 1,
            },
        ),
        (
            &[0x00, 0x10, 0, 0, 0x08, 0x00, 1, 0, 0x01, 0x00],
            DecodeError::InvalidField {
                field: "headerLength",
                reason: "not 6 on an RTT measure PDU",
            },
        ),
    ]
}
