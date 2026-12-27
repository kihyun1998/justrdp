//! Dynamic virtual channel transport PDUs (MS-RDPEDYC) — the `drdynvc` static channel's
//! payload format. One byte of header packs `Cmd` (bits 4–7), `Sp` (bits 2–3, command-specific)
//! and `cbId` (bits 0–1, the ChannelId field width); the messages that exist are Capabilities
//! (0x05), Create (0x01), DataFirst (0x02), Data (0x03), Close (0x04), and the compressed data
//! (0x06/0x07, version 3 only) and soft-sync (multitransport only) variants justrdp never
//! negotiates.
//!
//! Channels are **server-created**: the server sends a Create Request naming the channel and
//! the client accepts or refuses it in the Create Response — there is no "Open" PDU and the
//! client cannot create channels (MS-RDPEDYC 1.3). Message reassembly (DataFirst + Data) is
//! stateful and lives in the session machine; this module is the pure codec.
//!
//! [`DvcMessage`] reads what a server sends and [`DvcClientMessage`] what a client sends; the
//! encoders cover both directions, the server's for a host's in-process test server (ADR-0021
//! Amendment). Data First, Data and Close have one layout in both directions.

use crate::cursor::{ReadCursor, put_ansi_nul};
use crate::error::{DecodeError, EncodeError, u32_length};

/// `Cmd` — Create Request / Create Response (MS-RDPEDYC 2.2.2.1/2.2.2.2).
pub const CMD_CREATE: u8 = 0x01;
/// `Cmd` — Data First (2.2.3.1): opens a fragmented message, carrying its total length.
pub const CMD_DATA_FIRST: u8 = 0x02;
/// `Cmd` — Data (2.2.3.2): a complete message, or a continuation after Data First.
pub const CMD_DATA: u8 = 0x03;
/// `Cmd` — Close (2.2.4), either direction.
pub const CMD_CLOSE: u8 = 0x04;
/// `Cmd` — Capabilities Request (server→client) / Response (client→server) (2.2.1).
pub const CMD_CAPABILITIES: u8 = 0x05;
/// `Cmd` — Data First Compressed (2.2.3.3); only valid between two version-3 managers.
pub const CMD_DATA_FIRST_COMPRESSED: u8 = 0x06;
/// `Cmd` — Data Compressed (2.2.3.4); only valid between two version-3 managers.
pub const CMD_DATA_COMPRESSED: u8 = 0x07;

/// The largest data block carried by a single Data / Data First PDU; longer messages are
/// fragmented (MS-RDPEDYC 3.1.5.1.2). With the worst-case 9-byte DVC header (a Data First with a
/// 4-byte channel id and a 4-byte length) a PDU stays within one SVC chunk's 1600 data bytes.
pub const MAX_DATA_CHUNK: usize = 1590;

/// The capabilities version justrdp answers with, capped at the server's offer: 2, the highest
/// that invites no message justrdp does not handle (version 3 adds compressed data, MS-RDPEDYC
/// 1.7).
pub const CAPS_VERSION: u16 = 2;

/// One decoded drdynvc message (the server→client direction plus the fields shared by both).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DvcMessage<'a> {
    /// Capabilities Request: the server's maximum supported version.
    CapabilitiesRequest {
        /// `Version` (1, 2 or 3); version 2/3 priority-charge fields are ignored.
        version: u16,
    },
    /// Create Request: the server asks to open `name` as channel `channel_id`.
    CreateRequest {
        /// The server-assigned dynamic channel ID.
        channel_id: u32,
        /// The channel name (bytes before the terminating NUL).
        name: &'a str,
    },
    /// Data First: opens a message of `total_length` bytes; `data` is its first fragment.
    DataFirst {
        /// The dynamic channel the message belongs to.
        channel_id: u32,
        /// The complete message length across all fragments.
        total_length: u32,
        /// The first fragment.
        data: &'a [u8],
    },
    /// Data: a complete message (no Data First in flight) or the next fragment of one.
    Data {
        /// The dynamic channel the data belongs to.
        channel_id: u32,
        /// The payload bytes.
        data: &'a [u8],
    },
    /// Close: the peer is closing `channel_id`.
    Close {
        /// The dynamic channel being closed.
        channel_id: u32,
    },
    /// A command justrdp never negotiates (compressed data, soft-sync) or does not know. The
    /// session machine refuses the compressed pair (ADR-0009 §1) and skips the rest
    /// (ADR-0009).
    Unsupported {
        /// The header's `Cmd` value.
        cmd: u8,
    },
}

/// One decoded drdynvc message a client sends, for a host's test server (ADR-0021 Amendment).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DvcClientMessage<'a> {
    /// Capabilities Response (MS-RDPEDYC 2.2.1.2): the version the client chose.
    CapabilitiesResponse {
        /// `Version` (1, 2 or 3).
        version: u16,
    },
    /// Create Response (2.2.2.2): the client's answer to a Create Request.
    CreateResponse {
        /// The channel the server asked to open.
        channel_id: u32,
        /// `CreationStatus`, an HRESULT: zero accepts the channel, a negative value refuses it.
        creation_status: u32,
    },
    /// Data First: opens a message of `total_length` bytes; `data` is its first fragment.
    DataFirst {
        /// The dynamic channel the message belongs to.
        channel_id: u32,
        /// The complete message length across all fragments.
        total_length: u32,
        /// The first fragment.
        data: &'a [u8],
    },
    /// Data: a complete message (no Data First in flight) or the next fragment of one.
    Data {
        /// The dynamic channel the data belongs to.
        channel_id: u32,
        /// The payload bytes.
        data: &'a [u8],
    },
    /// Close: the client is closing `channel_id`.
    Close {
        /// The dynamic channel being closed.
        channel_id: u32,
    },
    /// A command this decoder does not read (compressed data, soft-sync) or does not know.
    Unsupported {
        /// The header's `Cmd` value.
        cmd: u8,
    },
}

/// What a server's Capabilities Request offers (MS-RDPEDYC 2.2.1.1): the version, and for
/// versions 2 and 3 the four `PriorityCharge` fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapsRequest {
    /// `DYNVC_CAPS_VERSION1`: no priority charges.
    Version1,
    /// `DYNVC_CAPS_VERSION2`.
    Version2 {
        /// `PriorityCharge0` to `PriorityCharge3`.
        priority_charges: [u16; 4],
    },
    /// `DYNVC_CAPS_VERSION3`: version 2 plus compressed data.
    Version3 {
        /// `PriorityCharge0` to `PriorityCharge3`.
        priority_charges: [u16; 4],
    },
}

impl CapsRequest {
    /// The `Version` field this request writes.
    pub fn version(self) -> u16 {
        match self {
            Self::Version1 => 1,
            Self::Version2 { .. } => 2,
            Self::Version3 { .. } => 3,
        }
    }
}

/// Read a `cbId`/`Sp`-coded variable-width integer: 0 → u8, 1 → u16 LE, 2 → u32 LE.
fn read_var(cur: &mut ReadCursor<'_>, code: u8, field: &'static str) -> Result<u32, DecodeError> {
    match code {
        0 => Ok(u32::from(cur.read_u8()?)),
        1 => Ok(u32::from(cur.read_u16_le()?)),
        2 => cur.read_u32_le(),
        _ => Err(DecodeError::InvalidField {
            field,
            reason: "field-width code 3 is invalid (MS-RDPEDYC 2.2)",
        }),
    }
}

/// The minimal `cbId`/`Sp` width code for `value`, and the encoder for it.
fn push_var(out: &mut Vec<u8>, value: u32) -> u8 {
    if let Ok(value) = u8::try_from(value) {
        out.push(value);
        0
    } else if let Ok(value) = u16::try_from(value) {
        out.extend_from_slice(&value.to_le_bytes());
        1
    } else {
        out.extend_from_slice(&value.to_le_bytes());
        2
    }
}

fn split_header(pdu: &[u8]) -> Result<(u8, u8, u8, ReadCursor<'_>), DecodeError> {
    let mut cur = ReadCursor::new(pdu, "drdynvc pdu");
    let header = cur.read_u8()?;
    Ok((header >> 4, (header >> 2) & 0x03, header & 0x03, cur))
}

enum Shared<'a> {
    DataFirst {
        channel_id: u32,
        total_length: u32,
        data: &'a [u8],
    },
    Data {
        channel_id: u32,
        data: &'a [u8],
    },
    Close {
        channel_id: u32,
    },
    Other(u8),
}

fn decode_shared<'a>(
    cmd: u8,
    sp: u8,
    cb_id: u8,
    cur: &mut ReadCursor<'a>,
) -> Result<Shared<'a>, DecodeError> {
    Ok(match cmd {
        CMD_DATA_FIRST => {
            let channel_id = read_var(cur, cb_id, "DYNVC_DATA_FIRST.ChannelId")?;
            let total_length = read_var(cur, sp, "DYNVC_DATA_FIRST.Length")?;
            let data = cur.read_slice(cur.remaining())?;
            Shared::DataFirst {
                channel_id,
                total_length,
                data,
            }
        }
        CMD_DATA => {
            let channel_id = read_var(cur, cb_id, "DYNVC_DATA.ChannelId")?;
            let data = cur.read_slice(cur.remaining())?;
            Shared::Data { channel_id, data }
        }
        CMD_CLOSE => Shared::Close {
            channel_id: read_var(cur, cb_id, "DYNVC_CLOSE.ChannelId")?,
        },
        cmd => Shared::Other(cmd),
    })
}

impl<'a> DvcMessage<'a> {
    /// Decode one complete (SVC-reassembled) drdynvc PDU.
    pub fn decode(pdu: &'a [u8]) -> Result<Self, DecodeError> {
        let (cmd, sp, cb_id, mut cur) = split_header(pdu)?;
        match cmd {
            CMD_CAPABILITIES => {
                cur.read_u8()?; // Pad
                let version = cur.read_u16_le()?;
                // Version 2/3 append four priority-charge u16s, which are not decoded.
                Ok(DvcMessage::CapabilitiesRequest { version })
            }
            CMD_CREATE => {
                let channel_id = read_var(&mut cur, cb_id, "DYNVC_CREATE_REQ.ChannelId")?;
                let rest = cur.read_slice(cur.remaining())?;
                let name_bytes = rest.split(|&b| b == 0).next().unwrap_or(rest);
                let name =
                    core::str::from_utf8(name_bytes).map_err(|_| DecodeError::InvalidField {
                        field: "DYNVC_CREATE_REQ.ChannelName",
                        reason: "channel name is not valid UTF-8",
                    })?;
                Ok(DvcMessage::CreateRequest { channel_id, name })
            }
            cmd => Ok(match decode_shared(cmd, sp, cb_id, &mut cur)? {
                Shared::DataFirst {
                    channel_id,
                    total_length,
                    data,
                } => DvcMessage::DataFirst {
                    channel_id,
                    total_length,
                    data,
                },
                Shared::Data { channel_id, data } => DvcMessage::Data { channel_id, data },
                Shared::Close { channel_id } => DvcMessage::Close { channel_id },
                Shared::Other(cmd) => DvcMessage::Unsupported { cmd },
            }),
        }
    }
}

impl<'a> DvcClientMessage<'a> {
    /// Decode one complete (SVC-reassembled) drdynvc PDU a client sent.
    pub fn decode(pdu: &'a [u8]) -> Result<Self, DecodeError> {
        let (cmd, sp, cb_id, mut cur) = split_header(pdu)?;
        match cmd {
            CMD_CAPABILITIES => {
                let _pad = cur.read_u8()?;
                Ok(DvcClientMessage::CapabilitiesResponse {
                    version: cur.read_u16_le()?,
                })
            }
            CMD_CREATE => Ok(DvcClientMessage::CreateResponse {
                channel_id: read_var(&mut cur, cb_id, "DYNVC_CREATE_RSP.ChannelId")?,
                creation_status: cur.read_u32_le()?,
            }),
            cmd => Ok(match decode_shared(cmd, sp, cb_id, &mut cur)? {
                Shared::DataFirst {
                    channel_id,
                    total_length,
                    data,
                } => DvcClientMessage::DataFirst {
                    channel_id,
                    total_length,
                    data,
                },
                Shared::Data { channel_id, data } => DvcClientMessage::Data { channel_id, data },
                Shared::Close { channel_id } => DvcClientMessage::Close { channel_id },
                Shared::Other(cmd) => DvcClientMessage::Unsupported { cmd },
            }),
        }
    }
}

/// Encode the server's Capabilities Request (server→client, MS-RDPEDYC 2.2.1.1).
pub fn encode_capabilities_request(request: CapsRequest) -> Vec<u8> {
    let mut out = vec![CMD_CAPABILITIES << 4, 0x00];
    out.extend_from_slice(&request.version().to_le_bytes());
    if let CapsRequest::Version2 { priority_charges } | CapsRequest::Version3 { priority_charges } =
        request
    {
        for charge in priority_charges {
            out.extend_from_slice(&charge.to_le_bytes());
        }
    }
    out
}

/// Encode the server's Create Request (server→client, 2.2.2.1) opening `name` as
/// `channel_id`, with `Pri` zero.
///
/// Refused with [`EncodeError::InvalidField`] when `name` holds U+0000, which the decoder reads
/// as the name's end.
pub fn encode_create_request(channel_id: u32, name: &str) -> Result<Vec<u8>, EncodeError> {
    let mut out = Vec::with_capacity(1 + 4 + name.len() + 1);
    out.push(0);
    let cb_id = push_var(&mut out, channel_id);
    put_ansi_nul(&mut out, "DYNVC_CREATE_REQ.ChannelName", name)?;
    out[0] = (CMD_CREATE << 4) | cb_id;
    Ok(out)
}

/// Encode the Capabilities Response (client→server, MS-RDPEDYC 2.2.1.2).
pub fn encode_capabilities_response(version: u16) -> Vec<u8> {
    let mut out = vec![CMD_CAPABILITIES << 4, 0x00];
    out.extend_from_slice(&version.to_le_bytes());
    out
}

/// Encode the Create Response (client→server, 2.2.2.2). `creation_status` is an HRESULT:
/// zero accepts the channel, a negative value (high bit set) refuses it.
pub fn encode_create_response(channel_id: u32, creation_status: u32) -> Vec<u8> {
    let mut body = Vec::with_capacity(8);
    let cb_id = push_var(&mut body, channel_id);
    let mut out = Vec::with_capacity(1 + body.len() + 4);
    out.push((CMD_CREATE << 4) | cb_id);
    out.extend_from_slice(&body);
    out.extend_from_slice(&creation_status.to_le_bytes());
    out
}

/// Encode the Close PDU (client→server, 2.2.4).
pub fn encode_close(channel_id: u32) -> Vec<u8> {
    let mut body = Vec::with_capacity(4);
    let cb_id = push_var(&mut body, channel_id);
    let mut out = Vec::with_capacity(1 + body.len());
    out.push((CMD_CLOSE << 4) | cb_id);
    out.extend_from_slice(&body);
    out
}

/// Encode `message` as Data / Data First (+ Data) PDUs, fragmenting at [`MAX_DATA_CHUNK`]
/// per MS-RDPEDYC 3.1.5.1.2. Each returned PDU still needs SVC chunking + MCS wrapping.
///
/// Refused with [`EncodeError::TooLong`] when `message` is longer than `u32::MAX` bytes, which
/// Data First's 32-bit `Length` (2.2.3.1) cannot announce.
pub fn encode_data(channel_id: u32, message: &[u8]) -> Result<Vec<Vec<u8>>, EncodeError> {
    if message.len() <= MAX_DATA_CHUNK {
        let mut body = Vec::with_capacity(4);
        let cb_id = push_var(&mut body, channel_id);
        let mut out = Vec::with_capacity(1 + body.len() + message.len());
        out.push((CMD_DATA << 4) | cb_id);
        out.extend_from_slice(&body);
        out.extend_from_slice(message);
        return Ok(vec![out]);
    }
    let total_length = data_first_length(message.len())?;
    let mut pdus = Vec::new();
    let mut chunks = message.chunks(MAX_DATA_CHUNK);
    let first = chunks.next().expect("message is longer than one chunk");
    let mut id_bytes = Vec::with_capacity(4);
    let cb_id = push_var(&mut id_bytes, channel_id);
    let mut len_bytes = Vec::with_capacity(4);
    let sp = push_var(&mut len_bytes, total_length);
    let mut out = Vec::with_capacity(1 + id_bytes.len() + len_bytes.len() + first.len());
    out.push((CMD_DATA_FIRST << 4) | (sp << 2) | cb_id);
    out.extend_from_slice(&id_bytes);
    out.extend_from_slice(&len_bytes);
    out.extend_from_slice(first);
    pdus.push(out);
    for chunk in chunks {
        let mut out = Vec::with_capacity(1 + id_bytes.len() + chunk.len());
        out.push((CMD_DATA << 4) | cb_id);
        out.extend_from_slice(&id_bytes);
        out.extend_from_slice(chunk);
        pdus.push(out);
    }
    Ok(pdus)
}

fn data_first_length(len: usize) -> Result<u32, EncodeError> {
    u32_length("DYNVC_DATA_FIRST.Length", len)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        // ADR-0008 / issue #97 — the no-panic robustness property for a server-controlled PDU
        // parser, added with this module's fuzz target (#200). `DvcMessage::decode` splits a
        // DRDYNVC PDU whose command nibble selects the layout and whose `cbId`/`Len` fields size
        // the fields that follow — a variable-width header where the widths themselves come off
        // the wire, and the layer EGFX rides. Malformed bytes must surface as a typed
        // `DecodeError`, never a panic / overflow / OOB. Reaching the end without unwinding IS the
        // assertion.
        #![proptest_config(ProptestConfig::with_cases(2048))]
        #[test]
        fn decode_never_panics_on_arbitrary_input(
            pdu in proptest::collection::vec(any::<u8>(), 0..=512),
        ) {
            let _ = DvcMessage::decode(&pdu);
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(2048))]
        #[test]
        fn client_decode_never_panics_on_arbitrary_input(
            cmd in prop_oneof![
                Just(CMD_CREATE), Just(CMD_DATA_FIRST), Just(CMD_DATA), Just(CMD_CLOSE),
                Just(CMD_CAPABILITIES), 0u8..16,
            ],
            sp in 0u8..4,
            cb_id in 0u8..4,
            rest in proptest::collection::vec(any::<u8>(), 0..=64),
        ) {
            let mut pdu = vec![(cmd << 4) | (sp << 2) | cb_id];
            pdu.extend_from_slice(&rest);
            let _ = DvcClientMessage::decode(&pdu);
            let _ = DvcClientMessage::decode(&rest);
        }

        #[test]
        fn capabilities_request_round_trips(
            charges in any::<[u16; 4]>(),
            which in 1u16..=3,
        ) {
            let request = match which {
                1 => CapsRequest::Version1,
                2 => CapsRequest::Version2 { priority_charges: charges },
                _ => CapsRequest::Version3 { priority_charges: charges },
            };
            let pdu = encode_capabilities_request(request);
            prop_assert_eq!(
                DvcMessage::decode(&pdu).unwrap(),
                DvcMessage::CapabilitiesRequest { version: which }
            );
        }

        #[test]
        fn create_request_round_trips(
            channel_id in prop_oneof![Just(0u32), Just(0xFF), Just(0x100), Just(0xFFFF),
                Just(0x1_0000), any::<u32>()],
            name in "[^\u{0}]{0,48}",
        ) {
            let pdu = encode_create_request(channel_id, &name).unwrap();
            prop_assert_eq!(
                DvcMessage::decode(&pdu).unwrap(),
                DvcMessage::CreateRequest { channel_id, name: &name }
            );
        }

        #[test]
        fn what_a_client_sends_round_trips(
            channel_id in prop_oneof![Just(7u32), Just(0x1234), Just(0x0102_0304), any::<u32>()],
            version in any::<u16>(),
            creation_status in any::<u32>(),
            len in prop_oneof![0usize..8, Just(MAX_DATA_CHUNK), Just(MAX_DATA_CHUNK + 1), 0usize..5000],
        ) {
            let caps = encode_capabilities_response(version);
            prop_assert_eq!(
                DvcClientMessage::decode(&caps).unwrap(),
                DvcClientMessage::CapabilitiesResponse { version }
            );
            let create = encode_create_response(channel_id, creation_status);
            prop_assert_eq!(
                DvcClientMessage::decode(&create).unwrap(),
                DvcClientMessage::CreateResponse { channel_id, creation_status }
            );
            let close = encode_close(channel_id);
            prop_assert_eq!(
                DvcClientMessage::decode(&close).unwrap(),
                DvcClientMessage::Close { channel_id }
            );
            let message: Vec<u8> = (0..len).map(|i| i as u8).collect();
            let pdus = encode_data(channel_id, &message).unwrap();
            let mut reassembled = Vec::new();
            for (i, pdu) in pdus.iter().enumerate() {
                match DvcClientMessage::decode(pdu).unwrap() {
                    DvcClientMessage::DataFirst { channel_id: id, total_length, data } => {
                        prop_assert_eq!((i, id, total_length as usize), (0, channel_id, len));
                        reassembled.extend_from_slice(data);
                    }
                    DvcClientMessage::Data { channel_id: id, data } => {
                        prop_assert_eq!(id, channel_id);
                        reassembled.extend_from_slice(data);
                    }
                    other => prop_assert!(false, "unexpected {:?}", other),
                }
            }
            prop_assert_eq!(reassembled, message);
        }
    }

    #[test]
    fn capabilities_request_wire_shape() {
        assert_eq!(
            encode_capabilities_request(CapsRequest::Version1),
            vec![0x50, 0x00, 0x01, 0x00]
        );
        assert_eq!(
            encode_capabilities_request(CapsRequest::Version3 {
                priority_charges: [0x0201, 0x0403, 0x0605, 0x0807],
            }),
            vec![0x50, 0x00, 0x03, 0x00, 1, 2, 3, 4, 5, 6, 7, 8]
        );
    }

    #[test]
    fn create_request_wire_shape_and_nul_refusal() {
        assert_eq!(
            encode_create_request(7, "ab").unwrap(),
            vec![0x10, 0x07, b'a', b'b', 0x00]
        );
        let wide = encode_create_request(0x0102_0304, "x").unwrap();
        assert_eq!(wide, vec![0x12, 0x04, 0x03, 0x02, 0x01, b'x', 0x00]);
        assert_eq!(
            encode_create_request(7, "a\0b"),
            Err(EncodeError::InvalidField {
                field: "DYNVC_CREATE_REQ.ChannelName",
                reason: crate::cursor::HOLDS_NUL,
            })
        );
    }

    #[test]
    fn client_capabilities_and_create_responses_are_typed_errors_when_truncated() {
        assert!(DvcClientMessage::decode(&[]).is_err());
        assert!(DvcClientMessage::decode(&[0x50, 0x00, 0x02]).is_err());
        assert!(DvcClientMessage::decode(&[0x10, 0x07, 0x00, 0x00, 0x00]).is_err());
        assert!(DvcClientMessage::decode(&[0x13, 0x07, 0x00, 0x00, 0x00, 0x00]).is_err());
        assert_eq!(
            DvcClientMessage::decode(&[0x60, 0x01]).unwrap(),
            DvcClientMessage::Unsupported { cmd: 0x06 }
        );
    }

    #[test]
    fn capabilities_request_decodes_all_versions() {
        // Version 1: header, pad, version. Versions 2/3 trail priority charges (ignored).
        for (version, trailer) in [(1u16, &[][..]), (2, &[0u8; 8][..]), (3, &[0u8; 8][..])] {
            let mut pdu = vec![0x50, 0x00];
            pdu.extend_from_slice(&version.to_le_bytes());
            pdu.extend_from_slice(trailer);
            assert_eq!(
                DvcMessage::decode(&pdu).unwrap(),
                DvcMessage::CapabilitiesRequest { version }
            );
        }
    }

    #[test]
    fn capabilities_response_wire_shape() {
        assert_eq!(
            encode_capabilities_response(1),
            vec![0x50, 0x00, 0x01, 0x00]
        );
    }

    #[test]
    fn create_request_decodes_id_and_name() {
        let mut pdu = vec![0x10, 0x07]; // cbId=0 (1-byte id), channel 7
        pdu.extend_from_slice(b"Microsoft::Windows::RDS::DisplayControl\0");
        assert_eq!(
            DvcMessage::decode(&pdu).unwrap(),
            DvcMessage::CreateRequest {
                channel_id: 7,
                name: "Microsoft::Windows::RDS::DisplayControl",
            }
        );
        // A two-byte channel id (cbId=1).
        let mut pdu = vec![0x11];
        pdu.extend_from_slice(&0x1234u16.to_le_bytes());
        pdu.extend_from_slice(b"x\0");
        assert!(matches!(
            DvcMessage::decode(&pdu).unwrap(),
            DvcMessage::CreateRequest {
                channel_id: 0x1234,
                name: "x"
            }
        ));
    }

    #[test]
    fn create_response_encodes_status() {
        assert_eq!(
            encode_create_response(7, 0),
            vec![0x10, 0x07, 0x00, 0x00, 0x00, 0x00]
        );
        let refused = encode_create_response(0x1234, 0x8000_4005);
        assert_eq!(refused[0], 0x11); // cbId=1
        assert_eq!(&refused[1..3], &0x1234u16.to_le_bytes());
        assert_eq!(&refused[3..7], &0x8000_4005u32.to_le_bytes());
    }

    #[test]
    fn small_data_is_one_data_pdu() {
        let pdus = encode_data(3, &[0xAA, 0xBB]).unwrap();
        assert_eq!(pdus, vec![vec![0x30, 0x03, 0xAA, 0xBB]]);
        assert_eq!(
            DvcMessage::decode(&pdus[0]).unwrap(),
            DvcMessage::Data {
                channel_id: 3,
                data: &[0xAA, 0xBB],
            }
        );
    }

    proptest! {
        /// Every PDU a host message is fragmented into rides one SVC chunk: a DVC PDU split
        /// across two chunks is what Windows 11 refuses (`ERRINFO_VCDECODINGERROR`) or drops
        /// (#404).
        #[test]
        fn every_fragment_fits_one_svc_chunk(
            len in 0usize..12_000,
            channel_id in prop_oneof![Just(1u32), Just(0x1234), Just(0x0102_0304)],
        ) {
            let message = vec![0x5Au8; len];
            for pdu in encode_data(channel_id, &message).unwrap() {
                prop_assert_eq!(crate::svc::encode_chunks(&pdu).unwrap().len(), 1, "{} bytes", pdu.len());
            }
        }
    }

    /// The worst-case header: a 4-byte channel id and a Data First whose length needs 4 bytes.
    #[test]
    fn the_widest_data_first_still_fits_one_svc_chunk() {
        let message = vec![0x5Au8; 70_000];
        let pdus = encode_data(0x0102_0304, &message).unwrap();
        assert_eq!(pdus[0].len(), 1 + 4 + 4 + MAX_DATA_CHUNK);
        for pdu in &pdus {
            assert_eq!(crate::svc::encode_chunks(pdu).unwrap().len(), 1);
        }
    }

    #[test]
    fn a_message_data_first_cannot_announce_is_refused() {
        assert_eq!(data_first_length(u32::MAX as usize), Ok(u32::MAX));
        #[cfg(target_pointer_width = "64")]
        assert_eq!(
            data_first_length(u32::MAX as usize + 1),
            Err(EncodeError::TooLong {
                field: "DYNVC_DATA_FIRST.Length",
                len: u32::MAX as usize + 1,
                max: u32::MAX as usize,
            })
        );
    }

    #[test]
    fn large_data_fragments_into_data_first_plus_data() {
        let message = vec![9u8; MAX_DATA_CHUNK * 2 + 10];
        let pdus = encode_data(3, &message).unwrap();
        assert_eq!(pdus.len(), 3);
        let DvcMessage::DataFirst {
            channel_id,
            total_length,
            data,
        } = DvcMessage::decode(&pdus[0]).unwrap()
        else {
            panic!("expected DataFirst");
        };
        assert_eq!(channel_id, 3);
        assert_eq!(total_length as usize, message.len());
        assert_eq!(data.len(), MAX_DATA_CHUNK);
        let mut reassembled = data.to_vec();
        for pdu in &pdus[1..] {
            let DvcMessage::Data {
                channel_id: 3,
                data,
            } = DvcMessage::decode(pdu).unwrap()
            else {
                panic!("expected Data on channel 3");
            };
            assert!(data.len() <= MAX_DATA_CHUNK);
            reassembled.extend_from_slice(data);
        }
        assert_eq!(reassembled, message);
    }

    #[test]
    fn close_round_trips() {
        let pdu = encode_close(0x0001_0000); // forces the 4-byte id form
        assert_eq!(pdu[0], 0x42); // Cmd=4, cbId=2
        assert_eq!(
            DvcMessage::decode(&pdu).unwrap(),
            DvcMessage::Close {
                channel_id: 0x0001_0000,
            }
        );
    }

    #[test]
    fn compressed_and_soft_sync_commands_surface_as_unsupported() {
        for cmd in [0x06u8, 0x07, 0x08, 0x09, 0x0F] {
            assert_eq!(
                DvcMessage::decode(&[cmd << 4, 0x01]).unwrap(),
                DvcMessage::Unsupported { cmd }
            );
        }
    }

    #[test]
    fn truncated_pdus_are_typed_errors() {
        assert!(DvcMessage::decode(&[]).is_err());
        assert!(DvcMessage::decode(&[0x12]).is_err()); // create, 2-byte id, no id bytes
        assert!(DvcMessage::decode(&[0x50, 0x00]).is_err()); // caps without version
    }
}
