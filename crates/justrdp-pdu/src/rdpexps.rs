//! Easy Print PDUs (MS-RDPEXPS): the Printer Driver Interface (2.2.4), which the server speaks to
//! the client on one dynamic channel [`CHANNEL_NAME`] for each printer that takes XPS. Every message
//! opens with the shared header (2.2.1), whose `FunctionId` only a request carries; multi-byte
//! fields are little-endian.
//!
//! The Printer Ticket Interface (2.2.3) shares the header and runs on [`TICKET_CHANNEL_NAME`].

use crate::cursor::ReadCursor;
use crate::error::{DecodeError, EncodeError, u16_length, u32_length};

/// The Printer Driver Interface's dynamic channel name (2.1).
pub const CHANNEL_NAME: &str = "XPSRD";
/// The Printer Ticket Interface's dynamic channel name (2.1).
pub const TICKET_CHANNEL_NAME: &str = "TSVCTKT";

/// The interface ID of the interface a channel is opened for (2.2.1).
pub const DEFAULT_INTERFACE_ID: u32 = 0;

/// `RIMCALL_RELEASE`, Interface Release (2.2.2.2).
pub const RIMCALL_RELEASE: u32 = 0x0000_0001;
/// `RIMCALL_QUERYINTERFACE`, Interface Query (2.2.2.1.1).
pub const RIMCALL_QUERYINTERFACE: u32 = 0x0000_0002;
/// `INIT_PRINTER_REQ`, Initialize Printer (2.2.4.1.1).
pub const INIT_PRINTER_REQ: u32 = 0x0000_0100;
/// `GET_ALL_DEV_CAPS_REQ`, Get All Dev Caps (2.2.4.2.1).
pub const GET_ALL_DEV_CAPS_REQ: u32 = 0x0000_0101;
/// `CONVERT_DEVMODE_REQ`, Convert Devmode (2.2.4.2.3).
pub const CONVERT_DEVMODE_REQ: u32 = 0x0000_0102;
/// `GET_DEVICE_CAP_REQ`, Get Device Capability (2.2.4.2.5).
pub const GET_DEVICE_CAP_REQ: u32 = 0x0000_0104;
/// `DOC_PROPERTIES_REQ`, Document Properties (2.2.4.2.7).
pub const DOC_PROPERTIES_REQ: u32 = 0x0000_0105;
/// `ASYNC_DOC_PROPS_REQ`, Async Document Properties (2.2.4.3.2.1).
pub const ASYNC_DOC_PROPS_REQ: u32 = 0x0000_0106;
/// `ASYNC_PRINTER_PROPS_REQ`, Async Printer Properties (2.2.4.3.1.1).
pub const ASYNC_PRINTER_PROPS_REQ: u32 = 0x0000_0107;
/// `CANCEL_ASYNC_DOC_PROPS_REQ`, Cancel Async Document Properties (2.2.4.3.2.5).
pub const CANCEL_ASYNC_DOC_PROPS_REQ: u32 = 0x0000_0109;
/// `CANCEL_ASYNC_PRINTER_PROPS_REQ`, Cancel Async Printer Properties (2.2.4.3.1.5).
pub const CANCEL_ASYNC_PRINTER_PROPS_REQ: u32 = 0x0000_010A;
/// `MOVE_DOC_PROPERTIES_REQ`, Move Document Properties Window (2.2.4.3.2.7).
pub const MOVE_DOC_PROPERTIES_REQ: u32 = 0x0000_010B;
/// `MXDC_GETPDEV_ADJUSTMENT_REQ`, Get Device Adjustment (2.2.4.2.9).
pub const MXDC_GETPDEV_ADJUSTMENT_REQ: u32 = 0x0000_010C;

/// The shared header of a request (2.2.1). A reply repeats the first two fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequestHeader {
    /// `InterfaceId`.
    pub interface_id: u32,
    /// `MessageId`, which the reply repeats.
    pub message_id: u32,
    /// `FunctionId`.
    pub function_id: u32,
}

impl RequestHeader {
    /// Split one complete channel message into its header and its payload.
    pub fn decode(message: &[u8]) -> Result<(Self, &[u8]), DecodeError> {
        let mut cur = ReadCursor::new(message, "SHARED_MSG_HEADER");
        let header = Self {
            interface_id: cur.read_u32_le()?,
            message_id: cur.read_u32_le()?,
            function_id: cur.read_u32_le()?,
        };
        Ok((header, &message[cur.position()..]))
    }
}

/// A Convert Devmode request (2.2.4.2.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConvertDevmode {
    /// `fMode`.
    pub mode: u32,
    /// `DevmodeIn`.
    pub devmode_in: Vec<u8>,
    /// `DevmodeOut`.
    pub devmode_out: Vec<u8>,
    /// `cbProvided`: the most bytes the reply's output may hold.
    pub provided: u32,
}

/// A Get Device Capability request (2.2.4.2.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GetDeviceCapability {
    /// `DevmodeIn`.
    pub devmode: Vec<u8>,
    /// `DeviceCap`, a `DC_*` index.
    pub capability: u16,
    /// `InputBufferSize`: the most bytes the reply's output may hold.
    pub provided: u32,
}

/// A Document Properties request (2.2.4.2.7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DocumentProperties {
    /// `fMode`.
    pub mode: u32,
    /// `hServerWindow`.
    pub server_window: u64,
    /// `DevmodeIn`.
    pub devmode: Vec<u8>,
    /// `OutputDevModeSizeProvided`: the most bytes the reply's devmode may hold.
    pub provided: u32,
}

/// A Get Device Adjustment request (2.2.4.2.9).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GetDeviceAdjustment {
    /// `pDevmodeIn`.
    pub devmode: Vec<u8>,
    /// `pInBuffer`.
    pub buffer: Vec<u8>,
    /// `pInProps`.
    pub properties: Vec<PrinterProperty>,
}

/// `TSPRINTER_PROPERTY` (2.2.7), its name and value as the peer sent them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrinterProperty {
    /// `PropertyType`.
    pub property_type: u32,
    /// `pPropertyName`: UTF-16 with no terminator.
    pub name: Vec<u16>,
    /// `pPropertyValue`.
    pub value: Vec<u8>,
}

impl PrinterProperty {
    fn decode(cur: &mut ReadCursor<'_>) -> Result<Self, DecodeError> {
        let property_type = cur.read_u32_le()?;
        let (units, odd) = read_counted(cur)?.as_chunks::<2>();
        if !odd.is_empty() {
            return Err(DecodeError::InvalidField {
                field: "TSPRINTER_PROPERTY.cbPropertyName",
                reason: "is odd, and the name is UTF-16",
            });
        }
        Ok(Self {
            property_type,
            name: units.iter().copied().map(u16::from_le_bytes).collect(),
            value: read_counted(cur)?.to_vec(),
        })
    }
}

/// `TSDEVICE_CAPABILITIES` (2.2.6): what the printer driver answered for one capability.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceCapabilities {
    /// `ReturnValue`: the driver call's return value.
    pub return_value: u32,
    /// `ErrorCode`: the call's Win32 error code.
    pub error_code: u32,
    /// `Data`: the call's output.
    pub data: Vec<u8>,
}

/// What a request on the Printer Driver Interface asks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DriverRequest {
    /// Interface Release (2.2.2.2), which has no reply.
    Release,
    /// Interface Query (2.2.2.1.1).
    QueryInterface {
        /// `NewInterfaceGUID`, as sent.
        guid: [u8; 16],
    },
    /// Initialize Printer (2.2.4.1.1).
    InitializePrinter {
        /// `ClientPrinterId`: the device ID the printer was announced with.
        client_printer_id: u32,
    },
    /// Get All Dev Caps (2.2.4.2.1).
    GetAllDeviceCapabilities,
    /// Convert Devmode (2.2.4.2.3).
    ConvertDevmode(ConvertDevmode),
    /// Get Device Capability (2.2.4.2.5).
    GetDeviceCapability(GetDeviceCapability),
    /// Document Properties (2.2.4.2.7).
    DocumentProperties(DocumentProperties),
    /// Get Device Adjustment (2.2.4.2.9).
    GetDeviceAdjustment(GetDeviceAdjustment),
    /// A user interface request (2.2.4.3), whose payload this decoder does not read.
    UserInterface,
    /// A `FunctionId` the interface does not define.
    Unlisted,
}

impl DriverRequest {
    /// Decode the payload of a request that names `function_id`. Bytes past the fields are
    /// ignored.
    pub fn decode(function_id: u32, payload: &[u8]) -> Result<Self, DecodeError> {
        let mut cur = ReadCursor::new(payload, "MS-RDPEXPS request");
        Ok(match function_id {
            RIMCALL_RELEASE => DriverRequest::Release,
            RIMCALL_QUERYINTERFACE => {
                let mut guid = [0; 16];
                guid.copy_from_slice(cur.read_slice(16)?);
                DriverRequest::QueryInterface { guid }
            }
            INIT_PRINTER_REQ => DriverRequest::InitializePrinter {
                client_printer_id: cur.read_u32_le()?,
            },
            GET_ALL_DEV_CAPS_REQ => DriverRequest::GetAllDeviceCapabilities,
            CONVERT_DEVMODE_REQ => DriverRequest::ConvertDevmode(ConvertDevmode {
                mode: cur.read_u32_le()?,
                devmode_in: read_counted(&mut cur)?.to_vec(),
                devmode_out: read_counted(&mut cur)?.to_vec(),
                provided: cur.read_u32_le()?,
            }),
            GET_DEVICE_CAP_REQ => DriverRequest::GetDeviceCapability(GetDeviceCapability {
                devmode: read_counted(&mut cur)?.to_vec(),
                capability: cur.read_u16_le()?,
                provided: cur.read_u32_le()?,
            }),
            DOC_PROPERTIES_REQ => DriverRequest::DocumentProperties(DocumentProperties {
                mode: cur.read_u32_le()?,
                server_window: u64::from(cur.read_u32_le()?) | u64::from(cur.read_u32_le()?) << 32,
                devmode: read_counted(&mut cur)?.to_vec(),
                provided: cur.read_u32_le()?,
            }),
            MXDC_GETPDEV_ADJUSTMENT_REQ => {
                let devmode = read_counted(&mut cur)?.to_vec();
                let buffer = read_counted(&mut cur)?.to_vec();
                let count = cur.read_u32_le()?;
                let mut properties = Vec::new();
                for _ in 0..count {
                    properties.push(PrinterProperty::decode(&mut cur)?);
                }
                DriverRequest::GetDeviceAdjustment(GetDeviceAdjustment {
                    devmode,
                    buffer,
                    properties,
                })
            }
            ASYNC_DOC_PROPS_REQ
            | ASYNC_PRINTER_PROPS_REQ
            | CANCEL_ASYNC_DOC_PROPS_REQ
            | CANCEL_ASYNC_PRINTER_PROPS_REQ
            | MOVE_DOC_PROPERTIES_REQ => DriverRequest::UserInterface,
            _ => DriverRequest::Unlisted,
        })
    }
}

/// The next field: a 32-bit byte count and that many bytes.
fn read_counted<'a>(cur: &mut ReadCursor<'a>) -> Result<&'a [u8], DecodeError> {
    let len = cur.read_u32_le()?;
    cur.read_slice(usize::try_from(len).unwrap_or(usize::MAX))
}

/// The reply that says `request` is not supported: the header alone (3.1.5.1). It is also the
/// failure version of the Query Interface Response (2.2.2.1.2).
pub fn encode_unsupported(request: &RequestHeader) -> Vec<u8> {
    let mut out = Vec::with_capacity(8);
    out.extend_from_slice(&request.interface_id.to_le_bytes());
    out.extend_from_slice(&request.message_id.to_le_bytes());
    out
}

fn put_counted(out: &mut Vec<u8>, field: &'static str, bytes: &[u8]) -> Result<(), EncodeError> {
    out.extend_from_slice(&u32_length(field, bytes.len())?.to_le_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

/// A reply that carries only a `Result`: Initialize Printer's (2.2.4.1.2) and those of the user
/// interface requests (2.2.4.3).
pub fn encode_result(request: &RequestHeader, result: u32) -> Vec<u8> {
    let mut out = encode_unsupported(request);
    out.extend_from_slice(&result.to_le_bytes());
    out
}

/// The Get All Dev Caps reply (2.2.4.2.2). Refused with [`EncodeError::TooLong`] when a
/// capability's data is longer than `numBytes` carries.
pub fn encode_all_device_capabilities(
    request: &RequestHeader,
    capabilities: &[DeviceCapabilities],
    result: u32,
) -> Result<Vec<u8>, EncodeError> {
    let mut out = encode_unsupported(request);
    let count = u32_length("GET_ALL_DEV_CAPS_RSP.numCaps", capabilities.len())?;
    out.extend_from_slice(&count.to_le_bytes());
    for capability in capabilities {
        let len = u16_length("TSDEVICE_CAPABILITIES.numBytes", capability.data.len())?;
        out.extend_from_slice(&capability.return_value.to_le_bytes());
        out.extend_from_slice(&capability.error_code.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&capability.data);
        out.extend_from_slice(&len.to_le_bytes());
    }
    out.extend_from_slice(&result.to_le_bytes());
    Ok(out)
}

/// The Convert Devmode reply (2.2.4.2.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConvertDevmodeReply {
    /// `OutputBuffer`.
    pub output: Vec<u8>,
    /// `cbNeeded`: the full length of the driver's output.
    pub needed: u32,
    /// `ReturnValue`.
    pub succeeded: bool,
    /// `ErrorCode`, a Win32 error code.
    pub error_code: u32,
    /// `Result`, an `HRESULT`.
    pub result: u32,
}

impl ConvertDevmodeReply {
    /// The reply to `request`.
    pub fn encode(&self, request: &RequestHeader) -> Result<Vec<u8>, EncodeError> {
        let mut out = encode_unsupported(request);
        put_counted(&mut out, "CONVERT_DEVMODE_RSP.OutputBuffer", &self.output)?;
        out.extend_from_slice(&self.needed.to_le_bytes());
        out.extend_from_slice(&u32::from(self.succeeded).to_le_bytes());
        out.extend_from_slice(&self.error_code.to_le_bytes());
        out.extend_from_slice(&self.result.to_le_bytes());
        Ok(out)
    }
}

/// The Get Device Capability reply (2.2.4.2.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceCapabilityReply {
    /// `ReturnValue`: the driver call's return value.
    pub return_value: u32,
    /// `OutputBuffer`.
    pub output: Vec<u8>,
    /// `Result`, an `HRESULT`.
    pub result: u32,
}

impl DeviceCapabilityReply {
    /// The reply to `request`.
    pub fn encode(&self, request: &RequestHeader) -> Result<Vec<u8>, EncodeError> {
        let mut out = encode_unsupported(request);
        out.extend_from_slice(&self.return_value.to_le_bytes());
        put_counted(&mut out, "GET_DEVICE_CAP_RSP.OutputBuffer", &self.output)?;
        out.extend_from_slice(&self.result.to_le_bytes());
        Ok(out)
    }
}

/// The Document Properties reply (2.2.4.2.8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DocumentPropertiesReply {
    /// `ReturnValue`.
    pub return_value: i32,
    /// `ErrorCode`, a Win32 error code.
    pub error_code: u32,
    /// `OutDevMode`.
    pub devmode: Vec<u8>,
    /// `Result`, an `HRESULT`.
    pub result: u32,
}

impl DocumentPropertiesReply {
    /// The reply to `request`.
    pub fn encode(&self, request: &RequestHeader) -> Result<Vec<u8>, EncodeError> {
        let mut out = encode_unsupported(request);
        out.extend_from_slice(&self.return_value.to_le_bytes());
        out.extend_from_slice(&self.error_code.to_le_bytes());
        put_counted(&mut out, "DOC_PROPERTIES_RSP.OutDevMode", &self.devmode)?;
        out.extend_from_slice(&self.result.to_le_bytes());
        Ok(out)
    }
}

/// The Get Device Adjustment reply (2.2.4.2.10).
pub fn encode_device_adjustment(
    request: &RequestHeader,
    properties: &[PrinterProperty],
    result: u32,
) -> Result<Vec<u8>, EncodeError> {
    let mut out = encode_unsupported(request);
    let count = u32_length("MXDC_GETPDEV_ADJUSTMENT_RSP.numOutProps", properties.len())?;
    out.extend_from_slice(&count.to_le_bytes());
    for property in properties {
        let name: Vec<u8> = property.name.iter().flat_map(|u| u.to_le_bytes()).collect();
        out.extend_from_slice(&property.property_type.to_le_bytes());
        put_counted(&mut out, "TSPRINTER_PROPERTY.pPropertyName", &name)?;
        put_counted(
            &mut out,
            "TSPRINTER_PROPERTY.pPropertyValue",
            &property.value,
        )?;
    }
    out.extend_from_slice(&result.to_le_bytes());
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    const HEADER: RequestHeader = RequestHeader {
        interface_id: 0,
        message_id: 0x0A0B_0C0D,
        function_id: INIT_PRINTER_REQ,
    };
    /// The first two header fields of every reply to [`HEADER`].
    const REPLY_HEADER: [u8; 8] = [0, 0, 0, 0, 0x0D, 0x0C, 0x0B, 0x0A];

    fn decode(message: &[u8]) -> Result<DriverRequest, DecodeError> {
        let (header, payload) = RequestHeader::decode(message)?;
        DriverRequest::decode(header.function_id, payload)
    }

    fn request(function_id: u8, payload: &[u8]) -> Vec<u8> {
        let mut message = vec![0, 0, 0, 0, 7, 0, 0, 0, function_id, 1, 0, 0];
        message.extend_from_slice(payload);
        message
    }

    fn reply(payload: &[u8]) -> Vec<u8> {
        [&REPLY_HEADER[..], payload].concat()
    }

    #[test]
    fn the_header_is_split_from_the_payload() {
        let message = [
            0x01, 0, 0, 0x40, 0x0D, 0x0C, 0x0B, 0x0A, 0x00, 0x01, 0, 0, 5, 0, 0, 0,
        ];
        assert_eq!(
            RequestHeader::decode(&message),
            Ok((
                RequestHeader {
                    interface_id: 0x4000_0001,
                    message_id: 0x0A0B_0C0D,
                    function_id: 0x100,
                },
                &[5u8, 0, 0, 0][..]
            ))
        );
        assert!(RequestHeader::decode(&message[..11]).is_err());
    }

    #[test]
    fn requests_without_a_buffer_decode() {
        assert_eq!(
            decode(&request(0x00, &[5, 0, 0, 1])),
            Ok(DriverRequest::InitializePrinter {
                client_printer_id: 0x0100_0005
            })
        );
        assert_eq!(
            decode(&request(0x01, &[])),
            Ok(DriverRequest::GetAllDeviceCapabilities)
        );
        assert_eq!(DriverRequest::decode(1, &[]), Ok(DriverRequest::Release));
        let guid: [u8; 16] = core::array::from_fn(|i| i as u8);
        assert_eq!(
            DriverRequest::decode(2, &guid),
            Ok(DriverRequest::QueryInterface { guid })
        );
    }

    #[test]
    fn convert_devmode_decodes() {
        let payload = [
            &[1, 0, 0, 0, 3, 0, 0, 0][..],
            b"abc",
            &[2, 0, 0, 0],
            b"de",
            &[0x34, 0x15, 0, 0],
        ]
        .concat();
        assert_eq!(
            decode(&request(0x02, &payload)),
            Ok(DriverRequest::ConvertDevmode(ConvertDevmode {
                mode: 1,
                devmode_in: b"abc".to_vec(),
                devmode_out: b"de".to_vec(),
                provided: 0x1534,
            }))
        );
    }

    #[test]
    fn get_device_capability_decodes() {
        let payload = [&[2, 0, 0, 0][..], b"dm", &[0x18, 0, 0x34, 0x15, 0, 0]].concat();
        assert_eq!(
            decode(&request(0x04, &payload)),
            Ok(DriverRequest::GetDeviceCapability(GetDeviceCapability {
                devmode: b"dm".to_vec(),
                capability: 0x18,
                provided: 0x1534,
            }))
        );
    }

    #[test]
    fn document_properties_decodes() {
        let payload = [
            &[0x0E, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 2, 0, 0, 0][..],
            b"dm",
            &[0x34, 0x15, 0, 0],
        ]
        .concat();
        assert_eq!(
            decode(&request(0x05, &payload)),
            Ok(DriverRequest::DocumentProperties(DocumentProperties {
                mode: 0x0E,
                server_window: 0x0807_0605_0403_0201,
                devmode: b"dm".to_vec(),
                provided: 0x1534,
            }))
        );
    }

    #[test]
    fn get_device_adjustment_decodes() {
        let payload = [
            &[1, 0, 0, 0][..],
            b"d",
            &[2, 0, 0, 0],
            b"in",
            &[2, 0, 0, 0],
            &[
                2, 0, 0, 0, 4, 0, 0, 0, b'n', 0, b'm', 0, 4, 0, 0, 0, 9, 8, 7, 6,
            ],
            &[0x0A, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        ]
        .concat();
        assert_eq!(
            decode(&request(0x0C, &payload)),
            Ok(DriverRequest::GetDeviceAdjustment(GetDeviceAdjustment {
                devmode: b"d".to_vec(),
                buffer: b"in".to_vec(),
                properties: vec![
                    PrinterProperty {
                        property_type: 2,
                        name: vec![u16::from(b'n'), u16::from(b'm')],
                        value: vec![9, 8, 7, 6],
                    },
                    PrinterProperty {
                        property_type: 0x0A,
                        name: Vec::new(),
                        value: Vec::new(),
                    },
                ],
            }))
        );
    }

    #[test]
    fn a_property_name_of_an_odd_length_is_an_error() {
        let payload = [
            &[0; 8][..],
            &[1, 0, 0, 0, 2, 0, 0, 0, 1, 0, 0, 0, b'n', 0, 0, 0, 0],
        ]
        .concat();
        assert!(matches!(
            decode(&request(0x0C, &payload)),
            Err(DecodeError::InvalidField { .. })
        ));
    }

    #[test]
    fn user_interface_and_unlisted_functions_are_told_apart() {
        for function_id in [0x106, 0x107, 0x109, 0x10A, 0x10B] {
            assert_eq!(
                DriverRequest::decode(function_id, &[]),
                Ok(DriverRequest::UserInterface),
                "{function_id:#x}"
            );
        }
        for function_id in [0, 3, 0xFF, 0x103, 0x108, 0x10D, 0x1_0100] {
            assert_eq!(
                DriverRequest::decode(function_id, &[]),
                Ok(DriverRequest::Unlisted),
                "{function_id:#x}"
            );
        }
    }

    #[test]
    fn a_request_cut_anywhere_is_an_error() {
        let whole: [(u32, Vec<u8>); 6] = [
            (0x002, vec![0; 16]),
            (0x100, vec![0; 4]),
            (0x102, [&[0; 4][..], &[1, 0, 0, 0, 9], &[0; 8]].concat()),
            (0x104, [&[1, 0, 0, 0, 9][..], &[0; 6]].concat()),
            (0x105, [&[0; 12][..], &[1, 0, 0, 0, 9], &[0; 4]].concat()),
            (0x10C, [&[0; 8][..], &[1, 0, 0, 0], &[0; 12]].concat()),
        ];
        for (function_id, payload) in whole {
            assert!(DriverRequest::decode(function_id, &payload).is_ok());
            for len in 0..payload.len() {
                assert!(
                    matches!(
                        DriverRequest::decode(function_id, &payload[..len]),
                        Err(DecodeError::NotEnoughBytes { .. })
                    ),
                    "{function_id:#x} cut at {len}"
                );
            }
        }
    }

    #[test]
    fn an_unsupported_reply_is_the_header_alone() {
        assert_eq!(encode_unsupported(&HEADER), REPLY_HEADER);
        let other = RequestHeader {
            interface_id: 0x4000_0001,
            ..HEADER
        };
        assert_eq!(encode_unsupported(&other)[..4], [1, 0, 0, 0x40]);
    }

    #[test]
    fn a_result_reply_encodes() {
        assert_eq!(
            encode_result(&HEADER, 0x8000_4001),
            reply(&[0x01, 0x40, 0x00, 0x80])
        );
    }

    #[test]
    fn all_device_capabilities_encode() {
        let capabilities = [
            DeviceCapabilities {
                return_value: 0x0001_0203,
                error_code: 0,
                data: b"xyz".to_vec(),
            },
            DeviceCapabilities {
                return_value: 0xFFFF_FFFF,
                error_code: 50,
                data: Vec::new(),
            },
        ];
        assert_eq!(
            encode_all_device_capabilities(&HEADER, &capabilities, 0x8007_0032),
            Ok(reply(
                &[
                    &[2, 0, 0, 0][..],
                    &[3, 2, 1, 0, 0, 0, 0, 0, 3, 0, b'x', b'y', b'z', 3, 0],
                    &[0xFF, 0xFF, 0xFF, 0xFF, 50, 0, 0, 0, 0, 0, 0, 0],
                    &[0x32, 0x00, 0x07, 0x80],
                ]
                .concat()
            ))
        );
    }

    #[test]
    fn a_capability_longer_than_its_length_field_is_refused() {
        let capability = |len| DeviceCapabilities {
            return_value: 1,
            error_code: 0,
            data: vec![0; len],
        };
        assert!(encode_all_device_capabilities(&HEADER, &[capability(0xFFFF)], 0).is_ok());
        assert_eq!(
            encode_all_device_capabilities(&HEADER, &[capability(0x1_0000)], 0),
            Err(EncodeError::TooLong {
                field: "TSDEVICE_CAPABILITIES.numBytes",
                len: 0x1_0000,
                max: 0xFFFF,
            })
        );
    }

    #[test]
    fn a_convert_devmode_reply_encodes() {
        let answer = ConvertDevmodeReply {
            output: b"dm".to_vec(),
            needed: 0x1534,
            succeeded: true,
            error_code: 0x7A,
            result: 0x8000_4005,
        };
        assert_eq!(
            answer.encode(&HEADER),
            Ok(reply(
                &[
                    &[2, 0, 0, 0][..],
                    b"dm",
                    &[0x34, 0x15, 0, 0, 1, 0, 0, 0, 0x7A, 0, 0, 0],
                    &[0x05, 0x40, 0x00, 0x80],
                ]
                .concat()
            ))
        );
    }

    #[test]
    fn a_device_capability_reply_encodes() {
        let answer = DeviceCapabilityReply {
            return_value: 0x0102_0304,
            output: b"out".to_vec(),
            result: 0x8000_4005,
        };
        assert_eq!(
            answer.encode(&HEADER),
            Ok(reply(
                &[
                    &[4, 3, 2, 1, 3, 0, 0, 0][..],
                    b"out",
                    &[0x05, 0x40, 0x00, 0x80],
                ]
                .concat()
            ))
        );
    }

    #[test]
    fn a_document_properties_reply_encodes() {
        let answer = DocumentPropertiesReply {
            return_value: -2,
            error_code: 0x7A,
            devmode: b"dm".to_vec(),
            result: 0x8000_4005,
        };
        assert_eq!(
            answer.encode(&HEADER),
            Ok(reply(
                &[
                    &[0xFE, 0xFF, 0xFF, 0xFF, 0x7A, 0, 0, 0, 2, 0, 0, 0][..],
                    b"dm",
                    &[0x05, 0x40, 0x00, 0x80],
                ]
                .concat()
            ))
        );
    }

    #[test]
    fn a_device_adjustment_reply_encodes() {
        let property = PrinterProperty {
            property_type: 4,
            name: vec![0xAC00, u16::from(b'm')],
            value: vec![9],
        };
        assert_eq!(
            encode_device_adjustment(&HEADER, &[property], 0x8000_4001),
            Ok(reply(
                &[
                    &[1, 0, 0, 0, 4, 0, 0, 0][..],
                    &[4, 0, 0, 0, 0x00, 0xAC, b'm', 0],
                    &[1, 0, 0, 0, 9],
                    &[0x01, 0x40, 0x00, 0x80],
                ]
                .concat()
            ))
        );
    }

    fn counted() -> impl Strategy<Value = Vec<u8>> {
        (
            proptest::collection::vec(any::<u8>(), 0..24),
            prop_oneof![4 => Just(None), 1 => any::<u32>().prop_map(Some)],
        )
            .prop_map(|(bytes, claimed)| {
                let len = claimed.unwrap_or(bytes.len() as u32);
                [&len.to_le_bytes()[..], &bytes].concat()
            })
    }

    proptest! {
        #[test]
        fn decode_never_panics(
            function_id in prop_oneof![
                Just(RIMCALL_QUERYINTERFACE),
                0x100u32..0x10E,
                Just(MXDC_GETPDEV_ADJUSTMENT_REQ),
                any::<u32>(),
            ],
            lead in proptest::collection::vec(any::<u8>(), 0..13),
            fields in proptest::collection::vec(counted(), 0..4),
            count in prop_oneof![0u32..4, any::<u32>()],
            tail in proptest::collection::vec(any::<u8>(), 0..64),
        ) {
            let lead = if function_id == MXDC_GETPDEV_ADJUSTMENT_REQ { &[][..] } else { &lead };
            let payload = [lead, &fields.concat(), &count.to_le_bytes(), &tail].concat();
            let _ = DriverRequest::decode(function_id, &payload);
            let _ = RequestHeader::decode(&payload);
        }
    }
}
