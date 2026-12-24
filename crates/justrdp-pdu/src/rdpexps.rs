//! Easy Print PDUs (MS-RDPEXPS): the Printer Driver Interface (2.2.4), which the server speaks to
//! the client on one dynamic channel [`CHANNEL_NAME`] for each printer that takes XPS. Every message
//! opens with the shared header (2.2.1), whose `FunctionId` only a request carries; multi-byte
//! fields are little-endian. The requests go from the server to the client, but for the result of a
//! dialog (2.2.4.3.1.3, 2.2.4.3.2.3), which the client sends on an interface the server names.
//!
//! The Printer Ticket Interface (2.2.3) shares the header and runs on [`TICKET_CHANNEL_NAME`], where
//! the same `FunctionId` values mean other requests.

use crate::cursor::{ReadCursor, put_utf16_nul};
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

/// `PRINTER_PROPS_CALLBACK_REQ`, the client's Printer Properties Callback on the interface an Async
/// Printer Properties request names (2.2.4.3.1.3).
pub const PRINTER_PROPS_CALLBACK_REQ: u32 = 0x0000_0100;
/// `DOC_PROPS_CALLBACK_REQ`, the client's Document Properties Callback on the interface an Async
/// Document Properties request names (2.2.4.3.2.3).
pub const DOC_PROPS_CALLBACK_REQ: u32 = 0x0000_0100;

/// `GET_SUPPORTED_VERSIONS_REQ`, Get Supported Versions (2.2.3.1.1).
pub const GET_SUPPORTED_VERSIONS_REQ: u32 = 0x0000_0100;
/// `BIND_PRINTER_REQ`, Bind Printer (2.2.3.1.3).
pub const BIND_PRINTER_REQ: u32 = 0x0000_0101;
/// `QUERY_DEV_NS_REQ`, Query Device Namespace (2.2.3.2.1).
pub const QUERY_DEV_NS_REQ: u32 = 0x0000_0102;
/// `PRINT_TKT_TO_DEVMODE_REQ`, Print Ticket to Devmode (2.2.3.2.3).
pub const PRINT_TKT_TO_DEVMODE_REQ: u32 = 0x0000_0103;
/// `DEVMODE_TO_PRINT_TKT_REQ`, Devmode to Print Ticket (2.2.3.2.5).
pub const DEVMODE_TO_PRINT_TKT_REQ: u32 = 0x0000_0104;
/// `PRINT_CAPS_REQ`, Print Caps (2.2.3.2.7).
pub const PRINT_CAPS_REQ: u32 = 0x0000_0105;
/// `PRINT_CAPS_FROM_PRINT_TKT_REQ`, Print Caps From Print Ticket (2.2.3.2.9).
pub const PRINT_CAPS_FROM_PRINT_TKT_REQ: u32 = 0x0000_0106;
/// `VALIDATE_PRINT_TKT_REQ`, Validate Print Ticket (2.2.3.2.11).
pub const VALIDATE_PRINT_TKT_REQ: u32 = 0x0000_0107;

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

/// A Document Properties request (2.2.4.2.7), and what an Async Document Properties request
/// (2.2.4.3.2.1) asks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DocumentProperties {
    /// `fMode`.
    pub mode: u32,
    /// `hServerWindow`: the window on the server the dialog belongs to. It means something only
    /// with RemoteApp (`[MS-RDPERP]`), whose window ID its low 32 bits hold, and is to be ignored
    /// otherwise (3.1.1).
    pub server_window: u64,
    /// `DevmodeIn`.
    pub devmode: Vec<u8>,
    /// `OutputDevModeSizeProvided`, or `OutputDevModeSize`: the most bytes the devmode sent back
    /// may hold.
    pub provided: u32,
}

/// What an Async Printer Properties request (2.2.4.3.1.1) asks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrinterProperties {
    /// `Flags`: 0 to open the printer with administrative permission, 1
    /// (`XPSREDIR_PRINTER_PROPERTIES_Flags_NO_PERMISSION`) to open it with the user's.
    pub flags: u32,
    /// `hServerWindow`, as [`DocumentProperties::server_window`].
    pub server_window: u64,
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
    /// Interface Query (2.2.2.1.1), its GUID not kept: the protocol does not implement the
    /// message (3.1.5.2.1).
    QueryInterface,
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
    /// Async Document Properties (2.2.4.3.2.1).
    AsyncDocumentProperties {
        /// What to show.
        properties: DocumentProperties,
        /// `Callback`: the interface ID the result is sent on.
        callback: u32,
    },
    /// Async Printer Properties (2.2.4.3.1.1).
    AsyncPrinterProperties {
        /// What to show.
        properties: PrinterProperties,
        /// `Callback`: the interface ID the result is sent on.
        callback: u32,
    },
    /// Cancel Async Document Properties (2.2.4.3.2.5).
    CancelDocumentProperties,
    /// Cancel Async Printer Properties (2.2.4.3.1.5).
    CancelPrinterProperties,
    /// Move Document Properties Window (2.2.4.3.2.7).
    MoveDocumentProperties {
        /// `xPos`.
        x: u32,
        /// `yPos`.
        y: u32,
    },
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
                read_interface_guid(&mut cur)?;
                DriverRequest::QueryInterface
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
            DOC_PROPERTIES_REQ => {
                DriverRequest::DocumentProperties(DocumentProperties::decode(&mut cur)?)
            }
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
            ASYNC_DOC_PROPS_REQ => DriverRequest::AsyncDocumentProperties {
                properties: DocumentProperties::decode(&mut cur)?,
                callback: read_callback(&mut cur)?,
            },
            ASYNC_PRINTER_PROPS_REQ => DriverRequest::AsyncPrinterProperties {
                properties: PrinterProperties {
                    flags: cur.read_u32_le()?,
                    server_window: read_window(&mut cur)?,
                },
                callback: read_callback(&mut cur)?,
            },
            CANCEL_ASYNC_DOC_PROPS_REQ => DriverRequest::CancelDocumentProperties,
            CANCEL_ASYNC_PRINTER_PROPS_REQ => DriverRequest::CancelPrinterProperties,
            MOVE_DOC_PROPERTIES_REQ => DriverRequest::MoveDocumentProperties {
                x: cur.read_u32_le()?,
                y: cur.read_u32_le()?,
            },
            _ => DriverRequest::Unlisted,
        })
    }
}

/// A Print Ticket to Devmode request (2.2.3.2.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrintTicketToDevmode {
    /// `PrintTicket`: the XML document.
    pub ticket: Vec<u8>,
    /// `pDevmodeIn`.
    pub devmode: Vec<u8>,
}

/// A Devmode to Print Ticket request (2.2.3.2.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DevmodeToPrintTicket {
    /// `pDevmodeIn`.
    pub devmode: Vec<u8>,
    /// `PrintTicket`: the XML document to update.
    pub ticket: Vec<u8>,
}

/// What a request on the Printer Ticket Interface asks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TicketRequest {
    /// Interface Release (2.2.2.2), which has no reply.
    Release,
    /// Interface Query (2.2.2.1.1), as [`DriverRequest::QueryInterface`].
    QueryInterface,
    /// Get Supported Versions (2.2.3.1.1).
    GetSupportedVersions {
        /// `ClientPrinterId`: the device ID the printer was announced with.
        client_printer_id: u32,
    },
    /// Bind Printer (2.2.3.1.3).
    BindPrinter {
        /// `ClientPrinterId`: the device ID the printer was announced with.
        client_printer_id: u32,
        /// `Version`.
        version: u32,
    },
    /// Query Device Namespace (2.2.3.2.1).
    QueryDeviceNamespace,
    /// Print Ticket to Devmode (2.2.3.2.3).
    PrintTicketToDevmode(PrintTicketToDevmode),
    /// Devmode to Print Ticket (2.2.3.2.5).
    DevmodeToPrintTicket(DevmodeToPrintTicket),
    /// Print Caps (2.2.3.2.7).
    PrintCapabilities,
    /// Print Caps From Print Ticket (2.2.3.2.9).
    PrintCapabilitiesFromPrintTicket {
        /// `PrintTicket`: the XML document.
        ticket: Vec<u8>,
    },
    /// Validate Print Ticket (2.2.3.2.11).
    ValidatePrintTicket {
        /// `PrintTicket`: the XML document.
        ticket: Vec<u8>,
    },
    /// A `FunctionId` the interface does not define.
    Unlisted,
}

impl TicketRequest {
    /// Decode the payload of a request that names `function_id`. Bytes past the fields are
    /// ignored.
    pub fn decode(function_id: u32, payload: &[u8]) -> Result<Self, DecodeError> {
        let mut cur = ReadCursor::new(payload, "MS-RDPEXPS request");
        Ok(match function_id {
            RIMCALL_RELEASE => TicketRequest::Release,
            RIMCALL_QUERYINTERFACE => {
                read_interface_guid(&mut cur)?;
                TicketRequest::QueryInterface
            }
            GET_SUPPORTED_VERSIONS_REQ => TicketRequest::GetSupportedVersions {
                client_printer_id: cur.read_u32_le()?,
            },
            BIND_PRINTER_REQ => TicketRequest::BindPrinter {
                client_printer_id: cur.read_u32_le()?,
                version: cur.read_u32_le()?,
            },
            QUERY_DEV_NS_REQ => TicketRequest::QueryDeviceNamespace,
            PRINT_TKT_TO_DEVMODE_REQ => TicketRequest::PrintTicketToDevmode(PrintTicketToDevmode {
                ticket: read_counted(&mut cur)?.to_vec(),
                devmode: read_counted(&mut cur)?.to_vec(),
            }),
            DEVMODE_TO_PRINT_TKT_REQ => TicketRequest::DevmodeToPrintTicket(DevmodeToPrintTicket {
                devmode: read_counted(&mut cur)?.to_vec(),
                ticket: read_counted(&mut cur)?.to_vec(),
            }),
            PRINT_CAPS_REQ => TicketRequest::PrintCapabilities,
            PRINT_CAPS_FROM_PRINT_TKT_REQ => TicketRequest::PrintCapabilitiesFromPrintTicket {
                ticket: read_counted(&mut cur)?.to_vec(),
            },
            VALIDATE_PRINT_TKT_REQ => TicketRequest::ValidatePrintTicket {
                ticket: read_counted(&mut cur)?.to_vec(),
            },
            _ => TicketRequest::Unlisted,
        })
    }
}

impl DocumentProperties {
    fn decode(cur: &mut ReadCursor<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            mode: cur.read_u32_le()?,
            server_window: read_window(cur)?,
            devmode: read_counted(cur)?.to_vec(),
            provided: cur.read_u32_le()?,
        })
    }
}

fn read_window(cur: &mut ReadCursor<'_>) -> Result<u64, DecodeError> {
    Ok(u64::from(cur.read_u32_le()?) | u64::from(cur.read_u32_le()?) << 32)
}

/// `Reserved` and `Callback`, which end both requests for a dialog.
fn read_callback(cur: &mut ReadCursor<'_>) -> Result<u32, DecodeError> {
    cur.read_u32_le()?;
    cur.read_u32_le()
}

fn read_interface_guid(cur: &mut ReadCursor<'_>) -> Result<(), DecodeError> {
    cur.read_slice(16).map(|_| ())
}

/// The next field: a 32-bit byte count and that many bytes.
fn read_counted<'a>(cur: &mut ReadCursor<'a>) -> Result<&'a [u8], DecodeError> {
    let len = cur.read_u32_le()?;
    cur.read_slice(usize::try_from(len).unwrap_or(usize::MAX))
}

/// The reply that says `request` is not supported: the header alone (3.1.5.1). It is also the
/// failure version of the Query Interface Response (2.2.2.1.2).
pub fn encode_unsupported(request: &RequestHeader) -> Vec<u8> {
    reply_header(request)
}

fn reply_header(request: &RequestHeader) -> Vec<u8> {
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
    let mut out = reply_header(request);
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
    let mut out = reply_header(request);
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
        let mut out = reply_header(request);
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
        let mut out = reply_header(request);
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
        let mut out = reply_header(request);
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
    let mut out = reply_header(request);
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

fn request_header(interface_id: u32, message_id: u32, function_id: u32) -> Vec<u8> {
    [interface_id, message_id, function_id]
        .iter()
        .flat_map(|field| field.to_le_bytes())
        .collect()
}

/// Interface Release (2.2.2.2) of `interface_id`, whose `MessageId` the receiver may ignore.
pub fn encode_release(interface_id: u32) -> Vec<u8> {
    request_header(interface_id, 0, RIMCALL_RELEASE)
}

/// The Printer Properties Callback (2.2.4.3.1.3), a request of the client's on the interface
/// `callback`.
pub fn encode_printer_properties_callback(
    callback: u32,
    message_id: u32,
    return_value: u32,
    error_code: u32,
) -> Vec<u8> {
    let mut out = request_header(callback, message_id, PRINTER_PROPS_CALLBACK_REQ);
    out.extend_from_slice(&return_value.to_le_bytes());
    out.extend_from_slice(&error_code.to_le_bytes());
    out
}

/// The Document Properties Callback (2.2.4.3.2.3), a request of the client's on the interface
/// `callback`.
pub fn encode_document_properties_callback(
    callback: u32,
    message_id: u32,
    return_value: u32,
    error_code: u32,
    devmode: &[u8],
) -> Result<Vec<u8>, EncodeError> {
    let mut out = request_header(callback, message_id, DOC_PROPS_CALLBACK_REQ);
    out.extend_from_slice(&return_value.to_le_bytes());
    out.extend_from_slice(&error_code.to_le_bytes());
    put_counted(&mut out, "DOC_PROPS_CALLBACK_REQ.Devmode", devmode)?;
    Ok(out)
}

/// The Get Supported Versions reply (2.2.3.1.2).
pub fn encode_supported_versions(
    request: &RequestHeader,
    versions: &[u32],
    result: u32,
) -> Result<Vec<u8>, EncodeError> {
    let mut out = reply_header(request);
    let count = u32_length("GET_SUPPORTED_VERSIONS_RSP.NumVersions", versions.len())?;
    out.extend_from_slice(&count.to_le_bytes());
    out.extend(versions.iter().flat_map(|version| version.to_le_bytes()));
    out.extend_from_slice(&result.to_le_bytes());
    Ok(out)
}

/// The Bind Printer reply (2.2.3.1.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BindPrinterReply {
    /// `Options`.
    pub options: u32,
    /// `DevModeFlags`.
    pub devmode_flags: u32,
    /// `Namespaces`.
    pub namespaces: Vec<String>,
    /// `Result`, an `HRESULT`.
    pub result: u32,
}

impl BindPrinterReply {
    /// The reply to `request`. Refused with [`EncodeError::InvalidField`] when a namespace holds
    /// U+0000.
    pub fn encode(&self, request: &RequestHeader) -> Result<Vec<u8>, EncodeError> {
        let mut out = reply_header(request);
        let count = u32_length("BIND_PRINTER_RSP.NumNamespaces", self.namespaces.len())?;
        out.extend_from_slice(&self.options.to_le_bytes());
        out.extend_from_slice(&self.devmode_flags.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        for namespace in &self.namespaces {
            put_utf16_nul(&mut out, "BIND_PRINTER_RSP.Namespaces", namespace)?;
        }
        out.extend_from_slice(&self.result.to_le_bytes());
        Ok(out)
    }
}

/// The Query Device Namespace reply (2.2.3.2.2). Refused with [`EncodeError::InvalidField`] when the
/// namespace holds U+0000.
pub fn encode_device_namespace(
    request: &RequestHeader,
    namespace: Option<&str>,
    result: u32,
) -> Result<Vec<u8>, EncodeError> {
    let mut out = reply_header(request);
    out.push(u8::from(namespace.is_none()));
    if let Some(namespace) = namespace {
        put_utf16_nul(&mut out, "QUERY_DEV_NS_RSP.DefaultNamespace", namespace)?;
    }
    out.extend_from_slice(&result.to_le_bytes());
    Ok(out)
}

/// The Print Ticket to Devmode reply (2.2.3.2.4).
pub fn encode_print_ticket_devmode(
    request: &RequestHeader,
    devmode: &[u8],
    result: u32,
) -> Result<Vec<u8>, EncodeError> {
    let mut out = reply_header(request);
    put_counted(&mut out, "PRINT_TKT_TO_DEVMODE_RSP.pDevmodeOut", devmode)?;
    out.extend_from_slice(&result.to_le_bytes());
    Ok(out)
}

/// A reply that carries an XML document, or says there is none: Devmode to Print Ticket's
/// (2.2.3.2.6), Print Caps' (2.2.3.2.8), Print Caps From Print Ticket's (2.2.3.2.10) and Validate
/// Print Ticket's (2.2.3.2.12).
pub fn encode_ticket_document(
    request: &RequestHeader,
    document: Option<&[u8]>,
    result: u32,
) -> Result<Vec<u8>, EncodeError> {
    let mut out = reply_header(request);
    out.push(u8::from(document.is_none()));
    if let Some(document) = document {
        put_counted(&mut out, "XML_DOCUMENT.XMLDocument", document)?;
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
        assert_eq!(
            DriverRequest::decode(2, &[0; 16]),
            Ok(DriverRequest::QueryInterface)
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

    /// Laid out as Windows 11 sent it (#786), its devmode cut to two bytes.
    #[test]
    fn async_document_properties_decodes() {
        let payload = [
            &[0x4E, 0, 0, 0x40, 1, 2, 3, 4, 5, 6, 7, 8, 2, 0, 0, 0][..],
            b"dm",
            &[0, 0, 1, 0, 1, 0, 0, 0, 0x0D, 0x0C, 0x0B, 0x0A],
        ]
        .concat();
        assert_eq!(
            decode(&request(0x06, &payload)),
            Ok(DriverRequest::AsyncDocumentProperties {
                properties: DocumentProperties {
                    mode: 0x4000_004E,
                    server_window: 0x0807_0605_0403_0201,
                    devmode: b"dm".to_vec(),
                    provided: 0x1_0000,
                },
                callback: 0x0A0B_0C0D,
            })
        );
    }

    #[test]
    fn async_printer_properties_decodes() {
        let payload = [
            1, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 1, 0, 0, 0, 0x0D, 0x0C, 0x0B, 0x0A,
        ];
        assert_eq!(
            decode(&request(0x07, &payload)),
            Ok(DriverRequest::AsyncPrinterProperties {
                properties: PrinterProperties {
                    flags: 1,
                    server_window: 0x0807_0605_0403_0201,
                },
                callback: 0x0A0B_0C0D,
            })
        );
    }

    #[test]
    fn dialog_cancels_and_moves_decode() {
        assert_eq!(
            decode(&request(0x09, &[])),
            Ok(DriverRequest::CancelDocumentProperties)
        );
        assert_eq!(
            decode(&request(0x0A, &[])),
            Ok(DriverRequest::CancelPrinterProperties)
        );
        assert_eq!(
            decode(&request(0x0B, &[0x18, 0, 0, 0, 0x21, 1, 0, 0])),
            Ok(DriverRequest::MoveDocumentProperties { x: 24, y: 289 })
        );
    }

    #[test]
    fn properties_callbacks_encode() {
        let header = [1, 0, 0, 0x40, 0x0D, 0x0C, 0x0B, 0x0A, 0x00, 1, 0, 0];
        assert_eq!(
            encode_printer_properties_callback(0x4000_0001, 0x0A0B_0C0D, 0x0102, 0x7A),
            [&header[..], &[2, 1, 0, 0, 0x7A, 0, 0, 0]].concat()
        );
        assert_eq!(
            encode_document_properties_callback(0x4000_0001, 0x0A0B_0C0D, 0x0102, 0x7A, b"dm"),
            Ok([&header[..], &[2, 1, 0, 0, 0x7A, 0, 0, 0, 2, 0, 0, 0], b"dm"].concat())
        );
    }

    #[test]
    fn a_release_encodes() {
        assert_eq!(
            encode_release(0x4000_0001),
            [1, 0, 0, 0x40, 0, 0, 0, 0, 1, 0, 0, 0]
        );
    }

    #[test]
    fn unlisted_functions_decode() {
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
        let whole: [(u32, Vec<u8>); 9] = [
            (0x002, vec![0; 16]),
            (0x100, vec![0; 4]),
            (0x102, [&[0; 4][..], &[1, 0, 0, 0, 9], &[0; 8]].concat()),
            (0x104, [&[1, 0, 0, 0, 9][..], &[0; 6]].concat()),
            (0x105, [&[0; 12][..], &[1, 0, 0, 0, 9], &[0; 4]].concat()),
            (0x106, [&[0; 12][..], &[1, 0, 0, 0, 9], &[0; 12]].concat()),
            (0x107, vec![0; 20]),
            (0x10B, vec![0; 8]),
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
    fn ticket_requests_without_a_document_decode() {
        let decode = TicketRequest::decode;
        assert_eq!(decode(1, &[]), Ok(TicketRequest::Release));
        assert_eq!(decode(2, &[0; 16]), Ok(TicketRequest::QueryInterface));
        assert_eq!(
            decode(0x100, &[5, 0, 0, 1]),
            Ok(TicketRequest::GetSupportedVersions {
                client_printer_id: 0x0100_0005
            })
        );
        assert_eq!(
            decode(0x101, &[5, 0, 0, 1, 2, 0, 0, 3]),
            Ok(TicketRequest::BindPrinter {
                client_printer_id: 0x0100_0005,
                version: 0x0300_0002,
            })
        );
        assert_eq!(decode(0x102, &[]), Ok(TicketRequest::QueryDeviceNamespace));
        assert_eq!(decode(0x105, &[]), Ok(TicketRequest::PrintCapabilities));
        for function_id in [0, 3, 0xFF, 0x108, 0x10C, 0x1_0100] {
            assert_eq!(
                decode(function_id, &[]),
                Ok(TicketRequest::Unlisted),
                "{function_id:#x}"
            );
        }
    }

    /// 2.2.3.2.3 puts the ticket before the devmode, and 2.2.3.2.5 the devmode before the ticket.
    #[test]
    fn ticket_requests_with_a_document_decode() {
        let xml_then_devmode = [&[4, 0, 0, 0][..], b"<t/>", &[2, 0, 0, 0], b"dm"].concat();
        assert_eq!(
            TicketRequest::decode(0x103, &xml_then_devmode),
            Ok(TicketRequest::PrintTicketToDevmode(PrintTicketToDevmode {
                ticket: b"<t/>".to_vec(),
                devmode: b"dm".to_vec(),
            }))
        );
        let devmode_then_xml = [&[2, 0, 0, 0][..], b"dm", &[4, 0, 0, 0], b"<t/>"].concat();
        assert_eq!(
            TicketRequest::decode(0x104, &devmode_then_xml),
            Ok(TicketRequest::DevmodeToPrintTicket(DevmodeToPrintTicket {
                devmode: b"dm".to_vec(),
                ticket: b"<t/>".to_vec(),
            }))
        );
        for (payload, ticket) in [
            (&[4, 0, 0, 0, b'<', b't', b'/', b'>'][..], &b"<t/>"[..]),
            (&[0, 0, 0, 0], b""),
        ] {
            let ticket = ticket.to_vec();
            assert_eq!(
                TicketRequest::decode(0x106, payload),
                Ok(TicketRequest::PrintCapabilitiesFromPrintTicket {
                    ticket: ticket.clone()
                })
            );
            assert_eq!(
                TicketRequest::decode(0x107, payload),
                Ok(TicketRequest::ValidatePrintTicket { ticket })
            );
        }
    }

    #[test]
    fn a_ticket_request_cut_anywhere_is_an_error() {
        let counted_twice = vec![1, 0, 0, 0, 9, 1, 0, 0, 0, 8];
        for (function_id, payload) in [
            (0x002, vec![0; 16]),
            (0x100, vec![0; 4]),
            (0x101, vec![0; 8]),
            (0x103, counted_twice.clone()),
            (0x104, counted_twice),
            (0x106, vec![1, 0, 0, 0, 9]),
            (0x107, vec![1, 0, 0, 0, 9]),
        ] {
            assert!(TicketRequest::decode(function_id, &payload).is_ok());
            for len in 0..payload.len() {
                assert!(
                    matches!(
                        TicketRequest::decode(function_id, &payload[..len]),
                        Err(DecodeError::NotEnoughBytes { .. })
                    ),
                    "{function_id:#x} cut at {len}"
                );
            }
        }
    }

    #[test]
    fn a_supported_versions_reply_encodes() {
        assert_eq!(
            encode_supported_versions(&HEADER, &[1, 0x0203], 0x8000_4001),
            Ok(reply(&[
                2, 0, 0, 0, 1, 0, 0, 0, 3, 2, 0, 0, 0x01, 0x40, 0x00, 0x80
            ]))
        );
    }

    #[test]
    fn a_bind_printer_reply_encodes() {
        let answer = BindPrinterReply {
            options: 0x0102,
            devmode_flags: 0x0304,
            namespaces: vec!["n\u{AC00}".to_string(), String::new()],
            result: 0x8000_4001,
        };
        assert_eq!(
            answer.encode(&HEADER),
            Ok(reply(&[
                2, 1, 0, 0, 4, 3, 0, 0, 2, 0, 0, 0, b'n', 0, 0x00, 0xAC, 0, 0, 0, 0, 0x01, 0x40,
                0x00, 0x80
            ]))
        );
    }

    #[test]
    fn a_device_namespace_reply_encodes() {
        assert_eq!(
            encode_device_namespace(&HEADER, Some("ns"), 0),
            Ok(reply(&[0, b'n', 0, b's', 0, 0, 0, 0, 0, 0, 0]))
        );
        assert_eq!(
            encode_device_namespace(&HEADER, None, 0x8000_4001),
            Ok(reply(&[1, 0x01, 0x40, 0x00, 0x80]))
        );
    }

    #[test]
    fn a_namespace_holding_its_terminator_is_refused() {
        assert!(matches!(
            encode_device_namespace(&HEADER, Some("n\0s"), 0),
            Err(EncodeError::InvalidField {
                field: "QUERY_DEV_NS_RSP.DefaultNamespace",
                ..
            })
        ));
        let answer = BindPrinterReply {
            options: 0,
            devmode_flags: 0,
            namespaces: vec!["\0".to_string()],
            result: 0,
        };
        assert!(matches!(
            answer.encode(&HEADER),
            Err(EncodeError::InvalidField {
                field: "BIND_PRINTER_RSP.Namespaces",
                ..
            })
        ));
    }

    #[test]
    fn a_print_ticket_devmode_reply_encodes() {
        assert_eq!(
            encode_print_ticket_devmode(&HEADER, b"dm", 0x8000_4001),
            Ok(reply(&[2, 0, 0, 0, b'd', b'm', 0x01, 0x40, 0x00, 0x80]))
        );
    }

    /// An empty document is present: only `is_null_flag` says there is none.
    #[test]
    fn a_ticket_document_reply_encodes() {
        let ok = [0x01, 0, 0x04, 0];
        for (document, payload) in [
            (Some(&b"<t/>"[..]), &b"\0\x04\0\0\0<t/>"[..]),
            (Some(b""), &[0; 5]),
            (None, &[1]),
        ] {
            assert_eq!(
                encode_ticket_document(&HEADER, document, 0x0004_0001),
                Ok(reply(&[payload, &ok].concat()))
            );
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
            let _ = TicketRequest::decode(function_id, &payload);
            let _ = RequestHeader::decode(&payload);
        }
    }
}
