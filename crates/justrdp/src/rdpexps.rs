//! Easy Print (MS-RDPEXPS) as a sans-IO helper the host drives: the server asks about each printer
//! that takes XPS on a dynamic channel of its own, and makes the printer's queue from the answers.
//!
//! The host registers [`CHANNEL_NAME`] and [`TICKET_CHANNEL_NAME`] in
//! `SessionConfig::dynamic_channels`, gives the same list to
//! `DeviceRedirection::register_dynamic_channels`, and adds printers with `Printer::takes_xps`.
//! It then passes each `SessionOutput::DynamicChannelOpened`, `DynamicChannelData` and
//! `DynamicChannelClosed` to [`EasyPrint::opened`], [`EasyPrint::process`] and
//! [`EasyPrint::closed`], sends every [`EasyPrintOutput::Send`] on its channel, closes the channel of
//! every [`EasyPrintOutput::Close`], and answers every [`EasyPrintOutput::Request`] from the
//! printer's driver. After `DeviceRedirection::remove_printer`, and before the printer's
//! `device_id` is given to another, it calls [`EasyPrint::printer_removed`].
//!
//! The Printer Ticket Interface (2.2.3) and the user interface requests (2.2.4.3) are answered as
//! not supported.

use crate::DynamicChannelHandle;
use justrdp_pdu::rdpexps::{
    self as pdu, ConvertDevmodeReply, DeviceCapabilityReply, DocumentPropertiesReply,
    DriverRequest, RequestHeader,
};
pub use justrdp_pdu::rdpexps::{
    CHANNEL_NAME, ConvertDevmode, DeviceCapabilities, DocumentProperties, GetDeviceAdjustment,
    GetDeviceCapability, PrinterProperty, TICKET_CHANNEL_NAME,
};
use justrdp_pdu::{DecodeError, EncodeError};

/// The most requests of one channel kept waiting for the host; one past it is answered with
/// `ERROR_NO_SYSTEM_RESOURCES`.
pub const MAX_PENDING_REQUESTS: usize = 16;

const S_OK: u32 = 0;
const E_NOTIMPL: u32 = 0x8000_4001;
const E_FAIL: u32 = 0x8000_4005;
const ERROR_INSUFFICIENT_BUFFER: u32 = 0x0000_007A;
const ERROR_NO_SYSTEM_RESOURCES: u32 = 0x0000_05AA;
/// The return value of a failed `DeviceCapabilities` or `DocumentProperties`.
const DRIVER_CALL_FAILED: i32 = -1;

/// What one call to [`EasyPrint`] produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EasyPrintOutput {
    /// A message to send on a channel.
    Send {
        /// The channel.
        channel: DynamicChannelHandle,
        /// The message.
        data: Vec<u8>,
    },
    /// The server asks about a printer. The host answers with the `respond_*` method the request
    /// names, by `request_id`, in any order. The server gives an answer 60 seconds (3.1.2).
    Request {
        /// The ID the answer is paired by.
        request_id: u64,
        /// The `device_id` the printer was announced with, as the server names it: the host
        /// refuses one it does not redirect.
        device_id: u32,
        /// What the server asks.
        request: PrinterDriverRequest,
    },
    /// The server broke the protocol on this channel, or the host removed its printer: the host
    /// closes it. Requests from it that the host still owes are no longer awaited.
    Close {
        /// The channel.
        channel: DynamicChannelHandle,
    },
}

/// What the server asks about a printer.
///
/// Devmodes are the driver's `DEVMODEW`, header and private bytes, carried unread. The byte limits
/// the server states are its own claim, up to `u32::MAX`: an answer past one is turned into the
/// protocol's reply for a buffer too small.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrinterDriverRequest {
    /// Open the printer's driver, answered with [`EasyPrint::respond_initialize`]. The server's
    /// next requests on this channel are about this printer. It may ask again.
    Initialize,
    /// Every device capability, answered with [`EasyPrint::respond_all_device_capabilities`].
    AllDeviceCapabilities,
    /// The driver's current devmode, answered with [`EasyPrint::respond_convert_devmode`]. The
    /// request's `devmode_in` is ignored (3.2.5.3.2.3).
    ConvertDevmode(ConvertDevmode),
    /// One device capability, answered with [`EasyPrint::respond_device_capability`].
    DeviceCapability(GetDeviceCapability),
    /// The document's properties, answered with [`EasyPrint::respond_document_properties`].
    DocumentProperties(DocumentProperties),
    /// A device adjustment, answered with [`EasyPrint::respond_device_adjustment`].
    DeviceAdjustment(GetDeviceAdjustment),
}

/// What the driver answered to a [`PrinterDriverRequest::DeviceCapability`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceCapability {
    /// The driver call's return value: a count of elements, or the capability itself.
    pub return_value: u32,
    /// The elements. Not sent when the request provides no room for any.
    pub data: Vec<u8>,
}

/// What the driver answered to a [`PrinterDriverRequest::DocumentProperties`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DocumentPropertiesAnswer {
    /// The document's devmode.
    Devmode(Vec<u8>),
    /// The user canceled.
    Canceled,
}

/// Why an answer was refused. The request still waits, but for
/// [`EasyPrintRespondError::NotRequested`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EasyPrintRespondError {
    /// No request with this ID waits: answered already, or its channel is gone.
    NotRequested,
    /// The request waits for another `respond_*` method.
    WrongKind,
    /// The answer does not fit its message.
    Encode(EncodeError),
}

impl core::fmt::Display for EasyPrintRespondError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            EasyPrintRespondError::NotRequested => {
                write!(f, "no Easy Print request with this ID waits for an answer")
            }
            EasyPrintRespondError::WrongKind => {
                write!(f, "the Easy Print request waits for another kind of answer")
            }
            EasyPrintRespondError::Encode(error) => {
                write!(f, "the Easy Print answer does not encode: {error}")
            }
        }
    }
}

impl core::error::Error for EasyPrintRespondError {}

/// Which interface a channel carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Interface {
    PrinterDriver,
    PrinterTicket,
}

#[derive(Debug, Clone)]
struct Channel {
    handle: DynamicChannelHandle,
    interface: Interface,
    /// The printer the last Initialize Printer named, unless that failed.
    printer: Option<NamedPrinter>,
    /// Whether the server released the channel's interface.
    released: bool,
}

#[derive(Debug, Clone, Copy)]
struct NamedPrinter {
    device_id: u32,
    /// The Initialize Printer that named it.
    request_id: u64,
}

/// A request waiting for the host, and what its answer needs.
#[derive(Debug, Clone, Copy)]
struct Pending {
    request_id: u64,
    channel: DynamicChannelHandle,
    header: RequestHeader,
    kind: PendingKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PendingKind {
    Initialize,
    AllDeviceCapabilities,
    ConvertDevmode { provided: u32 },
    DeviceCapability { provided: u32 },
    DocumentProperties { mode: u32, provided: u32 },
    DeviceAdjustment,
}

/// The client side of a session's Easy Print channels.
#[derive(Debug, Clone, Default)]
pub struct EasyPrint {
    channels: Vec<Channel>,
    pending: Vec<Pending>,
    next_request_id: u64,
}

impl EasyPrint {
    /// The server opened the host dynamic channel `channel` as `name`. Returns whether it is one of
    /// Easy Print's, whose messages and close the host passes on.
    pub fn opened(&mut self, name: &str, channel: DynamicChannelHandle) -> bool {
        let interface = match name {
            CHANNEL_NAME => Interface::PrinterDriver,
            TICKET_CHANNEL_NAME => Interface::PrinterTicket,
            _ => return false,
        };
        self.channels.push(Channel {
            handle: channel,
            interface,
            printer: None,
            released: false,
        });
        true
    }

    /// The server closed `channel`. Its requests that the host still owes are no longer awaited.
    pub fn closed(&mut self, channel: DynamicChannelHandle) {
        self.channels.retain(|c| c.handle != channel);
        self.pending.retain(|p| p.channel != channel);
    }

    /// The host stopped redirecting the printer `device_id`: its channels are closed before the ID
    /// may be used again (3.1.1).
    pub fn printer_removed(&mut self, device_id: u32) -> Vec<EasyPrintOutput> {
        let channels: Vec<_> = self
            .channels
            .iter()
            .filter(|c| c.printer.is_some_and(|p| p.device_id == device_id))
            .map(|c| c.handle)
            .collect();
        channels.into_iter().map(|c| self.close(c)).collect()
    }

    fn close(&mut self, channel: DynamicChannelHandle) -> EasyPrintOutput {
        self.closed(channel);
        EasyPrintOutput::Close { channel }
    }

    /// Consume one whole message from `channel`. A malformed one, one on an interface the server
    /// released or was never given, and a request about a printer before Initialize Printer close
    /// the channel (3.1.5.1, 3.1.5.2.2.2, 3.2.5.3.1).
    pub fn process(
        &mut self,
        channel: DynamicChannelHandle,
        message: &[u8],
    ) -> Vec<EasyPrintOutput> {
        let Some(at) = self.channels.iter().position(|c| c.handle == channel) else {
            tracing::debug!(target: "rdp_rdpexps", %channel, "message on a closed channel ignored");
            return Vec::new();
        };
        match self.handle(at, message) {
            Ok(output) => output.into_iter().collect(),
            Err(error) => {
                tracing::warn!(target: "rdp_rdpexps", %channel, %error, "Easy Print channel closed");
                vec![self.close(channel)]
            }
        }
    }

    fn handle(
        &mut self,
        at: usize,
        message: &[u8],
    ) -> Result<Option<EasyPrintOutput>, DecodeError> {
        let (header, payload) = RequestHeader::decode(message)?;
        let channel = &mut self.channels[at];
        if header.interface_id != pdu::DEFAULT_INTERFACE_ID || channel.released {
            return Err(DecodeError::InvalidField {
                field: "SHARED_MSG_HEADER.InterfaceId",
                reason: "names an interface that was never issued or was released",
            });
        }
        let handle = channel.handle;
        let send = |data| {
            Ok(Some(EasyPrintOutput::Send {
                channel: handle,
                data,
            }))
        };
        if channel.interface == Interface::PrinterTicket {
            if header.function_id == pdu::RIMCALL_RELEASE {
                channel.released = true;
                return Ok(None);
            }
            return send(pdu::encode_unsupported(&header));
        }
        let (kind, request) = match DriverRequest::decode(header.function_id, payload)? {
            DriverRequest::Release => {
                channel.released = true;
                self.pending.retain(|p| p.channel != handle);
                return Ok(None);
            }
            DriverRequest::QueryInterface { .. } | DriverRequest::Unlisted => {
                return send(pdu::encode_unsupported(&header));
            }
            DriverRequest::InitializePrinter { client_printer_id } => {
                channel.printer = Some(NamedPrinter {
                    device_id: client_printer_id,
                    request_id: self.next_request_id,
                });
                (PendingKind::Initialize, PrinterDriverRequest::Initialize)
            }
            DriverRequest::GetAllDeviceCapabilities => (
                PendingKind::AllDeviceCapabilities,
                PrinterDriverRequest::AllDeviceCapabilities,
            ),
            DriverRequest::ConvertDevmode(request) => (
                PendingKind::ConvertDevmode {
                    provided: request.provided,
                },
                PrinterDriverRequest::ConvertDevmode(request),
            ),
            DriverRequest::GetDeviceCapability(request) => (
                PendingKind::DeviceCapability {
                    provided: request.provided,
                },
                PrinterDriverRequest::DeviceCapability(request),
            ),
            DriverRequest::DocumentProperties(request) => (
                PendingKind::DocumentProperties {
                    mode: request.mode,
                    provided: request.provided,
                },
                PrinterDriverRequest::DocumentProperties(request),
            ),
            DriverRequest::GetDeviceAdjustment(request) => (
                PendingKind::DeviceAdjustment,
                PrinterDriverRequest::DeviceAdjustment(request),
            ),
            DriverRequest::UserInterface if channel.printer.is_some() => {
                return send(pdu::encode_result(&header, E_NOTIMPL));
            }
            DriverRequest::UserInterface => return Err(before_initialize()),
        };
        let device_id = channel.printer.ok_or_else(before_initialize)?.device_id;
        if self.pending.iter().filter(|p| p.channel == handle).count() >= MAX_PENDING_REQUESTS {
            tracing::warn!(target: "rdp_rdpexps", channel = %handle, "too many requests wait");
            if kind == PendingKind::Initialize {
                channel.printer = None;
            }
            return send(failure(&header, kind, ERROR_NO_SYSTEM_RESOURCES));
        }
        let request_id = self.next_request_id;
        self.next_request_id += 1;
        self.pending.push(Pending {
            request_id,
            channel: handle,
            header,
            kind,
        });
        Ok(Some(EasyPrintOutput::Request {
            request_id,
            device_id,
            request,
        }))
    }

    /// The answer to [`PrinterDriverRequest::Initialize`]: whether the host opened the printer's
    /// driver, or the Win32 error code it failed with. After a failure the channel has no printer
    /// until the server initializes it again.
    pub fn respond_initialize(
        &mut self,
        request_id: u64,
        answer: Result<(), u32>,
    ) -> Result<EasyPrintOutput, EasyPrintRespondError> {
        let pending = self.waiting(request_id, |kind| kind == PendingKind::Initialize)?;
        if answer.is_err() {
            for channel in &mut self.channels {
                channel.printer = channel.printer.filter(|p| p.request_id != request_id);
            }
        }
        self.answer(pending, answer, |header, ()| {
            Ok(pdu::encode_result(header, S_OK))
        })
    }

    /// The answer to [`PrinterDriverRequest::AllDeviceCapabilities`]: what the driver answered for
    /// each device capability, or the Win32 error code the host failed with. The server reads an
    /// answer by its position: entry `i` is the answer for the `DC_*` value `i`, so entry 0, which
    /// is no capability, holds the driver's failure for it. Refused when one's data is longer than
    /// 65,535 bytes.
    pub fn respond_all_device_capabilities(
        &mut self,
        request_id: u64,
        answer: Result<&[DeviceCapabilities], u32>,
    ) -> Result<EasyPrintOutput, EasyPrintRespondError> {
        let pending = self.waiting(request_id, |kind| {
            kind == PendingKind::AllDeviceCapabilities
        })?;
        self.answer(pending, answer, |header, capabilities| {
            pdu::encode_all_device_capabilities(header, capabilities, S_OK)
        })
    }

    /// The answer to [`PrinterDriverRequest::ConvertDevmode`]: the driver's devmode, or the Win32
    /// error code it failed with.
    pub fn respond_convert_devmode(
        &mut self,
        request_id: u64,
        answer: Result<Vec<u8>, u32>,
    ) -> Result<EasyPrintOutput, EasyPrintRespondError> {
        let pending = self.waiting(request_id, |kind| {
            matches!(kind, PendingKind::ConvertDevmode { .. })
        })?;
        self.answer(pending, answer, |header, output| {
            let needed = u32::try_from(output.len()).unwrap_or(u32::MAX);
            let fits = pending.kind.fits(output.len());
            ConvertDevmodeReply {
                output: if fits { output } else { Vec::new() },
                needed,
                succeeded: fits,
                error_code: if fits { 0 } else { ERROR_INSUFFICIENT_BUFFER },
                result: S_OK,
            }
            .encode(header)
        })
    }

    /// The answer to [`PrinterDriverRequest::DeviceCapability`], or the Win32 error code the driver
    /// failed with.
    pub fn respond_device_capability(
        &mut self,
        request_id: u64,
        answer: Result<DeviceCapability, u32>,
    ) -> Result<EasyPrintOutput, EasyPrintRespondError> {
        let pending = self.waiting(request_id, |kind| {
            matches!(kind, PendingKind::DeviceCapability { .. })
        })?;
        self.answer(pending, answer, |header, answer| {
            let count_only = pending.kind == PendingKind::DeviceCapability { provided: 0 };
            let fits = pending.kind.fits(answer.data.len());
            DeviceCapabilityReply {
                return_value: if fits || count_only {
                    answer.return_value
                } else {
                    DRIVER_CALL_FAILED.cast_unsigned()
                },
                output: if fits { answer.data } else { Vec::new() },
                result: S_OK,
            }
            .encode(header)
        })
    }

    /// The answer to [`PrinterDriverRequest::DocumentProperties`], or the Win32 error code the
    /// driver failed with.
    pub fn respond_document_properties(
        &mut self,
        request_id: u64,
        answer: Result<DocumentPropertiesAnswer, u32>,
    ) -> Result<EasyPrintOutput, EasyPrintRespondError> {
        let pending = self.waiting(request_id, |kind| {
            matches!(kind, PendingKind::DocumentProperties { .. })
        })?;
        self.answer(pending, answer, |header, answer| {
            let size_query = matches!(
                pending.kind,
                PendingKind::DocumentProperties { mode: 0, .. }
            );
            let (return_value, error_code, devmode) = match answer {
                DocumentPropertiesAnswer::Canceled => (0, 0, Vec::new()),
                DocumentPropertiesAnswer::Devmode(devmode) if pending.kind.fits(devmode.len()) => {
                    (i32::from(!size_query), 0, devmode)
                }
                DocumentPropertiesAnswer::Devmode(devmode) => (
                    if size_query {
                        i32::try_from(devmode.len()).unwrap_or(i32::MAX)
                    } else {
                        DRIVER_CALL_FAILED
                    },
                    ERROR_INSUFFICIENT_BUFFER,
                    Vec::new(),
                ),
            };
            DocumentPropertiesReply {
                return_value,
                error_code,
                devmode,
                result: S_OK,
            }
            .encode(header)
        })
    }

    /// The answer to [`PrinterDriverRequest::DeviceAdjustment`]: the driver's properties, or the
    /// Win32 error code it failed with.
    pub fn respond_device_adjustment(
        &mut self,
        request_id: u64,
        answer: Result<&[PrinterProperty], u32>,
    ) -> Result<EasyPrintOutput, EasyPrintRespondError> {
        let pending = self.waiting(request_id, |kind| kind == PendingKind::DeviceAdjustment)?;
        self.answer(pending, answer, |header, properties| {
            pdu::encode_device_adjustment(header, properties, S_OK)
        })
    }

    fn waiting(
        &self,
        request_id: u64,
        is_kind: impl Fn(PendingKind) -> bool,
    ) -> Result<Pending, EasyPrintRespondError> {
        let pending = self
            .pending
            .iter()
            .find(|p| p.request_id == request_id)
            .ok_or(EasyPrintRespondError::NotRequested)?;
        if !is_kind(pending.kind) {
            return Err(EasyPrintRespondError::WrongKind);
        }
        Ok(*pending)
    }

    fn answer<T>(
        &mut self,
        pending: Pending,
        answer: Result<T, u32>,
        encode: impl FnOnce(&RequestHeader, T) -> Result<Vec<u8>, EncodeError>,
    ) -> Result<EasyPrintOutput, EasyPrintRespondError> {
        let data = match answer {
            Ok(answer) => encode(&pending.header, answer).map_err(EasyPrintRespondError::Encode)?,
            Err(error_code) => failure(&pending.header, pending.kind, error_code),
        };
        self.pending.retain(|p| p.request_id != pending.request_id);
        Ok(EasyPrintOutput::Send {
            channel: pending.channel,
            data,
        })
    }
}

impl PendingKind {
    /// Whether an output of `len` bytes is within the limit the request states.
    fn fits(self, len: usize) -> bool {
        match self {
            PendingKind::ConvertDevmode { provided }
            | PendingKind::DeviceCapability { provided }
            | PendingKind::DocumentProperties { provided, .. } => {
                u32::try_from(len).is_ok_and(|len| len <= provided)
            }
            PendingKind::Initialize
            | PendingKind::AllDeviceCapabilities
            | PendingKind::DeviceAdjustment => true,
        }
    }
}

fn before_initialize() -> DecodeError {
    DecodeError::InvalidField {
        field: "SHARED_MSG_HEADER.FunctionId",
        reason: "asks about a printer before Initialize Printer",
    }
}

/// `HRESULT_FROM_WIN32` (`[MS-ERREF]` 2.1.2), and `E_FAIL` for a failure without a code.
fn hresult(error_code: u32) -> u32 {
    match error_code {
        0 => E_FAIL,
        code => 0x8007_0000 | (code & 0xFFFF),
    }
}

/// The reply that says a request of this kind failed with the Win32 error `error_code`.
fn failure(header: &RequestHeader, kind: PendingKind, error_code: u32) -> Vec<u8> {
    let result = hresult(error_code);
    match kind {
        PendingKind::Initialize => Ok(pdu::encode_result(header, result)),
        PendingKind::AllDeviceCapabilities => {
            pdu::encode_all_device_capabilities(header, &[], result)
        }
        PendingKind::ConvertDevmode { .. } => ConvertDevmodeReply {
            output: Vec::new(),
            needed: 0,
            succeeded: false,
            error_code,
            result,
        }
        .encode(header),
        PendingKind::DeviceCapability { .. } => DeviceCapabilityReply {
            return_value: DRIVER_CALL_FAILED.cast_unsigned(),
            output: Vec::new(),
            result,
        }
        .encode(header),
        PendingKind::DocumentProperties { .. } => DocumentPropertiesReply {
            return_value: DRIVER_CALL_FAILED,
            error_code,
            devmode: Vec::new(),
            result,
        }
        .encode(header),
        PendingKind::DeviceAdjustment => pdu::encode_device_adjustment(header, &[], result),
    }
    .expect("a failure carries no variable-length field")
}

#[cfg(test)]
mod tests {
    use super::*;

    const S_OK_BYTES: [u8; 4] = [0; 4];

    fn handle(channel_id: u32) -> DynamicChannelHandle {
        DynamicChannelHandle::with_generation(channel_id, 0)
    }

    fn message(message_id: u8, function_id: u16, payload: &[u8]) -> Vec<u8> {
        let [low, high] = function_id.to_le_bytes();
        let mut message = vec![0, 0, 0, 0, message_id, 0, 0, 0, low, high, 0, 0];
        message.extend_from_slice(payload);
        message
    }

    fn send(channel: DynamicChannelHandle, message_id: u8, payload: &[&[u8]]) -> EasyPrintOutput {
        let mut data = vec![0, 0, 0, 0, message_id, 0, 0, 0];
        data.extend(payload.concat());
        EasyPrintOutput::Send { channel, data }
    }

    fn close(channel: DynamicChannelHandle) -> Vec<EasyPrintOutput> {
        vec![EasyPrintOutput::Close { channel }]
    }

    fn requested(outputs: &[EasyPrintOutput]) -> (u64, u32, PrinterDriverRequest) {
        let [
            EasyPrintOutput::Request {
                request_id,
                device_id,
                request,
            },
        ] = outputs
        else {
            panic!("one request expected: {outputs:?}");
        };
        (*request_id, *device_id, request.clone())
    }

    fn initialize(h: &mut EasyPrint, channel: DynamicChannelHandle, device_id: u8) {
        let asked = h.process(channel, &message(1, 0x100, &[device_id, 0, 0, 0]));
        let (request_id, asked_about, request) = requested(&asked);
        assert_eq!(asked_about, u32::from(device_id));
        assert_eq!(request, PrinterDriverRequest::Initialize);
        assert_eq!(
            h.respond_initialize(request_id, Ok(())),
            Ok(send(channel, 1, &[&S_OK_BYTES]))
        );
    }

    /// A helper with printer 5 initialized on the returned channel.
    fn initialized() -> (EasyPrint, DynamicChannelHandle) {
        let mut h = EasyPrint::default();
        let channel = handle(9);
        assert!(h.opened("XPSRD", channel));
        initialize(&mut h, channel, 5);
        (h, channel)
    }

    const CONVERT_DEVMODE_4: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0];

    fn capability_request(provided: u8) -> [u8; 10] {
        [0, 0, 0, 0, 2, 0, provided, 0, 0, 0]
    }

    fn document_properties_request(mode: u8, provided: u8) -> [u8; 20] {
        let mut payload = [0; 20];
        payload[0] = mode;
        payload[16] = provided;
        payload
    }

    #[test]
    fn only_easy_prints_channels_are_taken() {
        let mut h = EasyPrint::default();
        assert!(!h.opened("AUDIO_INPUT", handle(1)));
        assert_eq!(h.process(handle(1), &message(1, 0x100, &[5, 0, 0, 0])), []);
        assert!(h.opened("XPSRD", handle(2)));
        assert!(h.opened("TSVCTKT", handle(3)));
    }

    #[test]
    fn a_printer_that_cannot_be_opened_leaves_its_channel_without_one() {
        let mut h = EasyPrint::default();
        let channel = handle(9);
        h.opened("XPSRD", channel);
        let (request_id, ..) = requested(&h.process(channel, &message(3, 0x100, &[5, 0, 0, 0])));
        assert_eq!(
            h.respond_initialize(request_id, Err(5)),
            Ok(send(channel, 3, &[&[5, 0, 7, 0x80]]))
        );
        initialize(&mut h, channel, 6);
        let (request_id, ..) = requested(&h.process(channel, &message(4, 0x100, &[7, 0, 0, 0])));
        assert_eq!(
            h.respond_initialize(request_id, Err(0)),
            Ok(send(channel, 4, &[&[5, 0x40, 0, 0x80]])),
            "a failure without a code is no success"
        );
        let (request_id, ..) = requested(&h.process(channel, &message(5, 0x100, &[7, 0, 0, 0])));
        assert_eq!(
            h.respond_initialize(request_id, Err(0x000A_0005)),
            Ok(send(channel, 5, &[&[5, 0, 7, 0x80]])),
            "HRESULT_FROM_WIN32 keeps the code's low 16 bits"
        );
        assert_eq!(h.process(channel, &message(6, 0x101, &[])), close(channel));
    }

    #[test]
    fn a_printer_that_cannot_be_opened_again_keeps_its_other_channel() {
        let (mut h, first) = initialized();
        let second = handle(10);
        h.opened("XPSRD", second);
        let (request_id, ..) = requested(&h.process(second, &message(2, 0x100, &[5, 0, 0, 0])));
        h.respond_initialize(request_id, Err(5)).unwrap();
        let (_, device_id, _) = requested(&h.process(first, &message(3, 0x101, &[])));
        assert_eq!(device_id, 5);
        assert_eq!(h.process(second, &message(4, 0x101, &[])), close(second));
    }

    /// The failure of an Initialize Printer the server has replaced does not undo the later one,
    /// whether that names another printer or the same.
    #[test]
    fn a_late_failure_leaves_the_printer_named_since() {
        for later in [6, 5] {
            let mut h = EasyPrint::default();
            let channel = handle(9);
            h.opened("XPSRD", channel);
            let (first, ..) = requested(&h.process(channel, &message(1, 0x100, &[5, 0, 0, 0])));
            let (second, ..) =
                requested(&h.process(channel, &message(2, 0x100, &[later, 0, 0, 0])));
            h.respond_initialize(second, Ok(())).unwrap();
            h.respond_initialize(first, Err(5)).unwrap();
            let (_, device_id, _) = requested(&h.process(channel, &message(3, 0x101, &[])));
            assert_eq!(device_id, u32::from(later));
        }
    }

    /// A refused Initialize Printer is a failed one: its printer was never put to the host.
    #[test]
    fn an_initialize_past_the_limit_leaves_its_channel_without_a_printer() {
        let (mut h, channel) = initialized();
        let waiting: Vec<_> = (0..16)
            .map(|id| requested(&h.process(channel, &message(id, 0x101, &[]))).0)
            .collect();
        assert_eq!(
            h.process(channel, &message(16, 0x100, &[7, 0, 0, 0])),
            [send(channel, 16, &[&[0xAA, 0x05, 0x07, 0x80]])]
        );
        h.respond_all_device_capabilities(waiting[0], Ok(&[]))
            .expect("what was asked before still waits");
        assert_eq!(h.process(channel, &message(17, 0x101, &[])), close(channel));
    }

    #[test]
    fn all_device_capabilities_are_answered() {
        let (mut h, channel) = initialized();
        let (request_id, device_id, request) =
            requested(&h.process(channel, &message(2, 0x101, &[])));
        assert_eq!(
            (device_id, request),
            (5, PrinterDriverRequest::AllDeviceCapabilities)
        );
        let capability = |len| DeviceCapabilities {
            return_value: 3,
            error_code: 1,
            data: vec![7; len],
        };
        assert!(matches!(
            h.respond_all_device_capabilities(request_id, Ok(&[capability(0x1_0000)])),
            Err(EasyPrintRespondError::Encode(EncodeError::TooLong { .. }))
        ));
        assert_eq!(
            h.respond_all_device_capabilities(request_id, Ok(&[capability(2)])),
            Ok(send(
                channel,
                2,
                &[
                    &[1, 0, 0, 0],
                    &[3, 0, 0, 0, 1, 0, 0, 0, 2, 0, 7, 7, 2, 0],
                    &S_OK_BYTES
                ]
            )),
            "the refused answer left the request waiting"
        );
        let (request_id, ..) = requested(&h.process(channel, &message(3, 0x101, &[])));
        assert_eq!(
            h.respond_all_device_capabilities(request_id, Err(5)),
            Ok(send(channel, 3, &[&[0; 4], &[5, 0, 7, 0x80]]))
        );
    }

    /// 3.2.5.3.2.4: an output longer than `cbProvided` is not sent, and `cbNeeded` is its length.
    #[test]
    fn convert_devmode_is_answered() {
        let (mut h, channel) = initialized();
        let ask = |h: &mut EasyPrint, id| {
            let (request_id, _, request) =
                requested(&h.process(channel, &message(id, 0x102, &CONVERT_DEVMODE_4)));
            assert!(matches!(
                request,
                PrinterDriverRequest::ConvertDevmode(ConvertDevmode { provided: 4, .. })
            ));
            request_id
        };
        let id = ask(&mut h, 2);
        assert_eq!(
            h.respond_convert_devmode(id, Ok(b"four".to_vec())),
            Ok(send(
                channel,
                2,
                &[
                    &[4, 0, 0, 0],
                    b"four",
                    &[4, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0],
                    &S_OK_BYTES
                ]
            ))
        );
        let id = ask(&mut h, 3);
        assert_eq!(
            h.respond_convert_devmode(id, Ok(b"fives".to_vec())),
            Ok(send(
                channel,
                3,
                &[
                    &[0, 0, 0, 0],
                    &[5, 0, 0, 0, 0, 0, 0, 0, 0x7A, 0, 0, 0],
                    &S_OK_BYTES
                ]
            ))
        );
        let id = ask(&mut h, 4);
        assert_eq!(
            h.respond_convert_devmode(id, Err(5)),
            Ok(send(
                channel,
                4,
                &[&[0; 12], &[5, 0, 0, 0], &[5, 0, 7, 0x80]]
            ))
        );
    }

    #[test]
    fn a_device_capability_is_answered() {
        let (mut h, channel) = initialized();
        let ask = |h: &mut EasyPrint, id, provided| {
            let payload = capability_request(provided);
            let (request_id, _, request) =
                requested(&h.process(channel, &message(id, 0x104, &payload)));
            assert_eq!(
                request,
                PrinterDriverRequest::DeviceCapability(GetDeviceCapability {
                    devmode: Vec::new(),
                    capability: 2,
                    provided: u32::from(provided),
                })
            );
            request_id
        };
        let answer = || {
            Ok(DeviceCapability {
                return_value: 2,
                data: b"four".to_vec(),
            })
        };
        let id = ask(&mut h, 2, 4);
        assert_eq!(
            h.respond_device_capability(id, answer()),
            Ok(send(
                channel,
                2,
                &[&[2, 0, 0, 0, 4, 0, 0, 0], b"four", &S_OK_BYTES]
            ))
        );
        let id = ask(&mut h, 3, 0);
        assert_eq!(
            h.respond_device_capability(id, answer()),
            Ok(send(channel, 3, &[&[2, 0, 0, 0, 0, 0, 0, 0], &S_OK_BYTES])),
            "no room asks for the count alone"
        );
        let id = ask(&mut h, 4, 3);
        assert_eq!(
            h.respond_device_capability(id, answer()),
            Ok(send(channel, 4, &[&[0xFF; 4], &[0; 4], &S_OK_BYTES])),
            "too little room fails as the driver call does"
        );
        let id = ask(&mut h, 5, 4);
        assert_eq!(
            h.respond_device_capability(id, Err(50)),
            Ok(send(channel, 5, &[&[0xFF; 4], &[0; 4], &[50, 0, 7, 0x80]]))
        );
    }

    /// 2.2.4.2.8 and 3.2.5.3.2.8: with `fMode` 0 the return value is 0, or the size a devmode too
    /// long needs; with any other it is 1, 0 when the user canceled, or -1.
    #[test]
    fn document_properties_are_answered() {
        use DocumentPropertiesAnswer::{Canceled, Devmode};
        let (mut h, channel) = initialized();
        let ask = |h: &mut EasyPrint, id, mode| {
            let payload = document_properties_request(mode, 4);
            let (request_id, _, request) =
                requested(&h.process(channel, &message(id, 0x105, &payload)));
            assert_eq!(
                request,
                PrinterDriverRequest::DocumentProperties(DocumentProperties {
                    mode: u32::from(mode),
                    server_window: 0,
                    devmode: Vec::new(),
                    provided: 4,
                })
            );
            request_id
        };
        let fits: &[u8] = &[0, 0, 0, 0, 4, 0, 0, 0, b'f', b'o', b'u', b'r'];
        let too_long: &[u8] = &[0x7A, 0, 0, 0, 0, 0, 0, 0];
        for (id, mode, answer, reply) in [
            (
                2,
                0,
                Ok(Devmode(b"four".to_vec())),
                [&[0; 4], fits, &S_OK_BYTES],
            ),
            (
                3,
                2,
                Ok(Devmode(b"four".to_vec())),
                [&[1, 0, 0, 0], fits, &S_OK_BYTES],
            ),
            (
                4,
                0,
                Ok(Devmode(b"fives".to_vec())),
                [&[5, 0, 0, 0], too_long, &S_OK_BYTES],
            ),
            (
                5,
                2,
                Ok(Devmode(b"fives".to_vec())),
                [&[0xFF; 4], too_long, &S_OK_BYTES],
            ),
            (6, 4, Ok(Canceled), [&[0; 4], &[0; 8], &S_OK_BYTES]),
            (
                7,
                2,
                Err(5),
                [&[0xFF; 4], &[5, 0, 0, 0, 0, 0, 0, 0], &[5, 0, 7, 0x80]],
            ),
        ] {
            let request_id = ask(&mut h, id, mode);
            assert_eq!(
                h.respond_document_properties(request_id, answer),
                Ok(send(channel, id, &reply)),
                "request {id}"
            );
        }
    }

    #[test]
    fn a_device_adjustment_is_answered() {
        let (mut h, channel) = initialized();
        let ask = |h: &mut EasyPrint, id| {
            let (request_id, _, request) =
                requested(&h.process(channel, &message(id, 0x10C, &[0; 12])));
            assert!(matches!(request, PrinterDriverRequest::DeviceAdjustment(_)));
            request_id
        };
        let property = PrinterProperty {
            property_type: 4,
            name: vec![u16::from(b'n')],
            value: vec![9],
        };
        let id = ask(&mut h, 2);
        assert_eq!(
            h.respond_device_adjustment(id, Ok(&[property])),
            Ok(send(
                channel,
                2,
                &[
                    &[1, 0, 0, 0, 4, 0, 0, 0, 2, 0, 0, 0, b'n', 0, 1, 0, 0, 0, 9],
                    &S_OK_BYTES
                ]
            ))
        );
        let id = ask(&mut h, 3);
        assert_eq!(
            h.respond_device_adjustment(id, Err(50)),
            Ok(send(channel, 3, &[&[0; 4], &[50, 0, 7, 0x80]]))
        );
    }

    /// 3.1.5.1 and 3.1.5.2.1.2: an Interface Query and a `FunctionId` the interface does not list
    /// get the header alone, before Initialize Printer too.
    #[test]
    fn an_interface_query_and_an_unlisted_function_are_unsupported() {
        let mut h = EasyPrint::default();
        let channel = handle(9);
        h.opened("XPSRD", channel);
        for (id, function_id, payload) in
            [(1, 0x002, &[0; 16][..]), (2, 0x103, &[]), (3, 0x108, &[])]
        {
            assert_eq!(
                h.process(channel, &message(id, function_id, payload)),
                [send(channel, id, &[])],
                "{function_id:#x}"
            );
        }
    }

    #[test]
    fn user_interface_requests_are_not_implemented() {
        let (mut h, channel) = initialized();
        for function_id in [0x106, 0x107, 0x109, 0x10A, 0x10B] {
            assert_eq!(
                h.process(channel, &message(2, function_id, &[])),
                [send(channel, 2, &[&[0x01, 0x40, 0x00, 0x80]])],
                "{function_id:#x}"
            );
        }
    }

    #[test]
    fn every_request_on_the_ticket_channel_is_unsupported() {
        let mut h = EasyPrint::default();
        let channel = handle(9);
        h.opened("TSVCTKT", channel);
        for function_id in [0x002, 0x100, 0x101, 0x107, 0x200] {
            assert_eq!(
                h.process(channel, &message(2, function_id, &[])),
                [send(channel, 2, &[])],
                "{function_id:#x}"
            );
        }
        assert_eq!(h.process(channel, &message(3, 1, &[])), []);
        assert_eq!(h.process(channel, &message(4, 0x100, &[])), close(channel));
    }

    /// 3.2.5.3.1: such a request is ignored and the channel closed.
    #[test]
    fn a_request_before_initialize_printer_closes_the_channel() {
        for (function_id, payload) in [
            (0x101, &[][..]),
            (0x102, &CONVERT_DEVMODE_4),
            (0x104, &capability_request(4)),
            (0x105, &document_properties_request(0, 4)),
            (0x106, &[]),
            (0x10C, &[0; 12]),
        ] {
            let mut h = EasyPrint::default();
            let channel = handle(9);
            h.opened("XPSRD", channel);
            assert_eq!(
                h.process(channel, &message(1, function_id, payload)),
                close(channel),
                "{function_id:#x}"
            );
            assert_eq!(
                h.process(channel, &message(2, 0x100, &[5, 0, 0, 0])),
                [],
                "closed"
            );
        }
    }

    #[test]
    fn a_malformed_message_closes_only_its_channel() {
        let mut other_interface = message(2, 0x101, &[]);
        other_interface[0] = 1;
        for malformed in [
            message(2, 0x102, &CONVERT_DEVMODE_4[..15]),
            vec![0; 11],
            other_interface,
        ] {
            let (mut h, channel) = initialized();
            let other = handle(10);
            h.opened("XPSRD", other);
            initialize(&mut h, other, 6);
            let (owed, ..) = requested(&h.process(channel, &message(2, 0x101, &[])));
            assert_eq!(h.process(channel, &malformed), close(channel));
            assert_eq!(
                h.respond_all_device_capabilities(owed, Ok(&[])),
                Err(EasyPrintRespondError::NotRequested)
            );
            let (_, device_id, _) = requested(&h.process(other, &message(2, 0x101, &[])));
            assert_eq!(device_id, 6);
        }
    }

    /// 3.1.5.2.2.2: a Release gets no reply and disables the interface.
    #[test]
    fn a_released_interface_takes_no_more_messages() {
        let (mut h, channel) = initialized();
        let (owed, ..) = requested(&h.process(channel, &message(2, 0x101, &[])));
        assert_eq!(h.process(channel, &message(3, 1, &[])), []);
        assert_eq!(
            h.respond_all_device_capabilities(owed, Ok(&[])),
            Err(EasyPrintRespondError::NotRequested)
        );
        assert_eq!(
            h.process(channel, &message(4, 0x100, &[5, 0, 0, 0])),
            close(channel)
        );
    }

    /// The server numbers each channel's messages on its own, so two printers' requests may carry
    /// the same `MessageId`.
    #[test]
    fn two_printers_are_answered_on_their_own_channels() {
        let (mut h, first) = initialized();
        let second = handle(10);
        h.opened("XPSRD", second);
        initialize(&mut h, second, 6);
        let (from_first, device_id, _) = requested(&h.process(first, &message(2, 0x101, &[])));
        assert_eq!(device_id, 5);
        let (from_second, device_id, _) = requested(&h.process(second, &message(2, 0x101, &[])));
        assert_eq!(device_id, 6);
        assert_eq!(
            h.respond_all_device_capabilities(from_second, Ok(&[])),
            Ok(send(second, 2, &[&[0; 4], &S_OK_BYTES]))
        );
        assert_eq!(
            h.respond_all_device_capabilities(from_first, Ok(&[])),
            Ok(send(first, 2, &[&[0; 4], &S_OK_BYTES]))
        );
    }

    /// Measured on Windows 11: it closes a printer's channel and opens another for the printer.
    #[test]
    fn a_printer_may_come_back_on_another_channel() {
        let (mut h, first) = initialized();
        let (owed, ..) = requested(&h.process(first, &message(2, 0x101, &[])));
        h.closed(first);
        assert_eq!(
            h.respond_all_device_capabilities(owed, Ok(&[])),
            Err(EasyPrintRespondError::NotRequested)
        );
        let again = DynamicChannelHandle::with_generation(9, 1);
        h.opened("XPSRD", again);
        assert_eq!(h.process(first, &message(1, 0x100, &[5, 0, 0, 0])), []);
        initialize(&mut h, again, 5);
    }

    #[test]
    fn a_removed_printers_channels_are_closed() {
        let (mut h, channel) = initialized();
        let other = handle(10);
        h.opened("XPSRD", other);
        initialize(&mut h, other, 6);
        assert_eq!(h.printer_removed(7), []);
        assert_eq!(h.printer_removed(5), close(channel));
        assert_eq!(h.printer_removed(5), []);
        let (_, device_id, _) = requested(&h.process(other, &message(2, 0x101, &[])));
        assert_eq!(device_id, 6);
    }

    #[test]
    fn an_answer_is_taken_once_and_only_of_its_kind() {
        let (mut h, channel) = initialized();
        let (request_id, ..) = requested(&h.process(channel, &message(2, 0x101, &[])));
        assert_eq!(
            h.respond_initialize(request_id, Ok(())),
            Err(EasyPrintRespondError::WrongKind)
        );
        assert_eq!(
            h.respond_convert_devmode(request_id, Ok(Vec::new())),
            Err(EasyPrintRespondError::WrongKind)
        );
        assert!(
            h.respond_all_device_capabilities(request_id, Ok(&[]))
                .is_ok()
        );
        assert_eq!(
            h.respond_all_device_capabilities(request_id, Ok(&[])),
            Err(EasyPrintRespondError::NotRequested)
        );
    }

    /// A request past the most kept waiting fails with `ERROR_NO_SYSTEM_RESOURCES`, on its channel
    /// alone.
    #[test]
    fn requests_kept_waiting_are_bounded_on_each_channel() {
        let (mut h, channel) = initialized();
        let (first, ..) = requested(&h.process(channel, &message(0, 0x101, &[])));
        for id in 1..16 {
            requested(&h.process(channel, &message(id, 0x101, &[])));
        }
        assert_eq!(
            h.process(channel, &message(16, 0x101, &[])),
            [send(channel, 16, &[&[0; 4], &[0xAA, 0x05, 0x07, 0x80]])]
        );
        let other = handle(10);
        h.opened("XPSRD", other);
        initialize(&mut h, other, 6);
        h.respond_all_device_capabilities(first, Ok(&[])).unwrap();
        let (_, device_id, _) = requested(&h.process(channel, &message(17, 0x101, &[])));
        assert_eq!(device_id, 5, "the refused request changed nothing");
    }
}
