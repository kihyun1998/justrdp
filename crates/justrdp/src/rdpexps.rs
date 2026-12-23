//! Easy Print (MS-RDPEXPS) as a sans-IO helper the host drives: the server asks about each printer
//! that takes XPS on a dynamic channel of its own, and makes the printer's queue from the answers.
//!
//! The host registers [`CHANNEL_NAME`] and [`TICKET_CHANNEL_NAME`] in
//! `SessionConfig::dynamic_channels`, gives the same list to
//! `DeviceRedirection::register_dynamic_channels`, and adds printers with `Printer::takes_xps`.
//! It then passes each `SessionOutput::DynamicChannelOpened`, `DynamicChannelData` and
//! `DynamicChannelClosed` to [`EasyPrint::opened`], [`EasyPrint::process`] and
//! [`EasyPrint::closed`], sends every [`EasyPrintOutput::Send`] on its channel, closes the channel of
//! every [`EasyPrintOutput::Close`], and answers every [`EasyPrintOutput::Request`] and
//! [`EasyPrintOutput::TicketRequest`] from the printer's driver. A job then arrives as a
//! `rdpdr::PrinterRequest`, its data an XPS document. After `DeviceRedirection::remove_printer`, and
//! before the printer's `device_id` is given to another, it calls [`EasyPrint::printer_removed`].
//!
//! The driver's own dialogs (2.2.4.3) are the host's to show, wherever its windows go. A
//! [`PrinterDriverRequest::ShowDocumentProperties`] or
//! [`PrinterDriverRequest::ShowPrinterProperties`] is answered with [`EasyPrint::respond_dialog`] as
//! soon as the window is up. What the user chose follows whenever the window closes, under the same
//! `request_id`, with [`EasyPrint::report_document_properties`] or
//! [`EasyPrint::report_printer_properties`]. Until then the server may ask for
//! [`EasyPrintOutput::MoveDialog`] and [`EasyPrintOutput::CloseDialog`]. The helper keeps no clock:
//! the server's reply to a result is awaited while the channel is open, though 3.1.2 gives it 60
//! seconds.
//!
//! **An application on the server waits while the host answers.** The server asks in the middle of
//! the application's own printing calls, one request after another and dozens for one job, so a slow
//! answer holds the application up each time. Without one, Windows 11 closes the channel after 60
//! seconds and the application's call fails; Windows 7, Windows Server 2008 R2 and older have no such
//! timer (3.1.2).

use crate::DynamicChannelHandle;
use justrdp_pdu::rdpexps::{
    self as pdu, BindPrinterReply, ConvertDevmodeReply, DeviceCapabilityReply,
    DocumentPropertiesReply, DriverRequest, RequestHeader, TicketRequest,
};
pub use justrdp_pdu::rdpexps::{
    CHANNEL_NAME, ConvertDevmode, DeviceCapabilities, DevmodeToPrintTicket, DocumentProperties,
    GetDeviceAdjustment, GetDeviceCapability, PrintTicketToDevmode, PrinterProperties,
    PrinterProperty, TICKET_CHANNEL_NAME,
};
use justrdp_pdu::{DecodeError, EncodeError};

/// The most requests of one channel kept waiting for the host; one past it is answered with
/// `ERROR_NO_SYSTEM_RESOURCES`. A dialog's result the server has not acknowledged counts as one.
pub const MAX_PENDING_REQUESTS: usize = 16;

const S_OK: u32 = 0;
const E_FAIL: u32 = 0x8000_4005;
const E_INVALIDARG: u32 = 0x8007_0057;
const ERROR_INVALID_HANDLE: u32 = 0x0000_0006;
const ERROR_INSUFFICIENT_BUFFER: u32 = 0x0000_007A;
const ERROR_BUSY: u32 = 0x0000_00AA;
const ERROR_CANCELLED: u32 = 0x0000_04C7;
const ERROR_NO_SYSTEM_RESOURCES: u32 = 0x0000_05AA;
const IDOK: i32 = 1;
const IDCANCEL: i32 = 2;
const CALLBACK_MESSAGE_ID: u32 = 0;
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
    /// names, by `request_id`, in any order. What a late answer costs is in the
    /// module's documentation.
    Request {
        /// The ID the answer is paired by.
        request_id: u64,
        /// The `device_id` the printer was announced with, as the server names it: the host
        /// refuses one it does not redirect.
        device_id: u32,
        /// What the server asks.
        request: PrinterDriverRequest,
    },
    /// The server asks about a printer's print tickets, answered as a
    /// [`EasyPrintOutput::Request`] is.
    TicketRequest {
        /// The ID the answer is paired by.
        request_id: u64,
        /// The `device_id` the printer was announced with, as the server names it: the host
        /// refuses one it does not redirect.
        device_id: u32,
        /// What the server asks.
        request: PrintTicketRequest,
    },
    /// The host closes a dialog it shows, or leaves one it was only asked for: the server canceled
    /// it, or its channel is gone or its printer removed. Nothing the host reports for it is awaited
    /// any more.
    CloseDialog {
        /// The ID of the request that asked for the dialog.
        request_id: u64,
    },
    /// The server moves the document properties dialog the host shows (3.2.5.3.3.3).
    MoveDialog {
        /// The ID of the request that asked for the dialog.
        request_id: u64,
        /// The left edge, counted from the left of the session's desktop.
        x: i32,
        /// The top edge, counted from the top of the session's desktop.
        y: i32,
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
    /// Show the driver's document properties, a printer's printing preferences, starting from the
    /// request's devmode. Answered with [`EasyPrint::respond_dialog`], and with
    /// [`EasyPrint::report_document_properties`] once the dialog is closed.
    ShowDocumentProperties(DocumentProperties),
    /// Show the driver's printer properties, its device settings. Answered with
    /// [`EasyPrint::respond_dialog`], and with [`EasyPrint::report_printer_properties`] once the
    /// dialog is closed.
    ShowPrinterProperties(PrinterProperties),
}

/// What the server asks about a printer's print tickets, the XML form of its settings
/// (`TSVCTKT`, 2.2.3).
///
/// The requests are the calls of Windows' `IPrintTicketProvider`. Tickets, capabilities and
/// devmodes are carried unread, a document the server sends none of as an empty one. A failure is
/// answered with the driver call's `HRESULT`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrintTicketRequest {
    /// The Print Schema versions the driver supports, answered with
    /// [`EasyPrint::respond_supported_versions`]. It comes before [`PrintTicketRequest::Bind`].
    SupportedVersions,
    /// Open the printer's driver for tickets, answered with [`EasyPrint::respond_bind`]. The
    /// server's next requests on this channel are about this printer.
    Bind {
        /// The Print Schema version the server asks for.
        version: u32,
    },
    /// The driver's default namespace, answered with [`EasyPrint::respond_device_namespace`].
    DeviceNamespace,
    /// The devmode with the ticket's settings, answered with
    /// [`EasyPrint::respond_print_ticket_devmode`].
    ToDevmode(PrintTicketToDevmode),
    /// The ticket with the devmode's settings, answered with
    /// [`EasyPrint::respond_ticket_document`].
    FromDevmode(DevmodeToPrintTicket),
    /// The printer's capabilities, answered with [`EasyPrint::respond_ticket_document`].
    Capabilities,
    /// The printer's capabilities under a ticket, answered with
    /// [`EasyPrint::respond_ticket_document`].
    CapabilitiesFor {
        /// The ticket.
        ticket: Vec<u8>,
    },
    /// The ticket made valid for the printer, answered with
    /// [`EasyPrint::respond_ticket_document`].
    Validate {
        /// The ticket.
        ticket: Vec<u8>,
    },
}

/// What the driver answered to a [`PrintTicketRequest::Bind`]: the output of
/// `IPrintTicketProvider::BindPrinter`, which the server's printing system reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrintTicketBinding {
    /// `pOptions`, a `SHIMOPTS`.
    pub options: u32,
    /// `pDevModeFlags`: the `DM_*` bits of the devmode fields the driver takes care of.
    pub devmode_flags: u32,
    /// `ppNamespaces`: the driver's private namespaces.
    pub namespaces: Vec<String>,
}

/// What the driver answered to a [`PrinterDriverRequest::DeviceCapability`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceCapability {
    /// The driver call's return value: a count of elements, or the capability itself.
    pub return_value: u32,
    /// The elements. Not sent when the request provides no room for any.
    pub data: Vec<u8>,
}

/// What the driver answered to a [`PrinterDriverRequest::DocumentProperties`] or a
/// [`PrinterDriverRequest::ShowDocumentProperties`].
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
    /// No request with this ID waits: answered already, or its channel is gone or its dialog
    /// canceled.
    NotRequested,
    /// The request waits for another method, as a dialog's does for
    /// [`EasyPrint::respond_dialog`] before its result.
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
    /// The printer the last Initialize Printer or Bind Printer named, unless that failed, or on a
    /// ticket channel not bound the one Get Supported Versions named.
    printer: Option<NamedPrinter>,
    /// Whether the server released the channel's interface.
    released: bool,
}

#[derive(Debug, Clone, Copy)]
struct NamedPrinter {
    device_id: u32,
    /// The request that named it.
    request_id: u64,
    bound: bool,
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
    Dialog,
    Ticket(TicketAnswer),
}

#[derive(Debug, Clone, Copy)]
struct Dialog {
    request_id: u64,
    device_id: u32,
    channel: DynamicChannelHandle,
    callback: u32,
    kind: DialogKind,
    provided: u32,
    reported: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DialogKind {
    Document,
    Printer,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TicketAnswer {
    SupportedVersions,
    Binding,
    DeviceNamespace,
    Devmode,
    Document,
}

/// The client side of a session's Easy Print channels.
#[derive(Debug, Clone, Default)]
pub struct EasyPrint {
    channels: Vec<Channel>,
    pending: Vec<Pending>,
    dialogs: Vec<Dialog>,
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

    /// The server closed `channel`. Its requests that the host still owes are no longer awaited, and
    /// the host closes each dialog it still shows for one.
    #[must_use = "the host closes the dialogs named here"]
    pub fn closed(&mut self, channel: DynamicChannelHandle) -> Vec<EasyPrintOutput> {
        self.channels.retain(|c| c.handle != channel);
        self.pending.retain(|p| p.channel != channel);
        self.end_dialogs(|d| d.channel == channel)
    }

    /// The host stopped redirecting the printer `device_id`: its channels are closed before the ID
    /// may be used again (3.1.1).
    pub fn printer_removed(&mut self, device_id: u32) -> Vec<EasyPrintOutput> {
        let channels: Vec<_> = self
            .channels
            .iter()
            .filter(|c| {
                c.printer.is_some_and(|p| p.device_id == device_id)
                    || self
                        .dialogs
                        .iter()
                        .any(|d| d.channel == c.handle && d.device_id == device_id)
            })
            .map(|c| c.handle)
            .collect();
        channels.into_iter().flat_map(|c| self.close(c)).collect()
    }

    fn close(&mut self, channel: DynamicChannelHandle) -> Vec<EasyPrintOutput> {
        let mut outputs = self.closed(channel);
        outputs.push(EasyPrintOutput::Close { channel });
        outputs
    }

    fn end_dialogs(&mut self, ends: impl Fn(&Dialog) -> bool) -> Vec<EasyPrintOutput> {
        self.dialogs
            .extract_if(.., |d| ends(d))
            .filter(|d| !d.reported)
            .map(|d| EasyPrintOutput::CloseDialog {
                request_id: d.request_id,
            })
            .collect()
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
            Ok(outputs) => outputs,
            Err(error) => {
                tracing::warn!(target: "rdp_rdpexps", %channel, %error, "Easy Print channel closed");
                self.close(channel)
            }
        }
    }

    fn handle(&mut self, at: usize, message: &[u8]) -> Result<Vec<EasyPrintOutput>, DecodeError> {
        let (header, payload) = RequestHeader::decode(message)?;
        let channel = &self.channels[at];
        let handle = channel.handle;
        if let Some(dialog) = self
            .dialogs
            .iter()
            .position(|d| d.channel == handle && d.callback == header.interface_id)
        {
            return self.callback_message(at, dialog, &header);
        }
        if header.interface_id != pdu::DEFAULT_INTERFACE_ID || channel.released {
            return Err(DecodeError::InvalidField {
                field: "SHARED_MSG_HEADER.InterfaceId",
                reason: "names an interface that was never issued or was released",
            });
        }
        match channel.interface {
            Interface::PrinterDriver => {
                let request = DriverRequest::decode(header.function_id, payload)?;
                self.driver_request(at, &header, request)
            }
            Interface::PrinterTicket => {
                let request = TicketRequest::decode(header.function_id, payload)?;
                Ok(self
                    .ticket_request(at, &header, request)
                    .into_iter()
                    .collect())
            }
        }
    }

    /// 3.1.5.2.2.1: an interface no longer needed is released.
    fn callback_message(
        &mut self,
        at: usize,
        dialog: usize,
        header: &RequestHeader,
    ) -> Result<Vec<EasyPrintOutput>, DecodeError> {
        let Dialog {
            callback, reported, ..
        } = self.dialogs[dialog];
        if reported {
            if header.message_id != CALLBACK_MESSAGE_ID {
                return Err(DecodeError::InvalidField {
                    field: "SHARED_MSG_HEADER.MessageId",
                    reason: "answers no request",
                });
            }
            self.dialogs.remove(dialog);
            return Ok(vec![self.send(at, pdu::encode_release(callback))]);
        }
        if header.function_id == pdu::RIMCALL_RELEASE {
            return Ok(self.cancel(at, dialog));
        }
        Ok(vec![self.send(at, pdu::encode_unsupported(header))])
    }

    fn cancel(&mut self, at: usize, dialog: usize) -> Vec<EasyPrintOutput> {
        let Dialog { request_id, .. } = self.dialogs.remove(dialog);
        let asked = self
            .pending
            .iter()
            .position(|p| p.request_id == request_id)
            .map(|p| self.pending.remove(p));
        let failed = asked.map(|p| self.send(at, failure(&p.header, p.kind, ERROR_CANCELLED)));
        failed
            .into_iter()
            .chain([EasyPrintOutput::CloseDialog { request_id }])
            .collect()
    }

    fn cancel_requested(
        &mut self,
        at: usize,
        header: &RequestHeader,
        kind: DialogKind,
    ) -> Vec<EasyPrintOutput> {
        let done = self.send(at, pdu::encode_result(header, S_OK));
        let Some(dialog) = self.open_dialog(at, kind) else {
            return vec![done];
        };
        let release = pdu::encode_release(self.dialogs[dialog].callback);
        let mut outputs = self.cancel(at, dialog);
        outputs.extend([done, self.send(at, release)]);
        outputs
    }

    fn open_dialog(&self, at: usize, kind: DialogKind) -> Option<usize> {
        let channel = self.channels[at].handle;
        self.dialogs
            .iter()
            .position(|d| d.channel == channel && d.kind == kind && !d.reported)
    }

    fn ask_dialog(
        &mut self,
        at: usize,
        header: &RequestHeader,
        kind: DialogKind,
        provided: u32,
        callback: u32,
        request: PrinterDriverRequest,
    ) -> Result<Vec<EasyPrintOutput>, DecodeError> {
        let device_id = self.printer(at)?.device_id;
        let channel = self.channels[at].handle;
        if callback == pdu::DEFAULT_INTERFACE_ID
            || self
                .dialogs
                .iter()
                .any(|d| d.channel == channel && d.callback == callback)
        {
            return Ok(vec![
                self.send(at, pdu::encode_result(header, E_INVALIDARG)),
            ]);
        }
        let release = self.send(at, pdu::encode_release(callback));
        if self.open_dialog(at, kind).is_some() {
            let busy = failure(header, PendingKind::Dialog, ERROR_BUSY);
            return Ok(vec![self.send(at, busy), release]);
        }
        let request_id = self.next_request_id;
        let output = self.ask(at, header, PendingKind::Dialog, |request_id| {
            EasyPrintOutput::Request {
                request_id,
                device_id,
                request,
            }
        });
        if self.next_request_id == request_id {
            return Ok(vec![output, release]);
        }
        self.dialogs.push(Dialog {
            request_id,
            device_id,
            channel,
            callback,
            kind,
            provided,
            reported: false,
        });
        Ok(vec![output])
    }

    fn printer(&self, at: usize) -> Result<NamedPrinter, DecodeError> {
        self.channels[at].printer.ok_or_else(before_initialize)
    }

    fn driver_request(
        &mut self,
        at: usize,
        header: &RequestHeader,
        request: DriverRequest,
    ) -> Result<Vec<EasyPrintOutput>, DecodeError> {
        let (kind, request) = match request {
            DriverRequest::Release => return Ok(self.release(at)),
            DriverRequest::QueryInterface | DriverRequest::Unlisted => {
                return Ok(vec![self.send(at, pdu::encode_unsupported(header))]);
            }
            DriverRequest::InitializePrinter { client_printer_id } => {
                self.name_printer(at, client_printer_id, true);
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
            DriverRequest::AsyncDocumentProperties {
                properties,
                callback,
            } => {
                let provided = properties.provided;
                let request = PrinterDriverRequest::ShowDocumentProperties(properties);
                let kind = DialogKind::Document;
                return self.ask_dialog(at, header, kind, provided, callback, request);
            }
            DriverRequest::AsyncPrinterProperties {
                properties,
                callback,
            } => {
                let request = PrinterDriverRequest::ShowPrinterProperties(properties);
                return self.ask_dialog(at, header, DialogKind::Printer, 0, callback, request);
            }
            DriverRequest::CancelDocumentProperties => {
                self.printer(at)?;
                return Ok(self.cancel_requested(at, header, DialogKind::Document));
            }
            DriverRequest::CancelPrinterProperties => {
                self.printer(at)?;
                return Ok(self.cancel_requested(at, header, DialogKind::Printer));
            }
            DriverRequest::MoveDocumentProperties { x, y } => {
                self.printer(at)?;
                let moved = self.open_dialog(at, DialogKind::Document).map(|dialog| {
                    EasyPrintOutput::MoveDialog {
                        request_id: self.dialogs[dialog].request_id,
                        x: x.cast_signed(),
                        y: y.cast_signed(),
                    }
                });
                let done = self.send(at, pdu::encode_result(header, S_OK));
                return Ok(moved.into_iter().chain([done]).collect());
            }
        };
        let printer = self.printer(at)?;
        Ok(vec![self.ask(at, header, kind, |request_id| {
            EasyPrintOutput::Request {
                request_id,
                device_id: printer.device_id,
                request,
            }
        })])
    }

    fn ticket_request(
        &mut self,
        at: usize,
        header: &RequestHeader,
        request: TicketRequest,
    ) -> Option<EasyPrintOutput> {
        let bound = self.channels[at].printer.filter(|p| p.bound);
        let mut asked_about = bound.map(|p| p.device_id);
        let (answer, request) = match request {
            TicketRequest::Release => {
                self.release(at);
                return None;
            }
            TicketRequest::QueryInterface | TicketRequest::Unlisted => {
                return Some(self.send(at, pdu::encode_unsupported(header)));
            }
            TicketRequest::GetSupportedVersions { client_printer_id } => {
                asked_about = Some(client_printer_id);
                if bound.is_none() {
                    self.name_printer(at, client_printer_id, false);
                }
                (
                    TicketAnswer::SupportedVersions,
                    PrintTicketRequest::SupportedVersions,
                )
            }
            TicketRequest::BindPrinter {
                client_printer_id,
                version,
            } => {
                asked_about = Some(client_printer_id);
                self.name_printer(at, client_printer_id, true);
                (TicketAnswer::Binding, PrintTicketRequest::Bind { version })
            }
            TicketRequest::QueryDeviceNamespace => (
                TicketAnswer::DeviceNamespace,
                PrintTicketRequest::DeviceNamespace,
            ),
            TicketRequest::PrintTicketToDevmode(request) => (
                TicketAnswer::Devmode,
                PrintTicketRequest::ToDevmode(request),
            ),
            TicketRequest::DevmodeToPrintTicket(request) => (
                TicketAnswer::Document,
                PrintTicketRequest::FromDevmode(request),
            ),
            TicketRequest::PrintCapabilities => {
                (TicketAnswer::Document, PrintTicketRequest::Capabilities)
            }
            TicketRequest::PrintCapabilitiesFromPrintTicket { ticket } => (
                TicketAnswer::Document,
                PrintTicketRequest::CapabilitiesFor { ticket },
            ),
            TicketRequest::ValidatePrintTicket { ticket } => (
                TicketAnswer::Document,
                PrintTicketRequest::Validate { ticket },
            ),
        };
        let kind = PendingKind::Ticket(answer);
        let Some(device_id) = asked_about else {
            return Some(self.send(at, failure(header, kind, ERROR_INVALID_HANDLE)));
        };
        Some(self.ask(at, header, kind, |request_id| {
            EasyPrintOutput::TicketRequest {
                request_id,
                device_id,
                request,
            }
        }))
    }

    fn send(&self, at: usize, data: Vec<u8>) -> EasyPrintOutput {
        EasyPrintOutput::Send {
            channel: self.channels[at].handle,
            data,
        }
    }

    /// 3.1.5.2.2.2: only the released interface is disabled.
    fn release(&mut self, at: usize) -> Vec<EasyPrintOutput> {
        let channel = &mut self.channels[at];
        channel.released = true;
        let handle = channel.handle;
        let unanswered: Vec<_> = self
            .pending
            .extract_if(.., |p| p.channel == handle)
            .map(|p| p.request_id)
            .collect();
        self.end_dialogs(|d| unanswered.contains(&d.request_id))
    }

    fn name_printer(&mut self, at: usize, device_id: u32, bound: bool) {
        self.channels[at].printer = Some(NamedPrinter {
            device_id,
            request_id: self.next_request_id,
            bound,
        });
    }

    fn ask(
        &mut self,
        at: usize,
        header: &RequestHeader,
        kind: PendingKind,
        output: impl FnOnce(u64) -> EasyPrintOutput,
    ) -> EasyPrintOutput {
        let channel = self.channels[at].handle;
        let owed = self.pending.iter().filter(|p| p.channel == channel);
        let unacknowledged = self
            .dialogs
            .iter()
            .filter(|d| d.channel == channel && d.reported);
        if owed.count() + unacknowledged.count() >= MAX_PENDING_REQUESTS {
            tracing::warn!(target: "rdp_rdpexps", %channel, "too many requests wait");
            self.forget_printer_named_by(self.next_request_id);
            return self.send(at, failure(header, kind, ERROR_NO_SYSTEM_RESOURCES));
        }
        let request_id = self.next_request_id;
        self.next_request_id += 1;
        self.pending.push(Pending {
            request_id,
            channel,
            header: *header,
            kind,
        });
        output(request_id)
    }

    fn forget_printer_named_by(&mut self, request_id: u64) {
        for channel in &mut self.channels {
            channel.printer = channel.printer.filter(|p| p.request_id != request_id);
        }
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
            self.forget_printer_named_by(request_id);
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

    /// The answer to a request for a dialog: that the host shows it, or the Win32 error code it failed
    /// with, after which there is no dialog. The server's 60 seconds are for this answer, not for the
    /// user's.
    pub fn respond_dialog(
        &mut self,
        request_id: u64,
        answer: Result<(), u32>,
    ) -> Result<Vec<EasyPrintOutput>, EasyPrintRespondError> {
        let pending = self.waiting(request_id, |kind| kind == PendingKind::Dialog)?;
        let mut outputs = vec![self.answer(pending, answer, |header, ()| {
            Ok(pdu::encode_result(header, S_OK))
        })?];
        if answer.is_err() {
            let refused = self.dialogs.extract_if(.., |d| d.request_id == request_id);
            outputs.extend(refused.map(|d| EasyPrintOutput::Send {
                channel: d.channel,
                data: pdu::encode_release(d.callback),
            }));
        }
        Ok(outputs)
    }

    /// What came of the dialog a [`PrinterDriverRequest::ShowDocumentProperties`] asked for, once it
    /// is closed: the settings the user picked, that the user canceled, or the Win32 error code the
    /// driver failed with. An application's own printing dialog gets the settings; Windows 11 does
    /// not store them as the printer's defaults, and tells its user so.
    pub fn report_document_properties(
        &mut self,
        request_id: u64,
        result: Result<DocumentPropertiesAnswer, u32>,
    ) -> Result<EasyPrintOutput, EasyPrintRespondError> {
        self.report(request_id, |dialog| {
            if dialog.kind != DialogKind::Document {
                return Err(EasyPrintRespondError::WrongKind);
            }
            let (return_value, error_code, devmode) = match result {
                Ok(DocumentPropertiesAnswer::Devmode(devmode))
                    if fits(devmode.len(), dialog.provided) =>
                {
                    (IDOK, 0, devmode)
                }
                Ok(DocumentPropertiesAnswer::Devmode(devmode)) => (
                    i32::try_from(devmode.len()).unwrap_or(i32::MAX),
                    ERROR_INSUFFICIENT_BUFFER,
                    Vec::new(),
                ),
                Ok(DocumentPropertiesAnswer::Canceled) => (IDCANCEL, 0, Vec::new()),
                Err(error_code) => (DRIVER_CALL_FAILED, error_code, Vec::new()),
            };
            pdu::encode_document_properties_callback(
                dialog.callback,
                CALLBACK_MESSAGE_ID,
                return_value.cast_unsigned(),
                error_code,
                &devmode,
            )
            .map_err(EasyPrintRespondError::Encode)
        })
    }

    /// What came of the dialog a [`PrinterDriverRequest::ShowPrinterProperties`] asked for, once it is
    /// closed: that the driver's call succeeded, or the Win32 error code it failed with. The printer's
    /// settings stay with the host.
    pub fn report_printer_properties(
        &mut self,
        request_id: u64,
        result: Result<(), u32>,
    ) -> Result<EasyPrintOutput, EasyPrintRespondError> {
        self.report(request_id, |dialog| {
            if dialog.kind != DialogKind::Printer {
                return Err(EasyPrintRespondError::WrongKind);
            }
            Ok(pdu::encode_printer_properties_callback(
                dialog.callback,
                CALLBACK_MESSAGE_ID,
                u32::from(result.is_ok()),
                result.err().unwrap_or(0),
            ))
        })
    }

    fn report(
        &mut self,
        request_id: u64,
        encode: impl FnOnce(&Dialog) -> Result<Vec<u8>, EasyPrintRespondError>,
    ) -> Result<EasyPrintOutput, EasyPrintRespondError> {
        if self.pending.iter().any(|p| p.request_id == request_id) {
            return Err(EasyPrintRespondError::WrongKind);
        }
        let dialog = self
            .dialogs
            .iter_mut()
            .find(|d| d.request_id == request_id && !d.reported)
            .ok_or(EasyPrintRespondError::NotRequested)?;
        let data = encode(dialog)?;
        dialog.reported = true;
        Ok(EasyPrintOutput::Send {
            channel: dialog.channel,
            data,
        })
    }

    /// The answer to [`PrintTicketRequest::SupportedVersions`]: the versions, in any order, or the
    /// `HRESULT` the driver failed with.
    pub fn respond_supported_versions(
        &mut self,
        request_id: u64,
        answer: Result<&[u32], u32>,
    ) -> Result<EasyPrintOutput, EasyPrintRespondError> {
        let pending = self.waiting_ticket(request_id, TicketAnswer::SupportedVersions)?;
        self.answer(pending, answer, |header, versions| {
            pdu::encode_supported_versions(header, versions, S_OK)
        })
    }

    /// The answer to [`PrintTicketRequest::Bind`], or the `HRESULT` the driver failed with. After a
    /// failure the channel has no printer until the server binds it again. Refused when a
    /// namespace holds U+0000.
    pub fn respond_bind(
        &mut self,
        request_id: u64,
        answer: Result<PrintTicketBinding, u32>,
    ) -> Result<EasyPrintOutput, EasyPrintRespondError> {
        let pending = self.waiting_ticket(request_id, TicketAnswer::Binding)?;
        if answer.is_err() {
            self.forget_printer_named_by(request_id);
        }
        self.answer(pending, answer, |header, binding| {
            BindPrinterReply {
                options: binding.options,
                devmode_flags: binding.devmode_flags,
                namespaces: binding.namespaces,
                result: S_OK,
            }
            .encode(header)
        })
    }

    /// The answer to [`PrintTicketRequest::DeviceNamespace`]: the namespace, `None` where the driver
    /// has none, or the `HRESULT` it failed with. Refused when the namespace holds U+0000.
    pub fn respond_device_namespace(
        &mut self,
        request_id: u64,
        answer: Result<Option<&str>, u32>,
    ) -> Result<EasyPrintOutput, EasyPrintRespondError> {
        let pending = self.waiting_ticket(request_id, TicketAnswer::DeviceNamespace)?;
        self.answer(pending, answer, |header, namespace| {
            pdu::encode_device_namespace(header, namespace, S_OK)
        })
    }

    /// The answer to [`PrintTicketRequest::ToDevmode`]: the driver's devmode, or the `HRESULT` it
    /// failed with.
    pub fn respond_print_ticket_devmode(
        &mut self,
        request_id: u64,
        answer: Result<&[u8], u32>,
    ) -> Result<EasyPrintOutput, EasyPrintRespondError> {
        let pending = self.waiting_ticket(request_id, TicketAnswer::Devmode)?;
        self.answer(pending, answer, |header, devmode| {
            pdu::encode_print_ticket_devmode(header, devmode, S_OK)
        })
    }

    /// The answer to a [`PrintTicketRequest`] for a ticket or the capabilities: the document,
    /// `None` where the driver gave none, and the call's `HRESULT`, sent as it is. A validation
    /// succeeds with `S_PT_NO_CONFLICT` or `S_PT_CONFLICT_RESOLVED`, not `S_OK`.
    pub fn respond_ticket_document(
        &mut self,
        request_id: u64,
        document: Option<&[u8]>,
        result: u32,
    ) -> Result<EasyPrintOutput, EasyPrintRespondError> {
        let pending = self.waiting_ticket(request_id, TicketAnswer::Document)?;
        self.answer(pending, Ok(document), |header, document| {
            pdu::encode_ticket_document(header, document, result)
        })
    }

    fn waiting_ticket(
        &self,
        request_id: u64,
        answer: TicketAnswer,
    ) -> Result<Pending, EasyPrintRespondError> {
        self.waiting(request_id, |kind| kind == PendingKind::Ticket(answer))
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
            | PendingKind::DocumentProperties { provided, .. } => fits(len, provided),
            PendingKind::Initialize
            | PendingKind::AllDeviceCapabilities
            | PendingKind::DeviceAdjustment
            | PendingKind::Dialog
            | PendingKind::Ticket(_) => true,
        }
    }
}

fn fits(len: usize, provided: u32) -> bool {
    u32::try_from(len).is_ok_and(|len| len <= provided)
}

fn before_initialize() -> DecodeError {
    DecodeError::InvalidField {
        field: "SHARED_MSG_HEADER.FunctionId",
        reason: "asks about a printer before Initialize Printer",
    }
}

/// `HRESULT_FROM_WIN32` (`[MS-ERREF]` 2.1.2), which leaves a failed `HRESULT` as it is, and
/// `E_FAIL` for a failure without a code.
fn hresult(error_code: u32) -> u32 {
    match error_code {
        0 => E_FAIL,
        0x8000_0000.. => error_code,
        code => 0x8007_0000 | (code & 0xFFFF),
    }
}

/// The reply that says a request of this kind failed with `error_code`, a Win32 error or a failed
/// `HRESULT`.
fn failure(header: &RequestHeader, kind: PendingKind, error_code: u32) -> Vec<u8> {
    let result = hresult(error_code);
    match kind {
        PendingKind::Initialize | PendingKind::Dialog => Ok(pdu::encode_result(header, result)),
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
        PendingKind::Ticket(answer) => match answer {
            TicketAnswer::SupportedVersions => pdu::encode_supported_versions(header, &[], result),
            TicketAnswer::Binding => BindPrinterReply {
                options: 0,
                devmode_flags: 0,
                namespaces: Vec::new(),
                result,
            }
            .encode(header),
            TicketAnswer::DeviceNamespace => pdu::encode_device_namespace(header, None, result),
            TicketAnswer::Devmode => pdu::encode_print_ticket_devmode(header, &[], result),
            TicketAnswer::Document => pdu::encode_ticket_document(header, None, result),
        },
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

    fn ticket_requested(outputs: &[EasyPrintOutput]) -> (u64, u32, PrintTicketRequest) {
        let [
            EasyPrintOutput::TicketRequest {
                request_id,
                device_id,
                request,
            },
        ] = outputs
        else {
            panic!("one ticket request expected: {outputs:?}");
        };
        (*request_id, *device_id, request.clone())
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

    const NO_BINDING: PrintTicketBinding = PrintTicketBinding {
        options: 0,
        devmode_flags: 0,
        namespaces: Vec::new(),
    };

    fn bind(h: &mut EasyPrint, channel: DynamicChannelHandle, device_id: u8) {
        let (request_id, asked_about, request) = ticket_requested(&h.process(
            channel,
            &message(1, 0x101, &[device_id, 0, 0, 0, 1, 0, 0, 0]),
        ));
        assert_eq!(asked_about, u32::from(device_id));
        assert_eq!(request, PrintTicketRequest::Bind { version: 1 });
        h.respond_bind(request_id, Ok(NO_BINDING)).unwrap();
    }

    fn bound() -> (EasyPrint, DynamicChannelHandle) {
        let mut h = EasyPrint::default();
        let channel = handle(9);
        assert!(h.opened("TSVCTKT", channel));
        bind(&mut h, channel, 5);
        (h, channel)
    }

    const EMPTY: [u8; 8] = [0; 8];
    const E_ACCESSDENIED: u32 = 0x8007_0005;
    const E_ACCESSDENIED_BYTES: [u8; 4] = [5, 0, 7, 0x80];
    const E_HANDLE_BYTES: [u8; 4] = [6, 0, 7, 0x80];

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

    const SHOW_DOCUMENT: u16 = 0x106;
    const SHOW_PRINTER: u16 = 0x107;
    const CANCEL_DOCUMENT: u16 = 0x109;
    const CANCEL_PRINTER: u16 = 0x10A;
    const MOVE_DOCUMENT: u16 = 0x10B;

    fn show(message_id: u8, function_id: u16, callback: u8) -> Vec<u8> {
        let asked: &[u8] = match function_id {
            SHOW_DOCUMENT => &[
                0x0E, 0, 0, 0, 7, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, b'd', b'm', 4, 0, 0, 0,
            ],
            _ => &[1, 0, 0, 0, 7, 0, 0, 0, 0, 0, 0, 0],
        };
        let payload = [asked, &[1, 0, 0, 0, callback, 0, 0, 0]].concat();
        message(message_id, function_id, &payload)
    }

    fn shown(
        h: &mut EasyPrint,
        channel: DynamicChannelHandle,
        function_id: u16,
        callback: u8,
    ) -> u64 {
        let (request_id, ..) = requested(&h.process(channel, &show(2, function_id, callback)));
        assert_eq!(
            h.respond_dialog(request_id, Ok(())),
            Ok(vec![send(channel, 2, &[&S_OK_BYTES])])
        );
        request_id
    }

    fn on_callback(
        channel: DynamicChannelHandle,
        callback: u8,
        function_id: [u8; 4],
        payload: &[u8],
    ) -> EasyPrintOutput {
        let header = [callback, 0, 0, 0, 0, 0, 0, 0];
        EasyPrintOutput::Send {
            channel,
            data: [&header[..], &function_id, payload].concat(),
        }
    }

    const RESULT: [u8; 4] = [0, 1, 0, 0];

    fn release(channel: DynamicChannelHandle, callback: u8) -> EasyPrintOutput {
        on_callback(channel, callback, [1, 0, 0, 0], &[])
    }

    fn close_dialog(request_id: u64) -> EasyPrintOutput {
        EasyPrintOutput::CloseDialog { request_id }
    }

    fn is_over(h: &mut EasyPrint, request_id: u64) -> bool {
        h.report_document_properties(request_id, Err(1)) == Err(EasyPrintRespondError::NotRequested)
            && h.report_printer_properties(request_id, Err(1))
                == Err(EasyPrintRespondError::NotRequested)
    }

    #[test]
    fn document_properties_are_shown_and_their_result_reported() {
        let (mut h, channel) = initialized();
        let (request_id, device_id, request) =
            requested(&h.process(channel, &show(2, SHOW_DOCUMENT, 3)));
        assert_eq!(
            (device_id, request),
            (
                5,
                PrinterDriverRequest::ShowDocumentProperties(DocumentProperties {
                    mode: 0x0E,
                    server_window: 7,
                    devmode: b"dm".to_vec(),
                    provided: 4,
                })
            )
        );
        let settings = || Ok(DocumentPropertiesAnswer::Devmode(b"four".to_vec()));
        assert_eq!(
            h.report_document_properties(request_id, settings()),
            Err(EasyPrintRespondError::WrongKind),
            "the server is told that the dialog is up before what came of it"
        );
        assert_eq!(
            h.respond_dialog(request_id, Ok(())),
            Ok(vec![send(channel, 2, &[&S_OK_BYTES])])
        );
        assert_eq!(
            h.report_printer_properties(request_id, Ok(())),
            Err(EasyPrintRespondError::WrongKind)
        );
        assert_eq!(
            h.report_document_properties(request_id, settings()),
            Ok(on_callback(
                channel,
                3,
                RESULT,
                b"\x01\0\0\0\0\0\0\0\x04\0\0\0four"
            ))
        );
        assert!(is_over(&mut h, request_id), "a result is given once");
        assert_eq!(
            h.process(channel, &[3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
            [release(channel, 3)]
        );
        shown(&mut h, channel, SHOW_DOCUMENT, 3);
    }

    /// 3.2.5.3.3.2.3: settings longer than `OutputDevModeSize` are not sent, and the return value is
    /// their length.
    #[test]
    fn document_properties_without_settings_to_send_say_why() {
        use DocumentPropertiesAnswer::{Canceled, Devmode};
        for (result, sent) in [
            (
                Ok(Devmode(b"fives".to_vec())),
                [5, 0, 0, 0, 0x7A, 0, 0, 0, 0, 0, 0, 0],
            ),
            (Ok(Canceled), [2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
            (Err(5), [0xFF, 0xFF, 0xFF, 0xFF, 5, 0, 0, 0, 0, 0, 0, 0]),
        ] {
            let (mut h, channel) = initialized();
            let request_id = shown(&mut h, channel, SHOW_DOCUMENT, 3);
            assert_eq!(
                h.report_document_properties(request_id, result),
                Ok(on_callback(channel, 3, RESULT, &sent))
            );
        }
    }

    #[test]
    fn printer_properties_are_shown_and_their_result_reported() {
        for (result, sent) in [
            (Ok(()), [1, 0, 0, 0, 0, 0, 0, 0]),
            (Err(5), [0, 0, 0, 0, 5, 0, 0, 0]),
        ] {
            let (mut h, channel) = initialized();
            let (request_id, device_id, request) =
                requested(&h.process(channel, &show(2, SHOW_PRINTER, 3)));
            assert_eq!(
                (device_id, request),
                (
                    5,
                    PrinterDriverRequest::ShowPrinterProperties(PrinterProperties {
                        flags: 1,
                        server_window: 7,
                    })
                )
            );
            h.respond_dialog(request_id, Ok(())).unwrap();
            assert_eq!(
                h.report_document_properties(request_id, Err(5)),
                Err(EasyPrintRespondError::WrongKind)
            );
            assert_eq!(
                h.report_printer_properties(request_id, result),
                Ok(on_callback(channel, 3, RESULT, &sent))
            );
        }
    }

    #[test]
    fn a_dialog_the_host_cannot_show_is_refused_and_its_callback_released() {
        for (function_id, open) in [(SHOW_DOCUMENT, SHOW_PRINTER), (SHOW_PRINTER, SHOW_DOCUMENT)] {
            let (mut h, channel) = initialized();
            shown(&mut h, channel, open, 4);
            let (request_id, ..) = requested(&h.process(channel, &show(2, function_id, 3)));
            assert_eq!(
                h.respond_dialog(request_id, Err(50)),
                Ok(vec![
                    send(channel, 2, &[&[50, 0, 7, 0x80]]),
                    release(channel, 3)
                ])
            );
            assert!(is_over(&mut h, request_id));
        }
    }

    /// 2.2.4.3.1.5 and 2.2.4.3.2.5: a cancel names no dialog but its kind.
    #[test]
    fn a_dialog_is_canceled_by_its_kind() {
        let (mut h, channel) = initialized();
        let document = shown(&mut h, channel, SHOW_DOCUMENT, 3);
        let printer = shown(&mut h, channel, SHOW_PRINTER, 4);
        for function_id in [SHOW_DOCUMENT, SHOW_PRINTER] {
            assert_eq!(
                h.process(channel, &show(5, function_id, 6)),
                [
                    send(channel, 5, &[&[0xAA, 0, 7, 0x80]]),
                    release(channel, 6)
                ]
            );
        }
        assert_eq!(
            h.process(channel, &message(7, CANCEL_PRINTER, &[])),
            [
                close_dialog(printer),
                send(channel, 7, &[&S_OK_BYTES]),
                release(channel, 4)
            ]
        );
        assert!(is_over(&mut h, printer), "a result after a cancel");
        assert_eq!(
            h.process(channel, &message(8, CANCEL_DOCUMENT, &[])),
            [
                close_dialog(document),
                send(channel, 8, &[&S_OK_BYTES]),
                release(channel, 3)
            ]
        );
        assert!(is_over(&mut h, document));
    }

    #[test]
    fn a_dialog_canceled_before_the_host_shows_it_is_answered_as_canceled() {
        let (mut h, channel) = initialized();
        let (request_id, ..) = requested(&h.process(channel, &show(2, SHOW_DOCUMENT, 3)));
        assert_eq!(
            h.process(channel, &message(3, CANCEL_DOCUMENT, &[])),
            [
                send(channel, 2, &[&[0xC7, 4, 7, 0x80]]),
                close_dialog(request_id),
                send(channel, 3, &[&S_OK_BYTES]),
                release(channel, 3)
            ]
        );
        assert_eq!(
            h.respond_dialog(request_id, Ok(())),
            Err(EasyPrintRespondError::NotRequested)
        );
    }

    #[test]
    fn a_cancel_or_a_move_of_no_dialog_is_done() {
        let (mut h, channel) = initialized();
        let requests = [
            message(5, CANCEL_DOCUMENT, &[]),
            message(5, CANCEL_PRINTER, &[]),
            message(5, MOVE_DOCUMENT, &[0; 8]),
        ];
        let done = [send(channel, 5, &[&S_OK_BYTES])];
        for request in &requests {
            assert_eq!(h.process(channel, request), done);
        }
        let document = shown(&mut h, channel, SHOW_DOCUMENT, 3);
        let printer = shown(&mut h, channel, SHOW_PRINTER, 4);
        h.report_document_properties(document, Err(5)).unwrap();
        h.report_printer_properties(printer, Err(5)).unwrap();
        for request in &requests {
            assert_eq!(h.process(channel, request), done);
        }
    }

    #[test]
    fn the_document_properties_are_moved() {
        let (mut h, channel) = initialized();
        let request_id = shown(&mut h, channel, SHOW_DOCUMENT, 3);
        shown(&mut h, channel, SHOW_PRINTER, 4);
        assert_eq!(
            h.process(
                channel,
                &message(5, MOVE_DOCUMENT, &[24, 0, 0, 0, 0xF8, 0xFF, 0xFF, 0xFF])
            ),
            [
                EasyPrintOutput::MoveDialog {
                    request_id,
                    x: 24,
                    y: -8,
                },
                send(channel, 5, &[&S_OK_BYTES])
            ]
        );
    }

    #[test]
    fn a_dialog_without_a_callback_of_its_own_is_refused() {
        let (mut h, channel) = initialized();
        shown(&mut h, channel, SHOW_PRINTER, 4);
        for callback in [0, 4] {
            assert_eq!(
                h.process(channel, &show(5, SHOW_DOCUMENT, callback)),
                [send(channel, 5, &[&[0x57, 0, 7, 0x80]])],
                "{callback}"
            );
        }
        let other = handle(10);
        h.opened("XPSRD", other);
        initialize(&mut h, other, 6);
        shown(&mut h, other, SHOW_DOCUMENT, 4);
    }

    #[test]
    fn a_dialog_open_when_its_channel_closes_is_closed() {
        let (mut h, channel) = initialized();
        let other = handle(10);
        h.opened("XPSRD", other);
        initialize(&mut h, other, 6);
        let kept = shown(&mut h, other, SHOW_DOCUMENT, 3);
        let document = shown(&mut h, channel, SHOW_DOCUMENT, 3);
        let (asked, ..) = requested(&h.process(channel, &show(2, SHOW_PRINTER, 4)));
        assert_eq!(
            h.closed(channel),
            [close_dialog(document), close_dialog(asked)]
        );
        assert!(is_over(&mut h, document));
        assert!(h.report_document_properties(kept, Err(5)).is_ok());
        assert_eq!(h.closed(other), [], "a dialog the host has closed");
    }

    #[test]
    fn channels_have_their_own_callbacks() {
        let (mut h, channel) = initialized();
        let other = handle(10);
        h.opened("XPSRD", other);
        initialize(&mut h, other, 6);
        shown(&mut h, other, SHOW_DOCUMENT, 3);
        let request_id = shown(&mut h, channel, SHOW_DOCUMENT, 3);
        assert_eq!(
            h.process(channel, &[3, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0]),
            [close_dialog(request_id)]
        );
    }

    #[test]
    fn a_dialog_of_a_removed_printer_is_closed_with_its_channel() {
        let (mut h, channel) = initialized();
        let request_id = shown(&mut h, channel, SHOW_DOCUMENT, 3);
        initialize(&mut h, channel, 6);
        assert_eq!(
            h.printer_removed(5),
            [close_dialog(request_id), EasyPrintOutput::Close { channel }]
        );
    }

    #[test]
    fn a_malformed_message_closes_the_dialogs_of_its_channel() {
        let (mut h, channel) = initialized();
        let request_id = shown(&mut h, channel, SHOW_DOCUMENT, 3);
        assert_eq!(
            h.process(channel, &message(3, MOVE_DOCUMENT, &[0; 7])),
            [close_dialog(request_id), EasyPrintOutput::Close { channel }]
        );
    }

    #[test]
    fn a_reply_that_answers_no_result_closes_the_channel() {
        for reply in [
            &[3, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0][..],
            &[4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            &[3, 0, 0, 0, 0, 0, 0, 0],
        ] {
            let (mut h, channel) = initialized();
            let request_id = shown(&mut h, channel, SHOW_DOCUMENT, 3);
            h.report_document_properties(request_id, Err(5)).unwrap();
            assert_eq!(h.process(channel, reply), close(channel), "{reply:?}");
        }
    }

    /// 2.2.2: either side may release an interface, and any interface takes a query.
    #[test]
    fn a_callback_the_server_releases_ends_its_dialog() {
        let (mut h, channel) = initialized();
        let request_id = shown(&mut h, channel, SHOW_DOCUMENT, 3);
        let query = [&[3, 0, 0, 0, 9, 0, 0, 0, 2, 0, 0, 0][..], &[0; 16]].concat();
        assert_eq!(
            h.process(channel, &query),
            [EasyPrintOutput::Send {
                channel,
                data: vec![3, 0, 0, 0, 9, 0, 0, 0],
            }]
        );
        assert_eq!(
            h.process(channel, &[3, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0]),
            [close_dialog(request_id)]
        );
        assert!(is_over(&mut h, request_id));
    }

    /// 3.1.5.2.2.2 disables the released interface alone.
    #[test]
    fn a_dialog_shown_outlives_the_driver_interface() {
        let (mut h, channel) = initialized();
        let document = shown(&mut h, channel, SHOW_DOCUMENT, 3);
        let (asked, ..) = requested(&h.process(channel, &show(2, SHOW_PRINTER, 4)));
        assert_eq!(
            h.process(channel, &message(3, 1, &[])),
            [close_dialog(asked)]
        );
        h.report_document_properties(document, Err(5)).unwrap();
        assert_eq!(
            h.process(channel, &[3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
            [release(channel, 3)]
        );
    }

    #[test]
    fn results_the_server_does_not_acknowledge_are_bounded() {
        let (mut h, channel) = initialized();
        for callback in 1..=16 {
            let request_id = shown(&mut h, channel, SHOW_PRINTER, callback);
            h.report_printer_properties(request_id, Ok(())).unwrap();
        }
        assert_eq!(
            h.process(channel, &show(5, SHOW_PRINTER, 17)),
            [
                send(channel, 5, &[&[0xAA, 5, 7, 0x80]]),
                release(channel, 17)
            ]
        );
        h.process(channel, &[1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        shown(&mut h, channel, SHOW_PRINTER, 17);
    }

    #[test]
    fn an_interface_query_and_an_unlisted_function_on_the_ticket_channel_are_unsupported() {
        let mut h = EasyPrint::default();
        let channel = handle(9);
        h.opened("TSVCTKT", channel);
        for (id, function_id, payload) in [(1, 0x002, &[0; 16][..]), (2, 0x108, &[])] {
            assert_eq!(
                h.process(channel, &message(id, function_id, payload)),
                [send(channel, id, &[])],
                "{function_id:#x}"
            );
        }
    }

    #[test]
    fn supported_versions_are_asked_before_the_printer_is_bound() {
        let mut h = EasyPrint::default();
        let channel = handle(9);
        h.opened("TSVCTKT", channel);
        let ask = |h: &mut EasyPrint, id| {
            let (request_id, device_id, request) =
                ticket_requested(&h.process(channel, &message(id, 0x100, &[5, 0, 0, 0])));
            assert_eq!(
                (device_id, request),
                (5, PrintTicketRequest::SupportedVersions)
            );
            request_id
        };
        let id = ask(&mut h, 1);
        assert_eq!(
            h.respond_supported_versions(id, Ok(&[1, 2])),
            Ok(send(
                channel,
                1,
                &[&[2, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0], &S_OK_BYTES]
            ))
        );
        let id = ask(&mut h, 2);
        assert_eq!(
            h.respond_supported_versions(id, Err(E_ACCESSDENIED)),
            Ok(send(channel, 2, &[&[0; 4], &E_ACCESSDENIED_BYTES]))
        );
        assert_eq!(
            h.process(channel, &message(3, 0x105, &[])),
            [send(channel, 3, &[&[1], &E_HANDLE_BYTES])],
            "the versions bind nothing"
        );
    }

    #[test]
    fn a_bound_printer_is_what_its_channel_asks_about() {
        let mut h = EasyPrint::default();
        let channel = handle(9);
        h.opened("TSVCTKT", channel);
        let (request_id, device_id, request) =
            ticket_requested(&h.process(channel, &message(1, 0x101, &[5, 0, 0, 0, 1, 0, 0, 0])));
        assert_eq!(
            (device_id, request),
            (5, PrintTicketRequest::Bind { version: 1 })
        );
        let binding = |namespace: &str| PrintTicketBinding {
            options: 1,
            devmode_flags: 0x0102,
            namespaces: vec![namespace.to_string()],
        };
        assert!(matches!(
            h.respond_bind(request_id, Ok(binding("n\0"))),
            Err(EasyPrintRespondError::Encode(
                EncodeError::InvalidField { .. }
            ))
        ));
        assert_eq!(
            h.respond_bind(request_id, Ok(binding("n"))),
            Ok(send(
                channel,
                1,
                &[
                    &[1, 0, 0, 0, 2, 1, 0, 0, 1, 0, 0, 0],
                    &[b'n', 0, 0, 0],
                    &S_OK_BYTES
                ]
            )),
            "the refused answer left the request waiting"
        );
        let (_, device_id, _) = ticket_requested(&h.process(channel, &message(2, 0x105, &[])));
        assert_eq!(device_id, 5);
        ticket_requested(&h.process(channel, &message(3, 0x100, &[6, 0, 0, 0])));
        let (_, device_id, _) = ticket_requested(&h.process(channel, &message(4, 0x105, &[])));
        assert_eq!(device_id, 5, "another printer's versions bind nothing");
    }

    #[test]
    fn a_printer_that_cannot_be_bound_leaves_its_channel_without_one() {
        let (mut h, channel) = bound();
        let (request_id, ..) =
            ticket_requested(&h.process(channel, &message(2, 0x101, &[6, 0, 0, 0, 1, 0, 0, 0])));
        assert_eq!(
            h.respond_bind(request_id, Err(E_ACCESSDENIED)),
            Ok(send(channel, 2, &[&[0; 12], &E_ACCESSDENIED_BYTES]))
        );
        assert_eq!(
            h.process(channel, &message(3, 0x102, &[])),
            [send(channel, 3, &[&[1], &E_HANDLE_BYTES])]
        );
        bind(&mut h, channel, 5);
    }

    #[test]
    fn a_bind_past_the_limit_leaves_its_channel_without_a_printer() {
        let (mut h, channel) = bound();
        for id in 0..16 {
            ticket_requested(&h.process(channel, &message(id, 0x105, &[])));
        }
        let no_resources = [0xAA, 0x05, 0x07, 0x80];
        assert_eq!(
            h.process(channel, &message(16, 0x105, &[])),
            [send(channel, 16, &[&[1], &no_resources])]
        );
        assert_eq!(
            h.process(channel, &message(17, 0x101, &[6, 0, 0, 0, 1, 0, 0, 0])),
            [send(channel, 17, &[&[0; 12], &no_resources])]
        );
        assert_eq!(
            h.process(channel, &message(18, 0x105, &[])),
            [send(channel, 18, &[&[1], &E_HANDLE_BYTES])]
        );
    }

    #[test]
    fn a_device_namespace_is_answered() {
        let (mut h, channel) = bound();
        for (id, answer, reply) in [
            (2, Ok(Some("n")), &[&[0, b'n', 0, 0, 0][..], &S_OK_BYTES]),
            (3, Ok(None), &[&[1], &S_OK_BYTES]),
            (4, Err(E_ACCESSDENIED), &[&[1], &E_ACCESSDENIED_BYTES]),
        ] {
            let (request_id, _, request) =
                ticket_requested(&h.process(channel, &message(id, 0x102, &[])));
            assert_eq!(request, PrintTicketRequest::DeviceNamespace);
            assert_eq!(
                h.respond_device_namespace(request_id, answer),
                Ok(send(channel, id, reply))
            );
        }
    }

    #[test]
    fn a_print_ticket_is_turned_into_a_devmode() {
        let (mut h, channel) = bound();
        for (id, answer, reply) in [
            (
                2,
                Ok(&b"dm"[..]),
                &[&[2, 0, 0, 0, b'd', b'm'][..], &S_OK_BYTES],
            ),
            (3, Err(E_ACCESSDENIED), &[&[0; 4], &E_ACCESSDENIED_BYTES]),
        ] {
            let asked = h.process(channel, &message(id, 0x103, b"\x01\0\0\0t\x01\0\0\0d"));
            let (request_id, _, request) = ticket_requested(&asked);
            assert_eq!(
                request,
                PrintTicketRequest::ToDevmode(PrintTicketToDevmode {
                    ticket: b"t".to_vec(),
                    devmode: b"d".to_vec(),
                })
            );
            assert_eq!(
                h.respond_print_ticket_devmode(request_id, answer),
                Ok(send(channel, id, reply))
            );
        }
    }

    /// An absent document is `is_null_flag` 1, an empty one is present, and the driver's own success
    /// code (`S_PT_NO_CONFLICT` here) is not replaced.
    #[test]
    fn a_ticket_document_is_answered_as_the_driver_gave_it() {
        const S_PT_NO_CONFLICT: u32 = 0x0004_0001;
        let (mut h, channel) = bound();
        let ticket = || b"t".to_vec();
        for (function_id, payload, expected) in [
            (
                0x104,
                &b"\x01\0\0\0d\x01\0\0\0t"[..],
                PrintTicketRequest::FromDevmode(DevmodeToPrintTicket {
                    devmode: b"d".to_vec(),
                    ticket: ticket(),
                }),
            ),
            (0x105, b"", PrintTicketRequest::Capabilities),
            (
                0x106,
                b"\x01\0\0\0t",
                PrintTicketRequest::CapabilitiesFor { ticket: ticket() },
            ),
            (
                0x107,
                b"\x01\0\0\0t",
                PrintTicketRequest::Validate { ticket: ticket() },
            ),
        ] {
            for (document, result, reply) in [
                (
                    Some(&b"<x/>"[..]),
                    S_PT_NO_CONFLICT,
                    [&b"\0\x04\0\0\0<x/>"[..], &[1, 0, 4, 0]],
                ),
                (Some(b""), S_OK, [&[0; 5], &S_OK_BYTES]),
                (None, E_ACCESSDENIED, [&[1], &E_ACCESSDENIED_BYTES]),
            ] {
                let asked = h.process(channel, &message(2, function_id, payload));
                let (request_id, device_id, request) = ticket_requested(&asked);
                assert_eq!((device_id, &request), (5, &expected));
                assert_eq!(
                    h.respond_ticket_document(request_id, document, result),
                    Ok(send(channel, 2, &reply)),
                    "{function_id:#x}"
                );
            }
        }
    }

    #[test]
    fn a_ticket_request_before_bind_printer_fails() {
        let mut h = EasyPrint::default();
        let channel = handle(9);
        h.opened("TSVCTKT", channel);
        for (function_id, payload, empty) in [
            (0x102, &[][..], &[1][..]),
            (0x103, &EMPTY, &[0; 4]),
            (0x104, &EMPTY, &[1]),
            (0x105, &[], &[1]),
            (0x106, &EMPTY[..4], &[1]),
            (0x107, &EMPTY[..4], &[1]),
        ] {
            assert_eq!(
                h.process(channel, &message(1, function_id, payload)),
                [send(channel, 1, &[empty, &E_HANDLE_BYTES])],
                "{function_id:#x}"
            );
        }
    }

    #[test]
    fn a_ticket_failure_is_a_failed_hresult() {
        let (mut h, channel) = bound();
        for (error_code, result) in [
            (0x8004_0003, [3, 0, 4, 0x80]),
            (0x8000_0000, [0, 0, 0, 0x80]),
            (5, E_ACCESSDENIED_BYTES),
            (0x7FFF_FFFF, [0xFF, 0xFF, 7, 0x80]),
            (0, [5, 0x40, 0, 0x80]),
        ] {
            let (request_id, ..) = ticket_requested(&h.process(channel, &message(2, 0x102, &[])));
            assert_eq!(
                h.respond_device_namespace(request_id, Err(error_code)),
                Ok(send(channel, 2, &[&[1], &result])),
                "{error_code:#x}"
            );
        }
    }

    #[test]
    fn a_malformed_ticket_message_closes_its_channel() {
        for malformed in [
            message(2, 0x002, &[0; 15]),
            message(2, 0x103, &EMPTY[..7]),
            vec![0; 11],
        ] {
            let (mut h, channel) = bound();
            let (owed, ..) = ticket_requested(&h.process(channel, &message(2, 0x105, &[])));
            assert_eq!(h.process(channel, &malformed), close(channel));
            assert_eq!(
                h.respond_ticket_document(owed, None, S_OK),
                Err(EasyPrintRespondError::NotRequested)
            );
        }
    }

    #[test]
    fn a_released_ticket_interface_takes_no_more_messages() {
        let (mut h, channel) = bound();
        let (owed, ..) = ticket_requested(&h.process(channel, &message(2, 0x105, &[])));
        assert_eq!(h.process(channel, &message(3, 1, &[])), []);
        assert_eq!(
            h.respond_ticket_document(owed, None, S_OK),
            Err(EasyPrintRespondError::NotRequested)
        );
        assert_eq!(h.process(channel, &message(4, 0x105, &[])), close(channel));
    }

    /// 3.1.1: a removed printer's channels are closed, one bound to it and one where the server has
    /// only asked for its versions too.
    #[test]
    fn a_removed_printers_ticket_channels_are_closed() {
        let (mut h, channel) = bound();
        let (asked, other) = (handle(10), handle(11));
        h.opened("TSVCTKT", asked);
        ticket_requested(&h.process(asked, &message(1, 0x100, &[5, 0, 0, 0])));
        h.opened("TSVCTKT", other);
        bind(&mut h, other, 6);
        assert_eq!(
            h.printer_removed(5),
            [
                EasyPrintOutput::Close { channel },
                EasyPrintOutput::Close { channel: asked }
            ]
        );
        assert_eq!(h.printer_removed(6), close(other));
    }

    #[test]
    fn a_ticket_answer_is_only_of_its_kind() {
        let (mut h, channel) = bound();
        let (request_id, ..) = ticket_requested(&h.process(channel, &message(2, 0x102, &[])));
        let wrong = Err(EasyPrintRespondError::WrongKind);
        assert_eq!(h.respond_supported_versions(request_id, Ok(&[1])), wrong);
        assert_eq!(h.respond_bind(request_id, Ok(NO_BINDING)), wrong);
        assert_eq!(h.respond_print_ticket_devmode(request_id, Ok(b"")), wrong);
        assert_eq!(h.respond_ticket_document(request_id, None, S_OK), wrong);
        assert_eq!(h.respond_initialize(request_id, Ok(())), wrong);
        assert!(h.respond_device_namespace(request_id, Ok(None)).is_ok());
    }

    /// 3.2.5.3.1: such a request is ignored and the channel closed.
    #[test]
    fn a_request_before_initialize_printer_closes_the_channel() {
        for (function_id, payload) in [
            (0x101, &[][..]),
            (0x102, &CONVERT_DEVMODE_4),
            (0x104, &capability_request(4)),
            (0x105, &document_properties_request(0, 4)),
            (0x106, &[0; 28]),
            (0x107, &[0; 20]),
            (0x109, &[]),
            (0x10A, &[]),
            (0x10B, &[0; 8]),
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
        assert_eq!(h.closed(first), []);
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
