#![no_main]
//! Fuzz the Easy Print channels (#784, #785, #786): the `[MS-RDPEXPS]` request parsers and the helper that
//! drives them. Sibling of rdpexps' `decode_never_panics` proptest.
//!
//! The input is read as a run of messages, each a little-endian `u16` length and that many
//! bytes. The length's top two bits choose the channel, one of two printers' or the ticket
//! interface's; the fourth choice is a printer's removal, or the server's close of a channel where
//! the message is longer than a byte. The host's side is played too: every request is answered with
//! the message's own bytes, or with a failure where the message's length is odd, a dialog shown is
//! reported before a message whose length divides by three, and a channel closed is opened again.
//! A dialog the helper closes or moves is one the host was asked for and has not reported.

use justrdp::rdpexps::{
    DeviceCapabilities, DeviceCapability, DocumentPropertiesAnswer, EasyPrint, EasyPrintOutput,
    EasyPrintRespondError, PrintTicketBinding, PrintTicketRequest, PrinterDriverRequest,
    PrinterProperty, CHANNEL_NAME, TICKET_CHANNEL_NAME,
};
use justrdp::DynamicChannelHandle;
use justrdp_pdu::rdpexps::{DriverRequest, RequestHeader, TicketRequest};
use libfuzzer_sys::fuzz_target;

const NAMES: [&str; 3] = [CHANNEL_NAME, CHANNEL_NAME, TICKET_CHANNEL_NAME];

fn failed(message: &[u8]) -> Option<u32> {
    (message.len() % 2 == 1).then(|| u32::from(message[0]))
}

fuzz_target!(|data: &[u8]| {
    if let Ok((header, payload)) = RequestHeader::decode(data) {
        let _ = DriverRequest::decode(header.function_id, payload);
        let _ = TicketRequest::decode(header.function_id, payload);
    }
    let channels = [0, 1, 2].map(|id| DynamicChannelHandle::with_generation(id, 0));
    let mut easy_print = EasyPrint::default();
    for (name, channel) in NAMES.into_iter().zip(channels) {
        assert!(easy_print.opened(name, channel));
    }
    let mut dialogs: Vec<(u64, bool)> = Vec::new();
    let mut rest = data;
    while let [lo, hi, tail @ ..] = rest {
        let len = usize::from(u16::from_le_bytes([*lo, *hi & 0x3F])).min(tail.len());
        let (message, next) = tail.split_at(len);
        rest = next;
        if message.len() % 3 == 0 && !dialogs.is_empty() {
            let (request_id, document) = dialogs.remove(0);
            report(&mut easy_print, request_id, document, message)
                .expect("a dialog shown waits for its result");
        }
        let outputs = match (channels.get(usize::from(*hi >> 6)), message) {
            (Some(&channel), _) => easy_print.process(channel, message),
            (None, [] | [_]) => {
                easy_print.printer_removed(u32::from(message.first().copied().unwrap_or(0)))
            }
            (None, [first, ..]) => {
                let at = usize::from(*first) % channels.len();
                let outputs = easy_print.closed(channels[at]);
                assert!(easy_print.opened(NAMES[at], channels[at]));
                outputs
            }
        };
        for output in outputs {
            match output {
                EasyPrintOutput::Send { .. } => {}
                EasyPrintOutput::CloseDialog { request_id } => {
                    let at = dialogs.iter().position(|&(id, _)| id == request_id);
                    dialogs.remove(at.expect("a dialog the host shows"));
                }
                EasyPrintOutput::MoveDialog { request_id, .. } => {
                    assert!(dialogs.contains(&(request_id, true)));
                }
                EasyPrintOutput::Close { channel } => {
                    let at = channels.iter().position(|&c| c == channel).expect("ours");
                    assert!(easy_print.opened(NAMES[at], channel));
                }
                EasyPrintOutput::Request {
                    request_id,
                    request,
                    ..
                } => {
                    let document =
                        matches!(request, PrinterDriverRequest::ShowDocumentProperties(_));
                    if document || matches!(request, PrinterDriverRequest::ShowPrinterProperties(_))
                    {
                        let failed = failed(message);
                        easy_print
                            .respond_dialog(request_id, failed.map_or(Ok(()), Err))
                            .expect("a dialog waits for its own answer");
                        if failed.is_none() {
                            dialogs.push((request_id, document));
                        }
                    } else {
                        answer(&mut easy_print, request_id, &request, message)
                            .expect("a request waits for its own kind of answer");
                    }
                }
                EasyPrintOutput::TicketRequest {
                    request_id,
                    request,
                    ..
                } => {
                    answer_ticket(&mut easy_print, request_id, &request, message)
                        .expect("a ticket request waits for its own kind of answer");
                }
            }
        }
    }
});

fn report(
    easy_print: &mut EasyPrint,
    request_id: u64,
    document: bool,
    message: &[u8],
) -> Result<EasyPrintOutput, EasyPrintRespondError> {
    let failed = failed(message);
    if document {
        let answer = match message {
            [] => DocumentPropertiesAnswer::Canceled,
            _ => DocumentPropertiesAnswer::Devmode(message.to_vec()),
        };
        easy_print.report_document_properties(request_id, failed.map_or(Ok(answer), Err))
    } else {
        easy_print.report_printer_properties(request_id, failed.map_or(Ok(()), Err))
    }
}

fn answer(
    easy_print: &mut EasyPrint,
    request_id: u64,
    request: &PrinterDriverRequest,
    message: &[u8],
) -> Result<EasyPrintOutput, EasyPrintRespondError> {
    let bytes = message.to_vec();
    let failed = failed(message);
    match request {
        PrinterDriverRequest::Initialize => {
            easy_print.respond_initialize(request_id, failed.map_or(Ok(()), Err))
        }
        PrinterDriverRequest::AllDeviceCapabilities => {
            let capabilities = [DeviceCapabilities {
                return_value: 1,
                error_code: 0,
                data: bytes,
            }];
            easy_print.respond_all_device_capabilities(
                request_id,
                failed.map_or(Ok(&capabilities[..]), Err),
            )
        }
        PrinterDriverRequest::ConvertDevmode(_) => {
            easy_print.respond_convert_devmode(request_id, failed.map_or(Ok(bytes), Err))
        }
        PrinterDriverRequest::DeviceCapability(_) => easy_print.respond_device_capability(
            request_id,
            failed.map_or(
                Ok(DeviceCapability {
                    return_value: 1,
                    data: bytes,
                }),
                Err,
            ),
        ),
        PrinterDriverRequest::DocumentProperties(_) => easy_print.respond_document_properties(
            request_id,
            failed.map_or(Ok(DocumentPropertiesAnswer::Devmode(bytes)), Err),
        ),
        PrinterDriverRequest::DeviceAdjustment(_) => {
            let properties = [PrinterProperty {
                property_type: 1,
                name: message.iter().map(|&b| u16::from(b)).collect(),
                value: bytes,
            }];
            easy_print
                .respond_device_adjustment(request_id, failed.map_or(Ok(&properties[..]), Err))
        }
        PrinterDriverRequest::ShowDocumentProperties(_)
        | PrinterDriverRequest::ShowPrinterProperties(_) => {
            unreachable!("a dialog has an answer and a result")
        }
    }
}

fn answer_ticket(
    easy_print: &mut EasyPrint,
    request_id: u64,
    request: &PrintTicketRequest,
    message: &[u8],
) -> Result<EasyPrintOutput, EasyPrintRespondError> {
    let failed = failed(message);
    let text: String = message.iter().map(|&b| char::from(b.max(1))).collect();
    match request {
        PrintTicketRequest::SupportedVersions => {
            let versions: Vec<u32> = message.iter().map(|&b| u32::from(b)).collect();
            easy_print.respond_supported_versions(request_id, failed.map_or(Ok(&versions[..]), Err))
        }
        PrintTicketRequest::Bind { version } => {
            let binding = PrintTicketBinding {
                options: 0,
                devmode_flags: *version,
                namespaces: vec![text],
            };
            easy_print.respond_bind(request_id, failed.map_or(Ok(binding), Err))
        }
        PrintTicketRequest::DeviceNamespace => {
            easy_print.respond_device_namespace(request_id, failed.map_or(Ok(Some(&text)), Err))
        }
        PrintTicketRequest::ToDevmode(_) => {
            easy_print.respond_print_ticket_devmode(request_id, failed.map_or(Ok(message), Err))
        }
        PrintTicketRequest::FromDevmode(_)
        | PrintTicketRequest::Capabilities
        | PrintTicketRequest::CapabilitiesFor { .. }
        | PrintTicketRequest::Validate { .. } => {
            let document = failed.is_none().then_some(message);
            easy_print.respond_ticket_document(request_id, document, failed.unwrap_or(0))
        }
    }
}
