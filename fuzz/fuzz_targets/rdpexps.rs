#![no_main]
//! Fuzz the Easy Print channels (#784, #785): the `[MS-RDPEXPS]` request parsers and the helper that
//! drives them. Sibling of rdpexps' `decode_never_panics` proptest.
//!
//! The input is read as a run of messages, each a little-endian `u16` length and that many
//! bytes. The length's top two bits choose the channel, one of two printers' or the ticket
//! interface's; the fourth choice is a printer's removal. The host's side is played too: every
//! request is answered with the message's own bytes, or with a failure where the message's length
//! is odd, and a channel the helper closes is opened again.

use justrdp::rdpexps::{
    DeviceCapabilities, DeviceCapability, DocumentPropertiesAnswer, EasyPrint, EasyPrintOutput,
    EasyPrintRespondError, PrintTicketBinding, PrintTicketRequest, PrinterDriverRequest,
    PrinterProperty, CHANNEL_NAME, TICKET_CHANNEL_NAME,
};
use justrdp::DynamicChannelHandle;
use justrdp_pdu::rdpexps::{DriverRequest, RequestHeader, TicketRequest};
use libfuzzer_sys::fuzz_target;

const NAMES: [&str; 3] = [CHANNEL_NAME, CHANNEL_NAME, TICKET_CHANNEL_NAME];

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
    let mut rest = data;
    while let [lo, hi, tail @ ..] = rest {
        let len = usize::from(u16::from_le_bytes([*lo, *hi & 0x3F])).min(tail.len());
        let (message, next) = tail.split_at(len);
        rest = next;
        let outputs = match channels.get(usize::from(*hi >> 6)) {
            Some(&channel) => easy_print.process(channel, message),
            None => easy_print.printer_removed(u32::from(message.first().copied().unwrap_or(0))),
        };
        for output in outputs {
            match output {
                EasyPrintOutput::Send { .. } => {}
                EasyPrintOutput::Close { channel } => {
                    let at = channels.iter().position(|&c| c == channel).expect("ours");
                    assert!(easy_print.opened(NAMES[at], channel));
                }
                EasyPrintOutput::Request {
                    request_id,
                    request,
                    ..
                } => {
                    answer(&mut easy_print, request_id, &request, message)
                        .expect("a request waits for its own kind of answer");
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

fn answer(
    easy_print: &mut EasyPrint,
    request_id: u64,
    request: &PrinterDriverRequest,
    message: &[u8],
) -> Result<EasyPrintOutput, EasyPrintRespondError> {
    let bytes = message.to_vec();
    let failed = (message.len() % 2 == 1).then_some(u32::from(message[0]));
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
    }
}

fn answer_ticket(
    easy_print: &mut EasyPrint,
    request_id: u64,
    request: &PrintTicketRequest,
    message: &[u8],
) -> Result<EasyPrintOutput, EasyPrintRespondError> {
    let failed = (message.len() % 2 == 1).then_some(u32::from(message[0]));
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
