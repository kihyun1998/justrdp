# Easy Print

## What it is

Printing to a redirected printer whose driver the server does not have. The server makes the queue
with a driver of its own, `Remote Desktop Easy Print`, asks the client about the printer over the
dynamic channel `XPSRD` (`[MS-RDPEXPS]`), and sends jobs as XPS. `justrdp-pdu::rdpexps` holds the
PDUs and `justrdp::rdpexps::EasyPrint` is a sans-IO helper the host drives over the host dynamic
channel seam (ADR-0018), as it drives the audio input helper. The printer itself is announced by
[device redirection](device-redirection.md): a host marks it with `Printer::takes_xps`.

The Printer Driver Interface (2.2.4) makes the queue appear (#784). The Printer Ticket Interface (2.2.3)
on the second channel, `TSVCTKT`, makes a job arrive, and the host is told that its data is XPS (#785).
The driver's own dialogs (2.2.4.3), which only the client can show since it has the driver, are the
host's windows (#786).

## Governing decisions

- [ADR-0018](../../adr/0018-host-terminated-dynamic-channels.md) — `XPSRD` and `TSVCTKT` are
  Host-terminated Dynamic Virtual Channels: the host registers them and runs the helper.
- [ADR-0016](../../adr/0016-policy-flags-are-the-hosts.md) — which printer takes XPS is the host's
  choice; the core refuses the choice when it cannot be honoured.
- [ADR-0009](../../adr/0009-tolerant-negotiation-posture.md) — the receive posture, which 3.1.5.1
  makes stricter than tolerance: a message that does not parse closes the channel.
- [ADR-0011](../../adr/0011-zero-ironrdp-terminal-state.md) — IronRDP's `ironrdp-rdpexps` (its
  commit `5505178b`) was read as an example; nothing of it is in the runtime graph.
- **The #420 grill (2026-12-23)**, recorded in #420's body: Easy Print and its dialogs are in scope,
  and the proof is on the Windows 11 VM only, with Windows Server recorded as not verified. Those
  are the maintainer's calls. Announcing the XPS flag only when both channels are registered is
  recorded there as a derivation.

## Design model

- **The driver is the host's.** The helper parses a request, reports it as
  `EasyPrintOutput::Request`, or `EasyPrintOutput::TicketRequest` on `TSVCTKT`, and encodes the host's
  answer. A devmode, a capability's elements, a device adjustment's properties, a print ticket and the
  print capabilities are carried unread; none of their contents is interpreted.
- **A ticket request is one call of Windows' `IPrintTicketProvider`**, the interface a printer driver
  offers. A document the driver gave none of is sent as absent (`is_null_flag` 1), an empty one as
  present.
- **A ticket answer's `Result` is the driver's own `HRESULT`** (3.2.5.2), where `XPSRD` wraps a Win32
  error. `respond_ticket_document` takes the code beside the document because a validation succeeds
  with `S_PT_NO_CONFLICT` (0x40001) or `S_PT_CONFLICT_RESOLVED` (0x40002). The other ticket answers are
  `S_OK` or a failure, and a failure given as a Win32 code is wrapped, so it never reads as a success. On
  both channels the wrapping is `HRESULT_FROM_WIN32` (`[MS-ERREF]` 2.1.2), which leaves a failed `HRESULT`
  as it is; a failure without a code is `E_FAIL`.
- **Bind Printer ties a `TSVCTKT` channel to a printer** (3.2.5.2.1.3), as Initialize Printer does on
  `XPSRD`. Get Supported Versions comes before it and names its own printer, so it ties nothing; the
  channel is still closed when that printer is removed. A ticket request before Bind Printer, or after
  one that failed, is failed with `HRESULT_FROM_WIN32(ERROR_INVALID_HANDLE)`. **Derivation**: the
  specification does not cover it, and closes a channel for that on `XPSRD` only (3.2.5.3.1).
- **One `XPSRD` channel, one printer.** Initialize Printer names the printer by its `device_id`, and later
  requests on that channel mean it. The server opens a channel for each printer, closes one and
  opens another for the same printer, and may send Initialize Printer again; the late failure of one it
  has replaced does not undo the later one. A request before it, or
  after one that failed, closes the channel (3.2.5.3.1).
- **Answers are paired by a `request_id` the helper gives, not by `MessageId`**: Windows 11 sends
  `MessageId` 0 on every request (measured below). Two printers' requests may carry the same one anyway.
  **Derivation**: it is unique within an interface only (3.1.1), and each channel has a default interface of
  its own (2.2.1).
- **What closes a channel**: a message that does not parse, an `InterfaceId` that is not the
  channel's default 0 (3.1.5.1), any message after Interface Release, which itself gets no reply
  (3.1.5.2.2.2), and a request before Initialize Printer. Only that channel closes, and what the host owes
  on it is no longer awaited. A removed printer's channels are closed by `EasyPrint::printer_removed`, since
  3.1.1 has the client deactivate them before the ID is used again.
- **A dialog is answered twice.** `respond_dialog` says at once whether the host shows it, and
  `report_document_properties` or `report_printer_properties` says what came of it, whenever the
  window closes, under the same `request_id`. The result is a request of the client's own, on the
  interface the server named in `Callback`. The server's reply to it has the three fields a request
  header has, so which of the two a message is depends on whether a result awaits its reply there. The
  helper then releases the interface (3.1.5.2.2.1), as it does after a refused or a canceled dialog.
- **The core shows nothing and picks no parent.** `server_window` is handed over as sent, though
  outside RemoteApp it is to be ignored (3.1.1).
- **A cancel ends the dialog for the server at once**: the host gets `CloseDialog`, the cancel is
  answered `S_OK`, the callback is released, and a result the host still reports is
  `NotRequested`. **Derivation**: 3.2.5.3.3.2.5 has the client cancel "immediately" and does not say
  whether a result follows. A cancel or a move that finds no dialog is `S_OK` too, since it may cross
  the result; a request not answered yet fails with `ERROR_CANCELLED` first.
- **One dialog of a kind on a channel.** A cancel (2.2.4.3.1.5, 2.2.4.3.2.5) and a move name no dialog, so a
  second one is failed with `HRESULT_FROM_WIN32(ERROR_BUSY)`. A callback of 0, or one another dialog of the
  channel uses, is `E_INVALIDARG`: its messages could not be told from others. **Derivations**; the
  specification covers neither.
- **`CloseDialog` also comes when the dialog's channel closes, its printer is removed or the server
  releases its callback.** `EasyPrint::closed` returns those outputs. A release of the channel's own
  interface leaves a dialog shown alone, since 3.1.5.2.2.2 disables only the interface named.
- **What the user did, on the wire.** A devmode is `ReturnValue` 1 (`IDOK`), a cancel by the user 2
  (`IDCANCEL`), as Windows' `DocumentProperties` returns; the synchronous Document Properties says 0
  for a cancel, by 2.2.4.2.8. A devmode past `OutputDevModeSize` is not sent: `ReturnValue` is its
  length and `ErrorCode` `ERROR_INSUFFICIENT_BUFFER` (3.2.5.3.3.2.3). A failure is -1, or 0 for the
  printer properties, with its error code.
- **`MoveDialog` counts from the session's desktop** (measured below); 3.2.5.3.3.3 calls it the client's
  desktop, and a host that shows the session in a window adds the window's place. It is signed, though the fields are not, since a window may be left of or above
  the desktop. **Derivation**: no negative position was measured.
- **What is answered without the host**: Interface Query and an unlisted function with the bare
  header (3.1.5.2.1.2, 3.1.5.1), on both channels and before Initialize Printer too. A dialog's callback
  takes an Interface Query as well, since either side may query or release an interface (2.2.2). The GUID is
  not kept, since the client implements no interface to be asked for, but one too short to hold it does
  not parse.
- **An answer past the size the server stated is not cut.** Convert Devmode gives the size needed
  with `ERROR_INSUFFICIENT_BUFFER` (3.2.5.3.2.4), Get Device Capability fails its return value (-1), and
  Document Properties does the same unless `fMode` is 0, where its return value is the size
  (2.2.4.2.8, 3.2.5.3.2.8). Otherwise Document Properties returns 0 with `fMode` 0 and 1 with any other, or
  0 there when the user canceled; a failed driver call is -1 for both requests. A Get Device Capability with
  no room asks for the count alone.
- **At most `MAX_PENDING_REQUESTS` (16) of a channel's requests wait for the host**, a dialog's result
  the server has not replied to counted among them; one past them is
  failed with `ERROR_NO_SYSTEM_RESOURCES`, and one that is an Initialize Printer or a Bind Printer
  leaves the channel without a printer, as any failed one does. **Derivation**: the server waits for each answer before it
  asks again on a channel, in every run measured.
- **The helper keeps no clock.** The server gives an answer 60 seconds (3.1.2), except Windows 7,
  Windows Server 2008 R2 and older, which have no such timer (its product note 1); the rustdoc tells
  the host. 3.1.2 times the client's own request the same way, and a dialog's result is the first the
  client sends: its reply is awaited while the channel is open, and a server that replied to none of 16
  would have its next request on that channel refused.
- **`takes_xps` is refused without both channels.** `DeviceRedirection::note_registered_channels`
  is given the list the host puts in `SessionConfig::dynamic_channels`, and
  `PrinterError::EasyPrintChannelsMissing` is the answer when either name is not in it. The announced
  flag promises that the client answers, and a server that is not answered makes no queue even for
  a driver it has (measured in #420). Whether the host's session config holds the same list is
  the host's to keep.
- **Where this differs from IronRDP**, which follows the Windows App client where that client goes
  beyond the specification. This code follows the specification; the VM took it:

  | Request | IronRDP | Here |
  |---|---|---|
  | Interface Query | a `u32` 0 and `E_NOINTERFACE` | the bare header, 3.1.5.2.1.2's reply for an interface not supported |
  | A driver call that fails, in Convert Devmode and Document Properties | `Result` is `S_OK` | `Result` is `HRESULT_FROM_WIN32` of the error |
  | Document Properties with `fMode` 0 and room for the devmode | the size, no devmode | 0 and the devmode (2.2.4.2.8) |
  | Function 0x103, which 2.2.4 does not list | 0 and `E_NOTIMPL` | the bare header (3.1.5.1) |
  | Function 0x108, which 2.2.4 does not list: printer properties, answered once the dialog closes | the dialog is shown | the bare header (3.1.5.1) |
  | A cancel of a dialog | `S_OK`, and the dialog still reports its result | `S_OK`, and the callback is released with no result |
  | A dialog whose `Callback` another one on the channel uses | the channel fails | `E_INVALIDARG` |
  | A request for a dialog that ends after `Reserved`, with no `Callback` | `E_INVALIDARG` | the channel closes (3.1.5.1) |
  | The origin of a move | the owner's window, by its documentation | the session's desktop |

  For the third, the specification disagrees with itself: 2.2.4.2.8 has 0 mean that the devmode is in
  the reply, and 3.2.5.3.2.8 has the return value be the driver's own, which for `fMode` 0 is the
  size. This code follows 2.2.4.2.8, the message's definition.

  Windows 11 sent no Interface Query, no 0x103 and no 0x108, and its Document Properties with `fMode` 0
  gave no room, so the VM's agreement covers none of those four. For the cancel, it closed the channel
  right after our answer. For the second, only a failed Get All Dev Caps and Get Device Adjustment, whose `Result` is made the same way, were answered to it.

## Code

- `crates/justrdp-pdu/src/rdpexps.rs` — `CHANNEL_NAME`, `TICKET_CHANNEL_NAME`, `RequestHeader`,
  `TicketRequest`, `PrintTicketToDevmode`, `DevmodeToPrintTicket`, `BindPrinterReply`,
  `encode_supported_versions`, `encode_device_namespace`, `encode_print_ticket_devmode`,
  `encode_ticket_document`, `DriverRequest`, `ConvertDevmode`, `GetDeviceCapability`, `DocumentProperties`,
  `PrinterProperties`, `encode_printer_properties_callback`,
  `encode_document_properties_callback`, `encode_release`, `GetDeviceAdjustment`, `DeviceCapabilities`,
  `PrinterProperty`, `encode_unsupported`,
  `encode_result`, `encode_all_device_capabilities`, `encode_device_adjustment`,
  `ConvertDevmodeReply`, `DeviceCapabilityReply`, `DocumentPropertiesReply`
- `crates/justrdp/src/rdpexps.rs` — `EasyPrint`, `EasyPrintOutput`, `PrinterDriverRequest`,
  `DeviceCapability`, `DocumentPropertiesAnswer`, `PrintTicketRequest`, `PrintTicketBinding`,
  `EasyPrintRespondError`, `MAX_PENDING_REQUESTS`, `respond_dialog`, `report_document_properties`,
  `report_printer_properties`, `CloseDialog`, `MoveDialog`
- `crates/justrdp/src/rdpdr.rs` — `takes_xps`, `note_registered_channels`, `PrinterUsesXps`,
  `EasyPrintChannelsMissing`, `uses_xps`
- `crates/justrdp/src/dvc.rs` — `MAX_OPEN_CHANNELS_PER_HOST_NAME`
- `crates/justrdp-tokio/src/lib.rs` — `printers_without_a_server_driver_print_through_easy_print_on_the_real_vm`,
  `the_drivers_dialogs_are_shown_by_the_host_on_the_real_vm`, `easy_print_run`, whose host also stands
  in for the user, `RecordedDriver`, `xps_text`
- `crates/justrdp-tokio/tests/fixtures/easy_print/` — the driver's recorded answers, the script that
  records them, and the README that says how
- `fuzz/fuzz_targets/rdpexps.rs` — both request parsers and the helper over split input, the host's side
  played
- Spec sections cited inline: `[MS-RDPEXPS]` 2.2.2.2, 2.2.3.1.1 to 2.2.3.2.12, 2.2.4.3, 2.2.6, 3.1.1, 3.1.2,
  3.1.5.1, 3.1.5.2.1, 3.1.5.2.2.1, 3.1.5.2.2.2, 3.2.5.3.1, 3.2.5.3.2.3, 3.2.5.3.3.2.3, 3.2.5.3.3.3;
  `[MS-ERREF]` 2.1.2; `[MS-RDPEPC]` 2.2.2.2

## Reference behaviour

**Measured against the Windows 11 VM (`192.168.136.163`, #784, 2026-12-23)**, in sessions that made the
queues and printed nothing, with two printers whose driver the server does not have, answered from the recorded answers of
`Microsoft Print to PDF`:

- **The queue needs `XPSRD` only. `TSVCTKT` was not opened in any session**, before or after the queues
  appeared, though both names were registered.
- **What the server asks before the queue**, on one channel for each printer, each request after the
  last one's answer: Initialize Printer, Get All Dev Caps, then Convert Devmode twice with `fMode` 4
  and no input, first with `cbProvided` 0 and then with the 5,428 bytes the first answer said it
  needs. The printers' channels opened between 1 and 6 s after the session began, in either order.
- Both queues had the driver `Remote Desktop Easy Print`, `driver_name` notwithstanding.
- **Get All Dev Caps is read by position: entry `i` is the `DC_*` value `i`, counted from 0.**
  2.2.4.2.2 does not state the order; the specification's example of the answer (section 4) fits it,
  with 36 entries, the first a failure and the third a list of paper numbers. The server writes what it read into the queue's `DsDriver`
  registry key. With entry 0 sent, `printMediaSupported` held the driver's 84 papers, `printMediaReady`
  `A4`, `driverVersion` 1025 and the largest paper 9170 by 12970, all as the driver answered. With
  the entries moved by two, value 2 first, the queue still appeared, but the papers were empty, the
  largest paper was 0 by 0, and duplex and stapling read as supported. Moved by one, value 1 first, the
  test's script gave no reading within 120 s, in 2 of 2 runs; why was not looked into. **A queue that
  appears does not show that the order is right**, which is why the test reads that key.
- **When a program reads the printer** (`Win32_Printer` here), the server opens a new `XPSRD` channel
  for it: Initialize Printer, then Get Device Capability for `DC_PAPERNAMES` (16) and `DC_PAPERS` (2),
  each first with no room and then with 1,048,574 bytes, and the same four again on every read. Each
  carries the devmode the host gave, its device name replaced with the queue's,
  `easy_one (redirected 74)`.
- **With Get All Dev Caps failed** (`HRESULT_FROM_WIN32` of `ERROR_NOT_SUPPORTED`, one session), the
  server released the interface, closed the channel, opened another and asked both again; failed
  again, it went on to Convert Devmode, Document Properties with `fMode` 0 and 0xA, and Get Device
  Adjustment. The queues appeared with the 84 papers in `Win32_Printer` and none in `DsDriver`.
- **`MessageId` was 0 in every request.** Interface Query was not sent.
- **With everything after Initialize Printer answered `E_NOTIMPL` no queue appears**, also for a driver
  that works without the flag (#420's probe).

**Measured against the Windows 11 VM (#785, 2026-12-23)**, printing to one of those queues with the
ticket answers of `Microsoft Print to PDF` recorded beside the others:

- **An ordinary print opens `TSVCTKT`.** `Out-Printer`, which prints through GDI, asked some 70 Document
  Properties and two Get Device Adjustments on `XPSRD`, then opened `TSVCTKT` three times, twice before
  `Out-Printer` returned and once from the spooler after it. Each time it sent Get Supported Versions,
  Bind Printer with version 1, Query Device Namespace and Devmode to Print Ticket, whose ticket was the
  server's own, 8,760 bytes, and closed the channel with no Interface Release. `MessageId` was 0 here
  too.
- **The job arrives as an XPS document** once those are answered, in 6 of 6 sessions: 44 to 45 KB for a
  line of text through GDI, 73 KB through WPF's `XpsDocumentWriter`. Windows' own reader opens both and
  finds the text. The GDI one carries the ticket the client answered with as its job ticket.
- **With `TSVCTKT` answered by the bare header no job arrives** (3 of 3 sessions). The server closes the
  channel after the first request, and WPF reports that the "PrintTicket provider failed to bind to
  printer".
- **The other four requests come from WPF**: `GetPrintCapabilities` with and without a ticket,
  `MergeAndValidatePrintTicket` and `PrintTicketConverter`. They read the answers: 35 papers, ISO A4,
  no conflict and a devmode of 5,428 bytes. Bind Printer was answered with `Options` 0, `DevModeFlags` 0
  and the driver's namespace; no other value was tried.
- **The application waits for a slow answer, and the server gives up at 60 s**, as 3.1.2 says. An answer
  held for 20 s made `Out-Printer` take 21 s on `TSVCTKT` and 20 s on `XPSRD`, and the job arrived. One
  never sent made it fail after 60 s: the server closed that channel, no job arrived, and the
  application was told "The operation completed successfully" for a Devmode to Print Ticket and
  "Settings to access printer '…' are not valid" for a Document Properties. The next print worked, in
  the same session. Two sessions, each case once.

**Measured against the Windows 11 VM (#786, 2026-12-23)**, in eleven sessions with the same two printers;
`easy_one` is the one asked about:

- **Which user action sends which request:**

  | On the server | Request |
  |---|---|
  | Printing preferences, from the printer's menu (`printui.dll,PrintUIEntry /e`), or an application's `DocumentPropertiesW` with `DM_IN_PROMPT` | Async Document Properties (0x106), then Move Document Properties Window (0x10B) right after the answer |
  | The button "Device Settings…" on the Device Settings tab of the printer's properties | Async Printer Properties (0x107). Opening the properties alone sends nothing |
  | Closing the server's window while the dialog is open | Cancel (0x109 or 0x10A), and 10 to 90 ms after our `S_OK` the server closes the channel |
  | The program that asked ends | No cancel; the server closes the channel |

- **Each window opens an `XPSRD` channel of its own**: Initialize Printer, then for the document
  properties three synchronous Document Properties with `fMode` 0, 0 and 2, then 0x106. Its `fMode` was
  0x4000004E from printui and 0x4000000E from an application, its devmode the 5,428 bytes the
  host gave with the queue's name in it, and its `OutputDevModeSize` 65,536. 0x107 had `Flags` 1, from
  an elevated process too. Both carried a window handle, though this was no RemoteApp session.
- **`Callback` was 1 for a channel's first dialog and 2 for its second**; the `Reserved` before
  it was 1. The reply to a result had `MessageId` 0 and `Reserved` 0.
- **A move holds a place on the session's desktop, 16 pixels right of and below the window that asked**:
  316,216 for one at 300,200, so it is no offset from that window. It is kept high enough for a dialog to
  fit: 616,289 for a window at 600,400.
- **The application gets what the host reported**: a return value of 1 with landscape and three copies,
  where the default is portrait and one copy, and 2 with nothing written for a cancel by the
  user. A dialog held open for 75 s was taken too, so the server's 60 s are for the first answer alone.
- **Windows does not store the settings picked in printing preferences.** After the result printui says
  "Printer settings could not be saved. This operation is not supported." `SetPrinter` level 9 on the
  queue fails with error 50 without asking the host anything, and works on a local queue and on a
  redirected one without Easy Print. So the test reads the settings back from an application's
  `DocumentPropertiesW`, not from the queue's defaults.
- **A refused 0x107** makes the server say "Failed to retrieve printer properties from the local
  computer. This may be because the printer has no properties to retrieve." Pressing the button again
  on the same channel, after our release of the first callback, asks again and works. A refused 0x106
  is not followed by another request; what the user is told was not captured.
- The Interface Releases the helper sends after a result and after a refusal drew no answer, and the
  channel took the next dialog.

**WS2019 without the RD Session Host role ignores the flag** (#420's probe): Printer Set XPS Mode was
not sent and neither channel was opened. Windows Server with the role is not verified.

## Cross-cutting invariants

- [Untrusted decode never panics](../invariant/untrusted-decode-never-panics.md) — every message here
  is server-supplied, with lengths the server declares; `DriverRequest::decode` and `TicketRequest::decode` have
  a proptest and a fuzz target that also drives the helper.
- [What we advertise, we must implement](../invariant/what-we-advertise-we-must-implement.md) —
  `RDPDR_PRINTER_ANNOUNCE_FLAG_XPSFORMAT` is what makes the server ask, and a printer that is not
  answered for gets no queue.

## Blast radius

- [Device redirection](device-redirection.md) — announces the printer with the XPS flag, hands Printer
  Set XPS Mode over, carries the jobs and marks their data XPS, and owns the `device_id` a channel names; a printer removed there has its
  channels closed here, by the host.
- [Virtual channels](virtual-channels.md) — the host dynamic channel seam this rides on, and the first
  name with more than one channel open at once, which set its limit for each name.
- [Verification harness](verification-harness.md) — the live proof runs on the Windows 11 VM through
  `Target::AudioInput`.

## Known holes / open

- The document properties' answer past `OutputDevModeSize`, a second dialog of a kind, the server's own
  release of a callback and a removed printer's dialog are proven by unit tests alone. So is a negative
  position.
- **Two releases of one callback that cross close the channel**: the helper forgets a callback once it has
  released it, so the server's own release of it then names an interface never issued. Windows 11 sent
  none.
- RemoteApp, where the server's window handle means something, was not tried.
- An absent document, a ticket request before Bind Printer and an Interface Query on `TSVCTKT` are proven
  by unit tests alone: the VM sent no such request, and the recorded driver has every document.
- **One server.** The Windows 11 VM's evaluation ends about 2027-01-06; after that Easy Print cannot be
  measured until it is renewed.
- Get Device Adjustment was answered with a failure only, so its property list is proven by unit tests
  alone.
- Ending one's own channel with `EasyPrintOutput::Close` is proven by unit tests alone: Windows 11 sent
  nothing that asks for it.
