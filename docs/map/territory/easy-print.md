# Easy Print

## What it is

Printing to a redirected printer whose driver the server does not have. The server makes the queue
with a driver of its own, `Remote Desktop Easy Print`, asks the client about the printer over the
dynamic channel `XPSRD` (`[MS-RDPEXPS]`), and sends jobs as XPS. `justrdp-pdu::rdpexps` holds the
PDUs and `justrdp::rdpexps::EasyPrint` is a sans-IO helper the host drives over the host dynamic
channel seam (ADR-0018), as it drives the audio input helper. The printer itself is announced by
[device redirection](device-redirection.md): a host marks it with `Printer::takes_xps`.

#784 builds the Printer Driver Interface (2.2.4) but for its user interface requests, so the queue
appears. The Printer Ticket Interface (2.2.3) on the second channel, `TSVCTKT`, and printing are
#785; the driver's dialogs (2.2.4.3) are #786.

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
  `EasyPrintOutput::Request`, and encodes the host's answer. A devmode, a capability's elements and a
  device adjustment's properties are carried unread; none of their contents is interpreted.
- **One channel, one printer.** Initialize Printer names the printer by its `device_id`, and later
  requests on that channel mean it. The server opens a channel for each printer, closes one and
  opens another for the same printer, and may send Initialize Printer again. A request before it, or
  after one that failed, closes the channel (3.2.5.3.1).
- **Answers are paired by a `request_id` the helper gives, not by `MessageId`**: Windows 11 sends
  `MessageId` 0 on every request (measured below).
- **What closes a channel**: a message that does not parse, an `InterfaceId` that is not the
  channel's default 0 (3.1.5.1), any message after Interface Release (3.1.5.2.2.2), and a request
  before Initialize Printer. Only that channel closes, and what the host owes on it is no longer
  awaited. A removed printer's channels are closed by `EasyPrint::printer_removed`, since 3.1.1 has
  the client deactivate them before the ID is used again.
- **What is answered without the host**: Interface Query and an unlisted function with the bare
  header (3.1.5.2.1.2, 3.1.5.1); the user interface requests with `E_NOTIMPL` until #786; every
  request but a Release on `TSVCTKT` with the bare header until #785.
- **An answer past the size the server stated is not cut.** Convert Devmode gives the size needed
  with `ERROR_INSUFFICIENT_BUFFER` (3.2.5.3.2.4), Get Device Capability fails its return value, and
  Document Properties does the same unless `fMode` is 0, where its return value is the size
  (2.2.4.2.8). A Get Device Capability with no room asks for the count alone.
- **At most `MAX_PENDING_REQUESTS` (16) of a channel's requests wait for the host**; one past them is
  failed with `ERROR_NO_SYSTEM_RESOURCES`, and one that is an Initialize Printer leaves the channel
  without a printer, as any failed one does. **Derivation**: the server waits for each answer before it
  asks again on a channel, in every run measured.
- **The helper keeps no clock.** The server gives an answer 60 seconds (3.1.2); the rustdoc tells the
  host.
- **`takes_xps` is refused without both channels.** `DeviceRedirection::register_dynamic_channels`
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

  For the third, the specification disagrees with itself: 2.2.4.2.8 has 0 mean that the devmode is in
  the reply, and 3.2.5.3.2.8 has the return value be the driver's own, which for `fMode` 0 is the
  size. This code follows 2.2.4.2.8, the message's definition.

  Windows 11 sent no Interface Query and no 0x103, and its Document Properties with `fMode` 0 gave no
  room, so the VM's agreement covers none of those three. For the second, only a failed Get All Dev
  Caps and Get Device Adjustment, whose `Result` is made the same way, were answered to it.

## Code

- `crates/justrdp-pdu/src/rdpexps.rs` — `CHANNEL_NAME`, `TICKET_CHANNEL_NAME`, `RequestHeader`,
  `DriverRequest`, `ConvertDevmode`, `GetDeviceCapability`, `DocumentProperties`,
  `GetDeviceAdjustment`, `DeviceCapabilities`, `PrinterProperty`, `encode_unsupported`,
  `encode_result`, `encode_all_device_capabilities`, `encode_device_adjustment`,
  `ConvertDevmodeReply`, `DeviceCapabilityReply`, `DocumentPropertiesReply`
- `crates/justrdp/src/rdpexps.rs` — `EasyPrint`, `EasyPrintOutput`, `PrinterDriverRequest`,
  `DeviceCapability`, `DocumentPropertiesAnswer`, `EasyPrintRespondError`, `MAX_PENDING_REQUESTS`
- `crates/justrdp/src/rdpdr.rs` — `takes_xps`, `register_dynamic_channels`, `PrinterUsesXps`,
  `EasyPrintChannelsMissing`
- `crates/justrdp/src/dvc.rs` — `MAX_OPEN_CHANNELS_PER_HOST_NAME`
- `crates/justrdp-tokio/src/lib.rs` — `printers_without_a_server_driver_appear_through_easy_print_on_the_real_vm`,
  `RecordedDriver`
- `crates/justrdp-tokio/tests/fixtures/easy_print/` — the driver's recorded answers, the script that
  records them, and the README that says how
- `fuzz/fuzz_targets/rdpexps.rs` — the request parser and the helper over split input, the host's side
  played
- Spec sections cited inline: `[MS-RDPEXPS]` 2.2.3, 2.2.4.3, 2.2.6, 3.1.1, 3.1.2, 3.1.5.1,
  3.1.5.2.2.2, 3.2.5.3.1, 3.2.5.3.2.3; `[MS-ERREF]` 2.1.2; `[MS-RDPEPC]` 2.2.2.2

## Reference behaviour

**Measured against the Windows 11 VM (`192.168.136.163`, #784, 2026-12-23)**, in sessions of the test
above with two printers whose driver the server does not have, answered from the recorded answers of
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
- **`MessageId` was 0 in every request.** Neither Interface Query nor a user interface request was
  sent.
- **With everything after Initialize Printer answered `E_NOTIMPL` no queue appears**, also for a driver
  that works without the flag (#420's probe).

**WS2019 without the RD Session Host role ignores the flag** (#420's probe): Printer Set XPS Mode was
not sent and neither channel was opened. Windows Server with the role is not verified.

## Cross-cutting invariants

- [Untrusted decode never panics](../invariant/untrusted-decode-never-panics.md) — every message here
  is server-supplied, with lengths the server declares; `DriverRequest::decode` has a proptest and a
  fuzz target that also drives the helper.
- [What we advertise, we must implement](../invariant/what-we-advertise-we-must-implement.md) —
  `RDPDR_PRINTER_ANNOUNCE_FLAG_XPSFORMAT` is what makes the server ask, and a printer that is not
  answered for gets no queue.

## Blast radius

- [Device redirection](device-redirection.md) — announces the printer with the XPS flag, hands Printer
  Set XPS Mode over, and owns the `device_id` a channel names; a printer removed there has its
  channels closed here, by the host.
- [Virtual channels](virtual-channels.md) — the host dynamic channel seam this rides on, and the first
  name with more than one channel open at once, which set its limit for each name.
- [Verification harness](verification-harness.md) — the live proof runs on the Windows 11 VM through
  `Target::AudioInput`.

## Known holes / open

- **Printing is not proven**: `TSVCTKT` is answered as not supported and no XPS job was sent (#785).
  The dialogs are `E_NOTIMPL` (#786).
- **One server.** The Windows 11 VM's evaluation ends about 2027-01-06; after that Easy Print cannot be
  measured until it is renewed.
- Get Device Adjustment was answered with a failure only, so its property list is proven by unit tests
  alone.
- Ending one's own channel with `EasyPrintOutput::Close` is proven by unit tests alone: Windows 11 sent
  nothing that asks for it.
