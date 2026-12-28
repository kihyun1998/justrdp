# Device redirection

## What it is

The `rdpdr` static channel (`[MS-RDPEFS]`): the client announces devices, and the server
drives them with Device I/O Requests (IRPs) that the client completes. `justrdp-pdu::rdpdr`
holds the PDUs and `justrdp::rdpdr::DeviceRedirection` is a sans-IO helper the host drives,
as `cliprdr::Clipboard` is: the host feeds it each message received on the channel and sends
what it returns. Drives (#13), printers (#420) and serial and parallel ports (#422) are redirected;
smartcards and USB are not. The helper completes the initialization sequence and announces the host's drives
(#336), the server can open, describe and list a drive's folders (#337), read its files
(#338), and write, rename and delete them (#339), and the host adds and removes drives
during a session (#340). A printer (`[MS-RDPEPC]`) is a device of the same lifetime whose print
jobs reach the host as an open, writes and a close (#783), and whose settings the server has the
host keep from one connect to the next (#787). A port (`[MS-RDPESP]`) is announced at the connect,
and its opens, reads, writes, controls and closes reach the host (#422).

## Governing decisions

- [ADR-0001](../../adr/0001-sans-io-state-machine-core.md) — the helper is sans-IO, and the
  Amendment's tree rule puts the PDUs in `justrdp-pdu/src/rdpdr.rs` and the helper in
  `justrdp/src/rdpdr.rs`, beside `cliprdr`.
- [ADR-0009](../../adr/0009-tolerant-negotiation-posture.md) — tolerant of a server's
  inconsistencies, strict on security; a path escaping a drive falls on the strict side.
- **The #13 grill (2026-09-28)**, recorded in #13's body: drive only; the core enforces wire
  invariants and the host owns policy; IRPs reach the host as events answered by
  `CompletionId`; no filesystem backend ships. Those are the maintainer's calls.
- **Ending the channel on a message it cannot read was the maintainer's call (2026-09-28,
  #336)**, made after they were shown `[MS-RDPEFS]` 3.1.5.2 ("SHOULD terminate the virtual
  channel connection"). It replaced the grill's first answer, the clipboard's precedent,
  which had been chosen without that text. The alternatives shown were keeping the
  clipboard's precedent and ending the whole session.
- **Paging and matching a directory in the core was the maintainer's call (2026-09-28,
  #337).** Shown: the host answers a whole listing once and the core filters it by the
  server's pattern and hands out one entry per query, so every host gets the same wildcard
  meaning; or the host takes each query with its pattern and answers one entry, as IronRDP's
  Windows backend does with the OS's own matching.
- **Refusing the reserved device names in the core was the maintainer's call (2026-09-28,
  #337)**, made after they were shown 3.2.5.2.3 ("MUST be completed with
  STATUS_ACCESS_DENIED"). The grill had given device names to the host without that text.
  The call covers a Create whose whole path is one of those names; the same name deeper in a
  path, and every other OS name rule, stay the host's. The #762 call below later superseded
  the first half: a reserved name in any component is now refused in the core. The #763 call
  below made that wider rule each drive's choice; this call's whole-path refusal stays on
  every drive.
- **Refusing a reserved device name in any component was the maintainer's call (2026-12-21,
  #762)**, made after they were shown that 3.2.5.2.3 refuses a Path "equal to" a name (the
  whole path only), that FreeRDP checks no reserved name, and that Microsoft's *Naming Files,
  Paths, and Namespaces* has older Windows open such a name as the device below a folder or
  followed by an extension (a probe on Windows 11 10.0.26300 found only `NUL` below a folder
  opening as a device; Windows 10 not measured). It goes beyond the spec on purpose: a
  server must not make a redirecting client open one of its devices, a serial port for one.
  A path the host will open or create, a Create's and a rename's target, is refused when any
  component, after dropping everything from its first `.` and then its trailing spaces,
  equals a name in the list, case ignored. The list is 3.2.5.2.3's names plus `COM¹`-`COM³` and
  `LPT¹`-`LPT³`, which *Naming Files* says Windows reserves "in every directory" (added at
  #762's close, the maintainer's call); `CONIN$` and `CONOUT$` are not on that page and are not
  in the list. A Query Directory's directory is refused the same way, since the host opens it
  to list it; its pattern is not, so `aux.*` still matches (also at #762's close, the
  maintainer's call). Every other OS name rule stays as it was.
  **Not covered by that call:** a host whose file system is not Windows, where `aux.c` is an
  ordinary file. The #763 call below later superseded the refusal on every drive: the rule
  above is now what a drive with `DeviceNames::Refuse` gets.
- **Whether a reserved device name is refused is each drive's required choice, the
  maintainer's call (2026-12-21, #763)**, made after an adversarial read of five options: a
  flag with no default, a flag with a default, a public predicate the host calls, the spec's
  MUST in the core with the rest by predicate, and the status quo. `Drive::device_names` is
  `DeviceNames::Refuse` or `DeviceNames::Pass` with no default, so a `Drive` literal without
  it does not compile; a drive added later with `add_drive` carries its own. `Refuse` is the
  #762 rule above, unchanged, for a Create's path, a rename's target and a first Query
  Directory's directory; `Pass` skips it for that drive and the request reaches the host.
  **A Create whose whole path equals a name 3.2.5.2.3 lists, case ignored, is
  `STATUS_ACCESS_DENIED` on every drive, `Pass` included**, as the #337 call had it before
  #762 (no extension or trailing-space stripping, and not `COM¹`-`LPT³`): keeping that MUST
  in the core was the maintainer's call at this change's check-it question (2026-12-21),
  shown that `Pass` had turned it off and that #763's options never offered the whole-path
  MUST kept beside the required field. The MUST is protocol, not policy. `Pass` skips only
  the component and extension rule beyond it. The required field was decided on three
  findings: the unit is the drive's backend, not the host's OS (the
  in-repo test host answers from an in-memory tree on Windows, and nothing the core holds
  tells which); forgetting must not fail open (a default of passing, or a predicate the host
  must remember to call, opens a device with no error, and
  [ADR-0020](../../adr/0020-standard-rdp-security-when-the-host-opts-in.md) keeps a
  security-weakening choice off unless the host opts in); and 3.2.5.2.3 covers a Create only
  (3.2.5.2.19 and 3.2.5.2.21 defer to 3.1.5.1), so the spec's MUST alone leaves a rename
  target open. The clipboard takes the same `DeviceNames`
  ([virtual-channels](virtual-channels.md)). **Not covered by that call:** whether a Windows
  server ever sends such a path for `\\tsclient\…\aux.c` (not measured); it bears on what
  `Refuse` costs a non-Windows drive, not on the risk, since a hostile server sends any path.
- **Leaving the server's Read `Length` uncapped in the core was the maintainer's call
  (2026-09-29, #338)**, shown the measured sizes (at most 131,072), IronRDP's 1 MiB refusal
  and FreeRDP's trim to the file's end. How much to read at once is the host's.
- **Answering a zero-length Read and one past `MAXLONGLONG` in the core was the maintainer's
  call (2026-09-29, #338)**, made after the change was confirmed, shown `[MS-FSA]` 2.1.5.3 and
  IronRDP's same refusal; the alternative shown was leaving both to the host. The directory
  and not-open answers were part of the confirmed change.
- **Answering a Write past `MAXLONGLONG` in the core was the maintainer's call (2026-09-29,
  #339)**, shown `[MS-FSA]` 2.1.5.4 and that it widened the #338 call on Read, which had not
  covered Write; the alternative shown was leaving it to the host. What they were also shown:
  a zero-length Write still reaches the host, unlike a Read, because 2.1.5.4 refuses a
  read-only volume first.
- **Answering what the host still owes on a removed drive `STATUS_CANCELLED` was the
  maintainer's call (2026-09-29, #340)**, shown IronRDP (cancellations before the Remove)
  and FreeRDP (queued requests discarded with no completion). It covers requests waiting for
  the host when `remove_drive` runs, not ones arriving after.
- **Failing a request that arrives for a removed drive was the maintainer's call
  (2026-09-29, #340)**, made on a measurement: discarded as 3.2.5.2.2 says ("MUST be
  considered invalid and the request will be discarded"), a Query Information on a file the
  server still held open crossed the Remove and its caller hung, 2 of 7 runs; answered
  `STATUS_UNSUCCESSFUL`, 5 of 5 passed, two of them with that same crossing. The
  alternatives shown were discarding, and failing every unknown device as FreeRDP's
  `IgnoreInvalidDevices` does, which would also change the 3.1.5.2 rule for devices never
  announced. **Not covered**: how long to keep answering for a removed ID beyond the next
  Server Announce or its reuse.
- **Moving the VM tests' in-memory host into `drive_host` and giving #340 its own test was
  the maintainer's call (2026-09-29, #340)**; the alternative shown was growing the one
  list/read/write test further.
- **Advertising `ENABLE_ASYNCIO` from the core, always, was the maintainer's call
  (2026-09-29, #349).** They were shown the #349 measurements below: reads 3 to 4 times faster
  with answers held back 50 ms, no gain with answers sent at once. They were also shown that the
  helper already pairs answers by `CompletionId` under `MAX_PENDING_REQUESTS`, and that a host
  answering in arrival order stays correct. The alternatives shown were keeping it clear, as
  IronRDP does, and letting the host choose, as ADR-0015 lets it choose EGFX versions. **Not
  covered**: whether channel capability flags in general (cliprdr's `ADVERTISED_FLAGS`, this
  helper's `extendedPDU` and `ioCode1`) should become the host's, as `GLOSSARY.md` (then `CONTEXT.md`) said every
  RDP feature flag is. That was shown as a question for all channels, not decided here;
  [ADR-0016](../../adr/0016-policy-flags-are-the-hosts.md) (#352) later decided it: all of
  this helper's General bits are implementation flags and stay the core's.
- **The #420 grill (2026-12-23)**, recorded in #420's body: printers are added and removed
  during a session, and Easy Print and its dialogs are in scope (#784 on); those are the
  maintainer's calls. The driver name being the host's and required, and a job reaching the host
  as requests it answers, are recorded there as derivations.
- **The #422 confirm stop (2026-12-28)**: serial and parallel ports in one change; a port is held
  before the devices are announced and is not added or removed during a session; a control reaches the
  host as its code, its input and the output length, for both kinds, with a typed reading of the serial
  ones beside it and none of the parallel ones; no port backend ships. Those are the maintainer's calls.

## Design model

- **The sequence** (1.3.1). Server Announce is answered with Client Announce Reply and Client
  Name. Server Core Capability Request is answered at once (3.2.5.1.8) with General, Printer,
  Port and Drive capability sets (2.2.2.8). Server Client ID Confirm must carry the reply's `ClientId`
  (3.2.5.1.6). The devices held at User Logged On are announced then, as FreeRDP does; 3.2.5.1.9 would also
  allow announcing earlier. IronRDP announces smart cards and serial ports before the logon, and a comment
  there says mstsc does; here a serial port is announced with the other devices (#422).
- **Version and `ClientId`.** The client sends the highest `VersionMinor` 2.2.2.3 allows, 0x0D at
  most, that is not above the server's. From server version 12 it echoes the server's `ClientId`; below it,
  3.2.5.1.3 requires a random one, and the sans-IO core has no randomness, so the host passes one to
  `DeviceRedirection::new`, as it passes `LicenseEntropy`.
- **What is advertised.** `ioCode1` is 0x3FFF: bits 0x1-0x2000 are "Unused, always set"
  (2.2.2.7.1), so they gate nothing, and the two security bits stay clear. `extendedPDU` sets
  User Logged On, Device List Remove (since #340) and the always-set display-name bit.
  `ENABLE_ASYNCIO` is advertised (#349), as FreeRDP does and IronRDP does not, so the server
  may send several reads or writes on one file at once; the host may still answer them in
  arrival order.
  The Printer set (2.2.2.7.2) goes out whether or not a printer is held, as the Drive set does,
  since a host may add its first printer later: 3.2.5.1.8 has the client list what it can
  support, and 1.7 reads a missing set as not supported. Sending it always was the maintainer's
  call (2026-12-23, #783); the alternative shown was sending it only with a printer held, which
  WS2019 accepts too (measured below). The Port set (2.2.2.7.3) goes out always as well, as those two
  do (#422). No smartcard set is sent.
- **Of the server's capability sets, only the General set's `extendedPDU` is read**: its
  `RDPDR_DEVICE_REMOVE_PDUS` is what allows a removal, and it is forgotten on a new Server
  Announce. `osType` and `osVersion` are ones 2.2.2.7.1 says to ignore; nothing else in them
  changes what this client sends.
- **The host adds and removes drives during a session.** `add_drive` holds a drive to
  `new`'s rules and a free `device_id`; after User Logged On it announces it at once, alone
  (3.2.5.1.9), and before it, with the others then, so a helper that began with no drive
  still announces one. `remove_drive` of an accepted drive answers what the host owes on it
  `STATUS_CANCELLED`, closes its files for the host (`FileClosed`, with its `delete`), then
  sends Client Drive Device List Remove (2.2.3.2); both references cancel or discard before
  removing. A drive whose announcement the server has not answered is removed when the
  server accepts it, as IronRDP defers it, and forgotten if the server refuses; neither
  answer reaches the host. A drive never announced, or one the server refused, is dropped
  with no removal message. **What was open on it ends at `remove_drive` whatever the server has
  answered** (#783), since its requests are served from the announcement on: an IronRDP source
  comment says Windows can send one before its answer. Not measured here.
  **Removing an announced drive needs the server's `RDPDR_DEVICE_REMOVE_PDUS`**: without it
  `remove_drive` returns `RemoveError::NotSupported` and nothing changes, as FreeRDP sends a
  removal only when both sides set the bit. A removed `device_id` may be announced again
  (2.2.3.2), and a new Server Announce re-announces the devices held then.
- **A request for a removed drive is failed, not discarded.** The server can send one before
  it reads the removal, and waits for its completion; the helper keeps the removed IDs, those
  the server had refused included, until
  their reuse or a new Server Announce and answers them `STATUS_UNSUCCESSFUL`, a Set
  Information repeating its `Length`. One that arrives between the removal and the server's
  answer to the announcement is failed too (#783); whether a server sends one there is not
  measured. A request for a device never announced is still ignored (3.1.5.2).
- **Drives, printers and ports share one device lifetime**: one `device_id` space, the same announce,
  accepted, refused and removed states, and one list of removed devices. `remove_drive` and
  `remove_printer` each take only their own kind, and a port is not removed.
- **A printer is announced with `CodePage` and `PnPNameLen` zero** (`[MS-RDPEPC]` 2.2.2.1), its
  names UTF-16. Its `PreferredDosName` is `PRN` and the lowest
  number no held printer has, one being removed included; the field's eight bytes with their NUL
  leave four digits, so at most `MAX_PRINTERS` (9999) are held. The host names one default
  printer at most (2.2.2.1), and a second is `PrinterError::SecondDefault` until the first is removed.
  `RDPDR_PRINTER_ANNOUNCE_FLAG_NETWORKPRINTER` and `_TSPRINTER` are not sent.
- **A name goes to the server as the host gave it.** One holding a `\` gets no queue on WS2019
  (measured below), and the core does not replace it, since the name is the host's; the rustdoc
  says so. FreeRDP sends `_` in its place.
- **A print job is `PrinterRequest::Open`, `Write` and `Close`** under one `job_id`, drawn from
  the files' IDs. `respond_job` answers the open and the close, `respond_write` a write. The
  open's fields (2.2.2.7) and a write's `Offset` (2.2.2.9) are ignored, as the spec says, so a
  job is its writes in the order they arrive. Any other known request is
  `STATUS_NOT_SUPPORTED` without the host. **A failed Printer Create Response has no
  `Information`**, four bytes where a drive's has five (2.2.2.10, 4.1.10).
- **A job's close reaches the host, unlike a file's**, because it is what tells the host that
  the data is complete. It is handed over past `MAX_PENDING_REQUESTS`: refused there, the job
  would never end. The writes the host still owes are answered `STATUS_CANCELLED` first
  (3.2.5.2.5). Jobs count against `MAX_OPEN_FILES`, also while the host owes their open or close,
  which is what bounds the closes.
- **`PrinterRequest::Write` says whether the data is XPS** (#785). A printer's data is XPS from Printer
  Set XPS Mode on (`[MS-RDPEPC]` 3.2.5.1.2), and from its driver before that and after a new Server
  Announce, which announces the printer again. The write carries it and the open does not, because
  3.3.5.1.2 has the server send the mode before a job's data, not before its Create. A host need not
  keep `PrinterUsesXps` itself.
- **A job that ends without its close is `JobAborted`**: its printer was removed, or a new Server
  Announce or the channel's end came. The host learns that the data may be cut short.
- **A printer's settings are the host's to keep** (#787). `CachedPrinterConfigData` is in the driver's
  own format, and the core neither reads nor stores it past the connection. Add, Update, Delete and
  Rename Printer Cachedata (2.2.2.3-6) reach the host as `PrinterSettings` with the server's names,
  and `Printer::settings` goes into the announcement. The messages carry no `DeviceId`, so the name
  is what pairs a change with a printer, and two printers announced under one name cannot be told
  apart. Any `RDPDR_CTYP_PRN` packet but these and Printer Set XPS Mode ends the channel.
- **An Add names the printer whose port the queue was installed on** (3.2.5.1.3): its `PortDosName`, read to
  its first NUL since 4.1.3's example has bytes after it, is compared with the ports of the printers
  announced. The host gets the `device_id`, or `None` for any other port.
- **An unknown `EventId`, or a length past the message's end, ends the channel**, as any message the
  helper cannot read does. FreeRDP and IronRDP return an error for both too. Bytes after the last
  field are ignored, as both do.
- **What the references do with a Rename and a Delete**: FreeRDP moves the stored settings to the new
  name and removes them, and drops a message whose printer it did not redirect in the session. IronRDP
  records the server's new name beside the local printer's and deletes the entry. Neither renames the
  client's own printer, which 3.2.5.1.6 asks for; here that is the host's.
- **A re-announcement carries what the server changed**, as 3.2.5.1.4 to 3.2.5.1.6 want of the next
  redirection. After a new Server Announce the helper
  announces its printers again without asking the host, so it applies an Update, Delete or Rename to
  the printer it holds under that name; otherwise it would announce the settings from the connect,
  which the server would apply over the change. A rename to an empty name is handed over and not
  applied, since an announcement cannot carry one (2.2.2.1). An Add is not applied: its queue prints to a
  printer the helper already announces, and announcing one more printer is the host's to ask for. IronRDP
  builds a re-announcement from its store too.
- **A printer the host marks `takes_xps` is announced with `RDPDR_PRINTER_ANNOUNCE_FLAG_XPSFORMAT`**
  (#784), and Printer Set XPS Mode (2.2.2.2) for it reaches the host as `PrinterUsesXps`. One for a
  printer not marked, or not announced, is ignored with a warning: the message answers a flag that
  was not sent, and 3.2.5.1.2 allows it only for a printer announced with the flag. Its `Flags` is not read.
  What follows is [Easy Print](easy-print.md)'s.
- **A port is announced by its name alone** (`[MS-RDPESP]` 2.2.2.1): `PreferredDosName` holds it and
  `DeviceData` is empty, so a name is at most seven ASCII characters, held to the rules a drive's name
  is. `add_port` refuses one once the devices were announced (`PortError::AlreadyAnnounced`).
- **A port's open and close are the host's to answer** (`respond_port`), a close as a print job's is and
  for the same reason: it tells the host that the server is done with the port. The response to an open
  carries `Information` 0 (`[MS-RDPESP]` 3.2.5.1.7). What the host still owes
  on the open is answered `STATUS_CANCELLED` first (`[MS-RDPESP]` 3.2.5.1.3), a waiting
  `IOCTL_SERIAL_WAIT_ON_MASK` among it. A port that is open when a new Server Announce or the channel's end
  comes is `PortAborted`. Open ports count against `MAX_OPEN_FILES` with files and jobs, and draw their
  `file_id` from the same IDs.
- **A read and a write of a port carry no offset**: it MUST be zero, and any other value is ignored
  (`[MS-RDPESP]` 3.2.5.1.4, 3.2.5.1.5). A zero-length one reaches the host, unlike a file's Read:
  2.2.2.4 and 2.2.2.5 leave its meaning to the client's driver.
- **A control is answered with bytes and a status together** (`respond_control`), since a driver can
  return data with a status that is not success. An output longer than the request's
  `OutputBufferLength` is `RespondError::TooLong` and the request keeps waiting.
- **An empty control answer is its `OutputBufferLength` of zero and nothing after it**, as
  `[MS-RDPEFS]` 2.2.1.5.5 (v20240423) lays it out. FreeRDP sends the same; a comment there says the
  section requires one padding byte and that WS2008 R2 "gets lost" with it, and that version of the
  section has no such byte. WS2019 takes the answer as sent here (measured below).
- **`rdpdr::serial` reads and writes the serial controls' buffers** by the layouts of the Windows Driver
  Kit's `ntddser.h`, since `[MS-RDPESP]` 2.2.2.6 names the codes and leaves the buffers to it. The host
  calls it on a `PortRequest::Control`; the helper does not, so a code it does not know, or an input
  shorter than its layout, still reaches the host.
- **`[MS-RDPESP]` 2.2.2.6 (v20240423) swaps two codes.** It gives `IOCTL_SERIAL_SET_CHARS` 0x001B0058 and
  `IOCTL_SERIAL_GET_CHARS` 0x001B005C, while `ntddser.h` computes the reverse, and WS2019 sends the
  header's (measured below). `serial` has the header's values. FreeRDP does too, with a comment on the
  swap; IronRDP has the specification's. The other 35 codes agree. The three codes only `ntddser.h`
  has, `GET_COMMCONFIG`, `SET_COMMCONFIG` and `APPLY_DEFAULT_CONFIGURATION`, are not read.
- **A Flush Buffers is refused as an unknown major**, since `[MS-RDPEFS]` 2.2.1.4 does not define one.
  .NET's `SerialPort.BaseStream.Flush` sends none (measured below). IronRDP hands it to its backend.
- **A drive's name** goes in full, with a NUL, into `DeviceData` and cut to seven ASCII characters into
  `PreferredDosName`. **`DeviceData` is ASCII, not the UTF-16 2.2.3.1 names**: WS2019 reads
  it as 8-bit characters, so a UTF-16 name registers as its first letter (measured below).
  FreeRDP sends ASCII; IronRDP sends UTF-16. The helper refuses a name that is empty, not
  ASCII, holds a NUL or one of `< > " / \ |`, or has a `:` before its end (2.2.1.3), and two
  drives with one `device_id`.
- **The computer name** goes into the Client Name Request as null-terminated UTF-16 (2.2.2.4,
  which "imposes no limitations on the characters" but requires the terminator).
  `DeviceRedirection::new` refuses one holding U+0000 with `DriveError::ComputerName`, a variant
  `add_drive` never returns, and `encode_client_name` refuses it too (#707; the variant was the
  maintainer's call, 2026-12-14).
- **A device, a computer name or an answer that a message cannot carry is refused before anything
  changes** (#720). Each message is one static channel message of at most `u32::MAX` bytes,
  and User Logged On announces every held device in one. So `add_drive`, `add_printer` and `add_port` refuse
  a device when the announcement of all the devices held and it would pass that (`DriveError::Encode`,
  `PrinterError::Encode`, `PortError::Encode`), and `new` a computer name past its message. `respond_read` refuses the
  bytes read, `respond_control` an output, `respond_volume` a label or file system name, and `respond_listing` a matched entry's
  name, with `RespondError::Encode`, and the request keeps waiting. A printer's settings change
  comes from the server, so there is no host call to refuse: one whose announcement would not fit is
  not kept, with a `rdp_rdpdr` warning. The tests check the sum of the devices held, not that `add_drive`,
  `add_printer` and `add_port` ask for it, the refusals of a read's bytes, of a control's output and of
  the names, or that warning, which need about 4 GiB of data. The read's was run once, with a test not kept (2026-12-28): a `Length` of
  `u32::MAX` answered with `u32::MAX` − 19 bytes is refused, and a shorter answer is then taken. The
  bounds are in [Wire framing](wire-framing.md).
- **The host answers facts; the helper speaks the wire.** A Create reaches the host as
  `DriveRequest::Open`, Query Volume Information as `QueryVolume`, Query Information as
  `QueryInformation`, a first Query Directory as `ListDirectory`, a Read as `Read`, a Write
  as `Write`, and a Set Information as `SetEndOfFile`, `SetAllocationSize`, `SetBasic`,
  `Rename` or `Delete`. The host answers with `respond_open`, `respond_volume`,
  `respond_information`, `respond_listing`, `respond_read`, `respond_write` or
  `respond_set`, by
  `CompletionId` and in any order, with typed values (`Opened`, `VolumeInformation`,
  `FileInformation`, `DirectoryEntry`) or an NTSTATUS; the helper encodes the `[MS-FSCC]`
  structures. An answer of the wrong kind, or for no waiting request, is refused
  (`RespondError`) and the request keeps waiting.
- **The helper owns the file IDs.** A Create is given the next free nonzero `FileId` before
  it reaches the host, and later requests name the file by it. A Close is answered by the
  helper: it forgets the file, answers what the host still owes about it
  `STATUS_CANCELLED` (3.2.5.2.5), and reports `FileClosed`. So does a new Server Announce or
  the channel ending, for every open file.
- **A Create's `Information`** comes from its disposition, by the 2.2.1.5.1 table: `FILE_OPEN_IF`
  is `FILE_OPENED`, `FILE_OVERWRITE_IF` is `FILE_OVERWRITTEN`, and the rest
  `FILE_SUPERSEDED`, as FreeRDP does. IronRDP's Windows backend passes on what the OS
  reports. An unknown disposition is `STATUS_INVALID_PARAMETER`.
- **Paths are checked against the wire before the host sees them.** The helper splits a path
  on `\` and drops empty components, so `""` and `\` are the root. A path that is not UTF-16,
  or has a component that is `.` or `..` or holds a NUL, `/` or `:`, is
  `STATUS_OBJECT_NAME_INVALID`: `/` would be a separator to a POSIX host and `:` names a
  drive letter or a stream. A Create whose whole path is a name 3.2.5.2.3 lists is
  `STATUS_ACCESS_DENIED` on every drive; on a drive with `DeviceNames::Refuse`, so is one
  whose path has a component naming a reserved device (how a component is matched is in the
  #762 decision above, and the per-drive choice in #763's). IronRDP's nix backend checks none
  of this.
- **A directory is listed in the core.** A first Query Directory splits its path into the
  directory and a pattern (`*` when the path is only the directory) and asks the host for
  every entry; the helper keeps the entries the pattern matches and answers with the first,
  or `STATUS_NO_SUCH_FILE` when none does. A later query takes the next, then
  `STATUS_NO_MORE_FILES` (2.2.3.3.10). One entry per response with `NextEntryOffset` zero, as
  FreeRDP sends. Matching ignores case and follows `[MS-FSA]` 2.1.4.4: `*`, `?`, and the DOS
  wildcards `<` (DOS_STAR, any run up to the name's last `.`), `>` (DOS_QM, any one character, or none
  at a `.` or the name's end) and `"` (DOS_DOT, a `.`, or none at the name's end), in one pass over the name
  per pattern character: the pattern is server-sized, and filling from every reachable position made a
  400,000-character one take 10.5 s against 0.33 s. On a `Refuse` drive, a directory with a component naming
  a reserved device is `STATUS_ACCESS_DENIED`, the pattern left out (#762, #763). A Query
  Directory on a file is `STATUS_NOT_A_DIRECTORY`; a change notification is
  `STATUS_NOT_SUPPORTED`, as FreeRDP answers it.
- **A Read hands the host an offset and the most bytes to read**, and the host answers with
  the bytes: fewer at the file's end, or an NTSTATUS such as `STATUS_END_OF_FILE` at or past
  it, which `[MS-FSA]` 2.1.5.3 gives. **An answer longer than the read asked for is refused**
  (`RespondError::TooLong`) and the read keeps waiting, so the server never receives more
  than it asked for. What 2.1.5.3 decides before a file's data is reached the helper answers
  itself: a `Length` of zero is `STATUS_SUCCESS` with nothing read, and an `Offset` plus
  `Length` past `0x7FFFFFFFFFFFFFFF`, a 64-bit overflow included, is
  `STATUS_INVALID_PARAMETER`. A Read of a directory is `STATUS_INVALID_DEVICE_REQUEST`, as
  Wine maps `EISDIR`; one of a file not open is `STATUS_UNSUCCESSFUL`. The request decodes
  from its first 12 bytes, since 2.2.1.4.3's 20 bytes of `Padding` MUST be ignored, as
  FreeRDP reads it. **The server's `Length` is not capped here**: the helper holds only what
  the host answers, so how much to read at once is the host's; IronRDP's Windows backend
  refuses above 1 MiB with `STATUS_INVALID_PARAMETER`, and FreeRDP trims it to what is left
  of the file. A host decides how much to allocate before it reads.
- **A Write hands the host an offset and the data**, and the host answers with how many bytes
  it wrote; **a count above the data's length is refused** (`RespondError::TooLong`). An
  `Offset` of all ones is `WriteOffset::Append` when this client announced version 0x0D or
  later (2.2.1.4.4), and an offset past `MAXLONGLONG` below it. The helper answers a Write to
  a directory (`STATUS_INVALID_DEVICE_REQUEST`), to a file not open (`STATUS_UNSUCCESSFUL`)
  and one reaching past `MAXLONGLONG` (`STATUS_INVALID_PARAMETER`, `[MS-FSA]` 2.1.5.4). **A
  zero-length Write still reaches the host**, unlike a zero-length Read: 2.1.5.4 refuses a
  write on a read-only volume before it answers a zero-length one, and read-only is the
  host's. The response carries the count and one padding byte, as FreeRDP sends it.
- **Set Information reaches the host one class at a time**, by the five 2.2.3.3.9 names:
  `FileEndOfFileInformation` as `SetEndOfFile`, `FileAllocationInformation` as
  `SetAllocationSize`, `FileBasicInformation` as `SetBasic` (raw, with `[MS-FSCC]` 2.4.7's 0,
  -1 and -2), `FileRenameInformation` as `Rename` and `FileDispositionInformation` (an empty
  buffer meaning delete, 2.2.3.3.9) as `Delete`; any other class is `STATUS_NOT_SUPPORTED`.
  All five are implemented, not only the measured ones, since 2.2.3.3.9 closes the list. A
  size on a directory or past `MAXLONGLONG` is `STATUS_INVALID_PARAMETER` (`[MS-FSA]`
  2.1.5.15.5), as IronRDP refuses a negative one. **Every response repeats the request's
  `Length`**, a failed or cancelled one included, since 2.2.3.4.9 says it MUST; FreeRDP does
  the same.
- **A rename target is checked like a Create's path**: split below the drive's root, `.`,
  `..`, a NUL, `/` or `:` refused `STATUS_OBJECT_NAME_INVALID`, and so is the root itself; a
  nonzero `RootDirectory` is `STATUS_INVALID_PARAMETER` (2.2.3.3.9.1 says it MUST be zero).
  On a `Refuse` drive, a reserved device name in any component is `STATUS_ACCESS_DENIED`, as
  for a Create (#762, #763).
- **A delete happens when the file closes**, as it does in NT. The helper marks the file when
  the host accepts a `Delete` (unmarks it on `delete: false`) or when its Create carried
  `FILE_DELETE_ON_CLOSE`, which `DriveRequest::Open` passes as `delete_on_close` so a
  read-only host can refuse it; a refused or cancelled `Delete` changes nothing.
  `FileClosed`'s `delete` then tells the host to delete, on a Close, a new Server Announce or
  the channel ending alike. FreeRDP keeps the same mark and deletes in its file's free; a
  directory that is not empty is the host's to refuse (`STATUS_DIRECTORY_NOT_EMPTY`,
  2.1.5.15.3).
- **Read-only is the host's**: it answers each change with a status of its choosing.
  IronRDP's Windows backend uses `STATUS_MEDIA_WRITE_PROTECTED`, which the VM test uses too.
- **Only the classes the server was measured to use are implemented**: Query Volume
  Information `FileFsVolumeInformation` (1), `FileFsAttributeInformation` (5) and
  `FileFsFullSizeInformation` (7); Query Information `FileBasicInformation` (4),
  `FileStandardInformation` (5) and, since a copy asks it after its first Read (#338),
  `FileAttributeTagInformation` (0x23), whose `ReparseTag` is zero, as FreeRDP sends; Query
  Directory `FileFullDirectoryInformation` (2) and
  `FileBothDirectoryInformation` (3). Any other class is `STATUS_NOT_SUPPORTED` without the
  host, among them the ones FreeRDP also implements: `FileFsSizeInformation` (3),
  `FileFsDeviceInformation` (4), `FileDirectoryInformation` (1) and `FileNamesInformation` (0xC). The `Reserved` fields
  2.2.3.3.6, 2.2.3.3.8 and 2.2.3.3.10 exclude are left out: Volume has 17 bytes before its
  label, Basic is 36 bytes, Standard 22, Attribute Tag 8, and a Both entry's name starts at 93.
- **What waits is bounded**: at most `MAX_PENDING_REQUESTS` (100, #331's shape) requests
  wait for the host, and one past it is `STATUS_INSUFFICIENT_RESOURCES`; a `CompletionId`
  already waiting is `STATUS_UNSUCCESSFUL`, whichever device the new request is for. At most `MAX_OPEN_FILES` (1024) files are open,
  counting Creates the host has not answered, and a Create past it is
  `STATUS_TOO_MANY_OPENED_FILES`. A directory's listing is held until its next first query or
  its Close, and is as long as the host made it.
- **Every other IRP is refused until its slice lands.** A major function 2.2.1.4 defines gets
  `STATUS_NOT_SUPPORTED`, as both references answer the ones they do not implement; any other
  gets `STATUS_UNSUCCESSFUL`, which 3.1.5.2 asks for. A failed completion carries the fields
  its response layout has, zeroed: a Create's `FileId` and `Information`, a Write's or
  Directory Control's `Length` and padding, a Close's or Lock's padding, every other known
  response's `Length`, except Set Information's, which is repeated. An IRP for a device
  never announced is ignored (3.1.5.2), and one whose
  header reads but whose body does not is `STATUS_UNSUCCESSFUL` and the channel goes on. A Device
  Control Request for a drive or a printer is `STATUS_NOT_SUPPORTED` even then, since neither does
  device control and what the request holds does not matter.
- **A message the helper cannot read ends the channel** (3.1.5.2): one that does not decode,
  an unknown `Component` or `PacketId`, or a Client ID Confirm for another `ClientId`. The
  helper reports `Terminated` once and ignores everything after, a new Server Announce
  included; the session goes on, since a static channel cannot be closed alone. A message
  that arrives before Server Announce is skipped instead, which 3.1.5.2 allows.
- **A later Server Announce starts over** (3.2.5.1.2): the devices held then are announced
  again after the next User Logged On.
- **`rdpsnd` must be requested too.** `[MS-RDPEFS]` 2.1 footnote 1: the server does not use
  `rdpdr` unless the client advertises `RDPSND`. Which channels to request is the host's, so
  the helper only says so; nothing has to answer `rdpsnd`.

## Code

- `justrdp-pdu/src/rdpdr.rs` — `RdpdrPdu`, `CapabilitySet`, `GeneralCapability`,
  `IoRequest`, `IoBody` (`Read`, `Write` and `SetInformation` among its bodies),
  `SetInformation`, `BasicInformation`, `CreateRequest`, `DeviceAnnounce`, `FileInformation`,
  `VolumeInformation`, `encode_client_announce_reply`, `encode_client_name`,
  `encode_client_capabilities`, `encode_device_list_announce`, `encode_device_list_remove`,
  `encode_io_completion`,
  `encode_file_information`, `encode_volume_information`, `encode_directory_entry`,
  `length_prefixed`, `device_list_fits`, `directory_entry_name_fits`, `failure_body`,
  `is_known_major`, `IO_CODE1_ALWAYS_SET`,
  `FILE_DELETE_ON_CLOSE`, `RDPDR_DEVICE_REMOVE_PDUS`, `PAKID_CORE_DEVICELIST_REMOVE`,
  `encode_printer_data`, `PrinterCacheData`, `RDPDR_CTYP_PRN`,
  `RDPDR_PRINTER_ANNOUNCE_FLAG_XPSFORMAT`, `IoBody::DeviceControl`, `RDPDR_DTYP_SERIAL`,
  `RDPDR_DTYP_PARALLEL`, `CAP_PORT_TYPE`
- `justrdp-pdu/src/rdpdr/serial.rs` — the `IOCTL_SERIAL_*` codes, `SerialRequest`, `SerialAnswer` and the
  structures they carry
- `justrdp/src/device_names.rs` — `DeviceNames`, `is_device_path`, `names_device`
- `justrdp/src/rdpdr.rs` — `DeviceRedirection`, `DeviceRedirectionOutput`, `DriveRequest`,
  `Opened`, `OpenKind`, `Disposition`, `WriteOffset`, `DirectoryEntry`, `RespondError`,
  `Drive`, `note_registered_channels`,
  `DriveError`, `Printer`, `PrinterError`, `PrinterRequest`, `PrinterSettingsChange`,
  `MAX_PRINTERS`, `RemoveError`, `Port`, `PortKind`, `PortError`, `PortRequest`,
  `channel_def`, `MAX_PENDING_REQUESTS`, `MAX_OPEN_FILES`,
  `drive_path`,
  `matches_pattern`
- `fuzz/fuzz_targets/rdpdr.rs` — `RdpdrPdu`, and `SerialRequest` on a Device Control Request's input
- `justrdp-tokio/src/lib.rs` — `the_device_redirection_handshake_accepts_a_drive_on_the_real_vm`,
  `the_server_lists_reads_and_writes_a_host_drive_on_the_real_vm`,
  `a_drive_added_and_removed_mid_session_comes_and_goes_on_the_real_vm`,
  `printers_held_and_added_mid_session_take_jobs_on_the_real_vm`,
  `a_printers_settings_go_back_on_the_next_connect_on_the_real_vm`, `printer_run`, the host both
  printer tests answer from, `drive_host`, the in-memory host both drive tests answer from,
  `serial_and_parallel_ports_are_used_on_the_real_vm`, and `LoopbackPort`, the serial port it answers
  from
- Spec sections cited inline: `[MS-RDPEFS]` 1.3.1, 1.7, 2.1, 2.2.1.3, 2.2.1.4, 2.2.1.5.1-5,
  2.2.1.4.3, 2.2.1.4.4, 2.2.1.5.3, 2.2.1.5.4, 2.2.2.3, 2.2.2.7.1, 2.2.3.1, 2.2.3.2, 2.2.3.3.6, 2.2.3.3.8, 2.2.3.3.9, 2.2.3.3.9.1, 2.2.3.3.10, 2.2.3.4, 2.2.3.4.9, 3.1.5.2, 3.2.5.1.2,
  3.2.5.1.3, 3.2.5.1.6, 3.2.5.1.8, 3.2.5.1.9, 3.2.5.2.2, 3.2.5.2.3, 3.2.5.2.5, 4.11; `[MS-FSA]` 2.1.4.4, 2.1.5.3, 2.1.5.4,
  2.1.5.15.3, 2.1.5.15.5; `[MS-FSCC]` 2.4.7; `[MS-RDPEPC]` 2.2.1.1, 2.2.2.1-6,
  2.2.2.7, 2.2.2.9, 2.2.2.10, 3.1.1.1, 3.2.5.1.2-6, 3.3.5.1.1, 3.3.5.1.2, 4.1.1-12; `[MS-RDPESP]` 2.2.2.1, 2.2.2.4-6,
  3.2.5.1.3-5, 3.2.5.1.7

## Reference behaviour

**What the unit tests' messages are taken from.** These printer and port messages in `rdpdr.rs`'s tests
are written by hand from the specifications; a Device List Remove there is made by the core's own encoder,
whose bytes `justrdp-pdu` checks against `[MS-RDPEFS]` 4.11's example. From `[MS-RDPEPC]`:
the announcement is laid out by 2.2.2.1, the Cachedata messages by 2.2.2.3-6, the create is 4.1.7's, the
close 4.1.8's, the write has 4.1.9's layout and the responses 4.1.10-12's. From `[MS-RDPESP]`: the
announced ports are 4.1's COM2 and LPT1, the create is 4.2's, and the read, the write and the close are
4.4's, with an `Offset` that is to be ignored in the first two.

**Measured against the WS2019 test VM (#336, 2026-09-28):**

- The server announces version 13 (0x0D) with `ClientId` 65, and confirms the echoed ID. Its
  capability request holds General version 2 (`protocolMinor` 13, `ioCode1` 0xFFFF,
  `extendedPDU` 7, `SpecialTypeDeviceCap` 2), Printer 1, Port 1, Drive 2 and Smartcard 1.
- User Logged On follows the Client ID Confirm, and the drive is accepted (`STATUS_SUCCESS`).
  **`rdpsnd` requested and never answered is enough**: it sent nothing. ~~A drive named
  `justrdp` is accepted~~ — accepted, but registered as `j`, since #336 sent `DeviceData` as
  UTF-16 (#337). Its test checks acceptance only, so it could not see the name.
- Unprompted, the server then sends three Creates for the drive, one at a time, each under
  `CompletionId` 0. Each was refused `STATUS_NOT_SUPPORTED` and the session went on.
- 3 of 3 runs alike (`ClientId` 65, 66, 67). **With `RDPDR_USER_LOGGEDON_PDU` cleared, the
  server sends a second Client ID Confirm instead of User Logged On**, so the helper never
  announces the drive and the test times out: one run, the mutation that proves the test
  observes the bit.

**Measured against the WS2019 test VM (#337, 2026-09-28):**

- **A UTF-16 `DeviceData` names the share by its first letter.** With `justrdp` sent as
  UTF-16, `\\tsclient\justrdp` is "network name not found" and `net view \\tsclient` fails
  with error 1707, while `cmd /c dir /b \\tsclient\j` lists the drive. With ASCII it is
  `\\tsclient\justrdp`.
- The unprompted opening: three Creates of the root (empty path, `FILE_DIRECTORY_FILE`,
  `DesiredAccess` 0x80), each followed by Query Information `FileBasicInformation` and, for
  two of them, `FileStandardInformation`, then a Close. A failed `\\tsclient` lookup sends
  no IRP at all.
- `Get-ChildItem -Recurse` lists the in-memory tree exactly: names, sizes, and `sub` as a
  folder. It uses Create, Close, Query Information 4 and 5, and Query Directory 3. `cmd /c
  dir` of `sub` adds Query Volume Information 1, 5 and 7 and Query Directory 2, and prints
  the label, the serial `1D00-5EED` and 2,147,483,648 bytes free, as the host gave them. The
  root was also opened as `\` (`DesiredAccess` 0x100000 and 0x100001, `CreateOptions` 0x21).
  84 requests per run, 3 of 3 runs alike.
- No `.` or `..` entry is needed: the host lists neither and both listings are complete.

**Measured against the WS2019 test VM (#338, 2026-09-29):**

- `Copy-Item` of `hello.txt` (12 bytes of UTF-8) and `big.bin` (300,000 bytes, byte `i` is
  `i % 251`) lands on the server byte-exact, checked there, 2 of 2 runs alike.
- **The server's Read sizes**: `hello.txt` is read at offset 0 as 4096, 4096, then 12, its
  size; `big.bin` as 32,768 at 0, 32,768 at 270,336 (the 32 KiB-aligned block holding its
  end), 32,768 at 32,768, then 131,072 at 0, 131,072 and 262,144. No read exceeded
  131,072 bytes.
- **Reads were sequential**: every IRP of the run carried `CompletionId` 0 or 1, so no two
  waited at once, as `ENABLE_ASYNCIO` left clear implies.
- After its first Read of a file, the copy asks Query Information `FileAttributeTagInformation`
  (0x23). Answered `STATUS_NOT_SUPPORTED`, the copy failed with "I/O device error" and the
  server sent nothing more for the file; answered, it goes on.
- **A Read response over one chunk was lost while chunks carried `CHANNEL_FLAG_SHOW_PROTOCOL`**
  ("the device is not connected", no IRP after it); see
  [Virtual channels](virtual-channels.md) for the rule that replaced it.

**Measured against the WS2019 test VM (#339, 2026-09-29):**

- On `\\tsclient\justrdp`, `WriteAllText` of a new file, `Rename-Item`, a second
  `WriteAllText` and `Remove-Item` leave the host's tree with the renamed file holding what
  was written and neither other file; the server reads the renamed file back. 2 of 2 runs alike.
- **The server's Set Information classes**: only `FileRenameInformation` (`ReplaceIfExists`
  0) and `FileDispositionInformation` (delete). Not one end of file, allocation or basic
  request: those three are proven by unit tests alone.
- **Writes**: two, each at offset 0 with the whole file (21 and 6 bytes); no append.
- **A read-only drive's refusal reaches the server's caller**: `WriteAllText` on
  `\\tsclient\ro`, refused `STATUS_MEDIA_WRITE_PROTECTED` at its Create, throws "쓰기 방지된
  미디어입니다." (the media is write protected), and the session goes on.
- The test observes both: with the helper's `FileClosed` always saying `delete: false`, the
  deleted file stays on the host and the test fails; with the read-only drive writable, the
  write succeeds and the test fails. 1 run each.

**Measured against the WS2019 test VM (#340, 2026-09-29):**

- A drive added after the desktop is up, to a helper that began with none, is accepted and
  listed at once (`Test-Path` true on its first try, its file listed). Removed, it is gone on
  the first check. 5 of 5 runs with the final code; the server advertised
  `RDPDR_DEVICE_REMOVE_PDUS` (`extendedPDU` 7).
- **A request crosses the removal on the wire**: after the Remove, exactly one request for
  the removed drive arrived in each of 15 traced runs, a Create or a Query Information on a file
  the server still held open. Discarded, the Query Information left its caller waiting
  forever (2 of 7 runs hung); failed, it did not (5 of 5, then 5 of 5, the crossing Query
  Information among them).
- **Without a Remove the server keeps asking**: with the helper's Remove suppressed, 4 and 5
  requests for the drive arrived after the removal, and PowerShell still reported the drive
  gone, since the helper failed them. So "gone" on the server cannot tell a removal from a
  failing drive, and even the error text is the same (`ItemNotFoundException`); the test
  counts the requests instead, and allows 2.
- A file the server held open across the removal: its later read is refused by the server
  itself, with no request sent.
- **One `Set-Clipboard` can announce its text twice** (#519, 2026-10-22). The server sent an
  empty Format List, then one with `CF_UNICODETEXT`, then the same list again; the test asks for
  the text on every list, so the same verdict arrived twice. The test removes the drive on the
  first `late seen` only: a second `remove_drive` of the same drive is `UnknownDrive`, the core's
  contract, and failed the test in 2 of 2 runs on 2026-10-21. Seen together with a first run
  on 2026-10-22 that never got the script typed (no Format List, no request), passed on rerun.

**Measured against the WS2019 test VM (#349, 2026-09-29), before the flag was advertised:** a
throwaway probe, not merged, set `ENABLE_ASYNCIO` from an environment variable. PowerShell
copied an 8 MiB file (named anew each run) from the drive with `copy` and wrote it back with
`WriteAllBytes`, each timed with
`Measure-Command`. The in-memory host answered every request as it arrived. Each run was one
session and the write-back was byte-exact every time. Flag off and on alternated, 2 runs each
per condition.

- **With the flag the server overlaps reads on one file.** Off, every request carried one
  `CompletionId` (0, or 1 in one run). On, reads carried `CompletionId` 0 to 7 or 0 to 8 at
  once. Offsets still arrived in ascending order in both cases. The three probing reads at
  the start (32 KiB at 0, at the file's last 32 KiB block, at 61,440) come first either way.
- **Read sizes grow with the file**: an 8 MiB copy reads 512 KiB (524,288) at a time, after
  the three 32 KiB reads. #338's 300,000-byte file never read over 131,072. Off, the copy
  opened the file twice and read 22 times; on, it opened it once and read 19 times.
- **The write-back is one Write of 8,388,608 bytes**, with or without the flag, so the flag
  cannot overlap it.
- **Copy time with answers sent at once**: off 474 and 466 ms, on 557 and 736 ms. No gain.
- **Copy time with each Read and Write answer held back 50 ms** (a spawned task delayed the
  send): off 2,847 and 2,381 ms, on 726 and 952 ms. That is 3 to 4 times faster with the
  flag. The write-back took 525 to 710 ms in every run, since it is one request.
- **Not covered**: a host that answers overlapping requests out of order (this one answered
  in arrival order), a real disk backend, a WAN link, and writes large enough to be split.

**Measured against the WS2019 test VM (#420, 2026-12-23), a throwaway probe that sent no Printer
capability set:**

- Every printer was answered `ResultCode` 0. A queue appeared only where the server had the
  announced driver; the others left event 1111 in
  `Microsoft-Windows-TerminalServices-Printers/Admin`.
- The driver decides the data: `Microsoft Print To PDF` sends PDF, `MS Publisher Imagesetter`
  PostScript, `Microsoft XPS Document Writer v4` an XPS file, `Generic / Text Only` text.
- Up to two requests waited at once, and no write was over 26,543 bytes.
- Update Printer Cachedata came 32 to 35 s after the logon, 14 to 22 KB for each printer.
- A refused open left the job in error, and the server tried again about every 10 s.
- A printer added mid-session was usable after 1.3 s, and a removed one gone after 0.3 s (1 run).

**Measured against the WS2019 test VM (#783, 2026-12-23), 3 sessions with the final helper:**

- `Out-Printer` to a `Microsoft Print To PDF` printer announced at the logon, and to one added
  once the desktop was up, each reached the host as one job of 21,713 bytes from `%PDF` to
  `%%EOF`. The added one was gone from `Win32_Printer` at the first or second check after its
  removal, half a second apart.
- The queue is the announced name with the server's suffix, in its language: `held(리디렉션 4)`.
  The printer announced as the default was the session's default.
- **A name holding a `\` gets no queue.** `back\slash`, announced beside the first with the same
  driver, was answered `ResultCode` 0 in all three sessions and appeared under no name in
  `Win32_Printer`; no request came for it. In the one session that read the event log, no event
  1111 named it. A network printer's form, `\\server\printer1`, did the same in a fourth session.
  Both were announced without `RDPDR_PRINTER_ANNOUNCE_FLAG_NETWORKPRINTER`. `held_one` got its
  queue in the third and fourth, so `_` is taken.

**Measured against the WS2019 test VM and the Windows 11 VM (#787, 2026-12-23)**, with
`Microsoft Print To PDF` printers:

- **An Update comes for each printer announced without settings**, 31 to 36 s after the connect in
  every session: 21,736 bytes on WS2019 (21,752 for one named `held_one`) and 24,056 on Windows 11. It
  names the printer as the host announced it, without the server's suffix. None came for a printer
  announced with settings, in 5 sessions, nor for two [Easy Print](easy-print.md) printers in a
  session of about 100 s.
- **A setting the user changes comes as another Update.** The orientation set in the user's print
  ticket came 30 to 57 s after the first one, as 32,604 bytes on WS2019 and 34,940 on Windows 11. A
  change made just before the first Update is due can cross it, 0.4 s apart in one run, so the test
  makes its change after the first one has come.
- **The server applies the settings it is given back.** On WS2019 a printer announced with the changed
  block read `Landscape` and printed an 841.92 x 595.32 page, while one announced without settings
  beside it read `Portrait` and printed 595.32 x 841.92, in 4 runs of two connects. The server had not
  kept the setting by itself: each later run's first connect announced the same name without settings
  and read `Portrait`. On Windows 11 the printer given settings read `Landscape` and the one without
  `Portrait`, in one session with no such control and no print.
- **Add, Delete and Rename were not seen from a server.** On Windows 11 an elevated user added a queue
  on a redirected printer's port, renamed it and removed it, 45 to 50 s apart, and no message came.
  Renaming or removing the redirected queue itself was refused there with "Access was denied", also
  when elevated. On WS2019, whose test user is no administrator, adding, renaming and
  removing were all refused. The three are proven by unit tests alone.

**Measured against the WS2019 test VM's clone (.131) (#422, 2026-12-28)**, with an in-memory `COM3` and
`COM4` whose output is their input and an `LPT1` that collects what is written. The script's results came
back over `LPT1`. The numbers are of the last of 5 sessions, the only one with a `COM4`; the other 4 had
`COM3` and `LPT1` alone, and the last 2 of those the same controls.

- .NET's `SerialPort.GetPortNames` lists both serial ports. Opening `COM3` at 19200, even parity, 7 data bits and 2
  stop bits set each of them, and `mode COM3`, run after the close, read the four back.
- What was written to `COM3` was read back, and `DataReceived` fired for a later write: the server keeps
  an `IOCTL_SERIAL_WAIT_ON_MASK` waiting and sends other requests meanwhile, under another
  `CompletionId`.
- **With `COM3` and `COM4` both waiting for an event, every request that waited at once had a
  `CompletionId` of its own across the two devices** (0 to 4), the helper refused none, and each port's
  `DataReceived` fired. 1 session.
- **19 of the 37 codes came**: `GET` and `SET` of the baud rate, line control, timeouts, `CHARS` and
  handflow; `GET` of the modem status, the comm status and the properties; `SET` of the wait mask and
  the queue size; `WAIT_ON_MASK`, `PURGE`, `CLR_RTS` and `CLR_DTR`. Each one's input and output length is its
  `ntddser.h` structure's: 64 bytes for the properties, 20 for the comm status and the timeouts.
- **0x001B0058 came with no input and an output length of 6, 0x001B005C with 6 bytes of input**: the first
  is `GET_CHARS`, the second `SET_CHARS`.
- `BaseStream.Flush` returned without an error, and no request came for it.
- **A second open of `COM3` while it was open failed with `IOException` and sent no Create.** The host
  sees an open that is only a look: `mode COM3` created and closed the port once before the Create it
  used, and `change port /query`, with FreeRDP as the client, created and closed every port.
- `echo … >LPT1` in `cmd` is one Create, one Write and one Close. No control came for `LPT1`.

## Cross-cutting invariants

- [What we advertise, we must implement](../invariant/what-we-advertise-we-must-implement.md)
  — `extendedPDU`'s User Logged On bit is what makes the server send it, and so what makes
  the drives be announced; Device List Remove is set since #340 implements it, and the Printer
  set is what lets the server ask for print jobs, answered since #783, and the Port set for a port's
  requests, answered since #422.
- [Untrusted decode never panics](../invariant/untrusted-decode-never-panics.md) — every
  message here is server-supplied; `RdpdrPdu::decode` has a fuzz target and a proptest, and
  a path is decoded from a server-declared length.

## Blast radius

- [Easy Print](easy-print.md) — a printer marked `takes_xps` is asked about on channels that name it
  by the `device_id` announced here, and is closed there when it is removed here.
- [Virtual channels](virtual-channels.md) — the static channel transport this rides on, and
  the clipboard helper whose shape this one follows.
- [Verification harness](verification-harness.md) — the VM tests request `rdpsnd` beside
  `rdpdr`, read a listing back over the clipboard, and must let the desktop settle before
  they end the session.

## Known holes / open

- Set Information's end of file, allocation and basic classes have not been sent by this
  server; a copy that grows a file in place, or one that keeps its times, may send them.
- What makes a server send Add, Delete or Rename Printer Cachedata is not known: the ways tried are
  above. Whether it ever sends settings for an Easy Print printer is not known either.
- Two redirected printers of one name but different drivers can get each other's settings (#787).
  Update, Delete and Rename Printer Cachedata carry no `DeviceId` and no driver name, and the helper
  applies each to every printer it holds under the name, so after a new Server Announce both are
  announced with the same settings. A host that keeps one record for a name does the same on the next
  connect. What a server does with another driver's settings was not measured.
- Printing was measured on WS2019 only, with `Out-Printer` as the only application, and the
  backslash name there only.
- The other 18 serial controls were not sent by a server, nor was any parallel one: the serial ones'
  layouts are proven by unit tests alone. Ports were measured with .NET, `mode` and `cmd` as the only
  applications, on WS2019 only, and never against a real device behind the host. WS2008 R2, which
  FreeRDP's comment on the control answer is about, was not measured: its VM was off (2026-12-28).
- **A `CompletionId` is matched without its `DeviceId`**, while `[MS-RDPEFS]` 3.1.1 matches a response by
  both. A server that gave two devices one `CompletionId` at once would have the second request refused,
  and one that sent a waiting request again would get two completions for it, though 2.2.1.5 allows one.
  WS2019 did neither (#422). A comment in FreeRDP says mstsc was sent a waiting
  `IOCTL_SERIAL_WAIT_ON_MASK` again, and FreeRDP drops such a request unanswered. A port makes this more
  likely than a drive, since its event wait lasts until an event comes.
- Smartcard and USB redirection are outside #13.
