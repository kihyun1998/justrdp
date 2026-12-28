# Virtual channels (static & dynamic)

## What it is

The transport every non-core RDP feature rides on. **Static** virtual channels (SVC)
are negotiated at GCC, get an MCS channel ID, and carry chunked data with a length
and flags. **Dynamic** virtual channels (DVC) are a protocol *inside* one static
channel (`drdynvc`): create/open/close/data messages with their own IDs, which is
how EGFX and Display Control arrive. The library implements the transport, exactly one DVC
consumer beyond graphics (Display Control), and, since #307, the host's seam onto every other
static channel: messages in as `SessionOutput::ChannelData`, messages out through
`SessionStateMachine::send_channel`. Since #321 it also carries the clipboard channel's
initialization sequence as a helper the host drives over that seam (`justrdp::cliprdr`).
Since #385 the same seam exists for dynamic channels the host registers (ADR-0018).

## Governing decisions

- [ADR-0014](../../adr/0014-dvc-processor-error-posture.md) — every error a `DvcProcessor`
  returns drops the connection, and the failure must name the channel; the recovery ladder
  (reset, then what) belongs to #272, which made the graphics processor take the 3.3.5.19
  reset for a semantic miss instead of returning an error (2026-09-17 amendment). Before it,
  no ADR was about channels.
- [ADR-0016](../../adr/0016-policy-flags-are-the-hosts.md) — of the channel flags, only the
  clipboard's file transfer is a policy flag and so the host's (#355); every other
  `generalFlags` bit, and every rdpdr General bit, stays the core's.
- [ADR-0018](../../adr/0018-host-terminated-dynamic-channels.md) — a host may register dynamic
  channel names, whose messages reach it as a static channel's do; one transport-indifferent
  helper serves a protocol on both (audio output: `RDPSND` and `AUDIO_PLAYBACK_DVC`, epic #11).
  Audio input's `AUDIO_INPUT` is dynamic only (#401).

Adjacent but not governing: `GLOSSARY.md` defines **Virtual Channel** in the
glossary, which is vocabulary rather than a decision.

## Design model

- **Chunking is the SVC layer's job and the boundary is invisible above it** — a
  consumer sees a message, never a chunk. Getting the first/last flags wrong
  produces a *plausible* truncated message rather than an error.
- **DVC is a protocol in a channel, so it has its own lifecycle** — a channel the
  client did not open still sends data if the server thinks it did.
- **A Create Request for an id that is still bound replaces the binding, accepted or refused,
  and tears it down exactly as a Close does** — the processor's `close()` and any Display
  Control target recorded for that id (`Drdynvc::unbind`). `[MS-RDPEDYC]` 3.1.1 makes an id
  reusable only after a Close, but #270's probe saw this server recycle an id within 40 ms,
  twice for channels we refuse before one we accept. Until the Close path and the create path
  shared one teardown, a rebind dropped only the routing entry: resize requests kept going to
  the recycled id, and a rebound graphics channel kept the old binding's surfaces.
- **A channel's processor names its channel; the transport under it does not.** `Drdynvc::dispatch`
  wraps what `DvcProcessor::process` returns as `DvcError::Processor`, which the session machine
  surfaces as `SessionError::DynamicChannel`; every drdynvc transport failure — SVC chunking, a
  malformed drdynvc PDU, the `DYNVC_DATA_FIRST.Length` cap even on an open channel — stays
  `SessionError::Decode`. Where that line sits was the maintainer's call (ADR-0014 Amendment
  2026-09-15, #285).

  **The line is drawn at the *origin*, not at the call, and this bullet said "a processor's error"
  until #286.** A processor can produce a `ProcessorOutput` the session machine then refuses —
  EGFX `ResetGraphics` is the one instance: the size leaves `process` as `OutputResized` and the
  framebuffer refuses it outside any processor call. That is attributed too, by `DvcEvent`
  carrying the processor's `channel_name()` into `SessionError::Framebuffer`'s `channel` field
  (ADR-0014 Amendment 2026-09-16, #286). The reassembly cap stays unattributed on the unchanged
  ground: it is the manager's bound, and no processor produced it.
- **Display Control is pull-capable and gated**: `DisplayControlProcessor` only
  becomes usable once the server's caps arrive, which is the moment the session
  emits `DisplayControlReady`.
- **A Display Control message's body ends at its header's `Length`**, in both directions
  (#689): `DisplayControlPdu::decode` and `DisplayControlClientPdu::decode` read through one
  header reader that cuts the message there, so a server Caps whose `Length` is below 20, or a
  Monitor Layout whose `Length` stops short of its monitors, is `DecodeError::NotEnoughBytes`
  rather than read from the bytes after it, and bytes after `Length` are not read.
- **A resize carries the host's Monitor Layout, every monitor of it** (#765): one entry point,
  `request_resize(&MonitorLayout)`, the type the connect takes, in one Monitor Layout PDU in the
  host's order. `MonitorLayout::single(w, h)` writes the frame a resize wrote before
  (`a_one_monitor_resize_writes_the_bytes_it_wrote_before`). The primary is moved to the origin
  and a layout with no single meaning is refused by the connect's rules
  ([MCS / GCC channel setup](mcs-gcc-channel-setup.md)), as `ResizeError::MonitorLayout`. So is a
  Virtual Desktop past `MAX_DESKTOP_DIM` (16384) a side
  (`MonitorLayoutError::VirtualDesktopTooLarge`), which the connect refuses for several monitors
  too (#775): the framebuffer refuses that size when the server answers with it, which ends the
  session. A resize refuses more than the connect, and sends nothing on any refusal:
  - `MonitorSize`: a monitor outside 200–8192 a side (`[MS-RDPEDISP]` 2.2.2.2.1), judged after an
    odd width is rounded down to even.
  - `MonitorsOverlap`, `MonitorApart` and `RoundedApart`: 3.1.5.2 has the server apply a layout
    only where no monitors overlap and each is adjacent to another, and it has no answer for one it
    does not apply. The first two are judged on the rounded widths. `RoundedApart` is a pair that
    shared an edge before the rounding and does not after, whatever else each still touches: an odd
    width with a neighbour against its right edge is refused, and one at the right end of a row is
    rounded. One monitor has no neighbour to touch. Rounding and then refusing, over moving the
    neighbour, refusing every odd width or sending the gap, was the maintainer's call
    (2026-12-22), shown the server's silence below. The connect refuses none of the three.
  - **Adjacent here is stricter than the specification**: two monitors must share an edge, at least
    one pixel of it, where 3.1.5.2 takes adjacency *"even if only at a single point"*. The
    maintainer's call (2026-12-22), shown that 3.1.5.2 allows it, that WS2019 ignored such a layout
    in 2 of 2 runs and applied one sharing a single pixel of edge (Reference behaviour), and that
    Windows 11 was not measured. A server that does apply a one-point layout would overturn it.
    Each monitor is asked for one neighbour, as 3.1.5.2 asks, not that all of them connect.
  - `TooManyMonitors` and `AreaTooLarge`: past the server's Caps, `MaxNumMonitors` or the
    product of all three (2.2.2.1). Refused rather than cut to fit (#27, Q9).
- **A resize carries the host's scale factors, orientation and physical size** (#356, #765,
  [ADR-0016](../../adr/0016-policy-flags-are-the-hosts.md) Decision 2).
  `[MS-RDPEDISP]` 2.2.2.2.1 has the server *ignore* a value outside its set, and both scale
  factors when either one is, so the core makes the invalid ones unsendable rather than
  silent: `Orientation` and `DeviceScaleFactor` are enums of the values the server reads, and
  a `DesktopScaleFactor` outside 100–500 is `MonitorLayoutError::DesktopScaleFactor`. That is
  IronRDP's shape (`ironrdp-displaycontrol`); FreeRDP sends its settings verbatim. Product
  note <1>: only Windows 8.1 processes `DeviceScaleFactor`, so elsewhere it is a validity
  gate for the desktop factor and nothing more. Physical size is sent as given, 0 (which the
  server ignores) unless the host sets it. The scale a
  session starts at is the other path: the Client Core Data's DPI tail, `ClientCoreData::dpi`,
  which the connect derives from the Monitor Layout's primary monitor (#738, #764,
  [MCS / GCC channel setup](mcs-gcc-channel-setup.md)). A resize does not carry it over:
  `MonitorLayout::single` is at 100 percent, so a host connected at another scale keeps it across a
  resize only with `Monitor::with_scale`.
- **The drdynvc version answered is 2, and a compressed data PDU is a transport error on any
  channel** (#287). `[MS-RDPEDYC]` 1.7: version 3 adds *only* `DYNVC_DATA_FIRST_COMPRESSED` /
  `DYNVC_DATA_COMPRESSED`, which a receiver "MUST decompress" (3.1.5.2.6), and 2.2.3.3/2.2.3.4
  forbid them below version 3. So `CAPS_VERSION` states the obligation we discharge, and a Cmd 6/7
  that arrives anyway is unannounced compression (ADR-0009 §1) — refused before any channel
  lookup, unattributed like every manager failure (ADR-0014 Amendment). It had answered 3 since
  the EGFX bring-up (`b166aff`) on the recorded ground that the server resets a version-1
  transport; on 2026-09-15 this VM painted normally at 1, 2 and 3 and sent **zero** Cmd 6/7 in
  five 120 s forced-damage sessions (versions 3/2/1, `connectionType` LAN and MODEM), so that
  ground no longer holds. **Answering 2 and refusing, over implementing RDP8-lite decompression
  or only logging the drop, was the maintainer's call** — shown those three options with their
  consequences (decompression cannot be proven with no server that sends it; a log-only skip is
  violation #2 of [what we advertise](../invariant/what-we-advertise-we-must-implement.md)).
  Two parts are derivations, not that call, and fall to a better one. **2 rather than 1**:
  version 2 invites no server-sent message — its addition is a SHOULD on how the client divides
  its *own* sending bandwidth by priority class (3.2.3.1.2), which justrdp does not shape — and
  Appendix A <1> lists version 1 as supported only in Windows Vista; the maintainer was not shown
  1 as an option, though the VM painted at it. **Refusing on an unopened channel too**: below
  version 3 the command is invalid before it names any channel, so the unopened-channel ignore
  below never gets a say. **Both references answer 3**, so this is a deliberate divergence:
  FreeRDP echoes the server's version and decompresses per channel through its zgfx; IronRDP
  echoes it too, then rejects Cmd 6/7 as an unsupported `Cmd` — advertising the obligation and
  refusing it. **Not covered:** soft-sync (gated by multitransport, which justrdp never
  advertises, not by this version) and unassigned `Cmd` values, still skipped, with 3.1.5.2.4's
  "MUST terminate" left as ADR-0014's open item; any server but this WS2019 box; and a
  multitransport UDP-R tunnel. Decompression is revisited when a channel we accept has a server
  that compresses on it — that capture is its proof.
- **A dynamic channel can be host-terminated** (#385,
  [ADR-0018](../../adr/0018-host-terminated-dynamic-channels.md)). The host lists names in
  `SessionConfig::dynamic_channels`. A Create Request for one is accepted and surfaces as
  `SessionOutput::DynamicChannelOpened { name, channel }`, `channel` a `DynamicChannelHandle`
  (#408); each reassembled message as
  `DynamicChannelData`; a server Close, or a Create Request that reuses the id, as
  `DynamicChannelClosed`. The host answers with `send_dynamic_channel` and ends one with
  `close_dynamic_channel`, both refused with `DynamicChannelError::NotOpen` for an id that is
  not an open host channel (a core channel's included); `send_dynamic_channel` also refuses a
  message past `u32::MAX` bytes with `DynamicChannelError::Encode`, the length Data First cannot
  announce (#713). The manager keeps the transport:
  fragmentation both ways, the 4 MiB reassembly cap and the 16 MiB one for the messages in
  reassembly on one name together (both a transport error, ADR-0014),
  suspension (a held host message counts against the same 64 MiB bound as a static channel's)
  and the open-channel cap. A name a core processor terminates is
  `SessionError::DynamicChannelConfig` from `SessionStateMachine::new`.
  **Derivations, not the ADR's call**, and they fall to a better one:
  - The host is told the channel's handle and addresses the channel by it, because a server
    may reuse an id for another name, which only an id-keyed event can show; the handle carries
    the id (`DynamicChannelHandle::channel_id`) and which binding of it this is.
  - A host close drops the binding at once and emits no `DynamicChannelClosed`, since the host
    already knows. `[MS-RDPEDYC]` 3.2.5.2: the server does not respond to a client-initiated
    Close, and a Close for an id no longer active MUST be ignored, so a stray one meets no
    binding.
  - **The open-channel cap is per endpoint** (#385): 128 for each core processor
    (`MAX_OPEN_CHANNELS_PER_PROCESSOR`) and 9999 for each host name
    (`MAX_OPEN_CHANNELS_PER_HOST_NAME`). It is there so a server minting ids for one name
    cannot grow the open list without bound (#86). A Create Request past it is refused and the
    session goes on. It had been one pool of 4 per processor, so a server minting ids for one name
    could spend the others' slots; with host names in the pool that would have let a host channel
    get the Graphics Pipeline refused. A duplicated host name maps to its first entry and adds no
    slots.
  - **A host name takes `MAX_PRINTERS`, 9999** (#784), since `XPSRD` has a channel for each redirected
    printer ([Easy Print](easy-print.md)). At 4 a fifth printer would have had none, and at 128 the
    129th. The core cannot tell which host name needs how many, so every host name has the most that
    any does.
  - **128 openings for a core processor, over the 4 it was until #746.** The 4 rested on conforming
    servers opening one channel per name. `[MS-RDPEDYC]` (v20240423) does not say so: each Create
    Request makes a channel for a listener found by its name, and the name is not used after that
    (3.2.3.2.1); no limit is given. #746 raised it for every name, since Windows 11 opens
    `WebAuthN_Channel` once per call and keeps it open until the call is answered
    ([WebAuthn redirection](webauthn-redirection.md)): at 4 a cancel was refused with the fifth.
    FreeRDP (`7785e199b`, 2026-12-18) refuses past 128 open channels over all names together, and
    IronRDP (`148a65df2`) has no limit for a listener that takes several; both read, not run. How many
    requests a real session has waiting is not measured. The core processors' servers were seen to open
    one channel per name, and a lower number there would save nothing, since the next bullet bounds
    what the openings hold.
  - **What one name's openings hold is bounded apart from their number** (#746): the declared
    lengths of the messages in reassembly on one endpoint may add up to 16 MiB
    (`MAX_REASSEMBLY_PER_ENDPOINT`), and a Data First past that is a transport error, as one past
    4 MiB is. 16 MiB is what 4 openings of 4 MiB could hold, so a hostile server can make a name
    hold no more than before, where 9999 openings alone would have allowed 39 GiB, and no message
    accepted before is refused. A session's bound stays 16 MiB for each of the two core processors
    and each name the host registered. A message handed to the host is no longer counted: what a
    host keeps of it is the host's to bound, or its helper's:
    [WebAuthn redirection](webauthn-redirection.md) bounds the requests that wait (#797).
  - **A host channel's message is zeroed in every buffer before it is freed** (#795), since the core
    does not know which carries a secret and a WebAuthn one may. That it is every host channel, not
    only those a host would mark, is the maintainer's call (2026-12-24): it needs no new API. A core
    processor's channel is told apart and zeroes nothing. The rest is derived:
    - Which channel a PDU is for is known from its first bytes, so while the chunks of one are still
      arriving the start already says whether to zero them. Data that no core processor is bound to
      take counts as a host channel's, which covers what arrives after the host closed it, and so does
      a PDU too short or malformed to tell.
    - The chunk reassembly of `drdynvc` takes its declared length, at most 64 KiB, in one block, so it
      never moves and nothing needs zeroing before the channel is known. The message reassembly may
      declare 4 MiB, which a server need not send, so it grows as the bytes come and zeroes each block it
      moves out of.
    - A chunk held while the server has suspended channel traffic is zeroed whichever channel it is
      on: the queue holds one type.
  - **What that costs** (#795, 2026-12-24, release build, `run_session_with_commands` over a stream in
    memory, no TLS, `zeroize` 1.9.2). Eight runs of each build, alternating, with other work on the
    machine, which slowed one or two runs of each. Each figure is the median, and in brackets the range,
    over the runs of a run's fastest of 12 rounds:

    | One message | Not zeroed (716497f) | Zeroed a byte at a time (3ddc80a) | Zeroed in bulk (now) |
    |---|---|---|---|
    | 4 MiB to the host | 3.08 (2.79–5.55) ms | 4.82 (4.66–5.85) ms | 3.63 (3.13–5.85) ms |
    | 4 MiB from the host | 4.35 (3.83–7.38) ms | 7.20 (6.76–8.62) ms | 4.78 (4.49–8.02) ms |
    | 100 bytes to the host, one a read | 0.60 (0.55–0.94) µs | 2.91 (2.75–3.67) µs | 0.71 (0.62–1.37) µs |
    | 100 bytes from the host | 0.45 (0.41–0.85) µs | 0.52 (0.48–0.54) µs | 0.46 (0.45–0.89) µs |
    | 4 MiB to Display Control | 2.78 (2.61–5.32) ms | 2.82 (2.60–3.29) ms | 2.89 (2.57–4.85) ms |
    | 1,500 bytes to Display Control | 0.57 (0.53–1.21) µs | 0.60 (0.57–0.88) µs | 0.59 (0.53–1.16) µs |

    By the medians that is about 0.1 ms for each MiB, to the host or from it, and 0.1 µs for a small
    message to the host, which pays for the runner's whole 16 KiB read buffer: it is zeroed once for each
    read that delivered one. The small message from the host and both core-channel rows are inside the
    spread.
  - **The buffers are `SecretBytes`, not `Zeroizing<Vec<u8>>`.** Both zero the same bytes, on a call and
    on drop, but `zeroize` 1.9.2 clears a `Vec` or an array one byte at a time and only a slice in bulk,
    whatever wraps it. `SecretBytes` zeroes the `Vec`'s slice and then its spare capacity, which is a slice
    too. The core and the adapter each have a private one, since sharing it would make it public API. The
    manifest allows 1.8.2, where a slice is as slow and still zeroed.

  **Not covered:** a host-terminated channel's protocol errors are the host's, as on a static
  channel, so ADR-0014's ladder does not reach them.
  **Two choices recorded at the maintainer's call (2026-10-06, #385)**, each shown with its
  alternatives:
  - ~~**The raw id stays the host's handle.**~~ Replaced in #408 by **per-binding handles**:
    each binding the manager makes takes the next generation, and a `DynamicChannelHandle` names
    the id and that generation, so a send or a close through a handle whose binding ended, by a
    server Close or by a Create Request reusing the id, is `DynamicChannelError::NotOpen` rather
    than delivered to the id's next channel. The race it closes: a host message queued for id 9
    while the server closes 9 and creates 9 again under *another host name* went to the new
    channel. **The maintainer's call (2026-10-12)**, shown that a measurement can show reuse but
    never its absence, and the alternative the issue held open of keeping raw ids if none was
    seen; the handle's shape (an opaque type, fields named `channel`) was theirs too, shown a
    `channel_id` field of the new type and a separate `generation` field. **Measured (Windows 11
    VM, 2026-10-12)**, with `AUDIO_INPUT` and `AUDIO_PLAYBACK_DVC` both registered over two
    sessions: `AUDIO_PLAYBACK_DVC` opened as 10 at logon and stayed open; each recording opened
    `AUDIO_INPUT` under a fresh id, 15 then 16, closed when it ended; no id was reused. #270
    measured WS2019 reusing an id within 40 ms, for refused channels. A generation is a `u32`
    that wraps after 2^32 bindings in one session.
  - **A server Close is not answered.** `[MS-RDPEDYC]` 3.2.5.2 makes the reply a MAY; FreeRDP
    (`dvcchannel_send_close`) and IronRDP (`process_close`) both send one. The host cannot send
    it either, since the binding is gone when `DynamicChannelClosed` arrives. This predates #385
    for core channels. Shown: replying as the references do, or a measuring follow-up.
- Unknown DVCs are not fatal — an unopened channel's traffic is ignored, in the
  spirit of ADR-0009's tolerance on the rendering side.
- **Requesting a static channel is the host's declaration of interest, and every granted
  channel but `drdynvc` is delivered** (#307). There is no registration API and no
  per-channel processor: a reassembled message surfaces as `SessionOutput::ChannelData
  { channel, data }` with the MCS channel ID, and `send_channel` chunks a message onto one,
  refusing one past `u32::MAX` bytes, which the chunks' `CHANNEL_PDU_HEADER.length` cannot
  announce, with `ChannelSendError::Encode` (#717).
  So "granted but unconsumed" is not a state the core has; what the host does with a message
  it asked for is policy. **That model, over an IronRDP-style `SvcProcessor` the host
  registers into the core, was the maintainer's call (2026-09-22)**, shown both plus
  splitting the question into a `decide:` issue. The processor model's cost as shown: host
  code running inside the core, outside the output-enum model, with an error-attribution
  rule ADR-0014 would have to grow. **Not covered by that call:** a host that wants a
  channel granted but *not* delivered, and whether `ChannelData` should carry the name.
- **One reassembler per channel, shared by drdynvc** (`justrdp/src/svc.rs`), because
  `[MS-RDPBCGR]` 1.3.3 makes each channel an independent stream. Sharing it with drdynvc was
  the maintainer's call (2026-09-22): the old drdynvc path refused a chunk with neither
  FIRST nor LAST outside a sequence, which 3.1.5.2.2 says is a whole message. IronRDP
  follows the spec here; FreeRDP's drdynvc plugin fails the same chunk. The rest of the
  reassembler's rules are **derivations**, not that call, and fall to a better one:
  - the chunks must add up to the declared `totalLength`: short, long, a length that changes
    mid-sequence, and an unchunked message whose data differs from its length are all typed
    errors ([ADR-0009](../../adr/0009-tolerant-negotiation-posture.md) §3(a); both
    references refuse the same shapes). An overrun is refused at the chunk that causes it,
    because without that check a sequence whose LAST never comes grows past the cap.
  - `CHANNEL_FLAG_SUSPEND`/`RESUME` chunks carry no message and are skipped by the
    reassembler. FreeRDP's drdynvc does the same. **Suspending our own sending**, which
    2.2.6.1.1 asks for ("all virtual channel traffic MUST be suspended"), **was built at the
    maintainer's call (2026-09-22)**. They were shown three options: build it now, file it, or
    leave it to the map. *How* it works is a derivation. From SUSPEND to RESUME, every outbound
    virtual channel frame is held, whichever channel the flag arrived on. That covers
    `send_channel`, the machine's own drdynvc responses and a Display Control resize. The frames
    are released in order as `WriteBytes` by the call that processes the RESUME. Holding
    rather than refusing is what reaches the traffic the machine produces itself, and it spares
    the host from tracking the resume. The host's held messages are bounded by
    `CHANNEL_MESSAGE_CAP`; past it `send_channel` returns `SuspendedQueueFull`, checked before the message is chunked, so a
    refused message is never copied (measured, #717). The machine's
    own responses are not bounded, because each one answers a server message of similar size.
    **No server has been seen sending either flag**, so this is proven by unit tests only.
  - **a FIRST while a message is in flight is a typed error**, as both references treat it.
    drdynvc used to abandon the message and start over, and #307 first kept that. Refusing it
    was **the maintainer's call (2026-09-22)**, shown three options: refuse now, keep starting
    over, or file a `decide:` issue. The spec does not address the case, and this VM never
    sent it, so a conforming server is not expected to reach it.
  - `CHANNEL_FLAG_SHOW_PROTOCOL` asks that the header reach the endpoint. The core *is*
    the endpoint's reassembly, so the host gets the reassembled message and never a header.
- **Data on a channel ID that was never granted is skipped with an `rdp_svc` record**, not
  refused: nothing about it is a security integrity question (ADR-0009 §2/§3(b)), and it
  was silent before #307.
- **A chunk we send carries `CHANNEL_FLAG_SHOW_PROTOCOL` exactly when the host opened its
  channel with `CHANNEL_OPTION_SHOW_PROTOCOL`**, a single chunk included, and never
  otherwise, however many chunks the message spans. That is FreeRDP's rule (`channels.c`).
  3.1.5.2.1 says chunked data MUST carry the flag, and IronRDP sets it on every multi-chunk
  message, which `encode_chunks` did until #338. **WS2019 takes 2.2.6.1.1's meaning
  literally, so the rdpdr endpoint reads each 8-byte header as data**: the first rdpdr
  message over one chunk, a 32 KiB Read response, lost the drive ("the device is not
  connected") and no IRP followed; without the flag, the 300,000-byte copy is byte-exact.
  Following FreeRDP here was **the maintainer's call (2026-09-29, #338)**, shown the VM
  result, the 3.1.5.2.1 text, IronRDP's divergence, and that `drdynvc` (opened without the
  option) loses the flag too. The alternatives shown were a separate issue first, and
  stopping. Two cases need it. RAIL: `[MS-RDPERP]` 1.5 says the RAIL server
  expects the header visible on all data over the RAIL channel, so the flag "has to be set".
  And `cliprdr`, which no spec says but the VM enforces (#321, the clipboard bullet below).
  Building it now, rather than leaving it to #14, was the maintainer's call (2026-09-22).
  `StaticChannel` carries the requested `options` so the machine can tell.
- **An SVC chunk carries up to `CHANNEL_CHUNK_LENGTH` (1,600) data bytes after its 8-byte
  header**, as `[MS-RDPBCGR]` 2.2.6.1 bounds `virtualChannelData`, and **every DVC PDU a host
  message is fragmented into rides exactly one chunk** (`MAX_DATA_CHUNK` 1,590 plus at most a
  9-byte DVC header). Until #404 `encode_chunks` counted the header inside the 1,600 and
  carried 1,592, so a 1,594-byte Data First straddled two chunks. Windows 11 ended the session
  on it with `ERRINFO_VCDECODINGERROR` (`0x1133`); a Data First filled to 1,600 bytes, also
  straddling, kept the session but its audio never reached the recording. Each fragment in one
  chunk, both work (measured on the audio input VM, #404). A proptest in `dvc.rs` holds the
  two modules to that. FreeRDP 3.31's `drdynvc_write_data` fills each DVC PDU to 1,600
  bytes, which only one chunk at 1,600 data bytes carries.
- **A host channel message over its cap is skipped and reported, and the session goes on**
  (#323). The reassembler counts the chunks of a message whose `totalLength` is over the cap,
  checks them as it checks any other, buffers none of them, and on the last chunk reports
  `SessionOutput::ChannelMessageDropped { channel, total_length }` (adapter:
  `SessionEvent::ChannelMessageDropped`). The cap is 64 MiB unless the host sets its own per
  channel with `SessionStateMachine::set_channel_message_cap` (adapter:
  `SessionCommand::SetChannelMessageCap`). Until #323 an over-cap message ended the session.
  **Dropping it and letting the host set the cap was the maintainer's call (2026-09-23)**. They
  chose it twice. The first time was on consequences alone. The second was after being shown
  that neither the spec nor either reference has a cap:
  - `[MS-RDPBCGR]` 2.2.6.1.1 makes `length` a u32, and 3.1.5.2.2.1 says the reassembly buffer
    MUST be created with `totalLength`.
  - FreeRDP's `channel_client_post_message` grows its stream until an allocation fails. It then
    returns `CHANNEL_RC_NO_MEMORY`, which cliprdr only logs, so the message is lost and the
    session lives.
  - IronRDP's `ChunkProcessor::dechunkify` checks only against the declared length.

  They were also shown three alternatives: dropping at a fixed 64 MiB, removing the cap (a
  server could grow a buffer to 4 GiB, and 32-bit or wasm32 aborts when the allocation fails),
  and keeping the old behaviour.
  This is the ADR-0009 2026-08-31 amendment's shape: a ceiling that is ours, so what is over it
  is skipped and recorded rather than fatal. **It is a deliberate divergence from the spec's
  MUST** on the buffer. **Not covered by that call:**
  - drdynvc keeps its 64 KiB cap and still ends the session (ADR-0014), so the two transports
    now differ.
  - The send-side bound on held messages (`SuspendedQueueFull`) stays a fixed 64 MiB whatever
    a channel's receive cap is.
  - A dropped clipboard response leaves `Clipboard::request` waiting until the host calls
    `response_dropped`: the helper never sees session events. `cancel_request` is the wrong
    call there, since it skips an answer the server no longer owes (#756). `response_dropped`
    takes the dropped response as the oldest one owed, so where a cancelled request's answer is
    still owed it was that one, and the current wait goes on.
  - A dropped server Format List gets no Format List Response, because nothing knows which PDU
    was dropped. The server is left waiting for one.

  The setter returns `ChannelSendError` (`NotGranted`, `CoreOwned`) rather than a type of its
  own, though it sets a receive-side cap. **Keeping the name was the maintainer's call
  (2026-09-23)**. They were shown two alternatives: renaming it to `ChannelError`, or adding a
  separate `ChannelCapError`.

  Measured sizes (#323): a 1280×800 Print Screen `CF_DIB` is a 4,096,060-byte message. By
  arithmetic at 32 bpp, 4K is about 31.6 MiB, 5K about 56.3 MiB and 8K about 126.6 MiB, so the
  default holds up to 5K.
- **The clipboard is a sans-IO helper the host drives, not a session consumer** (#321). The
  host requests the channel with `cliprdr::channel_def()`, feeds each `ChannelData` message on
  it to `Clipboard::process`, and passes every `ClipboardOutput::Send` to `send_channel`; the
  session still never interprets `cliprdr` bytes, which is #307's contract left intact. **That
  placement was the maintainer's call (2026-09-23)**, chosen over the session machine owning
  CLIPRDR the way it owns drdynvc and handing the host decoded events. They were shown that the
  second conflicts with #307's contract. **Not covered by that call:** whether a later slice
  (#322-#325) may need state the session holds, such as whether the channel is suspended.
- **`cliprdr` must be requested with `CHANNEL_OPTION_SHOW_PROTOCOL`, because the server answers
  only chunks that carry `CHANNEL_FLAG_SHOW_PROTOCOL`** (#321). The spec does not say so:
  `[MS-RDPECLIP]` 2.1 names the channel and nothing else, unlike `[MS-RDPERP]` 1.5 for RAIL.
  Measured on the VM with byte-identical Capabilities and Format List: 4 of 4 answered with
  the flag on the client's chunks (16-164 ms after Monitor Ready in the three probes that timed
  it), and 0 of 4 without it in 30-90 s (plus #307's
  0 of 3). **One unflagged message is enough to lose what follows it.** #307 also saw no
  answer to a *chunked* Format List, whose chunks `encode_chunks` then always flagged. Its
  Capabilities went first as one chunk without the flag. Reproduced on the VM with a
  2608-byte list: unflagged Capabilities and then the flagged chunks, 0 of 1 answered; the
  same chunks with no Capabilities before them, 1 of 1. So flagging only multi-chunk messages,
  IronRDP's default, would not have been enough here. The
  GCC option does not matter by itself: with the option set but the flag forced off, 0 of 1;
  with the option clear but the flag forced on, 1 of 1. Both references agree: FreeRDP opens
  the channel with `INITIALIZED|ENCRYPT_RDP|COMPRESS_RDP|SHOW_PROTOCOL`, so every chunk
  carries the flag through the per-channel rule above; IronRDP adds `SHOW_PROTOCOL` to every
  cliprdr message ("a must", `ironrdp-cliprdr`). `CHANNEL_OPTIONS` carries
  `INITIALIZED|SHOW_PROTOCOL` only: `COMPRESS_RDP` would invite compression we never
  implement, and the VM answered without `ENCRYPT_RDP`. That is a derivation.
- **The helper advertises only what it implements** ([what we advertise, we must
  implement](../invariant/what-we-advertise-we-must-implement.md)): `ADVERTISED_FLAGS` is
  `CB_USE_LONG_FORMAT_NAMES` plus, since #324, `CB_STREAM_FILECLIP_ENABLED`,
  `CB_FILECLIP_NO_FILE_PATHS`, `CB_CAN_LOCK_CLIPDATA` and `CB_HUGE_FILE_SUPPORT_ENABLED`,
  intersected with the server's flags as FreeRDP does
  (`cliprdr_client_capabilities`). With no server Capabilities before Monitor Ready the
  server's flags are zero, which `[MS-RDPECLIP]` 2.2.2.1.1.1 makes a MUST and FreeRDP
  follows (`cliprdr_process_monitor_ready`), so short names are used.
- **Whether file transfer is offered is the host's** (#355, [ADR-0016](../../adr/0016-policy-flags-are-the-hosts.md)
  Decision 2). `Clipboard::without_file_transfer()` advertises `ADVERTISED_FLAGS` less
  `FILE_TRANSFER_FLAGS`, which leaves long names alone; `Clipboard::new` offers file
  transfer. The choice outlives a new Monitor Ready. With it off, every file operation behaves
  as against a server without streaming. **All four file flags go together, a derivation**:
  2.2.2.1.1.1 ties each to file streams (`CB_CAN_LOCK_CLIPDATA` locks *"File Stream data"*),
  IronRDP lets the backend choose exactly those four, and FreeRDP advertises `STREAM|NO_FILE_PATHS|HUGE` as one
  unit, only when its file context is available (`cliprdr_file_context_current_flags`; it
  never advertises locking). The cost of being wrong is only a flag the server reads as "no
  file streams" either way. **Measured against the VM** (2026-10-01): a file copied by
  `Set-Clipboard -Path` is announced as three **empty** Format Lists with file transfer off,
  and as `FileGroupDescriptorW`, `FileContents` and `Preferred DropEffect` with it on; text
  crosses both ways with it off
  (`a_clipboard_without_file_transfer_is_offered_no_files_on_the_real_vm`).
  **The initial Format List holds what the
  host announced before Monitor Ready, and nothing by default**, as FreeRDP's was against the
  VM. Every format announced entitles the server to a Format Data Request, which the host now
  answers through `DataRequested` and `respond` (#322); #321 kept the list empty because
  nothing answered one yet. A server Format List is answered with
  `CB_RESPONSE_OK` before it is surfaced as `RemoteFormatList`, because the answer carries no
  policy. **A server Format List that does not decode is answered with `CB_RESPONSE_FAIL`**
  and surfaced as `FormatListRejected`, because `[MS-RDPECLIP]` 3.1.5.2.2 says a failure
  response MUST be sent; any other undecodable message stays an error, but for the server's requests
  that are answered with a failure and the answer to a file list request still waiting, which is
  `FileListFailed` (both below). Neither reference sends
  it: FreeRDP and IronRDP return the error and answer nothing. **Sending it now was the
  maintainer's call (2026-09-23)**, shown three options: build it in #321, defer it to #322,
  or record the references' behaviour and drop it. Anything else the helper does not decode is
  skipped with an `rdp_cliprdr` record.
- **The paste sequence's state is the helper's, because a Format Data Response names no
  format** (#322, `[MS-RDPECLIP]` 2.2.5.2), so a response can only be paired with its request
  by order. Both directions follow from that, and all of it is derivation:
  - **This side asking.** `request` remembers the one format it asked for and refuses a second
    request while that one waits (`RequestError::Pending`). IronRDP's `initiate_paste`
    instead queues every request (`pending_format_data_requests`, failing a paste locally once
    64 wait) and pairs each response with the oldest, across new Format Lists
    (`ironrdp-cliprdr/src/lib.rs` at `a150b28`). justrdp keeps the wait across a new list too,
    because the server still owes the answer. A response that does not decode ends the wait and is returned as the error, and
    `cancel_request` ends it for a host that stops waiting; how long to wait is the host's.
    The cancelled request's answer is still owed, so the helper counts the requests cancelled
    with no answer yet and skips that many Format Data Responses, decodable or not, before it
    pairs one with the next request; otherwise that answer would be paired with the next request
    and the next one's own dropped (#756). `response_dropped` takes a response the session
    dropped by the same order: one still owed to a cancelled request is taken off the count and
    the current wait goes on; otherwise it ends the current wait. The maintainer chose this over
    a drop that always ends the current wait, which lost the next request's answer when a
    cancelled one was still owed (#756). A new Monitor Ready starts the initialization sequence over,
    so the count, every wait and every lock from before it are forgotten. A server
    that never answered a cancelled request would have the next request's answer skipped in its
    place; nothing handles that, because each request is answered.
    `request` also refuses a format the server's latest Format List does not hold
    (`NotAnnounced`), because 2.2.5.1 says the requested ID MUST be one listed. A server Format
    List that does not decode empties that list. A response nothing asked for is skipped with an
    `rdp_cliprdr` record.
  - **The server asking.** Every server request gets exactly one response, in the order the
    requests came: the helper queues what it owes, and `respond` answers the oldest
    `DataRequested` and releases any failures queued behind it. Data past `u32::MAX` − 8 bytes,
    which with the PDU's header no static channel message carries, is refused with an
    `EncodeError` and the request stays owed, so the host can still answer it (#717). A refusal never jumps ahead of an
    answer the host still owes, or the server would pair the two the wrong way round. FreeRDP's
    X11 client keeps a single `requestedFormatId` slot, which a second request overwrites; the
    VM has not been seen sending two at once. A request that does not decode is answered with a
    failure, like one for an unannounced format.
- **A server request this side cannot honour is answered `CB_RESPONSE_FAIL` by the helper and
  never reaches the host** (#322): a format this side never announced, and any format after the
  server refused this side's Format List, which `[MS-RDPECLIP]` 3.1.5.4.3 makes a MUST.
  Answering an unannounced format is FreeRDP's behaviour (`xf_cliprdr_server_format_data_request`
  finds no local format and sends the failure); IronRDP forwards every request to its backend
  unchecked. Under [ADR-0009](../../adr/0009-tolerant-negotiation-posture.md) it is the
  server's inconsistency, so the session goes on and the refusal is logged. A new `announce`
  clears the refused state. That is a derivation.
- **How strictly a clipboard message is read** is a set of derivations, and they fall to a
  better one. **`dataLen` must not run past the message, and what follows it is padding**
  (`padding`, logged under `rdp_cliprdr`), which is FreeRDP's rule. Until #324 it had to equal
  the rest of the message, on the ground that every VM message was exact. #324 falsified that
  ground: the VM's File Contents Response carries four zero bytes after `dataLen`. WS2008 R2 pads every message the same way (#522). A capability set other
  than the general one is refused, as FreeRDP refuses it; only that one is defined
  (`[MS-RDPECLIP]` 2.2.2.1.1). A Format List Response must set exactly one of OK and FAIL. A
  long format name without its NUL, and a short list that is not whole 36-byte entries, are
  refused. **Two of those diverge from both references**: bytes after the last long name (FreeRDP
  reads entries while 4 bytes remain, "some clients pad the format list"; IronRDP while 6 do)
  and a general set whose `lengthCapability` is not exactly 12 (FreeRDP takes 4 or more). No
  Windows server has been seen doing either. **A 16-character short name with no NUL is
  accepted**: FreeRDP records Windows sending exactly that (`cliprdr_read_format_list`), so it
  is the server's real form rather than a malformation. An ASCII short name may fill all 32
  bytes the same way, where FreeRDP keeps 31. **A short name this side writes is cut to 15
  UTF-16 code units** and a null terminator, since 2.2.3.1.1.1 says a name that does not fit
  "MUST be truncated": the one clipboard encoder that cuts rather than refuses
  ([wire-framing](wire-framing.md), #706). **A long-name list is counted before it is
  allocated** (#323), as FreeRDP's `cliprdr_read_format_list` does; IronRDP grows its vector.
  Neither reference bounds the count. **Choosing exact allocation over a count limit or leaving
  it was the maintainer's call (2026-09-23)**, after they were shown both references. The
  per-channel cap above is what bounds a list's size. The helper keeps only the server's format
  IDs, not a copy of the list it hands the host. A Format Data Request's body must be exactly
  one format ID, and a failed Format Data Response must carry no data, which 2.2.5.2 makes a
  MUST (#322).
- **`CF_UNICODETEXT` is UTF-16LE ending at its first NUL** (`encode_unicode_text`,
  `decode_unicode_text`). What follows the NUL is not text, and a trailing odd byte is dropped.
- **Files the server copied are fetched under a lock that only the host releases** (#324).
  - **Lock.** Nothing is locked when a server Format List names `FileGroupDescriptorW`.
    `request_file_list` sends the Lock Clipboard Data and then the Format Data Request, and
    returns the lock's id at once. So no lock exists that the host has not asked for and
    cannot release. A list that fails or does not decode releases its own lock
    (`FileListFailed`); one the host cancels keeps its lock for the host to release, even when its
    late answer does not decode. FreeRDP locks every announcement before answering it, and IronRDP
    locks after answering; the VM announces a copy twice, so both take locks nobody asked for.
    #324's first version locked on the announcement and leaked exactly those.
  - **The file list.** It arrives as `FileList { clip_data_id, files }`. A plain `request` of
    the same format ID is plain data, whatever a later Format List says.
  - **Fetching.** `request_file_contents(index, Size | Range, clip_data_id)` allocates a
    nonzero `streamId` no pending request uses, as both references do, and pairs the answer by
    it (`FileSize` / `FileRange`). A response for an unknown stream is skipped and recorded. A
    size that is not 8 bytes, or a range longer than was asked for, arrives as a failure, as in
    IronRDP. A response that does not decode is an error, and ends the wait of the request whose
    `streamId` it carries. A range that starts at 2 GiB or later needs
    `CB_HUGE_FILE_SUPPORT_ENABLED` on both sides, as `[MS-RDPECLIP]` 2.2.5.3 asks: it bounds the
    offset, not the range's end.
  - **Releasing.** A new server list takes a new lock and releases nothing; `release` sends the
    Unlock. FreeRDP unlocks every old entry on the next list, and IronRDP expires locks after
    60 s idle or 2 h in all. Neither fits a core with no clock, and the first would break a
    transfer in flight, so when to let go is the host's. **The host announcing its own files
    releases nothing either** (#332): IronRDP's `initiate_file_copy` sends its Unlocks first,
    on the ground (its PR #1375, with no measurement given) that `rdpclip.exe` then fails to
    pull the new copy and desyncs. Against the WS2019 VM nothing breaks with the lock held;
    the measurement is below.
  - **Cancelling.** `cancel_file_request` ends a wait. The VM does not answer an unlocked
    request for files it no longer holds (measured below), and how long to wait is the host's.
  - **The reverse direction** is the next bullet (#325).

  All of this is derivation, and it falls to a better one. **The name rule is not:** a
  descriptor name that is empty, holds a `:`, or has an empty, `.` or `..` component, which
  covers a leading or trailing separator, refuses the whole list as `FileListFailed`.
  Relative paths (`dir\f`) pass. **Refusing in the core was the maintainer's call
  (2026-09-23)**. They were shown three options: FreeRDP's (a `..` component fails the whole
  list, though a `goto` bug can still report success), IronRDP's (the core normalises the name
  and renames a rejected one `unnamed_file`), and passing names raw with a checker for the host.
  **Not covered by that call:** Windows device names (`CON`, `NUL`), trailing dots and spaces,
  and look-alike separators, which it left the host's, as IronRDP does. The #763 call below
  later superseded the device names.
  **Whether a device name fails the list is the host's required choice, the maintainer's call
  (2026-12-21, #763)**, decided with the drive's
  ([device-redirection](device-redirection.md)): a descriptor name comes from the server and
  names a file the host will create, as a drive Create's path does. `Clipboard::new` takes a
  `DeviceNames` with no default. With `Refuse`, a list holding a name with a component,
  between `\` or `/` separators, that names a reserved device as the drive matches it fails
  whole as `FileListFailed`, its lock released; with `Pass` it arrives. The failure's `error`
  is `InvalidField` on `CLIPRDR_FILEDESCRIPTOR.fileName`, as the name rule's is, so
  `FileListFailed` keeps its shape (a derivation). `without_file_transfer()` takes none and
  refuses such a list: `request_file_list` does not check that file transfer is off, so a
  server announcing `FileGroupDescriptorW` anyway would still be answered, though the
  measured VM sends no file list to a clipboard without file transfer. Trailing dots and
  spaces and look-alike separators stay the host's.
- **Files the host copied are served from lists the helper holds, and each server lock pins
  one** (#325). **The helper holding the host's file list was the maintainer's call
  (2026-09-28)**, confirmed with the reading. The alternative shown was a thinner helper that
  routes lock ids and passes every request to the host, which would then answer the file list
  request itself and keep the `owed` order itself. The rest is derivation, and it falls to a
  better one:
  - **Announcing.** `announce_files(files, formats)` adds `FileGroupDescriptorW` (ID `0xC0FE`,
    or the next one the host's formats leave free) and returns an `Announcement` whose
    `list_id` the server's requests for those files arrive under. It needs the Monitor Ready
    and `CB_STREAM_FILECLIP_ENABLED` on both sides, and refuses a name that fails the name rule
    above, holds a NUL, or is longer than the 259 units a descriptor holds, which
    `encode_file_list` refuses too (#705); the helper's refusal comes first and names the file's
    index. IronRDP skips such a file and announces the rest.
    Without `CB_HUGE_FILE_SUPPORT_ENABLED` on both sides it also refuses a file over
    4,294,967,295 bytes, which 2.2.2.1.1.1 says cannot be exchanged (`TooLarge`).
    `announce` now returns an `Announcement` too, because a plain copy can release a file list.
    Both refuse, with `AnnounceError::Encode` and `FileAnnounceError::Encode` (#717), a Format
    List one static channel message could not carry in either form, long names or short, since
    the server's capabilities pick the form only at Monitor Ready, which an announce can precede;
    and `announce_files` a list of more than 7,255,012 files, whose Format Data Response one
    message could not carry.
  - **A format name holding U+0000 is refused before anything changes** (#707): `announce`
    returns `AnnounceError::BadFormatName { index }` and `announce_files`
    `FileAnnounceError::BadFormatName { index }`, and nothing is kept or sent. `encode_format_list`
    refuses it too: in a long list the units after it were read as another format, so #706's probe
    `["a\0bc", "X"]` reached the server as three formats, one never announced. The breaking
    `announce` signature and the two new public items were the maintainer's call (#707,
    2026-12-14).
  - **The file list request is answered by the helper, in `owed` order.** A Format Data
    Response names no format, so the list waits behind any answer the host still owes, like a
    refusal does. IronRDP answers it inline, ahead of the queue. The list is encoded once, when
    it is announced, and every queued answer shares it, so a server cannot grow the queue by a
    list's size per request.
  - **Server locks.** Lock N pins the host's current list, and nothing when there is none
    (3.1.5.3.2). Unlock N releases the pin; an unknown N is ignored (3.1.5.3.4). A second
    Lock N moves the pin to the list current then. At most `MAX_SERVER_LOCKS` (100, IronRDP's
    bound) are kept; a lock past it is logged and not kept, so its requests fail. FreeRDP keys
    its local streams by the latest lock id; IronRDP copies the list on Lock, as here.
  - **Serving.** A request with a `clipDataId` is served from the list that lock pins, and one
    without from the current list. A valid one reaches the host as `FileContentsRequested
    { stream_id, list_id, index, op }`, answered with `respond_file_size` or
    `respond_file_range`, paired by `streamId` and in any order. The helper refuses an answer
    of the wrong kind, a range longer than asked, and a `streamId` nothing waits on, and refuses
    with `FileRespondError::Encode` a range whose response no static channel message could
    carry, after which the request still waits (#717).
  - **Refused without reaching the host, with a failed response, and the session goes on**
    (ADR-0009): an unknown lock, an index past the list, a `streamId` the host still owes an
    answer to, and every request while the server has refused this side's latest Format List,
    which 3.1.5.4.7 makes a MUST; IronRDP drops its file list on that refusal. So is a request that
    does not decode, as long as its `streamId` can be read; without one it is an error. IronRDP falls
    back to the current list for an unknown lock, which 3.1.5.4.6 does not allow ("the locked
    File Stream data ... MUST be used"); FreeRDP fails it, as here. **A range at 2 GiB or later
    without huge-file support is served**: 2.2.5.3 makes that bound a SHOULD on the sender, so
    refusing it would fail a file up to 4 GiB that the capability allows. That is the reverse
    of this side's own requests, which keep to the SHOULD (`TooFar`).
  - **Releasing.** A list neither current nor pinned is forgotten, and the host is told so it
    can close its files: `Announcement::released` when a new announcement replaced it,
    `FilesReleased` when the last Unlock or a moved lock let go of it, and `FilesReleased` for
    every list on a new Monitor Ready, whose initial Format List drops `FileGroupDescriptorW`.
    Neither reference tells its host.

  A request already handed to the host still owes its answer after its list is released; the
  host answers it with a failure once it has let go of the file.
- **What the server can make wait on the host is bounded** (#331): at most
  `MAX_PENDING_SERVER_REQUESTS` (100, the shape of `MAX_SERVER_LOCKS`) in `owed` and as many in
  `serving`, and a request past either is answered with a failure while the session goes on
  (ADR-0009). Neither reference bounds them: IronRDP queues without a cap, and FreeRDP answers
  synchronously so it has no queue. The WS2019 VM sends one File Contents Request and waits for
  its answer (#325), so only a non-conforming server reaches either bound. All of it is
  derivation:
  - **`serving` refuses at once**, because a File Contents Response carries its `streamId`.
    The duplicate-`streamId` check stays a scan: the bound caps it at 100 entries per request,
    so a flood costs O(N), not O(N²), and a map would buy nothing at that size.
  - **`owed` refuses in order**, because a Format Data Response names nothing. A failure sent at
    once would read as the answer to the oldest request the host still owes, and a failure
    queued per request would grow the queue the bound exists to stop. So consecutive refusals
    are one entry holding a count (`Owed::Refused`), and past the bound every request, the
    helper's own file list answer included, adds to it. The queue holds at most 101 entries;
    the refusals it counts go out when the host answers what precedes them, so one `respond`
    can return one failure per request that flooded in.

  **Not covered:** time-based expiry (IronRDP's 60 s idle / 2 h, which needs a clock the core
  does not have), and directory walking and reading the files, which are the host's. A folder
  entry before its children, which FreeRDP emits, is the host's to include. Two races the
  protocol leaves open: a host copy between the server's Lock and its Format Data Request
  answers that request with the newer list, and a host copy between a server reading a Format
  List and sending its Lock pins the newer list. A Format Data Request names no lock, so
  nothing on this side can tell; FreeRDP has the same windows, and the measured order (Format
  List, Lock, request) did not hit them.

## Code

- `justrdp-pdu/src/svc.rs` — `ChannelChunk`, `encode_chunks`
- `justrdp-pdu/src/dvc.rs` — `DvcMessage`, `encode_create_response`,
  `encode_capabilities_response`, `encode_data`, `encode_close`, and for a host's test server
  `DvcClientMessage`, `CapsRequest`, `encode_capabilities_request`, `encode_create_request`
- `justrdp-pdu/src/displaycontrol.rs` — `DisplayControlPdu`, `Caps`, `Monitor`,
  `DisplayControlClientPdu`, `encode_caps`, `encode_monitor_layout`, `Orientation`, `DeviceScaleFactor`, `MIN_DESKTOP_SCALE_FACTOR`,
  `MAX_DESKTOP_SCALE_FACTOR`, `reads_desktop_scale_factor` (#738)
- `justrdp/src/session.rs` — `request_resize`; `justrdp/src/monitor.rs` — `ResizeError`,
  `MonitorLayout::for_resize` (#765)
- `justrdp/src/secret_bytes.rs` and `justrdp-tokio/src/secret_bytes.rs` — `SecretBytes` (#795)
- `justrdp/src/dvc.rs` — `DisplayControlProcessor`, `OpenChannel`, `Fragments`, `DvcError`, `Endpoint`,
  `MAX_OPEN_CHANNELS_PER_PROCESSOR`, `MAX_OPEN_CHANNELS_PER_HOST_NAME`, `MAX_REASSEMBLY_PER_ENDPOINT`,
  `CoreOwnedDynamicChannel`, `DynamicChannelError`
- `justrdp/src/session.rs` — `SessionConfig::dynamic_channels`,
  `DynamicChannelHandle`, `SessionOutput::DynamicChannelOpened`, `SessionOutput::DynamicChannelData`,
  `SessionOutput::DynamicChannelClosed`, `send_dynamic_channel`, `close_dynamic_channel`,
  `SessionError::DynamicChannelConfig`
- `justrdp/src/svc.rs` — `Reassembler`, `Reassembled`, `CHANNEL_MESSAGE_CAP`
- `justrdp/src/session.rs` — `SessionOutput::ChannelMessageDropped`,
  `SessionStateMachine::set_channel_message_cap`
- `justrdp/src/session.rs` — `SessionOutput::ChannelData`, `send_channel`, `ChannelSendError`
- `justrdp-pdu/src/cliprdr.rs` — `ClipboardPdu`, `GeneralCapability`, `Format`,
  `encode_capabilities`, `encode_format_list`, `encode_format_list_response`,
  `encode_format_data_request`, `encode_format_data_response`, `encode_format_data_failure`,
  `encode_unicode_text`, `decode_unicode_text`, `padding`, `FileDescriptor`, `decode_file_list`,
  `encode_file_list`, `FileContentsRequest`, `FileContentsOp`, `encode_file_contents_request`,
  `encode_file_contents_response`, `encode_file_contents_failure`, `encode_lock_clip_data`,
  `encode_unlock_clip_data`, `is_contained_file_name`, `FILE_NAME_MAX_UNITS`
- `justrdp/src/cliprdr.rs` — `Clipboard`, `ClipboardOutput`, `RequestError`,
  `FileRequestError`, `Announcement`, `AnnounceError`, `FileAnnounceError`, `FileRespondError`,
  `channel_def`,
  `CHANNEL_OPTIONS`, `ADVERTISED_FLAGS`, `FILE_TRANSFER_FLAGS`, `Clipboard::without_file_transfer`,
  `Clipboard::response_dropped`,
  `MAX_SERVER_LOCKS`, `MAX_PENDING_SERVER_REQUESTS`
- Spec sections cited inline: `[MS-RDPBCGR]` 1.3.3, 2.2.6.1.1, 3.1.5.2.1, 3.1.5.2.2;
  `[MS-RDPEDYC]` 1.7, 2.2.2.2, 2.2.3.3, 2.2.3.4, 3.2;
  `[MS-RDPEDISP]` 1.3,
  2.2.2.1, 2.2.2.2, 2.2.2.2.1, 3.1.5.2;
  `[MS-RDPECLIP]` 1.3.2.1, 2.1, 2.2.1, 2.2.2.1, 2.2.2.1.1, 2.2.2.1.1.1, 2.2.2.2, 2.2.3.1,
  2.2.3.1.2, 2.2.3.2, 2.2.4.1, 2.2.4.2, 2.2.5.1, 2.2.5.2, 2.2.5.2.3, 2.2.5.2.3.1, 2.2.5.3,
  2.2.5.4, 3.1.5.2.2, 3.1.5.3.1, 3.1.5.3.2, 3.1.5.3.4, 3.1.5.4.3, 3.1.5.4.5, 3.1.5.4.6;
  `[MS-RDPBCGR]` 3.1.5.2.2.1

## Reference behaviour

**A resize at 150 percent is honoured (#356, 2026-10-01).** PowerShell in the session, per-monitor
DPI aware, read `GetDpiForMonitor` at the origin: 96 before, 144 after a Monitor Layout to
1280x1024 with `DesktopScaleFactor` 150; the same run at 100 percent read 96 after
(`a_resize_at_150_percent_changes_the_server_dpi_on_the_real_vm`). `vm::probe_session` reads it
with `vm::DPI_PROBE`, as #738's connect-time test does.

**WS2019 shows a session resized from one monitor to two both of them, and ignores a layout it does
not take (#765, 2026-12-22).** 192.168.136.136, legacy graphics, `MaxNumMonitors` 16, connected at
1280x800. A resize to 1024x600 at the host's (100, 150) and a 1280x800 primary at (1124, 50) was
answered with DeactivateAll in 4 ms and a Demand Active of 2304x800, and `Screen.AllScreens` read
`-1024,100,1024,600` and `0,0,1280,800` primary, where it had read `0,0,1280,800` alone
(`a_resize_to_two_monitors_shows_the_server_both_on_the_real_vm`, `vm::SCREENS_PROBE`), and the
same test read the same on the second WS2019 box, 192.168.136.131. The probe reads in a new
PowerShell process each time: read again in the same one after a resize, `AllScreens` gave the
monitors from before it. Other
layouts around a 1280x800 primary at the origin, sent by temporary probes, the refusals above not
yet written where they would have stopped one:

| Second monitor | Answer |
|---|---|
| 1024x600 at (1281, 100), a gap of 1 pixel, what rounding 1281 down leaves | none in 30 s, 2 of 2 runs |
| 1024x600 at (1282, 100), a gap of 2 pixels | none in 30 s, 2 of 2 |
| 1024x600 at (1180, 100), overlapping by 100 pixels | none in 30 s, 2 of 2 |
| 1024x600 at (1280, 800), touching at one point | none in 30 s, 2 of 2, against 3.1.5.2 |
| 1024x600 at (1280, 799), sharing one pixel of edge | applied, both read where asked, 1 of 1 |
| 1024x600 at (1280, 798), sharing two pixels of edge | applied, both read where asked, 1 of 1 |
| 800x600 at (1280, 0), and a pair of 800x600 at (3000, 0) and (3800, 0) that touch only each other | applied at a Demand Active of 4600x800, but `AllScreens` read the pair at (2080, 0) and (2880, 0), 1 of 1 |

"None" is no full frame at the new size; the logs kept, one run of each gap and overlap and both of
the one-point layout, hold no DeactivateAll either. The core now refuses the first four rows. Two
groups apart are sent. The pair's (2080, 0) and (2880, 0) are only what `Screen.AllScreens` reads:
with 800x800 monitors at the same positions the server painted the pair at (3000, 0) and (3800, 0),
where the host put it, and its Monitor Layout says the same (#766,
[session loop](session-loop-dispatch.md)). What it makes of a 1-pixel gap between monitors that each
still touch another, a 2x2 of 801-wide monitors rounded down, was not measured, nor was Windows 11.
How the connect reads a gap or an overlap is in
[MCS / GCC channel setup](mcs-gcc-channel-setup.md).

**The DPI reading takes the answer on the server's latest announcement (#741, 2026-12-21).** One
`Set-Clipboard` is announced by an empty Format List and then two `[13, 16, 1, 7]` lists
(`CF_UNICODETEXT`, `CF_LOCALE`, `CF_TEXT`, `CF_OEMTEXT`) within about 2 ms. After a session
forced to sign out (`shutdown /l /f`) by something other than a justrdp teardown, the WS2019 VM
sometimes fails the host's request made on the first of the two lists: the failure came within
1 ms of the request and the second list in the same millisecond, and the request on the second
list was answered with the right text in 4 of 4 such readings. The reading used to take any failed
answer as its verdict and cancel the session at once, which is also why the failures without the
retry measurement showed one `[13, …]` list only: the second arrived after the cancel.

`vm::ClipboardReader` takes FreeRDP's rule (3.32.1, `bf217a5`, `client/X11/xf_cliprdr.c`, read
locally): `xf_cliprdr_server_format_list` clears the pending and queued selection responses on
every server Format List (*"Clear the active SelectionRequest, as it is now invalid"*), and a
`CB_RESPONSE_FAIL` answers the pending paste with nothing and is not retried. So an answer to a
request made on a Format List that a newer one has replaced is not a reading. Asking the newer list
again is the harness's own: FreeRDP requests data only when a local application pastes (lines 1773
and 2605), and a reading has no paste to wait for. `vm::next_reading` lets a failure on the latest list end the reading only when the
reading's own deadline (`vm::DPI_DEADLINE`, 60 s) passes with nothing newer answered, and says so
in its message; no fixed wait was added. `vm::drain_stale` drops what an earlier `d` left queued
before the next `d`: both announcements were answered in about half the passing connect runs, and
the resize test's post-resize reading would then take the first `d`'s spare `dpi=96` (run 20
failed so, its spare answer made by the retry measurement). How mstsc handles it was not read.

Measured on the WS2019 VM, 2026-12-20 23:08 to 2026-12-21 00:04 UTC, before the change. Each run
is one `cargo test -p justrdp-tokio --lib -- --ignored --nocapture <test>`. "Fresh FreeRDP" is
xfreerdp3 3.33.1 in WSL logging on (30 s), opening the Start menu and being signed out as named,
right before the run. Runs 16 to 22 carried a measurement-only retry: on a failed first reading,
re-request after 2 s, then retype `d` up to 4 times.

| # | UTC start | test | prior state | retry instr. | result | `[13, …]` lists seen, first reading | answers, first reading | first request failed |
|---|---|---|---|---|---|---|---|---|
| 1 | 23:08:27 | connect | FreeRDP reattach of the 2026-12-17 stray, `shutdown /l /f` | no | pass | 2 | ok | no |
| 2 | 23:13:14 | connect | justrdp reattach of a stray (FreeRDP `+clipboard`, `echo m741` piped to `clip`, killed) | no | pass | 2 | ok, ok | no |
| 3 | 23:19:20 | connect | justrdp reattach of a stray (as run 2) | no | pass | 2 | ok, ok | no |
| 4 | 23:22:17 | connect | fresh FreeRDP `+clipboard`, `shutdown /l /f` | no | FAIL (output lost) | - | - | no |
| 5 | 23:26:16 | connect | stray as run 2, reattached by FreeRDP, signed out from the Start menu | no | pass | 2 | ok, ok | no |
| 6 | 23:28:47 | connect | fresh FreeRDP `+clipboard`, `shutdown /l /f` | no | FAIL | 1 | fail | yes |
| 7 | 23:30:43 | connect | justrdp teardown of run 6 | no | pass | 2 | ok, ok | no |
| 8 | 23:33:09 | connect | fresh FreeRDP `-clipboard`, `shutdown /l /f` | no | pass | 2 | ok | no |
| 9 | 23:36:26 | connect | fresh FreeRDP `+clipboard`, Start-menu sign-out | no | pass | 2 | ok | no |
| 10 | 23:38:32 | connect | fresh FreeRDP `+clipboard`, `shutdown /l /f` | no | FAIL | 1 | fail | yes |
| 11 | 23:39:36 | connect | justrdp teardown of the run before | no | FAIL | 1 | fail | yes |
| 12 | 23:41:35 | connect | fresh FreeRDP `-clipboard`, `shutdown /l /f` | no | FAIL | 1 | fail | yes |
| 13 | 23:42:39 | connect | justrdp teardown of the run before | no | FAIL | 1 | fail | yes |
| 14 | 23:45:32 | connect | fresh FreeRDP `+clipboard`, Start-menu sign-out | no | pass | 2 | ok | no |
| 15 | 23:47:32 | connect | fresh FreeRDP `+clipboard`, `shutdown /l /f` | no | pass | 2 | ok | no |
| 16 | 23:50:42 | connect | fresh FreeRDP `+clipboard`, `shutdown /l /f` | yes | pass | 2 | ok | no |
| 17 | 23:52:47 | connect | fresh FreeRDP `+clipboard`, `shutdown /l /f` | yes | pass | 2 | fail, ok | yes |
| 18 | 23:54:48 | connect | fresh FreeRDP `+clipboard`, `shutdown /l /f` | yes | pass | 2 | ok | no |
| 19 | 23:56:49 | connect | fresh FreeRDP `+clipboard`, `shutdown /l /f` | yes | pass | 2 | fail, ok | yes |
| 20 | 23:59:59 | resize | fresh FreeRDP `+clipboard`, `shutdown /l /f` | yes | FAIL (stale answer, from the re-request) | 2 | fail, ok | yes |
| 21 | 00:01:14 | connect | justrdp teardown of the run before | yes | pass | 2 | ok | no |
| 22 | 00:02:38 | connect | justrdp teardown of the run before | yes | pass | 2 | ok, ok | no |

- First request failed in 6 of 10 measured runs right after a fresh FreeRDP session forced to sign
  out, with `+clipboard` and `-clipboard` alike. Run 4 also failed there, its output lost, so
  whether its first request failed is not known.
  It failed in 0 of 3 after a Start-menu sign-out, 0 of 3 after a reattach, 2 of 5 after a justrdp
  teardown (both right after a failure), and 0 of 33 consecutive justrdp runs on 2026-12-17. So
  the state outlives a logon or two, and the FreeRDP clipboard is not the trigger.
- Session-active to request was 39.9 to 49.9 s in failures and 40.0 to 44.8 s in passes: not a
  logon too early.
- Why the server fails the first request is not known.

After the change (runs 23 to 40, 2026-12-21 00:14:21 to 00:53:10 UTC), each right after a fresh
FreeRDP session forced to sign out: the connect test passed 8 of 8 and the resize test 9 of 10.
15 of the 18 runs had a request on the then-latest list fail and a newer list's answer read
instead (18 such failures), and 8 had a request superseded before its answer. The resize failure
came before the reading: *"the Start button drew nothing after 6 clicks — the shell never came
up"* ([Verification harness](verification-harness.md), Interop matrix).

**Every clipboard VM reader takes the answer on the latest announcement (#757, 2026-12-21).** The
other readers of what the server put on its clipboard ended on its first failed answer, or relied
on the order of what arrived. They now share `vm::ClipboardReader` (the session side: which
answer is a reading, one request on the wire at a time), the DPI reading's included:
`text_crosses_the_clipboard_both_ways`, `a_clipboard_without_file_transfer_is_offered_no_files`,
`files_copied_on_the_host_paste_on_the_server`,
`announcing_while_holding_a_server_lock_keeps_the_server_working`,
`the_server_lists_reads_and_writes_a_host_drive`,
`a_drive_added_and_removed_mid_session_comes_and_goes` and
`images_cross_the_clipboard_both_ways` (`CF_DIB`; a dropped answer counts as that request's
answer). A request the helper refuses (`RequestError::Pending`) is not outstanding, so the core's
rule is the one-at-a-time rule. Each but
`announcing_while_holding_a_server_lock_keeps_the_server_working` waits through
`vm::next_reading` (a failure on the latest list ends the wait only at the deadline); that one
waits for its verdict in its own `Seen` loop, which passes over a failed reading and ends on its
150 s timeout.

- A copy is not always two lists: Notepad's Ctrl+C was one `[13, 16, 1, 7]` list (runs 1, 7,
  15), Print Screen two `[8, 17]` lists (run 20), `Set-Clipboard` two `[13, 16, 1, 7]` lists.
- Before the change `a_clipboard_without_file_transfer_is_offered_no_files` failed 3 of 3 after a
  forced sign-out: runs 8 and 9 on the server's failed answer to the first list's request
  (*"the server failed the request"*); run 2's output was cut off before its panic line, so its
  cause is not known. The four `clipboard.request` arms passed
  only because the failure came before the second list, which freed the helper to ask again; in
  run 6 the second list came first and its request was refused as `Pending`, the order in which a
  failure would have left the verdict unasked (derived, not seen).
- **Keeping one request on the wire was the maintainer's call (2026-12-21)**, between this and the
  core's `Clipboard::cancel_request` (#756), which asks the newer list at once and lets the core
  skip the cancelled answer. Shown: the runs below. Up to three requests in flight were each
  answered with the right final text (runs 10, 12, 13), but the server failed no first request in
  those four runs, so the pipelined wire is not measured in the state the server is fussy in; one
  request at a time is.
- **FreeRDP's shape after a new list is the pipelined one.** In 3.32.1 (`client/X11/xf_cliprdr.c`)
  it sends a Format Data Request only while `pending_responses` is empty (lines 1730 to 1773), but
  clears `pending_responses` and `queued_responses` on every server Format List (2140 to 2142),
  so a paste after a new list asks at once while the server still owes the old answer, and answers
  pair by order (2330 on). IronRDP queues (above, *This side asking*). The maintainer was shown
  this, after a first question that had called FreeRDP's shape one at a time, and kept one request
  on the wire: the harness keeps it because that is the shape measured after a forced sign-out.

Measured on the WS2019 VM (`JUSTRDP_TEST_SERVER=ws2019`), each run one
`cargo test -p justrdp-tokio --lib -- --ignored --nocapture <test>` right after a fresh FreeRDP
3.33.1 session (`+clipboard`) was forced to sign out (exit 12, `LOGOFF_BY_USER`); runs 1 to 13
with measurement-only prints of each Format List, request and answer, removed before the commit.
Before the change, 03:03 to 03:32 UTC (10 to 13 with the `cancel_request` probe in the four
`clipboard.request` arms; run 2's output was cut off before its panic line):

| # | UTC start | test | arm | result | `[13, …]` lists | answers ok/fail | skipped as Pending | cancelled (B) |
|---|---|---|---|---|---|---|---|---|
| 1 | 03:03:44 | text_crosses_the_clipboard_both_ways | as committed | pass | 2 | 2/0 | 0 | 0 |
| 2 | 03:05:47 | a_clipboard_without_file_transfer_is_offered_no_files | as committed | FAIL | 0 | 0/0 | 0 | 0 |
| 3 | 03:08:13 | files_copied_on_the_host_paste_on_the_server | as committed | pass | 2 | 1/1 | 0 | 0 |
| 4 | 03:10:49 | announcing_while_holding_a_server_lock_keeps_the_server_working | as committed | pass | 2 | 1/1 | 0 | 0 |
| 5 | 03:13:40 | the_server_lists_reads_and_writes_a_host_drive | as committed | pass | 2 | 1/1 | 0 | 0 |
| 6 | 03:15:51 | a_drive_added_and_removed_mid_session_comes_and_goes | as committed | pass | 4 | 2/0 | 2 | 0 |
| 7 | 03:17:49 | text_crosses_the_clipboard_both_ways | as committed | pass | 2 | 2/0 | 0 | 0 |
| 8 | 03:19:56 | a_clipboard_without_file_transfer_is_offered_no_files | as committed | FAIL | 1 | 0/1 | 0 | 0 |
| 9 | 03:21:53 | a_clipboard_without_file_transfer_is_offered_no_files | as committed | FAIL | 1 | 0/1 | 0 | 0 |
| 10 | 03:24:35 | a_drive_added_and_removed_mid_session_comes_and_goes | B probe | pass | 4 | 2/0 | 0 | 2 |
| 11 | 03:26:26 | the_server_lists_reads_and_writes_a_host_drive | B probe | pass | 2 | 1/0 | 0 | 0 |
| 12 | 03:28:30 | a_drive_added_and_removed_mid_session_comes_and_goes | B probe | pass | 5 | 3/0 | 0 | 2 |
| 13 | 03:30:40 | files_copied_on_the_host_paste_on_the_server | B probe | pass | 3 | 1/0 | 0 | 2 |

After the change, 03:52 to 04:26 UTC, from the harness's own debug records. Runs 18, 19 and 21
reattached to a FreeRDP session whose sign-out typing was lost (the Start menu opened, the text
never arrived), so they are not runs after a forced sign-out; each was repeated (25, 26, 27).

| # | UTC start | test | prior state | result | failed on the then-latest list, newer read | superseded before its answer |
|---|---|---|---|---|---|---|
| 14 | 03:52:09 | a_clipboard_without_file_transfer_is_offered_no_files | fresh FreeRDP, `shutdown /l /f` | pass | 2 | 0 |
| 15 | 03:54:08 | text_crosses_the_clipboard_both_ways | fresh FreeRDP, `shutdown /l /f` | pass | 0 | 0 |
| 16 | 03:56:02 | files_copied_on_the_host_paste_on_the_server | fresh FreeRDP, `shutdown /l /f` | pass | 1 | 0 |
| 17 | 03:58:32 | announcing_while_holding_a_server_lock_keeps_the_server_working | fresh FreeRDP, `shutdown /l /f` | pass | 0 | 1 |
| 18 | 04:03:07 | the_server_lists_reads_and_writes_a_host_drive | FreeRDP stray reattached (sign-out typing lost) | pass | 0 | 0 |
| 19 | 04:07:01 | a_drive_added_and_removed_mid_session_comes_and_goes | FreeRDP stray reattached (sign-out typing lost) | pass | 2 | 0 |
| 20 | 04:08:47 | images_cross_the_clipboard_both_ways | fresh FreeRDP, `shutdown /l /f` | pass | 0 | 0 |
| 21 | 04:12:24 | a_connect_at_150_percent_starts_the_server_at_150_percent | FreeRDP stray reattached (sign-out typing lost) | pass | 0 | 1 |
| 22 | 04:14:36 | a_resize_at_150_percent_changes_the_server_dpi | fresh FreeRDP, `shutdown /l /f` | pass | 1 | 1 |
| 23 | 04:16:39 | a_clipboard_without_file_transfer_is_offered_no_files | fresh FreeRDP, `shutdown /l /f` | pass | 1 | 0 |
| 24 | 04:18:38 | a_clipboard_without_file_transfer_is_offered_no_files | fresh FreeRDP, `shutdown /l /f` | pass | 1 | 1 |
| 25 | 04:21:10 | the_server_lists_reads_and_writes_a_host_drive | fresh FreeRDP, `shutdown /l /f` | pass | 1 | 0 |
| 26 | 04:23:12 | a_drive_added_and_removed_mid_session_comes_and_goes | fresh FreeRDP, `shutdown /l /f` | pass | 1 | 1 |
| 27 | 04:25:02 | a_connect_at_150_percent_starts_the_server_at_150_percent | fresh FreeRDP, `shutdown /l /f` | pass | 1 | 0 |

- After a forced sign-out: 11 of 11 passed, every reader included. A request on the then-latest
  list failed and a newer list's answer was read in 8 of the 11 (9 such failures), and a request
  was superseded before its answer in 4.
- Whether mstsc keeps one request on the wire was not read.

**Measured against the WS2019 test VM (#385, 2026-10-06):**

- **The server opens `AUDIO_PLAYBACK_DVC` and sends nothing on `rdpsnd`.** With `rdpsnd`, `rdpdr`
  and `drdynvc` requested and `AUDIO_PLAYBACK_DVC` registered, the Create Request came 134–286 ms
  into the session in six runs, and no `rdpsnd` static channel message arrived in any. So this
  server takes the dynamic channel first, as `[MS-RDPEA]` product note 11 says of Windows 8 /
  Server 2012; WS2019 is not named there.
- **Nothing arrives on `AUDIO_PLAYBACK_DVC` while the session plays no sound**: 0 messages in
  90 s, both with `rdpdr` unanswered and with its initialization run to User Logged On (531 ms).
  FreeRDP 3.31 (`/sound /network:lan`, `WLOG_FILTER=com.freerdp.channels.rdpsnd.client:TRACE`)
  received none either in 60 s: its log shows the channel opened at 1.1 s and the rdpsnd logger
  live, and no Server Audio Formats. FreeRDP's client sends nothing first on open
  (`rdpsnd_on_open` → `rdpsnd_process_connect`, which only loads a backend). ~~This also explains
  #307's silent `rdpsnd`: that probe refused the dynamic channel.~~ It does not: #387 measured the
  server falling back to `rdpsnd` when the dynamic channel is refused. #307's `rdpsnd` was silent
  because no sound played, and #386 measured that a sound is what starts the traffic
  ([Audio output](audio-output.md)).
- **`ECHO` (`[MS-RDPEECO]`) is server-first.** Registered, it is opened within 1 ms and Echo
  Requests of 8 bytes arrive from 146 ms on (11 in one run), unanswered. It is what the
  live test of the host DVC receive path stands on
  (`host_registered_dynamic_channels_reach_the_host_on_the_real_vm`). The server also creates
  `Microsoft::Windows::RDS::Telemetry`, `…::Video::Control::v08.01`, `…::Video::Data::v08.01`,
  `…::Geometry::v08.01`, `AUDIO_PLAYBACK_LOSSY_DVC` and `…::Input`, which FreeRDP refuses too.

**Measured against the WS2019 test VM (#307, 2026-09-22):**

- Every requested channel is granted: `cliprdr`, `rdpsnd`, `rdpdr`, `rail` and `drdynvc` got
  consecutive IDs from 1004. The server's Virtual Channel capset is `flags=2`
  (`VCCAPS_COMPR_CS_8K`), `VCChunkSize=1600`.
- Unprompted, the server sends `cliprdr` Clipboard Capabilities (24 bytes) and Monitor Ready
  (8 bytes), and `rdpdr` Server Announce (`rDnI`, 12 bytes). Every one arrived as a single
  FIRST|LAST chunk. (#323 later received a multi-chunk message live; see below.)
- **`rdpdr` announces only when `rdpsnd` is requested too**: 0 of 2 runs without it, 4 of 4
  with it. ~~The specs do not ask for it~~ — they do, in a product-behaviour note: `[MS-RDPEFS]`
  2.1 footnote 1 says the server does not use `rdpdr` unless the client advertises `RDPSND`
  (#336). Sections 1.4/1.5 of `[MS-RDPEFS]` and `[MS-RDPEA]` name only the channel transport,
  which is where #307 looked. **FreeRDP always requests the two together**
  (`client/common/cmdline.c`). Enabling `rdpsnd` forces device redirection on ("rdpsnd
  requires rdpdr to be registered"). Enabling `rdpdr` without `rdpsnd` adds an `rdpsnd` with
  the silent `sys:fake` backend, in place since 2012 (`e0b37aa97e`) with no rationale
  recorded. So this reads as a Windows-server dependency rather than a protocol one. Which
  channels to request is the host's, so the pairing is the host's to know. `rdpsnd` itself
  sent nothing in 20 s, even with `rdpdr` present.
- A Client Announce Reply sent on `rdpdr` is answered with Server Core Capability Request
  (`rDPS`, 84 bytes) and Server Client ID Confirm (`rDCC`) echoing the ClientId. Without the
  reply no `rDCC` arrives. That is the live send proof.
- ~~**`cliprdr` does not answer a client Format List**~~ — it does, to chunks that carry
  `CHANNEL_FLAG_SHOW_PROTOCOL`, which #307's probe did not send (#321; the design-model bullet
  above has the counts). The clipboard-direction policy #307 suspected was not the cause:
  FreeRDP against the same VM is answered in 63 ms.

**Measured against the WS2019 test VM (#321, 2026-09-23):**

- The server's general capability set is version 2 with `generalFlags=0x3E`: long format
  names, stream fileclip, no file paths, can lock, huge files. FreeRDP 3.31 answers `0x2E`,
  dropping `CB_CAN_LOCK_CLIPDATA`, then an empty Format List (8 bytes); the server replies
  `CB_RESPONSE_OK`. A later one-format list (`CF_UNICODETEXT`, long names, 14 bytes) is
  answered OK too. Taken with `/dump` and `WLOG_FILTER=com.freerdp.channels.cliprdr.client:TRACE`.
- The server sent no Format List of its own during the handshake, with its clipboard empty.

**Measured against the WS2019 test VM (#322, 2026-09-23):**

- Text copied in Notepad arrives as a server Format List of `13` (`CF_UNICODETEXT`), `16`
  (`CF_LOCALE`), `1` (`CF_TEXT`) and `7` (`CF_OEMTEXT`), every name empty, in long-name
  layout. So **a server Format List has been decoded live**, and so have Format Data Requests
  and Responses in both directions.
- `INPUT_FLAG_UNICODE` is advertised, and Unicode input events typed into Notepad come back
  through the clipboard byte-exact, a surrogate pair (`😀`) included.
- A host Format List of `CF_UNICODETEXT` is answered OK. Pasting in Notepad sends a Format Data
  Request for `13`, and the host's text, copied back out of Notepad, is intact. Both texts fit
  one chunk.
- #307 sent a chunked client message (a 2018-byte `rdpdr` Client Name, without SHOW_PROTOCOL).
  It did not end the session, but nothing the server sends depended on it. A chunked rdpdr
  message the server has to read was first sent in #338, and was lost *with* the flag.

**Measured against the WS2019 test VM (#323, 2026-09-23):**

- **A multi-chunk message is received live.** Print Screen lists `8` (`CF_DIB`) and `17`
  (`CF_DIBV5`). The `CF_DIB` response is one 4,096,060-byte message, about 2,561 chunks at the
  server's 1600-byte chunk size (computed, not counted). It is a 1280×800 32 bpp `BI_BITFIELDS`
  DIB and matches the framebuffer pixel for pixel. The match holds at 16 bpp: this session
  negotiates RGB565. 1,018,462 of the 1,024,000 pixels also match at 32 bpp; the rest differ
  only below the 5-6-5 bits.
- **A multi-chunk message is sent live.** The host's 196,656-byte `CF_DIB` (a 256×256 24 bpp
  gradient, 123 chunks, every chunk flagged) is pasted into Paint. Paint's copy comes back
  pixel for pixel as a 200,712-byte message listing `49156` ("Native"), `3`
  (`CF_METAFILEPICT`), `8` and `17`.
- Under a 1 MiB cap the Print Screen response is dropped and reported, and the session goes
  on. With the cap back at 64 MiB, a second Print Screen arrives whole.

**Measured against the WS2019 test VM (#324, 2026-09-23):**

- `Set-Clipboard -Path` with two files is announced **twice**, as `49315`
  ("FileGroupDescriptorW"), `49264` ("FileContents") and `49320` ("Preferred DropEffect").
  An empty list comes first.
  - While the helper locked on every announcement, a request sent on the first announcement
    came back as a failure, in the one run that tried it.
  - With the lock taken by `request_file_list`, a request on the first announcement is
    answered, 3 of 3 runs.
  - Why the first shape failed is not proven: the announcement arriving twice, and a lock
    already on the first one, are the two candidates. Hosts need no settle wait either way.
- The file list holds both files in the order given. Each descriptor has flags `0x4064`
  (`FD_ATTRIBUTES | FD_WRITESTIME | FD_FILESIZE | FD_SHOWPROGRESSUI`), attributes `0x20` and
  the true size. The names are bare, as `CB_FILECLIP_NO_FILE_PATHS` asks.
- **The File Contents Response carries four zero bytes after `dataLen`.** This is what
  falsified the exact-length rule above.
- `small.txt` (12 bytes) and a 300,000-byte `big.bin`, fetched in 65,536-byte ranges, arrive
  byte-exact. The server then copies text (announced as an empty list, then the text list
  twice), and the rest of `big.bin` still arrives under the lock. **Without the lock, the
  first request after that copy gets no answer in 60 s**: not a failure, silence.

**Measured against the WS2019 test VM (#325, 2026-09-28):**

- **The server locks every host announcement and unlocks the one before.** Lock `clipDataId` 0
  arrives right after the host's Format List naming `FileGroupDescriptorW`, then a Format Data
  Request for it. Each later announcement, files or text, gets the next lock and at once an
  Unlock of the previous one, so the ids alternate 0 and 1 and at most two are held; a text
  announcement's lock pins nothing, and its Unlock of the last file lock releases that list
  (`FilesReleased`), measured over three unpasted file announcements and one text one. During
  a paste the previous lock is kept until the paste ends. So `MAX_SERVER_LOCKS` is not reached
  against this server.
- `FileGroupDescriptorW` alone is enough. The server's clipboard then offers
  `FileGroupDescriptorW` (plus `CanIncludeInClipboardHistory` and `CanUploadToCloudClipboard`),
  and the shell pastes from it. FreeRDP also announces only that format.
- A shell paste (`Shell.Application` `InvokeVerb('Paste')` into a folder) asks, per file, for
  the size and then 262,144-byte ranges, every request under `clipDataId` 0. `small.txt` (12
  bytes) and a 300,000-byte `big.bin` land byte-exact, checked on the server against the
  pattern it regenerates itself.
- The host copies other files right after serving `big.bin`'s first range. The second range
  still comes under lock 0 and is served from the first list. After the paste the server
  sends Unlock 0, because the host announced again (#332), and the first list is released.
  4 of 4 runs, after the adapter's flush fix.
- Test harness, not protocol: the one run whose script did not touch
  `[Windows.Forms.Clipboard]::GetDataObject()` before pasting sent no File Contents Request at
  all; every run that touched it did. One run proves nothing, so the harness keeps the step.
- Before the adapter flushed its writes, the transfer stopped after the 262,156-byte range
  response whenever nothing followed it; the measurements and the cause are in
  [adapter-drive-loop](adapter-drive-loop.md).

**Measured against the WS2019 test VM (#332, 2026-09-28):**

- **A lock this side holds on the server's files survives the host announcing its own.** The
  host locks the server's copied files with `request_file_list` (lock 1) and fetches
  `small.txt`, then announces `small.txt` and a 300,000-byte `big.bin` of its own with lock 1
  still held. The server locks that announcement (Lock 0), asks for the list, and the shell
  pastes both files byte-exact, every one of the 5 requests under lock 0; its verdict copy
  arrives as text. `big.bin`'s first range is then still fetched under lock 1, and the host
  releases it. A later host text announcement gets Unlock 0, which releases the host's list
  (`FilesReleased`). 6 of 6 runs; the last step ran in 3. **Not covered:** a host text
  announcement with the lock held (IronRDP keeps its locks across one on purpose), and a fetch
  under lock 1 still in flight when the host announces.
- **With lock 1 unlocked before the announcement, the late fetch comes back as a failed
  response**, not silence, in the one run that tried it. That is what makes the fetch the
  observation.
- Lock 0 stays held after a paste until a later host announcement unlocks it. #325's "Unlock 0
  after the paste" came from the host's second announcement during the paste: Lock 1 arrived
  with it and Unlock 0 once the paste ended. With no paste in progress, the text
  announcement's Unlock 0 came first, and the one run that caught its Lock saw id 0 again.
- **That Unlock 0 and the script's verdict copy are unordered** (#343, 2026-09-29). The verdict
  comes from `Set-Clipboard`, the Unlock from the shell paste ending, and the verdict arrived
  first in 2 of 6 runs, and the test saw the release at most 0.35 ms after the verdict. The
  #325 test cancelled the session on the verdict, so whenever the verdict won the Unlock could
  be dropped with the session (2 of 4 runs while #338 was worked); it now waits for
  `FilesReleased` on the first list, up to 30 s after the verdict, before it lets go. 6 of 6
  runs passed that way.

## Cross-cutting invariants

- [What we advertise, we must implement](../invariant/what-we-advertise-we-must-implement.md)
  — this territory enforces it twice: a compressed SVC chunk is a typed error because
  `VCCAPS_NO_COMPR` never advertised compression, and a compressed DVC data PDU is one because
  the drdynvc version answered never reaches 3 (#287).
- [Untrusted decode never panics](../invariant/untrusted-decode-never-panics.md) —
  chunk reassembly is attacker-controlled length arithmetic.
- [Freed memory holds no secret](../invariant/freed-memory-holds-no-secret.md) — a host dynamic
  channel's message, in the reassemblies on the way in and the PDUs, chunks and frames on the way out.

## Blast radius

- [EGFX graphics pipeline](egfx-graphics-pipeline.md) — the largest DVC consumer;
  its stream arrives through this layer.
- [Session loop & PDU dispatch](session-loop-dispatch.md) — dispatches channel
  traffic and emits `DisplayControlReady`.
- [MCS / GCC channel setup](mcs-gcc-channel-setup.md) — static channel IDs and the
  `drdynvc` channel come from there.
- [Capability exchange & activation](capability-exchange-activation.md) —
  `VirtualChannelCapabilitySet` bounds chunk size and compression.
- [Device redirection](device-redirection.md) — the `rdpdr` helper rides the static channel
  seam, and follows the clipboard helper's shape.
- [Audio output](audio-output.md) — the first helper on the host dynamic channel seam.
- [Audio input](audio-input.md) — the first helper that sends on the seam unprompted: a
  Data PDU for every packet the host's samples fill.
- [Location redirection](location-redirection.md) — the location helper on the same seam.
- [WebAuthn redirection](webauthn-redirection.md) — the first helper on the seam that serves several
  openings of its channel at once.
- [Easy Print](easy-print.md) — a channel for each redirected printer, all of one name, open at once.

## Known holes / open

- **These redirection features are unopened channels**: RemoteApp (#14),
  multitouch (#15), video (#17), camera (#19). The transport exists; the consumers do not. Drives
  have been redirected since #336–#340, printers since #783 and serial and parallel ports since #422
  (smartcards and USB have not), audio output plays since #386, and audio input records on the Windows 11 VM since
  #404; the client's location is sent since #20, and WebAuthn requests reach the host since #746.
  The clipboard (#10) moves text since #322, images since #323, server files to the host since
  #324, and host files to the server since #325.
- ~~Static channel 1004 traffic is ignored by the session loop with no record of what
  it contains.~~ **Closed in #307**: 1004 is `cliprdr`, and a granted channel's messages
  now reach the host. The multi-chunk live proofs it left open closed in #323.
- DVC compressed data (drdynvc version 3) is not implemented and not offered — see the
  design-model bullet for when that changes.
- SVC compression (`VirtualChannelCapabilitySet`'s compression flags) is not
  implemented.
- **The server's `VCChunkSize` is decoded and not used**: chunks always carry 1,600 data bytes,
  the size `[MS-RDPBCGR]` 2.2.7.1.10 says the server's value MUST be at least, so a larger
  value only goes unused. Recorded rather than filed at the maintainer's call (2026-10-08).
- **A host dynamic channel has no host-set message cap and no drop path** (#385): a message over
  the manager's fixed 4 MiB ends the session as a transport error (ADR-0014), where a host static
  channel's is skipped and reported (`ChannelMessageDropped`, #323). Audio blocks are far below
  it; the first host dynamic channel to carry large messages (camera, #19) meets it. Recorded
  rather than built, at the maintainer's call (2026-10-06).
- ~~**A multi-chunk `drdynvc` message we send has never been proven live**~~ — it is since
  #404: audio input's 1,765-byte Data PDUs go as a Data First and a Data PDU, and the Windows 11
  server records them. It took the SVC chunk fix above; Server 2019 was never sent one.
- ~~**A host dynamic channel send has not been proven live**~~ (#385) — it is since #386: on
  `AUDIO_PLAYBACK_DVC` the server answers the host's Client Audio Formats with Training PDUs and
  then audio, and takes every Wave Confirm ([Audio output](audio-output.md)). A host
  `close_dynamic_channel` is still proven by unit tests only.
