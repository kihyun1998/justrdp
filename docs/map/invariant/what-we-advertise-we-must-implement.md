# What we advertise, we must implement

## The fact

**An advertised capability is a promise, and the protocol lets the server hold us to it.**
Every capability this client sends — a graphics capability version, a Confirm Active capability
set, a virtual-channel capability flag — tells the server which messages it may now use. The
server then uses them, and a client that advertised something it does not handle does not get
an error: it gets traffic it silently drops.

The measured case (#271, 2026-09-02). `[MS-RDPEGFX]` 1.5.1 makes three graphics capability
versions a **MUST** to process `RDPGFX_MAP_SURFACE_TO_SCALED_OUTPUT_PDU`:

> Clients that advertise the RDPGFX_CAPSET_VERSION107 … capability set (sans the
> RDPGFX_CAPS_FLAG_SCALEDMAP_DISABLE (0x00000080) flag), the RDPGFX_CAPSET_VERSION105 …
> capability set, or the RDPGFX_CAPSET_VERSION106 … capability set MUST be capable of
> processing the following messages: RDPGFX_MAP_SURFACE_TO_SCALED_OUTPUT_PDU …

Advertised against the test VM, all of it looked healthy:

| advertised ladder | confirmed | frames painted |
|---|---|---|
| through `CAPVERSION_106` | `0x000A0600` (10.6) | **0** |
| stopping at `CAPVERSION_104` | `0x000A0400` (10.4) | 110 |

At 10.6 the server mapped the surface with the *scaled* command, the client skipped it as
unknown, the surface was therefore never mapped to an output, and **every tile decoded
correctly into a surface nobody could see**. The session stayed up, the channel stayed open,
`StartFrame`/`EndFrame` kept bracketing, and nothing anywhere returned an error. Two capability
sets were the whole difference between a desktop and a black screen.

## Why it is cross-cutting

It is a property of **every negotiation this client participates in**, not of the graphics
channel. The same shape exists wherever justrdp declares something to a server:

- the Client Core Data early capability flags, which decide whether a whole channel exists
- the Confirm Active capability sets, which decide which orders and surface commands may arrive
- the dynamic-channel capability flags — `VCCAPS_NO_COMPR` says *do not compress*, and the
  DVC layer rejects a compressed chunk on exactly that ground — and the drdynvc version, whose
  only addition at 3 is compressed data (#287)
- the graphics capability version ladder

And it is the **conformance** half of a coin whose evidence half is already recorded:
[capture coverage follows what we advertise](capture-coverage-follows-what-we-advertise.md)
says the advertised config bounds what a capture can *show* us. This says the same
advertisement bounds what we may *refuse to handle*. One is about what we can learn, the other
about what we owe; both start at the same bytes.

## Territories it holds in

- [EGFX graphics pipeline](../territory/egfx-graphics-pipeline.md) — the worked instance: the
  capability version ladder and the scaled map-surface obligation.
- [Capability exchange & activation](../territory/capability-exchange-activation.md) — where
  the Confirm Active capability sets are built, and the general form of the rule.
- [Session loop & PDU dispatch](../territory/session-loop-dispatch.md) — the `pduType2`
  catch-all is where an advertised-for message goes unhandled without an error; the Play Sound
  PDU the default Sound set invites sat in it until #354.
- [Audio output](../territory/audio-output.md) — the client format list names only formats
  the core decodes, version 8 promises Wave2, and volume control is advertised only when the
  host takes Volume PDUs (#386).
- [Audio input](../territory/audio-input.md) — the client format list names only formats the
  core encodes, and version 2 promises only that Format Change PDUs are taken (#401).
- [Device redirection](../territory/device-redirection.md) — `extendedPDU`'s User Logged On
  bit is what makes the server send it, and so what makes drives be announced (#336); the
  Printer set promises print jobs, which reach the host (#783), and the Port set a port's requests,
  which do too (#422).
- [Easy Print](../territory/easy-print.md) — a printer announced as taking XPS promises answers on two
  dynamic channels, so the announcement is refused unless both are registered (#784).
- [Virtual channels](../territory/virtual-channels.md) — `VCCAPS_NO_COMPR`, the dynamic
  channel capability exchange, and the clipboard's `generalFlags` and initial Format List
  (#321): a format announced is a Format Data Request the server may send.
- [MCS / GCC channel setup](../territory/mcs-gcc-channel-setup.md) — the early capability
  flags, where advertising `SUPPORT_DYN_VC_GFX_PROTOCOL` is what makes EGFX exist at all.
- [Server redirection](../territory/server-redirection.md) — the Client Cluster Data's
  `REDIRECTION_SUPPORTED` and version invite the Server Redirection PDU (#745, #820).
- [Pointer & cursor](../territory/pointer-cursor.md) — the Large Pointer set's 384×384 flag invites
  the Fast-Path Large Pointer Update (#767).
- [Drawing orders](../territory/drawing-orders.md) — a Revision 2 bitmap cache obliges MemBlt
  and Mem3Blt both (#460).
- [RD Gateway](../territory/rd-gateway.md) — the tunnel create's `capsFlags` is the idle
  timeout, consent signing and service messages, where `mstsc.exe` sends all six capabilities: a
  consent message is handed to the host, and the sequence waits for its answer; a service message is
  handed to the host and nothing waits (#817). The idle timeout was advertised while #613 was written
  and taken out by its review, since the timer it promises is the client's and none ran; #818
  advertises it with the timer. Reauthentication is advertised only where the host says it answers the
  requests (#819), since the second sign-in it promises is the host's.

## What a violation looks like

**A capability advertised because it is newer, higher, or "more complete", with no check that
the client handles what it gates.** The tell is an advertisement chosen by version ordering
rather than by capability:

1. **"Advertise up to whatever the server will confirm."** This is the phrasing #271 was filed
   with, and following it is what produced the black screen — the server confirms the highest
   thing offered, and the highest thing offered was the one we could not honour.
2. **An unknown-command branch that only logs.** Skipping a message a server was *told* it
   could send is not tolerance, it is a broken promise with the evidence discarded. The
   tolerant-receive posture ([ADR-0009](../../adr/0009-tolerant-negotiation-posture.md)) covers
   messages we never invited; it does not cover ones we advertised for.
3. **A capability flag set from a constant table with no consumer.** If nothing in the codebase
   reads the state a flag turns on, the flag is a promise with no implementation behind it —
   the sibling shape of
   [a decoded field with no reader](a-decoded-field-with-no-reader-is-an-unstated-decision.md),
   one direction out.

## Discovery history

- **#271** — the EGFX capability ladder. Filed as *"we are behind on caps versions"*; the
  measurement falsified that framing. Extending the ladder to what the server would confirm
  produced zero frames, and the fix was to choose the ladder by **which obligations the client
  can discharge**: 10.5 and 10.6 have no opt-out for the scaling obligation, 10.7 has one
  (`SCALEDMAP_DISABLE`), and everything at 10.4 and below has none to decline.
- **The references disagree on the same MUST**, which is what makes this a rule rather than a
  preference: FreeRDP compiles 10.5/10.6 out entirely without an image scaler, while
  `ironrdp-egfx` advertises them and discharges the obligation by accepting the command and
  recording the mapping. Both are conforming. What is *not* conforming is advertising them and
  skipping it.
- **#253** was the same fact one layer down: a Share Data header field whose "must be 0"
  rested on our never advertising compression, unverified at the boundary, where the DVC layer
  rejected the identical violation. Closed — `ShareDataHeader::decode` refused
  `PACKET_COMPRESSED`, the same answer fast-path and the SVC layer gave. **#454** turned the
  refusal into an obligation discharged: the host may advertise MPPC 8K/64K, the session
  decompresses both; #456 added XCRUSH (type 3) and #455 NCRUSH (type 2). Every other type
  stays refused at the advertisement (`advertise.rs`, a value check, since type 3 shares type
  2's bit)
  and as `BulkError::UnsupportedType` on the wire.
- **#287** — the drdynvc capabilities version, one layer below #271 and the same shape: answered
  as 3, whose only obligation is decompressing Cmd 6/7, while those commands were skipped. It had
  been raised from 1 to 3 on a recorded server refusal of 1 that a 2026-09-15 control run no
  longer reproduced, so nothing but version ordering held it at 3 (violation #1 above). Now
  answered as 2, with Cmd 6/7 refused — see [virtual channels](../territory/virtual-channels.md).

- **#273** — the ladder became the host's to narrow (ADR-0015), and the rule moved with it: the
  host picks from `HONOURED_VERSIONS` and is **refused**, not silently trimmed, outside it; the
  per-version flags stay derived in the core. The same change found the rule's other direction —
  a confirmed 10.3 imposes a 16 MB cache (3.3.1.4) the budget had never read.
- **#296** — the same ladder, missed by #271's own derivation. 10.1 carried no 1.5.1 obligation and
  went in, but 1.7 has it imply AVC444v2, and its reserved bytes cannot carry `AVC_DISABLED`. The
  obligation lived in the **overview**, not in the section listing obligations, and ordering hid it:
  no server picks 10.1 while 10.2+ sit beside it. Now left out.

- **#745** — the Client Cluster Data's `REDIRECTION_SUPPORTED` and redirection version, which
  mstsc sets on every connect, advertise the Server Redirection PDU (`[MS-RDPBCGR]` 2.2.1.3.5),
  which the core did not take, so `advertise::check` refused both. Since #820 the core decodes the PDU
  and ends the connection with it, and both pass, the version only beside the flag; see
  [Server redirection](../territory/server-redirection.md). `REDIRECTED_SMARTCARD` stays refused.

- **#354** — the default Sound set's `SOUND_FLAG_BEEPS`, whose 2.2.7.1.11 obligation is the
  Play Sound PDU, which the session skipped. Now decoded and surfaced as
  `SessionOutput::PlaySound`. Unlike #271 the violation was latent against the test VM: product
  note <45> routes every Windows 7+ beep through audio redirection, and the VM sent no Play Sound
  to four beep sources. The obligation is still the client's for any server that does send it,
  so the proof is unit-level; see [session loop](../territory/session-loop-dispatch.md).

- **#357** — the rule became a gate. The connect layer still sends the host's advertisement
  verbatim, but `ConnectStateMachine::new` refuses any early bit, Client Info flag, channel
  option or capability set whose traffic the core skips or rejects, and any set it cannot read.
  The classification is the table in [capability exchange](../territory/capability-exchange-activation.md),
  each row derived from the spec and the dispatch that would receive the traffic. The same pass
  found the default's `DYNVC_GFX` obligation to support auto-detect unmet. #770 and #771 met it, and
  `NETCHAR_AUTODETECT` moved to that table's honoured column only when its last request had an
  answer. #773 measured what the obligation guards: an EGFX desktop whose RTT requests go unanswered
  stops painting ([MCS / GCC channel setup](../territory/mcs-gcc-channel-setup.md)).

- **#150** — the allow-list grew by three sets at once (Surface Commands, Multifragment Update,
  NSCodec in Bitmap Codecs), each row naming what it invites: Set Surface Bits, reassembled
  updates up to `MaxRequestSize`, and NSCodec streams within the advertised properties. Frame
  Markers and Stream Surface Bits stay refused, the first because the session drops it and the
  second because its destination bounds mean something the session does not read. It also found the rule's **other direction**, on the server's side: an advertisement
  the client can honour may still be one the *server* cannot use alone. Advertising Surface
  Commands and NSCodec without a Multifragment Update set made this VM close the session with Set
  Error Info `0x112F` before any surface bits, so the Multifragment set went into the defaults as a
  condition of the other two rather than as a feature of its own.

- **#460** — the first drawing orders, and the obligation sat in the *other* set's text again.
  The census showed MemBlt and Cache Bitmap (Revision 2) only, and the slice was filed as
  exactly that; `[MS-RDPBCGR]` 2.2.7.1.4.2, the cache set's own section, says a client MUST
  support MemBlt **and Mem3Blt** to receive Cache Bitmap (Revision 2). Zero Mem3Blt in the
  census did not discharge it, so the slice took the brush path and `check_orders` refuses a
  cache without both blits. Same shape as #296: the traffic seen is not the traffic owed.

- **#590** — colour depth, in the GCC fields and the Bitmap set. A 4 bpp request reached the wire,
  and what a server sent back was refused mid-session. The allow-list is the depths
  `color::bytes_per_pixel` takes, which does not make each one a depth every path takes:
  [the pointer path](../territory/pointer-cursor.md) refuses 15 bpp.

## Where it will recur

**Whenever a capability, flag, version or feature bit is added to something this client
sends.** The test is one question, asked before the advertisement lands:

> Which messages does this let the server send that it could not send before, and does this
> client handle every one of them?

Concretely:

- Adding a capability set, a capability flag, or a version to any advertised list **names the
  messages it gates** — searched across the whole specification, overview included, since #296's
  obligation sat in 1.7 rather than beside the version's own definition — in the same change,
  and either implements them or does not advertise it.
- A branch that skips an unknown message **states whether the message was invited**. A skip on
  the receive path is tolerance; a skip on something we advertised for is a defect that
  produces no error.
- Proving it needs a **behavioural** assertion, not a handshake one. Every check on the
  capability exchange itself passed in the measured case above; what failed was the frame
  count. Assert what the negotiation was *for*.
