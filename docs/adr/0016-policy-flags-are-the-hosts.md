# 0016 — The host owns policy flags; the core owns implementation flags and refuses what it cannot honour

- Status: Accepted (issue #352)
- Date: 2026-09-29
- Kind: **judgement**. The maintainer chose between the options below, each with its
  consequences listed. A better derivation does not reopen it; the maintainer does.

## Context

`GLOSSARY.md` (then `CONTEXT.md`) and `CLAUDE.md` said the host owns **every RDP feature flag**. The repo held three
models:

- The connect layer passes the host's early capability bits, `INFO_*` flags and Confirm Active
  sets to the wire verbatim.
- EGFX lets the host narrow the versions, and the core derives the flags and refuses what it
  cannot honour ([ADR-0015](0015-host-chosen-egfx-capabilities.md)).
- The channel helpers fix their flags in the core: cliprdr's `ADVERTISED_FLAGS`, and rdpdr's
  `ioCode1`, `extendedPDU` and `extraFlags1`.

An inventory (#352, 2026-09-29) classified every flag the client sends. Only one channel flag
carries policy: `CB_STREAM_FILECLIP_ENABLED`. A host can refuse file transfer by action, but the
server then still offers a paste that fails. The Monitor Layout's scale factor and orientation
are also fixed in the core, although only the host knows its display.

The verbatim connect layer lets a host advertise messages the core drops or rejects. At least
seven bits do this (STATUS_INFO, HEART_BEAT, `INFO_COMPRESSION` and others). The default Sound
set's `SOUND_BEEPS_FLAG` already did, since Play Sound PDUs were skipped. That breaks
[what we advertise, we must implement](../map/invariant/what-we-advertise-we-must-implement.md),
the class #271 measured as a black screen.

Prior art splits:

- FreeRDP hard-codes its cliprdr and rdpdr flags. It applies clipboard policy
  (`ClipboardFeatureMask`) by refusing requests, and leaves file transfer advertised.
- IronRDP lets the application choose cliprdr's four file flags (`CliprdrBackend::client_capabilities`)
  and hard-codes rdpdr's General set.

## Decision

1. **A policy flag is the host's**: a flag or value a host may legitimately want different for
   its own reasons, such as resources, security, display or whether a feature is on at all.
   **An implementation flag is the core's**: it only tells the server what the core handles, and
   a host honours it by doing nothing different. The host holds policy at the seam it already
   has, by what it announces and how it answers. Where only the flag can stop the server
   offering something that then fails, the flag itself is the host's.
2. **Of the channel flags, `CB_STREAM_FILECLIP_ENABLED` is a policy flag**, so the clipboard
   helper takes it from the host. So are the Monitor Layout's scale factor and orientation.
   `CB_HUGE_FILE_SUPPORT_ENABLED`, accepting Display Control, the EGFX queue depth and every
   rdpdr General bit (including `ENABLE_ASYNCIO`, #349) are implementation flags.
3. **The connect layer stays verbatim, and the core refuses what it cannot honour.** Before a
   connection starts, a bit, flag or capability set whose server traffic the core would drop or
   reject is a typed error. That includes a capability set the core cannot read, since it cannot
   judge that set. The honoured set is an allow-list that grows as the core implements more, as
   ADR-0015's does.
4. **The core implements what its defaults advertise.** `SOUND_BEEPS_FLAG` stays in the default,
   and the Play Sound PDU reaches the host as an event. Whether it sounds is the host's call.

### Options shown to the maintainer

- **Narrow the rule, and keep every channel flag in the core.** Rejected: file transfer would
  stay advertised when the host has turned it off, so the server offers a paste that fails.
- **Widen the practice: every channel flag host-chosen, ADR-0015's shape.** Rejected: it hands
  the host implementation facts it can only get wrong, and neither reference does it for rdpdr.
- **Connect layer: keep verbatim and document the honourable bits, or move it to ADR-0015's
  derived shape.** Rejected, the first because it leaves the black-screen class open and the
  second because it removes the anti-hardcode contract that motivated the rebuild.

Two points were not put to the maintainer, and are recorded as derivations. First, refusing a
capability set the core cannot read follows from Decision 3's rule, since an unread set cannot
be judged honourable. Second, the maintainer answered "choose the option that does it
properly" in place of a separate question.

### What this decision did not cover

- The API shape of each slice (the clipboard option, the monitor layout values, the refusal
  error type) is left to the slice, which derives it.
- A server's flags are still intersected with ours, as before. This decision governs only what
  the client offers.

## Amendment (2026-10-01, #354): Decision 4 re-tested on what it was not shown

Decision 4 was decided without `[MS-RDPBCGR]` product note <45>: Windows 7 / Server 2008 R2 and
later never send the Play Sound PDU, and send beeps through audio redirection. #354 measured the
same on the test VM (0 Play Sound PDUs for four beep sources). Shown that, the maintainer kept
`SOUND_FLAG_BEEPS` in the default and the Play Sound event, whose acceptance is proven by unit
tests rather than by the VM. This is a judgement, like the rest of this record.

## Amendment (2026-12-21, #764): the desktop size and DPI tail come from the Monitor Layout

Decision 3 keeps the connect layer verbatim. From #764 three Client Core Data fields are not: the
connect derives `desktopWidth` and `desktopHeight` from the host's Monitor Layout, as the Virtual
Desktop that encloses every monitor, and the DPI tail from its primary monitor. They stay the
host's policy, given once as the layout rather than twice, since a desktop size and a DPI tail
written apart from the monitors could disagree with the Client Monitor Data sent beside them. The
host's Client Core Data, `ConnectConfig::core`, is a `ClientCoreConfig` that has no such fields,
nor `serverSelectedProtocol`, which echoes the negotiation; the connect builds the Client Core Data
from it, so the Monitor Layout is the only source of the three.

A layout with one meaning is corrected rather than refused: a primary monitor away from the origin
moves every monitor so it is at (0, 0), as `[MS-RDPBCGR]` 2.2.1.3.6.1 measures them and FreeRDP
writes them. A layout with no single meaning, or one the server would refuse, is refused before
anything is sent, as Decision 3 refuses a flag it cannot honour. *(Since #775, 2026-12-22, so is a
layout of several monitors whose Virtual Desktop is past the session's `MAX_DESKTOP_DIM`, by the
maintainer's decision: WS2019 answered such a connect with that size, which the session could not
hold.)*

The maintainer decided this amendment, that the three fields leave the host's configuration
rather than be overwritten in it, and that the monitor blocks go only to a server whose
`RDP_NEG_RSP` sets `EXTENDED_CLIENT_DATA_SUPPORTED`, failing the connect rather than falling back
to one spanned monitor. Which layouts count as correctable and which as refused was derived from
the specification and FreeRDP, and is recorded in
[MCS / GCC channel setup](../map/territory/mcs-gcc-channel-setup.md).
