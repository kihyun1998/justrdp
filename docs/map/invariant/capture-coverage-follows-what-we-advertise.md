# Capture coverage follows what we advertise

## The fact

A real-server capture shows the paths the server chose to exercise, and **what the server
chooses is a function of what this client advertised**. A corpus is therefore evidence about a
*pair* — this server **and** that client config — never about the server alone.

The measured case (#194, 2026-08-13): the Client Core Data `connectionType`
([MS-RDPBCGR] 2.2.1.3.2) is only a hint, and the test VM takes it literally.

| advertised `connectionType` | payloads | TILE_FIRST | TILE_UPGRADE | quality values |
|---|---|---|---|---|
| `0x06` LAN | 1 | 1–8 | **0** | `{255}` |
| `0x01` MODEM | 52 | 2943 | **3250** | `{0, 255}` |

Same VM, same link, same 75-second window. On `LAN` the server has bandwidth to spare, sends
`TILE_FIRST` at the `0xFF` full-quality sentinel, and never refines — so **no SRL byte exists
anywhere on the wire**, and an entire entropy layer is invisible to the capture. One field in
the connect sequence decided whether a whole codec stage could be observed at all.

## Why it is cross-cutting

It is a property of *how this project gets evidence*, not of any codec. Every corpus, every
`#[ignore]`d VM test and every capability probe reaches the server through a connect sequence
this client controls, so each one inherits the limit. It also crosses from code into process:
it is the difference between "the server does not do X" (a claim about the server) and "we did
not see X" (a claim about the run), and only the second one is ever earned.

It is the sharper sibling of *"one VM is one server"*. That warns the cap set bounds coverage —
something the **server** decides. This says the **client's own advertised config** bounds it
too, which is the half a tester can change, and therefore the half that is worth checking before
concluding anything is absent.

## Territories it holds in

- [Verification harness](../territory/verification-harness.md) — every corpus and VM test is
  gathered this way; the limit bounds what all of them can claim.
- [Bitmap codecs](../territory/bitmap-codecs.md) — corpus-derived tolerances are only as broad
  as the traffic the capture provoked.
- [EGFX graphics pipeline](../territory/egfx-graphics-pipeline.md) — the Progressive quality
  ladder is the worked instance.
- [Capability exchange & activation](../territory/capability-exchange-activation.md) — where the
  advertised config is built, and therefore where the coverage is decided.
- [Logon & Save Session Info](../territory/logon-session-info.md) — the auto-reconnect cookie was
  absent from every justrdp logon and present for FreeRDP; the gate turned out to be one bit of
  the General capability set, `AUTORECONNECT_SUPPORTED` (#306: 0 of 19 logons without it, 16 of
  16 with it). Logon Info V1, Plain Notify and an undefined type remain unobserved rather than
  absent. Added by #304, which is also when this territory got its first fixture.
- [Input & platform scancode tables](../territory/input-scancodes.md) — #305 recorded that the
  VM never sends Set Keyboard Indicators, after five justrdp runs; one FreeRDP session received
  one.
- [Drawing orders](../territory/drawing-orders.md) — #22's census had to run through FreeRDP,
  because justrdp refused every order advertisement, and it found the gate somewhere other than
  where the epic looked: this server enters order mode on a bitmap cache advertisement, not on
  `orderSupport`. "Orders are not observed" in the epic's text was the advertisement speaking.

- [MCS / GCC channel setup](../territory/mcs-gcc-channel-setup.md) — no RTT request came until the
  Connect-Initial carried the Multitransport block, with no transport named in it (#770).

## What a violation looks like

A negative result promoted into a fact about the server, with no mention of the config that
produced it:

1. **"The VM never sends X."** Recorded from one capture, under one advertised config, and then
   built on. #194 came within one commit of concluding that this server never sends
   `TILE_UPGRADE` — and of hand-deriving an entropy layer that real traffic could in fact have
   supplied, had the client asked differently.
2. **A corpus README that lists what a fixture contains but not what was advertised to get it.**
   The fixture then cannot be reproduced, and the absences in it cannot be interpreted: a
   missing tile type reads identically whether the server cannot send it or was never given a
   reason to.

The tell for both is an absence with no config beside it. *"Unconfirmed ≠ absent"* is the
general rule; this is the specific mechanism by which the
confusion arises here.

## Discovery history

- **#193** — added the WireToSurface2 capture chokepoint. Its harness connected and waited under
  the default `LAN` config and captured a single payload per run; the thinness read as "the
  desktop was static", which was true and not the whole reason.
- **#194** — swept `connectionType` and found the ladder. The corpus that gates Progressive
  (`justrdp-codecs/tests/fixtures/progressive/`) exists because of this, and its README records
  the advertised config as provenance.
- Memory `vm_advertised_graphics_caps` records the server-side half of the same limit.
- **#305** — committed the exact shape item 1 above warns against: *"this WS2019 VM never sends
  0x29"*, from five justrdp runs, into a territory note and an epic comment. Connecting FreeRDP
  to the same VM refuted it in one session, and refuted #306's *"no cookie on this VM"* in the
  same log. What was missing was not a sweep of our own fields but a second client.
- **#306** — found the cookie's gate by diffing the second client's wire bytes against ours
  (FreeRDP's `/dump:record` records PDUs before TLS), then A/B-testing the one field that
  differed. Matching its Client Info flags first changed nothing; the capability set did.
- **#150** — the server-side half, and it lies in both directions. The VM's Demand Active had
  offered Surface Commands and NSCodec since July, which was recorded as a proof path; the server
  sent no Surface Bits to justrdp or FreeRDP while its colour-depth policy capped legacy sessions
  at 16 bpp. Once the policy allowed 32, advertising NSCodec moved *every* legacy-graphics session
  from bitmap updates to NSCodec surface bits, so the bitmap differential test now strips the two
  capability sets to keep its subject. What a server advertises bounds what it may send; what it
  sends also depends on state no capability set reports.
- **#554** — `bitmap-codecs.md` recorded that the VM never emits RemoteFX (`CODECID_CAVIDEO`).
  It sends 162 in one session to an EGFX advertisement of 8 and 8.1 with `THINCLIENT`, and none
  to the default one, which was the only one asked. The same issue found the depth half from
  the server side: no advertisement gets 24 bpp bitmaps from either VM, because each server's
  configuration answers 24 with 32 or 16, and FreeRDP was told the same.

- **#770** — justrdp asked for network detection and both VMs sent it no RTT request, while FreeRDP
  got them on every connect. The sweep over flags, capability sets and channels missed the gate
  because FreeRDP's `-multitransport` was taken to leave the Multitransport block out; it only sets
  its flags to 0. Compare the second client's wire bytes, not the names of its switches. The note
  first said both VMs do with the block, from connects with EGFX alone; without EGFX WS2019 sent none.

## Where it will recur

**Whenever a claim rests on something a capture did *not* contain.** The test is one question,
asked before recording an absence:

> What did the client advertise on the run that did not show it, and is there a value of that
> field which would have?

Concretely:

- A capture harness **records the advertised config in the fixture's provenance**, and prefers
  the setting that provokes the widest behaviour over the one that mirrors production. The
  Progressive harness takes `JUSTRDP_CAPTURE_CONNECTION_TYPE` for exactly that reason.
- Before concluding a server lacks a behaviour, **sweep the field that gates it** — connection
  type, performance flags, the advertised capability set, the early capability flags.
- A corpus README states **what it does not contain**, next to the config it was captured under,
  so a later reader can tell a real absence from an unprovoked one.
- **Before sweeping, connect FreeRDP to the same server** (procedure in
  [Verification harness](../territory/verification-harness.md) §Reference behaviour). If it
  receives X, the absence is ours and the sweep has a target; if it does not either, the
  absence is at least not specific to this client.
