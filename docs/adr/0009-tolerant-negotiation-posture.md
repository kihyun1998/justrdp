# 0009 — Negotiation posture: tolerant of server self-inconsistency in rendering, strict on security integrity

- Status: Accepted — amended 2026-08-25 (#252), 2026-08-31 (#268), 2026-09-04, 2026-09-16 (#286), 2026-09-18 (#297), 2026-10-06 (#376), 2026-10-16 (#462, closed by #470), 2026-11-03 (#576) and 2026-11-06 (#598); see the Amendments below
- Date: 2026-07-03
- Closes issue #101

## Context

Real RDP servers advertise capability and drawing-order sets they then violate, and misreport their own version (RDP 5.0–8.1 all report build "4"). The two mature reference clients sit at **opposite default postures**, which is itself the evidence that this needs a deliberate decision:

- **FreeRDP defaults strict, with an opt-in escape hatch.** An unadvertised order hits `check_order_activated` (`libfreerdp/core/orders.c:271`), which returns `FALSE` — a hard parse failure that aborts the connection — logging *"SERVER BUG: … not announced! Use /relax-order-checks to ignore"*. The `/relax-order-checks` flag (`client/common/cmdline.c:4982` → `FreeRDP_AllowUnanouncedOrdersFromServer`) downgrades the error to a warning-and-accept, but it defaults **OFF**. So a spec-literal FreeRDP drops otherwise-healthy sessions against xrdp / Server 2008 R2 unless the user opts out (issue #7216).
- **IronRDP defaults tolerant by construction** — it performs *no* cross-check of server updates against advertised capabilities. Unsupported/unadvertised orders and codecs are `warn!`-ed and skipped, the session continues (`ironrdp-session active_stage.rs:411` for MS-RDPEGDI orders; `fast_path.rs:479/528` for surface codecs). There is no relax knob because nothing is ever enforced. But this tolerance is **unbounded and silent**: `fast_path.rs:168` even swallows a malformed fast-path update's `InvalidField` decode error into `UpdateKind::None`, with a code comment admitting the "fragile logic … rationale not obvious".

Both are, notably, **tolerant on version misreporting**: FreeRDP takes `MIN(server, client)` and accepts even an unknown version (logged, not aborted — `libfreerdp/core/gcc.c:210`); IronRDP does no version gating on the graphics path.

justrdp already applies a **split posture** in code, without having named the principle:

- **Strict** where a mismatch is a security/integrity threat: the connect machine rejects a server that selects a security protocol we never advertised (`connect.rs`), rejects Standard RDP Security, rejects an unsolicited Channel Join Confirm, and the DVC layer rejects a compressed chunk when compression was never advertised (`dvc.rs`).
- **Tolerant** where a mismatch is a rendering-feature divergence: the ClearCodec decoder keeps real-server leniencies the spec and the ironrdp oracle reject (over-region RLEX clip, NSCodec subcodec) because the captured WS2019 corpus requires them (ADR-0007 amendment, #120/#121/#127). **The RLEX half is measured false (#587): see the #576 amendment. Over-fill is now refused (#643 amendment).**
- **Not yet exercised** for drawing orders — order decode is epic #22, so the advertised-but-violated-order problem has not bitten us yet. This ADR sets the posture *before* it does.

This mirrors the project's stated identity (`CLAUDE.md`): *derivation from the normative spec, proof from the oracle/real VM* — "스펙 ≠ 상호운용". We already accept that real servers diverge from spec; the open question is only where the tolerance lives and how it is bounded. justrdp takes **IronRDP's default-tolerant stance on rendering, but with the two bounds IronRDP lacks** (still-validate-the-bytes, always-observable) — neither FreeRDP's disconnect-by-default nor IronRDP's silent, unbounded swallow.

## Decision

Be **tolerant by default of a server's self-inconsistency in rendering features, and strict on security/protocol integrity.** The dividing line is the threat model, not the spec letter:

1. **Strict — reject — where a violation is an attack vector.** Protocol downgrade (an unadvertised or weaker security protocol), injection that breaks the connect/session state machine (unsolicited or out-of-order security-relevant PDUs), and unannounced compression/encoding that could smuggle bytes. These reject today; they keep rejecting. Trust failures and negotiation violations stay typed errors on their stage.

2. **Tolerant — accept-and-log — where a violation is a rendering-feature self-inconsistency.** A drawing order absent from the server's Order Capability Set, a capability the server under- or over-advertises, a misreported version. Do not drop the session: decode what actually arrives and continue.

3. **Leniency lives at the point of use, bounded by three invariants:**
   - **(a) The bytes are still fully validated.** Tolerance is about *which features are allowed to appear*, never about trusting their contents: bounds checks, typed errors, and the ADR-0008 no-panic contract hold unconditionally. A tolerated order with a malformed body is still a typed error, never an OOB or panic.
   - **(b) Every tolerance is observable.** Each accepted divergence is logged via `tracing` (a `rdp_interop`-targeted debug/warn record naming the advertised-vs-seen mismatch). Silent masking is forbidden — a tolerance you cannot see is indistinguishable from a bug.
   - **(c) Security integrity always wins.** Rule 1 is never relaxed by rule 2; no rendering-tolerance path can accept a downgrade or an injection.

4. **Tolerant is the default with no opt-out knob (initially).** Unlike FreeRDP's opt-in `/relax-order-checks`, justrdp treats tolerance as the *correct* behavior for rendering self-inconsistency, not a workaround — so there is no strict mode to select. A future `observe`/strict mode (surfacing divergences as errors for security research or conformance testing) may be added if a use case needs it, but is out of scope here.

## Consequences

- **The two cross-cutting hard-spots #101 lists are strict-side mechanism, not posture questions — and verification (before this ADR) shows both are already handled, so nothing is split out.** FreeRDP and IronRDP converge *exactly* on both (unlike the order-posture split above), confirming they are pure mechanism, not a decision — and justrdp already implements them the same way:
  - **HYBRID_EX Early User Authorization Result PDU** — already implemented and tested. The core reads it **only when HYBRID_EX is the *selected* protocol** (`connect.rs:495` → `Stage::EarlyUserAuth` / `Action::AwaitEarlyUserAuth`), as an unframed fixed 4-byte AUTHZ code (`AUTHZ_SUCCESS = 0x0000_0000`, `connect.rs:1173`; nonzero → `ConnectError::EarlyUserAuthDenied`), with the adapter's exact-4-byte read at `justrdp-tokio lib.rs:514`. Five unit tests cover granted / denied / unrecognized-or-truncated / HYBRID_EX-gating / unexpected-substage (`connect.rs:1445–2071`), and the real-VM connect exercises the live path (it requests `SSL|HYBRID|HYBRID_EX` and reaches session-active). This matches FreeRDP (`nego.c:314`/`nla.c:2189`) and IronRDP (`credssp.rs:220`) exactly.
  - **CredSSP version + public-key binding hash (CVE-2018-0886)** — owned by the `sspi` crate behind the **ADR-0002/0004 delegation boundary**, exactly as IronRDP does it (IronRDP implements none of this either — it delegates to the same `sspi-rs`: v6 client, 32-byte nonce, `check_peer_version` lock, `<5` echo / `>=5` SHA-256 binding hash with direction-specific magic strings). Our adapter drives `CredSspClient` (`justrdp-tokio lib.rs:27`); the connector's only obligation — reaching a completed CredSSP exchange with the negotiated version — is proven by the real-VM session-active round-trip. No justrdp-side work remains.

  So #101's "related hard-spots" were **stale** — both were solved before this ADR was written. This ADR records only the negotiation *posture*; no follow-up implementation issues are filed for them.
- **Order decode (#22) is built tolerant from day one** — accept-and-log unannounced orders rather than adding strictness later and then relaxing it.
- **Generalizes the ADR-0007 codec-tolerance precedent** from the codec layer to the negotiation layer: the corpus-required leniencies were the first instance of this principle; ADR-0009 names it. (The RLEX clip has since lost its corpus ground and been replaced by a refusal; see the #576 and #643 amendments.)
- **Risk: tolerance can mask a bug in our own decoder as "server inconsistency."** Mitigated by invariant (b) — every tolerance is logged — and by the differential/corpus tests that still assert byte-identity wherever an oracle or a captured stream exists. Tolerance widens *what we accept*, never *what we stop verifying*.

## Amendment (2026-08-25, #252): §1 and §2 are not a partition

Measured rather than argued. A wire field whose legal values `[MS-RDPBCGR]` fixes —
`Synchronize.messageType`, a server `Control.action` — is refused by both reference clients and
by us, and it falls in neither half: §1's predicate is *"where a violation is an attack vector"*
and none is constructible for a peer that has already completed CredSSP, MCS, channel join and
licensing, while §2's grant is scoped **by enumeration** to rendering-feature self-inconsistency
(a drawing order, an under- or over-advertised capability, a misreported version). **§3(a) is
what licenses the refusal** — *"tolerance is about which features are allowed to appear, never
about trusting their contents"* — as a removal of the objection rather than a mandate.
[ADR-0012](0012-consumption-site-totality.md) §3 hit the same wall from the codec side and
routed around it the same way (#233); two instances at opposite layers is why this is recorded
instead of re-derived a third time. **What this does not decide** is the *completeness* question
— whether the Font Map alone may gate session-active — which #252 settled as "no ladder" on its
own evidence and which is not a posture question at all.

## Amendment (2026-08-31, #268): §3(b) names a `tracing` target that has never existed

And the first record written *because of* §3(b) could not use it. The rule says each accepted
divergence is logged as *"a `rdp_interop`-targeted debug/warn record"*. `rg rdp_interop` over the
whole repository returns **one hit — this line**; `git log -S` finds it in no commit that ever
touched `crates/`. The convention that actually shipped is **per-area**: 19 `rdp_egfx`, 6
`rdp_drdynvc`, plus `rdp_finalization`, `rdp_shutdown_denied`, `rdp_demand_active` and eight
more, each named for where the divergence was seen rather than for the fact that it *is* one.
#268's per-frame paint-budget warn follows the shipped convention (`target: "rdp_egfx"`), so
**read §3(b) as requiring an observable `tracing` record and not as fixing its target string**.
Recorded rather than silently corrected because the mechanism half of §3(b) is the half a reader
would otherwise try to obey: it is a decision surface with no gate over it, and it drifted from
day one.

**Second, and reported rather than resolved: §2's enumeration does not reach this instance
either.** An over-budget entry count is not a rendering-feature self-inconsistency — it is
well-formed, spec-legal, and inconsistent with nothing the server advertised. What justifies
skipping it is a **resource ceiling that is ours**, and §3(b) is what obliges the record. That is
the same shape the 2026-08-25 amendment above recorded from #252 (§1 and §2 are not a partition;
§3 does the licensing), now with a third instance at a third layer, so it is **deliberately not**
widened here: the amendment above already says the enumeration is not a partition, and adding "a
resource bound we chose" to §2's list would convert an enumeration of *server* behaviours into a
mixed list. The posture stands: tolerate, and make it observable.

## Amendment (2026-09-04): one VM is one server, and a conformance proof cannot answer a refusal claim

Salvaged from a retired build document. This record routes receive-path questions to what a
real server actually does; what follows bounds that authority, and was written down nowhere
else.

**One VM is one server.** The authority for *what we accept* is a single WS2019 box (memory
`test_environment`, `vm_advertised_graphics_caps`). It proves the paths it **advertises** and
says nothing about the ones it does not. *"The VM is happy"* is not *"servers are happy"*, and
a tolerance derived from it alone is a **hypothesis** until FreeRDP shows the same shape.

**And it structurally cannot answer a refusal claim.** A conforming server cannot produce
non-conforming input, so the VM is unable to exercise a guard that only fires on input it will
never send. The two claim classes therefore need different methods:

| Claim | Method | The trap it still carries |
|---|---|---|
| **conformance** — we speak the protocol a real server speaks | the **real VM** round-trip, full connect to session-active | one VM is one server, as above |
| **refusal** — we reject what no conforming server can send | a **wire-format round-trip through the public entry point**: build the non-conforming PDU as bytes and drive it through the public session API — **never a mock, never the private method**. Plus mutate-and-re-run on `i686-pc-windows-msvc` wherever the guard is arithmetic | **the PDU is a vector *we* authored.** It bounds false positives, not false negatives — a real capture stays the only authority on what a server actually sends |

Recorded because it recurred rather than because it is elegant: **#263** substituted the
32-bit rule by judgement and **#268** substituted a wire-format round-trip, and two
substitutions in a row is a standing gap, not a one-off.


## Amendment (2026-09-16, #286): the per-axis dimension caps are a deliberate divergence, and this is the row

§3's invariants license **tolerances**. This records the one standing **refusal** that is ours
rather than the spec's, because a refusal nobody wrote down reads as a defect to whoever meets
it next — which is how #286 came to be filed.

### What justrdp does

A surface edge above `MAX_SURFACE_DIM` (16384) is refused by `GraphicsProcessor::process`; an
output size above `MAX_DESKTOP_DIM` (the same 16384) is refused by the framebuffer. Both end the
session, per [ADR-0014](0014-dvc-processor-error-posture.md) Decision 1.

### What the wire allows, read raw rather than from either client

| Section | Field width | Stated maximum |
|---|---|---|
| `[MS-RDPEGFX]` 2.2.2.9 `RDPGFX_CREATE_SURFACE_PDU` | `u16` | **none** — the section states no maximum at all, so the wire ceiling is 65535 |
| `[MS-RDPEGFX]` 2.2.2.14 `RDPGFX_RESET_GRAPHICS_PDU` | `u32` | **32766**, with `monitorCount` MUST ≤ 16 |
| `[MS-RDPEDISP]` 2.2.2.2.1 `DISPLAYCONTROL_MONITOR_LAYOUT` | `u32` | **8192** per monitor, and ≥ 200 |

Two consequences the ticket did not carry. **32766 is not a surface number** — `egfx.rs` cited
2.2.2.14 as the ceiling for `MAX_SURFACE_DIM` until this change, and that section bounds the
Graphics Output Buffer, a different quantity. And **32766 bounds a virtual desktop spanning up
to sixteen monitors**, while a single monitor's legal maximum is 8192 — which justrdp's own
`request_resize` already enforces on the outbound side. justrdp does not consume `monitorCount`
(`justrdp-pdu/src/egfx.rs` decodes width and height and skips the rest), so it cannot tell a
one-monitor 32766-wide output from a four-monitor one. Multi-monitor is epic #27, unbuilt. *(Since
#764, 2026-12-21, a connect with several monitors is built, and since #765, 2026-12-22, a resize to
several, its Virtual Desktop held to `MAX_DESKTOP_DIM`, as the connect's with several monitors is
since #775, 2026-12-22. Since #766, 2026-12-22, the monitors are
decoded and reach the host; the cap still reads width and height alone.)*

### What the references do, each re-opened at source

- **Microsoft's client conformance suite** (`microsoft/WindowsProtocolTestSuites` `2447a665`)
  exercises 32766 in two `[TestCategory("Positive")]` tests that expect a frame acknowledge:
  `RDPEGFX_SurfaceToScreen_PositiveTest_CreateSurface_MaxWidth` and
  `RDPEGFX_SurfaceToScreen_PositiveTest_ResetGraphic_MaxHeighWidth`, both in
  `RdpegfxSurfaceToScreenTest.cs`. **Neither asks for 32766 square.** The other axis is the
  1024x768 test desktop, so the largest allocation either demands is 134_209_536 bytes —
  128 MiB, already under `MAX_TOTAL_SURFACE_BYTES`. justrdp fails both, and it fails them at the
  first `ResetGraphics` rather than at `CreateSurface`. (The suite's own inline comment
  *"the output window is too large 32766\*32766"* is wrong about its own test.)
- **FreeRDP caps neither site.** `gdi_CreateSurface` scanline-aligns and lets
  `winpr_aligned_malloc` return NULL; `gdi_ResetGraphics` sets `FreeRDP_DesktopWidth`/`Height`
  with no check (`libfreerdp/gdi/gfx.c`). It is the **only independent reference here**, and it
  would pass both tests.
- **IronRDP is not a second vote.** `ironrdp-egfx`'s compositor carries
  `MAX_SURFACE_DIM: u16 = 16384` and `MAX_COMPOSITOR_BYTES = 256 * 1024 * 1024` — both of
  justrdp's constants, at the same values, with near-identical justifying prose about a 4K
  surface being ~33 MiB and servers keeping a handful. The direction of the lineage is
  unestablished; the independence is not
  ([oracle agreement is not independence](../map/invariant/oracle-agreement-is-not-independence.md)),
  and this is that invariant's first instance at the **design-constant** layer rather than at
  decode output. Its *output* handling is inapplicable for a second, structural reason: its
  compositor holds no retained output buffer — `output_width`/`output_height` are clip bounds and
  output leaves as `OutputUpdate` deltas — so its `unwrap_or(u16::MAX)` clamp bounds nothing.
  justrdp holds the retained framebuffer by [ADR-0010](0010-frameupdate-dirty-rect-contract.md).

### Decision

**Keep 16384 at both sites and record the divergence rather than closing it.** The licence is
the one the 2026-08-31 amendment above already names: this is **a resource ceiling that is
ours**, and the spec asks for it neither way. Two measurements decide it against raising:

- **No server has ever sent a dimension above 16384.** The one VM is 1280x800, and per the
  2026-09-04 amendment a conforming server *structurally cannot* exercise a refusal guard. There
  is therefore no further evidence to gather here; the choice is made on what exists. *(Since #765,
  2026-12-22, one has: WS2019 answered a connect of three monitors spanning 17280x800 with that size
  in its Demand Active, and the framebuffer refused it. Since #775, 2026-12-22, the connect refuses
  such a layout before sending it. The maintainer kept 16384, on the ground below.)*
- **Raising it is not a constant change.** At 16384 the product is exactly 1 GiB and fits a
  32-bit `usize` by construction. At 32766 it is 4_294_443_024 — which clears `u32::MAX` by
  524_271 bytes and then overflows on the very addition that checks it against
  `MAX_TOTAL_SURFACE_BYTES`, and which is twice `isize::MAX`, the band
  [ADR-0012](0012-consumption-site-totality.md) §2's 2026-08-31 extension measured. So the
  alternative is a checked product at both sites, a framebuffer byte ceiling that does not exist
  and has no derivation (the 256 MiB is derived for *surfaces*), a placement decision for a
  helper that is `pub(crate)` in another crate, and two *by construction* comments plus an
  invariant entry rewritten — for a geometry no server has asked for.

**Kind: judgement.** Three shapes were enumerated with their consequences and the maintainer
chose this one. A better derivation does not reopen it; the maintainer does.

### What this does not decide

- **Whether a refusal in this class should keep ending the session.** That is ADR-0014
  Decision 1, and the recovery ladder is #272's. If that ladder ever gives the core a non-fatal
  verdict, this row is a candidate for it — ADR-0014's own not-covered list named this rung.

### The two rows this record was already owed

`egfx-graphics-pipeline.md` recorded both as *"a deliberate-divergence note is owed"* and
neither had anywhere to go. Both citations below were re-opened at source on 2026-09-16 rather
than copied from that note.

**Row 2 — an inverted `destRect` is tolerated as an empty rectangle; both references refuse it.**
`Rect16::width()` is `right.saturating_sub(left)`, so `right < left` yields extent 0 and, since
#262, `Ok(Vec::new())` — nothing painted, no error. FreeRDP refuses it on the receive path before
anything else: `RecvWireToSurface1Pdu` logs and returns `ERROR_INVALID_DATA` for `right < left`
and again for `bottom < top` (`channels/rdpgfx/client/rdpgfx_main.c`). `ironrdp-egfx` returns
`Err(pdu_other_err!("invalid destination rectangle ordering"))` for the same condition
(`crates/ironrdp-egfx/src/client.rs`) — and it is that crate's **one** hard error on this path;
the surface-bounds check immediately below it only `warn!`s. `[MS-RDPEGFX]` 2.2.1.2 states no
ordering requirement, so tolerating it is spec-legal, and §3(a) holds: the bytes are still fully
validated. **Kept**, because the cost of tolerating it is zero — an empty rectangle paints
nothing either way. Note that all three clients compare *strictly*, so `right == left` is
accepted everywhere; that is a legal empty rectangle and a different case, which is #262's.

**Row 3 — an over-budget paint entry is skipped, and both the channel and the session survive.**
Past the per-frame paint budget the three list-bearing commands skip their remaining entries and
return `Ok` (#268). FreeRDP closes the dynamic channel whenever a processor fails:
`if (status != CHANNEL_RC_OK) status = dvcman_channel_close(channel, FALSE, FALSE);`
(`channels/drdynvc/client/drdynvc_main.c`, at both the data-first and data paths). `ironrdp-egfx`
does not bound the count at all, and its compositor's `solid_fill`, `surface_to_surface`,
`surface_to_cache` and `cache_to_surface` all return `()` — so it has no place to put a refusal
even if it wanted one. **Kept**, on the ground the 2026-08-31 amendment already names: an
over-budget count is well-formed and spec-legal, and refusing it would end a session over a
resource ceiling that is ours — which [ADR-0014](0014-dvc-processor-error-posture.md) then priced
at the whole session rather than the channel. This row used to carry a second ground, that
Microsoft's conformance suite drew the same line; ADR-0014's enumeration **measured that false**,
and the row stands on the first ground alone.

## Amendment (2026-09-18, #297): row 4 — a cache slot outside 3.3.1.4's one-based range is skipped

`GraphicsProcessor` keyed its bitmap cache by whatever `u16` the server sent, so slot 0 and slots
above the confirmed cache's maximum were stored, pasted and evicted like any other. Memory was
never at risk — the byte budget (#273) bounds it — so this was a conformance gap. It is now
closed on **rung 1**: out of range is warned (`rdp_egfx`) and the PDU is skipped, on all three of
`RDPGFX_SURFACE_TO_CACHE_PDU` (2.2.2.6), `RDPGFX_CACHE_TO_SURFACE_PDU` (2.2.2.7) and
`RDPGFX_EVICT_CACHE_ENTRY_PDU` (2.2.2.8). The maximum reads the **same predicate** as the byte
budget, so the two cannot disagree about which cache was confirmed.

### What the spec actually says, re-opened at source on 2026-09-18

`[MS-RDPEGFX]` 3.3.1.4 has **one MUST, and it is on bytes**: *"The size of the bitmap data stored
across all of the in-use variable-length slots at any point in time MUST NOT exceed the total size
of the cache."* The slot index is described, not mandated — *"a variable-length slot (identified
by a one-based slot index)"* and *"The maximum possible number of variable-length slots is 25,600
in the case of a 100 MB cache and 4,096 in the case of a 16 MB cache."* The three PDU sections say
only *"The value of this field is constrained as specified in section 3.3.1.4."*

**This matters because #297 was filed, and triaged, on the reading that an out-of-range slot
violates a MUST.** It does not. The maintainer's original call (refuse, ending the session) was
made against that reading, so it was untested rather than settled, and it was re-taken on the
corrected one.

### Both references, re-opened at source on 2026-09-18

**FreeRDP refuses it**, `ERROR_INVALID_INDEX`, in `rdpgfx_set_cache_slot_data` and
`rdpgfx_get_cache_slot_data` (`channels/rdpgfx/client/rdpgfx_main.c`), and the error propagates
out of `rdpgfx_recv_pdu`. **Part of that check is memory safety rather than posture**: its cache
is `void* CacheSlots[25600]` (`channels/rdpgfx/client/rdpgfx_main.h`) indexed directly as
`CacheSlots[cacheSlot - 1]`, so an unchecked slot is an out-of-bounds write and `cacheSlot == 0`
underflows. Two things separate the rest from the guard, and both were checked: the array is
`[25600]` **whatever the cache size**, while `MaxCacheSlots` is `4096` under `FreeRDP_GfxSmallCache`
(`rdpgfx_main.c`, `init_plugin_cb`) — 6.25x tighter than safety needs, so the small-cache bound is
a conformance choice; and FreeRDP does **not** bound surface ids at all, because `SurfaceTable` is
a `wHashTable`. It also sizes `MaxCacheSlots` from its **own setting** at plugin init and never
from the Caps Confirm, which is the opposite of what this change does.

**`ironrdp-egfx` does not bound it at all.** `Compositor::cache_to_surface` is
`let Some(tile) = self.cache.get(&cache_slot) else { return; }` and every cache operation returns
`()` (`crates/ironrdp-egfx/src/compositor.rs`) — the same structural reason row 3 already records
for the paint budget: it has nowhere to put a refusal.

### Measured on the WS2019 VM, 2026-09-18

Throwaway `eprintln!` instrumentation in the three arms, never committed; two invocations, four
runs, **9,965 slot observations**, each run ~45 s of mouse sweeps and Start-menu opens.

| | default config | `versions: [CAPVERSION_103]` |
|---|---|---|
| confirmed capset | `0x000a0400`, flags `0x20` | `0x000a0301`, flags `0x20` |
| so the budget is | 100 MB → 25,600 slots | 16 MB → **4,096 slots** |
| `SURFACE_TO_CACHE` | n=201, slots **2..202** | n=215, slots **2..216** |
| `CACHE_TO_SURFACE` | n=2,196, slots 2..170 | n=2,197, slots 2..186 |
| `EVICT_CACHE_ENTRY` | **n=0** | **n=0** |
| slot 0, and slots > 4,096 | **0, 0** | **0, 0** |

**No counterexample, so nothing reopened.** Two facts decided the rung instead. First, **the
server does not track the maximum**: slots are a plain counter from 2, contiguous and strictly
increasing, with no reuse and no eviction — and the run that confirmed the *16 MB* cache used
*more* slots (216) than the 100 MB run (202), so the number follows session length and not the
budget. Second, **`EVICT_CACHE_ENTRY` was never sent**, so a refusal there would put a
session-ending failure on a path nothing has observed.

**A fifth run settled what the first four left open, and it corrects an argument this row
originally carried.** Entry sizes at a confirmed 10.3, 43 entries: exactly two values, **16 384
bytes (64x64 RGBA) and 8 192 (64x32)** — independently the same shapes #268 measured. Break-even
for the slot bound to bind first is `16 MB / 4 096 = 4 096` bytes, and the **smallest** entry this
server produces is twice that, so the 16 MB budget is reached by slot ~2 048 in the worst observed
case and ~1 240 at the mean. **The byte budget always fires first at a confirmed 10.3, and the
slot bound is unreachable there.** This row first argued the opposite — that a 10.3 session
crosses 4 096 in about fifteen minutes — which was an extrapolation from slot counts with no
entry size behind it. The rung does not change: it rests on the normative reading and on the
server not tracking the maximum, neither of which this touches. What changes is that **choosing
skip over refuse costs nothing measurable against this server**, because the range this guard
protects cannot be entered before a different guard ends the session.

Still bounding only this traffic: **no run measured peak cache use**, and the cache-exhaustion
consequence that falls out of these numbers is a separate finding, not this row's — see
[the EGFX territory note](../map/territory/egfx-graphics-pipeline.md)'s Known holes.

**Kept as a skip**, on the ground row 3 already names: the refusal would end a session over a
ceiling that is ours in the only sense that counts here — the section's own MUST is the byte
total, which is enforced and still drops (ADR-0014's 2026-09-17 amendment, Decision 2) — and
ADR-0014 prices a processor refusal at the whole session rather than the channel. §3(a) holds
unchanged: the bytes are still fully validated, and this narrows only which slots may appear.

**Kind: judgement.** Four postures were enumerated with their consequences — refuse (fatal),
warn-and-skip, semantic miss taking the 3.3.5.19 reset, and do not implement — and the maintainer
chose warn-and-skip. A better derivation does not reopen it; the maintainer does.

### What this does not decide

- **Whether the evict-side guard earns its place.** Its skip is unobservable by construction: the
  fill path already prevents an out-of-range slot from being occupied, so `remove` was always a
  no-op there. Mutation testing confirmed it — deleting that one guard reddened no test. It is kept
  for the warn and for uniformity across the three PDUs. Since #435 the warn is pinned
  (`an_out_of_range_evict_frees_nothing_and_an_in_range_one_still_works`), so deleting the guard
  now reddens that test through its warn; the cache's behaviour still cannot tell the two apart.
  #268's row-3 warn is pinned at each of its five call sites the same way.
- **Whether an in-range unfilled slot should keep taking the reset.** Unchanged, and neither
  reference has this two-rung split: FreeRDP fails both cases identically and `ironrdp-egfx`
  tolerates both silently.
- **Cache import** (2.2.2.16/.17) and the persistent bitmap cache (3.3.1.5, epic #28), neither of
  which this client implements.
- Any server but one WS2019 box, at any version but 10.4 and 10.3.

## Amendment (2026-10-06, #376): row 5 — a WireToSurface1 bitmap larger than its surface is skipped

**Kind: judgement.** `RDPGFX_WIRE_TO_SURFACE_PDU_1` refused a `destRect` only past
`MAX_TOTAL_SURFACE_BYTES` (256 MiB of RGBA), whatever its surface, so one PDU could decode up to
that much: ~0.25 s and ~0.5 GiB of transient buffers at ClearCodec's measured 0.92 ns per output
byte (#372). A bitmap wider or taller than its destination surface is now **skipped** with an
`rdp_egfx` warning, before it is charged or decoded; one that fits and overhangs an edge is still
clipped, which keeps the tolerance every other surface routine has.

`[MS-RDPEGFX]` says nothing about a `destRect` relative to its surface (2.2.1.2, 2.2.2.1, 3.3.5.1).
FreeRDP refuses anything not wholly inside it, and its drdynvc then closes the channel; `ironrdp-egfx`
warns and decodes. No capture records a `destRect` position, so whether a real server ever overhangs
is unobserved. Every rectangle this skips, FreeRDP refuses too.

The maintainer was shown three options: refuse anything not inside the surface, bound the size only,
or keep the ceiling and record its cost. Each came with its compatibility risk, the bound it reaches
and the records it moves. They were also shown that a skip is this record's rows 3 and 4 and that a
refusal ends the session. They chose the size bound, as a skip.

**What it does not bound, stated so it is not read otherwise:** a surface may itself be up to
`MAX_TOTAL_SURFACE_BYTES`, so a PDU for such a surface still decodes up to 256 MiB. The per-frame
total was already bounded by #372. This row bounds the ordinary case and ties a decode to memory the
server has made resident; the worst case is unchanged.


## Amendment (2026-10-16, #462): §2's enumeration gains a Frame Marker sequencing fault

**Kind: judgement.** The 2026-08-25 amendment scoped §2 by enumeration, and the list names no
fault of order. The Frame Marker alternate secondary drawing order (`[MS-RDPEGDI]` 2.2.2.2.1.3.7)
brings one: a `TS_FRAME_START` inside a frame, a `TS_FRAME_END` with no start, and an `action` the
spec names neither. All three are now **§2 faults, tolerated**: a start inside a frame continues
it, an end with no start and an unknown action are ignored, each logged at `rdp_orders` debug.

The grounds. The spec gives a marker no consequence beyond rendering ("SHOULD be rendered as a
logical unit"), so a misplaced one is a rendering self-inconsistency of exactly §2's kind, and §3(a)
is untouched: the marker is four fixed bytes, and a short one is still a typed error. FreeRDP's
client does nothing with a marker at all (`gdi_frame_marker` returns `TRUE`), so tolerance here is
the reference's behaviour, not a loosening of it. On the WS2019 VM, 38 starts met 38 ends; no
unmatched marker has been observed.

**What it does not decide:** a start whose end never comes. The session holds that frame's
`FrameUpdate`s until the end, the maintainer's call of the same day, and with no end they never
reach the host. The Graphics Pipeline's `StartFrame` has had the same property since #163. Neither
is bounded, and whether either should be is open.

**Closed by #470 the same day.** Whether to bound it was the maintainer's call, made over three
other options shown with their costs (a bound by update count inside the core, no bound as the
posture, and deciding later): the host releases a frame whose end never comes, and the core only
provides the means. The interval was not part of that call; they were shown "a default policy,
for example a time".
`SessionStateMachine::release_open_frames` hands over what the open frames hold and leaves them
open, so a late end still closes them; `has_open_frame` says whether there is one, and
`frames_ended` how many have ended. The
`justrdp-tokio` session runners call it once a frame has stayed open for 1 s; that interval is the
adapter's policy, a derivation recorded in `docs/map/territory/adapter-drive-loop.md`. Neither a
release nor a late end is a fault, so §2's enumeration is unchanged.

## Amendment (2026-11-03, #576): ClearCodec's leniencies rest on the corpus alone

The Decision's ClearCodec example names the ironrdp oracle among those that reject an over-region
RLEX run and the NSCodec subcodec. `ironrdp-graphics` 0.11 clips the first and decodes the second,
so the spec's strict reading is what remains on the other side, with FreeRDP's rejection of the
RLEX over-fill (`justrdp-codecs/src/clearcodec.rs`). The tolerance is unchanged: its ground was
always the captured WS2019 corpus.
**Corrected 2026-11-18 (#587): for the RLEX clip that ground is not there.** No stream in
`replay.bin` over-fills an RLEX region; all 26 fill their rectangle exactly, and the corpus never
reaches the clip. The over-fill seen on 2026-07-02 (#130) came from the single-palette parse #131
corrected that day. The NSCodec subcodec half stands: entry 30 carries one. The clip itself is
unchanged, and whether to keep it or reject as FreeRDP does is an open call. The measurement is in
`docs/map/territory/bitmap-codecs.md`. **Decided 2026-11-18: see the #643 amendment.**

## Amendment (2026-11-06, #598): rejecting Standard RDP Security means rejecting a downgrade

The Context lists "rejects Standard RDP Security" among the strict cases. A host may now opt in to it
([ADR-0020](0020-standard-rdp-security-when-the-host-opts-in.md)), so what §1 keeps is the downgrade:
a server that selects this protection for a host that did not ask is refused, unchanged.

## Amendment (2026-11-18, #643): ClearCodec refuses residual and RLEX over-fill and accepts under-fill

The #576 amendment left the RLEX clip with no corpus ground and the keep-or-reject question open.
It is closed by three calls.

1. **Over-fill is refused.** An RLEX run or suite, or a residual run, that would write past the
   region's pixel count is a `ClearError` naming the layer. Through `justrdp::egfx` that is the
   existing decode-error path: an `rdp_egfx` warning, the WireToSurface1 region skipped, the
   session alive. The clip broke §3(b), since nothing reported it, and it once hid this project's
   own parse defect (#131).
2. **Under-fill is accepted, as spec-conforming rather than as a tolerance.** The pixels no layer
   writes keep the surface's earlier pixel. (Restated by #646: this read "keep what the tile held",
   and under the residual layer the tile held zero bytes, which painted black.) `[MS-RDPEGFX]`
   2.2.4.1.1.1 makes the residual count "less than or equal to" the image's pixels, and example
   4.1.1.2 decodes RLEX segments "until there is no more data left". Because it is conforming, §3(b) asks no report for it. FreeRDP refuses
   under-fill too; that difference is recorded, not followed.
3. **The residual layer takes the same rule**, as the same root in the same decoder.

**Kind: judgement.** The maintainer chose these after a lens pass over keep, reject and split,
and was shown: FreeRDP's behaviour (it refuses both directions in both layers); the residual
section's MUST; the sibling codecs (planar, NSCodec and interleaved RLE refuse over-fill, and
interleaved RLE accepts under-fill); ADR-0003's ranking read literally (it defaults to the oracle
where the owned basis is silent, while this record owns receive-path tolerance); that
`ironrdp-graphics` 0.11 clips but shares this project's lineage; what the host sees on a decode
error; the cost of being wrong each way; and that 107 of 107 RLEX regions in the WS2019 corpus fill
exactly (#587). A better derivation does not reopen these; the maintainer does.

**Measured since.** The corpus census now counts residual layers too: 69 across both WS2019
captures and 119 in a Windows 11 capture, all exact, as are that capture's 495 RLEX regions,
so no captured stream reaches either path. Both proofs of the refusal are
wire-format round-trips through `GraphicsProcessor::process`, as the 2026-09-04 amendment's table
asks for a refusal claim. The numbers are in `docs/map/territory/bitmap-codecs.md`.

**What this does not decide.** The glyph, V-bar and band tolerances in the same decoder; any other
codec; and what the core does on a decode error (warn and skip stays). **The glyph, V-bar and band
tolerances are decided below (#649).**

### Continued the same day: byte counts and field values the spec forbids

The maintainer applied the same principle, an input the spec rules out is refused, to three more
inputs the decoder had accepted with no signal. The ground differs per call and is given with
each: a MUST sentence, the layer's structure, FreeRDP where it agrees. Each is a `ClearError`
and, through `justrdp::egfx`, the same warned and skipped region as call 1.

4. **Bytes after a residual or subcodec layer's last whole structure are refused.** One to three
   bytes after the last residual run segment, or one to twelve after the last subcodec, used to
   end the loop unread. `[MS-RDPEGFX]` 2.2.4.1.1.1 and 2.2.4.1.1.3 make each layer a succession of
   those structures and its byte count that field's size; no sentence names the trailing case.
   FreeRDP 3.33.1 never skips such bytes: `clear_decompress_residual_data` and
   `clear_decompress_subcodecs_data` read a full segment or header from the stream whatever the
   layer's count says, so a partial one fails where the stream ends (always for the last layer)
   and otherwise consumes the next layer's bytes.
5. **A raw subcodec's `bitmapDataByteCount` must be exactly `3 * width * height`.** 2.2.4.1.1.3.1
   says it "MUST NOT exceed" that; fewer bytes were already refused, as they cannot fill the
   region. FreeRDP refuses both directions (`bitmapDataByteCount != nSrcSize`), so the two agree.
6. **A residual `runLengthFactor1` of zero is refused.** 2.2.4.1.1.1.1: "The value of
   runLengthFactor1 MUST be greater than zero." FreeRDP does not check it (a zero run writes
   nothing, unless the tile is already full); here the spec alone is the ground, and the refusal is stricter than FreeRDP.

**Kind: judgement**, the maintainer's (2026-11-18). **Measured:** no captured stream reaches any
of the three. A throwaway census over `replay.bin`, `replay-text.bin` and a second Windows 11
session (192.168.136.163, the same day, 551 payloads; neither the census nor the capture is
committed) finds no trailing byte in 171 residual and 384 subcodec layers, no zero
`runLengthFactor1`, and no raw subcodec at all, so call 5 rests on authored vectors alone. All
551 payloads of that session decode under the new rules.
The refusals are proven by wire-format round-trips through `GraphicsProcessor::process`.

**What this does not decide.** The same 2.2.4.1.1.3.1 bound for the NSCodec and RLEX subcodecs,
whose `bitmapDataByteCount` the sentence also covers; a zero `runLengthFactor2` or
`runLengthFactor3`, which 2.2.4.1.1.1.1 forbids too; trailing bytes in the bands layer; and the
under-fill pixel value (#646). **The first three are decided below (#647), the under-fill pixel
value in the #646 amendment.**

### Continued again the same day: the rest of the same MUSTs (#647)

The maintainer applied the same principle to the three inputs the previous continuation left out.
Each is a `ClearError` and, through `justrdp::egfx`, the same warned and skipped region as call 1.
The spec text is `[MS-RDPEGFX]` v20260511, read from the PDF; FreeRDP is 3.33.1 `clear.c`.

7. **A subcodec of any `subCodecId` whose `bitmapDataByteCount` exceeds `3 * width * height` is
   refused.** 2.2.4.1.1.3.1: "The value in the bitmapDataByteCount field MUST NOT exceed (3 *
   width * height)", a sentence on the field, not on one subcodec. The check now runs once for
   every subcodec before its bitmap is decoded, so it also carries call 5's over-count half; a raw
   subcodec short of the region stays refused by the raw decoder. FreeRDP applies the bound to raw
   alone (`!= nSrcSize`); for NSCodec and RLEX `clear_decompress_subcodecs_data` checks only that
   the bytes are in the stream, so here the spec alone is the ground and the refusal is stricter
   than FreeRDP. Two consequences follow from `nscodec.rs`: an NSCodec bitmap's header alone is 20
   bytes, so no NSCodec subcodec fits a region of fewer than 7 pixels; and a plane whose byte count
   equals its decoded size is read raw, so an NSCodec bitmap without chroma subsampling whose Y, Co
   and Cg planes are all raw holds at least `3 * width * height + 20` bytes and is refused at any
   size. Such a region must be compressed to pass. The WS2019 NSCodec region (`replay.bin` entry
   30) passes; the 16 in the Windows 11 session (`docs/map/territory/bitmap-codecs.md`) were not
   re-measured against the bound.
8. **A residual `runLengthFactor2` or `runLengthFactor3` of zero is refused**, as call 6 refuses
   `runLengthFactor1`. 2.2.4.1.1.1.1: "If present, the value of runLengthFactor2 MUST be greater
   than zero", the same for `runLengthFactor3`, and `runLengthFactor3` "MUST be present (and
   nonzero)" when `runLengthFactor2` is 0xFFFF. The RLEX segment's factors (2.2.4.1.1.3.1.1.2)
   carry no such sentence and are not checked. FreeRDP's `clear_decompress_residual_data` reads
   either factor and writes nothing for zero, refusing it only once the tile is already full, as
   for `runLengthFactor1`; the spec alone is the ground.
9. **Bytes after the bands layer's last whole band are refused**, as call 4 refuses them in the
   other two layers. One to ten bytes, too few for a band header, used to end the loop unread
   (eleven or twelve were already refused while the band was read). 2.2.4.1.1.2 makes the layer "a
   succession of CLEARCODEC_BAND structures"; no sentence names the trailing case. FreeRDP's
   `clear_decompress_bands_data` behaves as in call 4: it reads an 11-byte header from the stream
   whatever is left of `bandsByteCount`, so a partial band fails where the stream ends and
   otherwise reads into the subcodec layer.

**Kind: judgement**, the maintainer's (2026-11-18), the principle applied. **Measured:** both
WS2019 captures, `replay.bin` and `replay-text.bin`, decode every entry with no error under the
three checks, so no captured payload reaches any of them. The Windows 11 sessions were not
re-run; the #643 worker's census over them (none of the three present, `runLengthFactor2` seen
741 times) is reported in #647 and not reproduced. The refusals are proven by wire-format
round-trips through `GraphicsProcessor::process`.

**What this does not decide.** The under-fill pixel value (#646), the glyph, V-bar and band rules
other than call 9, and any other codec. **The glyph, V-bar and band rules are decided below (#649),
with NSCodec's two leniencies, and the under-fill pixel value in the #646 amendment.**

### Continued: glyph, V-bar and band geometry, and NSCodec's trailing bytes (#649)

The maintainer decided the glyph, V-bar and band tolerances in the same decoder, and two in the
NSCodec decoder it shares. Calls 10-14 are each a `ClearError` naming the field and, through `justrdp::egfx`, the same
warned and skipped region as call 1. The spec text is `[MS-RDPEGFX]` and `[MS-RDPNSC]` as published
on learn.microsoft.com, read from the PDFs on 2026-11-19; FreeRDP is 3.33.1 `clear.c`.

10. **GLYPH_INDEX on a tile larger than 1,024 pixels is refused**, whether or not GLYPH_HIT is set.
    2.2.4.1: the flag "MUST NOT be used in conjunction with a bitmap that has an area larger than
    1024 square pixels", and 3.3.1.9 sizes each of the 4,000 glyph slots to "a bitmap image no
    larger than 1,024 square pixels", which also bounds the cache's memory (#127). The decoder used
    to decode such a tile and not store it, so a later hit on the slot failed as a cache miss and
    hid the cause. FreeRDP refuses only above `1024 * 1024` pixels (`clear_decompress_glyph_data`,
    `clear.c:951`), an overflow ceiling rather than the slot size, and stores everything below it.
11. **A GLYPH_HIT followed by any bytes is refused.** 2.2.4.1 says twice that with GLYPH_HIT "the
    compositePayload field MUST NOT be present". FreeRDP draws the glyph and then, in
    `clear_decompress` (`clear.c:1158-1170`), ignores fewer than 12 remaining bytes and decodes 12
    or more as a composite payload over it. The refusal follows calls 4 and 9: bytes after a
    structure are refused.
12. **A VBAR_CACHE_HIT whose stored V-bar is not exactly the band's height is refused**, taller or
    shorter. 2.2.4.1.1.2.1.1.1: the stored data "MUST be equal to 3 * (yEnd - yStart + 1) bytes".
    The decoder used to draw a taller V-bar cut to the band and a shorter one over part of it
    (#116). FreeRDP fits the entry to the band in a check every column passes after the V-bar
    update (`clear.c:881-890`): it logs an error, sets the count to the band height, and
    `resize_vbar_entry` zero-fills an entry that was shorter. Its `if (count > nHeight)` at
    `clear.c:900`, which #116 cited for the clamp, cuts a column to the tile's height, not the
    band's.
13. **A SHORT_VBAR_CACHE_HIT whose stored short V-bar, placed at its `shortVBarYOn`, runs past the
    band is refused.** 2.2.4.1.1.2.1.1.2: the stored data "MUST NOT exceed 3 * (yEnd - yStart + 1 -
    shortVBarYOn) bytes"; a `shortVBarYOn` past the band fails it for any stored length. FreeRDP's
    V-bar update cuts each of its three fills to the band height without a log
    (`clear.c:813-875`), and so did the decoder (#116). This follows call 6: a sender's MUST
    violation is refused.
14. **A band whose columns or rows fall outside the tile is refused** (`xEnd` or `yEnd` not less
    than the tile's width or height). No MUST names this; the ground is §3(b), since the decoder
    used to drop the outside part with no signal, and consistency: the residual and subcodec layers
    refuse geometry past the tile, and so does FreeRDP's subcodec path (`clear.c:500-514`).
    FreeRDP's band path checks the column index against the tile width without adding `xStart`
    and fails only past the surface (`clear.c:896-909`), so it draws a band's outside part onto
    the surface.
15. **NSCodec keeps two leniencies, as an exception to call 6.** Bytes after the last plane are
    ignored: `[MS-RDPNSC]` 2.2.2 has no sentence on them, and FreeRDP's `nsc_stream_initialize`
    checks only that the declared planes are present. A plane whose byte count is larger than its
    expected size is read as raw and truncated to that size, as FreeRDP's
    `nsc_rle_decompress_data` does (`nsc.c:215-224`), although 2.2.2 says each count "MUST NOT be
    larger than the expected size" of its plane. The NSCodec
    decoder is shared with Set Surface Bits, where a decode error ends the session (see the
    zero-plane-count tolerance, #371, in `docs/map/territory/bitmap-codecs.md`), so refusing would
    turn a sender's cosmetic violation into a disconnect. The behaviour is unchanged, inside a
    ClearCodec subcodec too.

**Kind: judgement**, the maintainer's (2026-11-18), after a lens pass. For each case they were
shown the spec sentence, FreeRDP 3.33.1's and `ironrdp-graphics` 0.11's behaviour, the commit
that introduced the decoder's behaviour, what the host sees on a refusal, and a corpus-reach
measurement: each lenient branch replaced with `panic!` and the WS2019 ClearCodec corpus plus 1432
Surface Bits NSCodec records replayed, with none of the nine mutations reached. A better
derivation does not reopen these calls; the maintainer does. The refusals are proven by
wire-format round-trips through `GraphicsProcessor::process`. **Measured after the change:** both
WS2019 ClearCodec captures and the 1432 Surface Bits NSCodec streams replay with no error, and a
Windows 11 session (192.168.136.163, 2026-11-19) decoded all of its 1634 ClearCodec payloads; the
numbers are in `docs/map/territory/bitmap-codecs.md`.

**What this does not decide.** The under-fill pixel value (#646), what the core does on a decode
error, any other codec, and a GLYPH_INDEX stream with no composite payload, which the decoder still
stores as an all-zero glyph. **A stream with no composite payload is decided below (#651), the
under-fill pixel value in the #646 amendment.**

### Continued: a stream without GLYPH_HIT and with no composite payload (#651)

16. **A stream without GLYPH_HIT that has no bytes after its header (and glyph index) is refused**,
    whether or not GLYPH_INDEX is set, a stream whose only flag is CACHE_RESET included. It is a
    `ClearError::NotEnoughBytes` naming `CompositePayload`, the error one to eleven bytes there
    already gave, and through `justrdp::egfx` the same warned and skipped region as call 1. The
    decoder used to skip the composite, so it drew an all-zero tile and, with GLYPH_INDEX, stored it
    as the glyph. `[MS-RDPEGFX]` v20260511 2.2.4.1 calls `compositePayload` "optional" and
    forbids it only when GLYPH_INDEX and GLYPH_HIT are both set, but also says that without
    GLYPH_HIT "the glyph data is present in the compositePayload field" and "MUST be placed in the
    Decompressor Glyph Storage". FreeRDP 3.33.1 `clear_decompress` refuses any non-hit stream with
    fewer than 12 bytes left (`clear.c:1158-1170`).

    CACHE_RESET still applies on the refused stream: 2.2.4.1 resets both cursors "before decoding
    the stream", FreeRDP resets them before the same check (`clear.c:1144-1147`), and every other
    refusal after the header already leaves the reset applied (the bands layer also stores V-bars
    before a later band fails, so no refusal leaves the decoder unchanged). The cost of the refusal
    is therefore the skipped region only, not the reset.

**Kind: judgement**, the maintainer's (2026-11-19), who chose to refuse both the GLYPH_INDEX case
and the case without it where refusing only the first was recommended. They were shown the spec's
"optional" and its glyph-data sentences, FreeRDP's refusal, that no test or corpus reaches the
branch (a `panic!` there survived the WS2019 corpus, the ClearCodec unit tests and the EGFX
tests), and as the cost that a server sending a cache-reset-only message would have that region
skipped and its reset not applied. That last part was wrong: the reset is applied, as above, so the
cost was smaller than shown. The ordering is a derivation from the spec sentence and the decoder's
other refusals, not part of the judgement. The refusals are proven by wire-format round-trips
through `GraphicsProcessor::process`.

**What this does not decide.** What CACHE_RESET does on a stream with a payload, and any other
codec.

## Amendment (2026-11-20, #646): a pixel a WireToSurface1 codec leaves unwritten keeps the surface's earlier pixel

The #643 amendment's call 2 said the pixels no layer writes "keep what the tile held". The ClearCodec
tile started as zero bytes and `justrdp::egfx` blitted all of it with alpha forced to 255, so those
pixels painted opaque black. Call 2 is restated above, and the rule is widened to the whole
WireToSurface1 contract by two calls.

1. **A pixel of the destination rectangle that a ClearCodec or RemoteFX WireToSurface1 payload does
   not write keeps the surface's earlier pixel.** `justrdp::egfx` seeds a scratch tile of the
   rectangle's size with the surface's current pixels, and the part of the rectangle off the
   surface with opaque black, what that part of either codec's tile painted before (ClearCodec's
   zero bytes reached the surface with alpha forced to 255). The codec decodes onto the tile in place, and the tile is blitted only when the decode
   succeeds, so a decode error still leaves the region as it was. That covers ClearCodec residual
   under-fill, a ClearCodec stream whose bands or subcodecs leave gaps that no residual fills, and
   RemoteFX pixels outside the frame's TS_RFX_REGION or its tile set. A ClearCodec glyph stores the
   tile as decoded onto its seed, so a GLYPH_HIT draws the store site's earlier pixels where the
   stream wrote nothing.
2. **A ClearCodec NSCodec subcodec writes alpha `0xFF`.** It passed its alpha plane through, so the
   decoder's "every pixel a layer writes has alpha 0xFF" was false, hidden while egfx forced alpha
   to 255, which the seeded tile no longer does. `[MS-RDPEGFX]` 3.3.5.1 ignores alpha for every
   codec but ALPHA.

**Kind: judgement**, the maintainer's (2026-11-19): the whole WireToSurface1 contract rather than
ClearCodec under-fill alone, and option A, decoding onto a seeded tile, on the conductor's
recommendation. They were shown a lens pass that found: the gap is wider than under-fill (any pixel
no layer reaches, such as a stream with no residual and a subcodec over part of the rectangle; the
decoder's own test pinned zero bytes under a band gap); RemoteFX has the same shape, starting from
opaque black; FreeRDP 3.33.1 decodes both codecs straight into the surface (`gdi/gfx.c`), so the
earlier pixel stays, and copies a ClearCodec glyph out of the surface (`clear.c`); the spec does not
say what an unwritten pixel holds; no captured stream reaches this (both WS2019 ClearCodec corpora,
854 streams and 1.32 M pixels, decode with no unwritten pixel), and whether real RemoteFX streams
leave gaps was not measured; Progressive already blits only each rectangle it decodes; ADR-0010's
`FrameUpdate` is untouched. Rejected: B, a blit masked on alpha 0, which cannot cover RemoteFX
(its unwritten pixels have alpha 255) and rests on the NSCodec alpha this amendment's call 2 corrects; C, reversing
the #643 call 2 and refusing under-fill, which leaves partial coverage open; D, painting black and
widening the docs. A better derivation does not reopen these; the maintainer does.

**Derived, not judged:** the tile's pixel order (the surface's RGBA, swapped to BGRA around a
ClearCodec decode), the off-surface seed, and that the seed copy is not charged to `call_spent` on
its own (`docs/map/territory/egfx-graphics-pipeline.md`).

**Measured after the change.** Both WS2019 ClearCodec captures replay with no error and
byte-identical to the `ironrdp-graphics` oracle on a zero seed, and the RemoteFX corpus still
matches FreeRDP's tile digests on an opaque-black seed, the buffer FreeRDP was given. The proofs are
wire-format round-trips through `GraphicsProcessor::process` over a pre-painted surface. The timing
is in `docs/map/territory/bitmap-codecs.md`.

**What this does not decide.** A new surface's initial content (#655), which a pixel no codec writes
over a never-painted area now shows, in a glyph stored there too; Planar and uncompressed
WireToSurface1, which cover the whole rectangle; Progressive; Surface Bits.
