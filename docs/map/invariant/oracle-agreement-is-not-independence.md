# Oracle agreement is not independence

## The fact

`ironrdp-graphics` is a **differential oracle**, not an authority. It shares this
project's lineage — the same spec, read the same way, by an implementation this
project was written against — so *agreement* is weaker evidence than the
byte-identical comparison makes it look, and *disagreement* does not automatically
mean justrdp is wrong.

Two consequences, and both are asymmetric:

- **Agreement** proves the two implementations made the same decisions. Where the
  spec is ambiguous, that is one reading confirmed twice, not a reading validated.
- **Disagreement** is an adjudication, not a verdict. The tie-break is FreeRDP
  and the real-server corpus — and it has already gone *against* the oracle.

## Why it is cross-cutting

Every codec claim, the pointer decoder, the licensing crypto and the PDU
round-trips all rest on the same evidence type. The limit is a property of the
*method*, not of any decoder, so it cannot be stated inside one territory without
being re-derived in the next one. It also crosses from code into process: it is the
reason ADR-0007 verifies stage boundaries, and the reason the ClearCodec corpus
exists as data rather than as a test assertion.

## Territories it holds in

- [Bitmap codecs](../territory/bitmap-codecs.md) — the primary consumer of the
  oracle.
- [EGFX graphics pipeline](../territory/egfx-graphics-pipeline.md) — the phase-2
  rewrite's exit criterion is an oracle pass.
- [Verification harness](../territory/verification-harness.md) — where the limit
  bounds what the whole harness can claim.
- [Licensing](../territory/licensing.md) — `differential_license_crypto` is that
  territory's only proof.
- [Pointer & cursor](../territory/pointer-cursor.md) —
  `differential_pointer_ironrdp`.

## What a violation looks like

Three shapes, and none of them announces itself:

1. **A green oracle pass read as correctness.** Both implementations mishandle the
   same ambiguous field identically; the test is byte-identical and the picture is
   wrong on a server neither was tested against.
2. **A "fix" that regresses against real servers.** The oracle rejects a stream a
   real Server 2019 sends, someone treats the divergence as our bug, and the
   corpus-required tolerance is removed. The 0.9 oracle had **two bit-level
   ClearCodec defects** that rejected genuine Server 2019 streams: the swapped
   SHORT_VBAR_CACHE_MISS field layout and the 0-bit single-palette RLEX parse (fixed
   upstream by 0.11, #576; ADR-0011's #587 closure counts the shapes each rejected)
   — so this is not hypothetical here.

3. **An owned basis that is derived too narrowly to be independent of anything.** The
   subtlest shape, and the only one that survives *replacing* the oracle: hand-derived
   expectations, written precisely because the oracle could not arbitrate, transcribe a
   function without the initial state its caller sets — and so certify a decoder that is
   correct symbol-by-symbol and wrong from the first symbol on. #168 is the worked
   case: five of eight FreeRDP-derived SRL vectors were computed at `kp = 0`, where
   FreeRDP's `progressive_rfx_upgrade_component` sets `kp = 8` — 110 lines outside the
   range the vectors cited. Re-running them at `kp = 0` reproduced all eight claimed
   values exactly, so the wrong initial state was the whole of the error.

   **Whether the oracle *caused* it is not settled, and the shape does not need it to
   be.** `kp = 0` was `ironrdp-graphics`'s initial value, so the basis may have adopted
   the state of the thing it was replacing; but FreeRDP also declares its state
   `WINPR_C_ARRAY_INIT` before assigning `kp`, so a reader who stops at the declaration
   lands on 0 too. Both hypotheses predict the same 8-of-8 fit and nothing separates
   them. Recorded here as the weaker, load-bearing claim rather than the stronger,
   unfalsifiable one — a shape stated beyond its evidence is the next thing to be
   walked past.

The tell for the first two: the argument for a change is *"the oracle does X"* with no
FreeRDP citation and no corpus fixture. The tell for the third is mechanical and needs
no attribution at all — **a citation that spans fewer lines than the state it depends
on**. Initial state is set by callers; a range that covers only the algorithm cannot
show it.

## Discovery history

- **ADR-0003** — the oracle strategy, adopted with the phase-out condition built in.
- **ADR-0007 (#58/PR #81), amended #118** — where no assembled oracle exists,
  verify stage boundaries; the amendment adds *assembly-layer independence*, which
  is this fact applied one level down.
- **#127** — ClearCodec divergences from FreeRDP adjudicated as **required
  tolerances**, backed by the `clearcodec_corpus` fixtures (memory
  `clearcodec_corpus_required_tolerances`). The oracle lost that argument. #587 took the
  RLEX over-fill clip out of that set: the over-fill came from a parse #131 corrected, and
  no corpus stream over-fills. #643 then replaced the clip with a refusal, as FreeRDP has
  ([bitmap codecs](../territory/bitmap-codecs.md)).
- **#194 → #168** — the third shape above, found one slice after the basis landed.
  #194 built an owned basis precisely *because* the oracle could not arbitrate SRL, and
  the basis was still derived at the wrong initial state. The lesson is not that #194
  was careless: it is that "derived from FreeRDP" is a claim about a *range of lines*,
  and the range that holds the algorithm is rarely the range that holds its initial
  state. A second round of the same pass then found the mirror image — properties and a
  fuzz target *generated inside* the guarantee they existed to be independent of, so
  neither could reach the defects they were added for.
- Memory `ironrdp_oracle_shares_lineage` records the lineage limit itself, naming
  ClearCodec and RemoteFX compositing as the weakest cases for DoD ④ independence.
- **#782 — a disagreement settled on the spec's text alone, and settled wrongly.** #41 found that
  the oracle does not flip a 1 bpp pointer, and diverged from it because `[MS-RDPBCGR]`
  2.2.9.1.1.4.4 says bottom-up. No server's bytes were looked at, though the tie-break above names
  them, and the captures of #554 sat unread for orientation until a host saw a pointer upside down.
  The restatement test as it stood passed that divergence, since it asked only for a spec section or
  the corpus. It now asks for the server's bytes on the receive path, where the servers differ from
  the spec here ([pointer & cursor](../territory/pointer-cursor.md)).
- **#286 — the first instance at the *design-constant* layer**, and every row above it is
  about decode output. `ironrdp-egfx`'s compositor carries `MAX_SURFACE_DIM: u16 = 16384`
  and `MAX_COMPOSITOR_BYTES = 256 * 1024 * 1024` — both of `justrdp::egfx`'s constants, at
  the same values, with near-identical justifying prose about a 4K surface being ~33 MiB and
  servers keeping a handful of those. The direction of the lineage was not established; the
  independence was. What it cost was an **argument**, not a test: the most natural defence of
  keeping 16384 was *"neither reference client goes higher"*, and that sentence is
  self-citation. The independent reference, FreeRDP, caps neither site. Adjudicated in
  [ADR-0009](../../adr/0009-tolerant-negotiation-posture.md)'s 2026-09-16 amendment. **The
  restatement test below catches this one** — *"our constant is 16384 and no server has
  ever sent more"* survives without naming ironrdp, and that is what the decision rests on.
  *(2026-12-22: the second half no longer holds. WS2019 answered a connect of three monitors spanning
  17280x800 with that size (#765,
  [MCS / GCC channel setup](../territory/mcs-gcc-channel-setup.md)); the cap stays on ADR-0009's
  other ground, the 32-bit `usize` product.)*

## Where it will recur

**If a change's evidence is "the oracle agrees" or "the oracle disagrees", it is
subject to this.** The test is one question, asked before acting on a divergence:

> Restate the finding without naming the oracle. *"Our decoder does X and the spec
> section / the corpus says Y"* survives; *"ironrdp-graphics does it differently"*
> does not. On the receive path the spec section alone does not survive either where a
> capture can be read: read what the server sent (#782).

**And it recurs on a schedule nobody sets: whenever the oracle's own version moves.**
A dependency bump normally changes the code under test; this one changes the
*measuring instrument*, so a green suite afterwards means "the two still agree",
which is a different sentence from "we are still correct". The bump is therefore
gated on **reading the upstream changelog for codec-behaviour changes**, not on the
suite going green — and the reading has three possible answers, each with a
different consequence:

| The oracle changed… | What it means here |
|---|---|
| a codec we **delegate to at runtime** — **none since #189**, when zgfx was self-owned and `egfx-bootstrap` deleted; kept as a row because the answer "there is no live path" is the thing to re-check, not to assume | was: a live-path change, not just a test change — prove it on the VM |
| a codec we **self-own** | our differential's expected value moved; adjudicate against FreeRDP/corpus before touching our code |
| a path we **do not implement** | expected no-op; say so, and check the differential actually walks the case rather than assuming |

Worked example, 0.8 → 0.9 (#184/#186): the single behavioural change was
Devolutions/IronRDP#1395 (Progressive stops requiring a CONTEXT block per frame) —
row 1, so it was proven against the real VM and recorded on #170, whose slice must
reproduce it. `ironrdp-pdu`'s mouse wheel-rotation decode fix was row 3, because
justrdp encodes input and has no mouse decode path. Nothing touched ClearCodec,
NSCodec, pointer or RemoteFX WTS1, so the #127 tolerances were not re-litigated.

Worked example, 0.9 → 0.11 (#576), both changelogs read entry by entry:

- **Row 1: nothing.** No codec is delegated at runtime.
- **Row 2, and the suite noticed:** RLGR1 `kp` (`UQ_GR`), the Progressive `quality = 0xFF`
  sentinel, per-context CONTEXT blocks, SRL magnitude coding and per-band stream restarts,
  ClearCodec's short V-bar field layout, single-entry RLEX palette, RLEX over-fill and NSCodec
  subcodec, and zgfx multipart splitting at 65535 bytes. Each had a test pinning the old
  behaviour, and ADR-0011's #576 amendment records what became of each.
- **Row 2, and nothing noticed:** Progressive keys tiles by surface, clips to REGION
  rectangles, rounds `q < 6` in `dequantize_component_ccq` and corrects its base quant scale;
  RLE consumes a foreground pixel only in set-foreground runs and caps dimensions; Planar checks
  sizes before allocating; zgfx bounds decompression at 64 MiB per segment; pointers decode at 4
  and 8 bpp with a palette; ClearCodec accepts a glyph hit whose area matches the cached glyph's.
  No test went red on any of them, which says only that no differential feeds them an input on
  which the two sides now differ. Two of them were places where our behaviour and the 0.11
  oracle's differed, adjudicated in #586 against the spec and FreeRDP: ClearCodec now accepts a
  same-area glyph hit ([bitmap codecs](../territory/bitmap-codecs.md)), and 4 bpp pointers stay
  refused ([pointer & cursor](../territory/pointer-cursor.md)).
- **Row 3:** the new `rfx` `TileDecoder`/`MessageDecoder` and `alpha` modules, and every
  `ironrdp-pdu` change outside the two codecs (redirection, window orders, heartbeat, bulk
  compression, logon errors). One of these weakens an instrument rather than moving a value:
  `ironrdp-pdu` now tolerates unknown flag bits and several malformed headers, so the R3
  acceptance checks in `justrdp/src/connect.rs` that decode our frames with it no longer reject a
  frame of ours that sets such a bit. #587 listed them per frame and gave the Connect-Initial and
  Client Info checks owned assertions where the relaxation hid a field they read
  ([MCS / GCC channel setup](../territory/mcs-gcc-channel-setup.md#reference-behaviour)).

Worked example, `ironrdp-pdu` 0.11.0 → 0.11.1 and `ironrdp-graphics` 0.11.0 → 0.11.2 (the lock
#689 moved; read in #714, both changelogs entry by entry):

- **Row 1: nothing.** No codec is delegated at runtime.
- **Row 2, and nothing noticed:** the ClearCodec decoder draws a full V-bar cache hit on a slot
  it never stored as a column of zero pixels, and a short V-bar hit on one as zero pixel rows,
  instead of failing the update (IronRDP `9265fde83f`). Ours refuses both (`vbarIndex`,
  `shortVbarIndex`), as #127 decided against FreeRDP's dummy fill. `clearcodec_corpus` feeds
  both decoders only real streams, none of which hits an unstored slot, so the two sides now
  differ on an input no differential walks. That commit says Windows servers send such hits
  "for example after a cache reset", which #127 did not weigh. #719 measured it on 2026-12-16: a
  WS2019 session resized four times through Display Control (`replay-reset.bin`, 3189 payloads,
  83,701 full and 1,831 short V-bar hits) hits no slot it never stored, so the refusal stands. The
  server sent no FLAG_CACHE_RESET, so the case the commit names is still unreached
  ([bitmap codecs](../territory/bitmap-codecs.md)). `dwt_extrapolate::decode`, which `differential_progressive_stages`
  compares against, moved to SIMD with bit-identical output, and the suite agrees.
- **Row 2, moving only a harness:** RemoteFX quantization and the forward DWT low-pass now round
  as `[MS-RDPRFX]` specifies. `differential_rfx` uses the oracle's `dwt::encode` and
  `quantization::encode` only to make its input streams, then feeds the same stream to both
  decoders stage by stage, so the inputs moved and the comparison did not.
- **Row 3:** the Progressive decoder reading the DWT variant per REGION and accepting a stream with
  no CONTEXT block, its REGION clipping budget, and `ProgressiveContextPdu::uses_reduce_extrapolate`'s
  deprecation (no differential drives `ProgressiveDecoder`); `PointerBitmapTarget::Software`
  premultiplying (`differential_pointer_ironrdp` uses `Accelerated`); the new `alpha::encode`,
  `nscodec`, `orders`, `rdstls` and `server_notifications` modules and the NSCodec client
  capability; the Progressive, `LogonInfoVersion*`, `ClientCoreData` and `ShareDataPdu` raw-bytes
  encoder fixes (no differential encodes those with theirs); the alpha-plane fix to
  `encode_bitmap_alpha` and `encode_channels_stream_alpha` (`differential_ironrdp_graphics`
  encoded with `encode_bitmap`, which calls `encode_channels_stream` with no alpha plane, until
  #690 moved that test onto our own encoder); the
  licensing PDUs' `Debug` output; `ClientLicenseInfo`'s HWID blob (no
  differential reads it); the VRDP pointer `totalLength` relaxation (the pointer differentials
  assert only frames ours accepts); Server Redirection version 1, window support level 3, the
  Auto-Reconnect and Status Info `pduSource` check, the `FastPathInputHeader` short-length error,
  and `ChannelName` clearing the bytes after its terminator. That one weakens an instrument a
  little: `ChannelDef::decode` builds the name with `ChannelName::new`, so a non-ASCII byte our
  encoder left after a channel name's terminator, which made 0.11.0's `as_str` return `None` and
  `differential_ironrdp`'s Connect-Initial test fail, is now cleared before `as_str` sees it. The
  name itself is read up to the terminator in both versions.
- On the new lock the `justrdp-codecs` suite and every differential in `justrdp-pdu`,
  `justrdp-security` and `justrdp` pass (2026-12-15).

Concretely:

- Adjudicate a divergence against **FreeRDP source and `clearcodec_corpus`**, not
  against the oracle, before changing anything.
- Check `crates/justrdp-codecs/tests/fixtures/` for a corpus case covering the input
  in question — a tolerance that exists there is a requirement.
- When the tie-break lands *against* the oracle, record it as a deliberate
  divergence in the decision record that owns that codec — ADR-0011's amendments for
  Progressive and zgfx, ADR-0003 for the ranking itself — or the next completeness
  pass proposes reverting it.
- **When a hand-derived expectation is written, derive its initial state from the
  reference's caller, not only from the function being transcribed** — and prove the
  basis is independent without the oracle's help. `rfx::srl`'s bit-cursor unit tests
  do that job for the SRL vectors: they pin bit order and end-of-stream behaviour with
  no second implementation involved, which is what the vectors' old "positive controls"
  only appeared to do.
