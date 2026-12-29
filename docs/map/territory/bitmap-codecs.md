# Bitmap codecs

## What it is

Turning compressed pixel payloads into RGBA: interleaved RLE and RDP6 planar (the
slow path), NSCodec, ClearCodec, RemoteFX (WireToSurface1) with its RLGR entropy
coder, DWT and quantization stages, and the colour-space conversions every one of
them ends in. This is the largest concentration of hand-written parsing over
attacker-controlled bytes in the repo. One encoder lives here too: RDP6 planar, for the
fast-path Bitmap Update a host's test server sends (#690).

## Governing decisions

- [ADR-0003](../../adr/0003-phased-codecs-differential-oracle.md) — phased ownership
  with `ironrdp-graphics` as a differential test oracle; derive from spec, prove by
  byte-identical output, then drop the dependency.
- [ADR-0007](../../adr/0007-stage-boundary-codec-verification.md) — where no
  high-level oracle exists, verify **stage boundaries** (entropy → dequantize → DWT →
  colour) against the oracle's primitives; the amendment (#118) adds assembly-layer
  independence.
- [ADR-0008](../../adr/0008-robustness-testing-fuzz-and-property.md) — property
  tests and fuzzing for untrusted-input parsers.
- [ADR-0012](../../adr/0012-consumption-site-totality.md) — a value the parser
  constrained is consumed here as arithmetic across a crate boundary, so the
  refusal lives at the consumption site and the threshold is written on the
  quantity the arithmetic uses. Where ADR-0008 governs *whether* a path may panic,
  this governs *which module owns the guarantee* once validation and use are apart.
- [ADR-0021](../../adr/0021-a-relay-host-reads-what-a-client-sends.md) Amendment
  (2026-12-09) — server-direction codecs for a host's test server, the RDP6 planar encoder
  among them, placed in this crate.

## Design model

- **Derive from the spec, prove against the oracle.** Structural similarity to
  IronRDP is explicitly *not* the goal, and byte-identical output is the only
  accepted evidence.
- **ClearCodec refuses a residual or RLEX layer that writes past its region, and accepts one
  that writes fewer pixels** (#643, the maintainer's call, 2026-11-18; recorded in
  [ADR-0009](../../adr/0009-tolerant-negotiation-posture.md)'s #643 amendment). A residual run, an
  RLEX run or an RLEX suite past the region's last pixel is a `ClearError` naming the layer, and
  the core skips that WireToSurface1 region with an `rdp_egfx` warning. FreeRDP 3.33.1 refuses the
  same over-fill (`clear.c`, `clear_decompress_subcode_rlex` and
  `clear_decompress_residual_data`). It refuses under-fill as well (`pixelIndex != pixelCount` in
  both functions), and that is not followed: `[MS-RDPEGFX]` 2.2.4.1.1.1 says the residual layer
  encodes "less than or equal to the number of pixels in the original image", and example
  4.1.1.2 decodes RLEX segments "until there is no more data left". The RLEX pages state no pixel
  total. A pixel no layer reaches keeps what the tile held, which `justrdp::egfx` seeds with the
  surface's earlier pixel (#646, the next bullet).
  Measured with the corpus census in `clearcodec_corpus.rs`, a parser independent of the
  decoder: `replay.bin` holds 26 RLEX regions and 32 residual layers, `replay-text.bin` 81 and
  37, and every one fills its rectangle exactly, so no captured stream reaches either the refusal
  or the under-fill path. Both tests assert it. A Windows 11 Enterprise session (192.168.136.163,
  2026-11-18, `capture_clearcodec_text_corpus_against_real_vm` with `JUSTRDP_TEST_SERVER=win11`)
  sent 1092 payloads, all decoded under the refusal: 119 residual layers and 495 RLEX regions
  (18 single-palette), every one exact by the census and by a second parser written apart from it,
  plus 16 NSCodec subcodec regions, 242 glyph stores and 227 glyph hits. It holds no shape the
  committed corpus lacks, so it was not committed. The over-fill clip this replaced had been recorded
  as corpus-required (#120, #127); the observation behind that, replay entry 0 over-filling
  (2026-07-02), was made before #131 corrected the single-palette RLEX parse the same day. Under
  the old 0-bit parse, which the 0.9 oracle shared, each segment over-fills by one pixel, and the
  census counts 8 inexact regions, the 8 single-palette ones (#587). `[MS-RDPEGFX]` example 4.1.1.2
  is decoded as a test and fills its 78x17 region exactly. The NSCodec subcodec the corpus carries
  (entry 30) is decoded (`decode_nscodec_region`, epic #132).
- **A ClearCodec or RemoteFX WireToSurface1 decode writes onto a tile its caller seeded, and a pixel
  it does not write keeps the seed** (#646, the maintainer's call, 2026-11-19; recorded in
  [ADR-0009](../../adr/0009-tolerant-negotiation-posture.md)'s #646 amendment).
  `ClearDecoder::decode`, `Clear::decode_to_bgra` and `RemoteFx::decode_to_rgba` take a
  `&mut [u8]` of `width × height × 4` bytes, a wrong length being `OutputLength`, instead of
  returning a fresh buffer, and `decode_to_rgba` returns whether a tileset was decoded.
  `justrdp::egfx` seeds the tile with the surface's current pixels, so ClearCodec under-fill,
  bands or subcodecs that leave gaps, and RemoteFX pixels outside the region or the tile set keep
  the surface's earlier pixel, as FreeRDP 3.33.1's decode into the surface does (`gdi/gfx.c`). A
  ClearCodec glyph stores the tile as decoded onto its seed. A ClearCodec NSCodec subcodec writes
  alpha `0xFF` (`[MS-RDPEGFX]` 3.3.5.1); it passed its alpha plane through, which egfx's forced
  alpha hid. On an error the tile may hold part of the decode, which is why egfx decodes onto a copy
  rather than into the surface. No captured stream leaves a pixel unwritten: both WS2019 ClearCodec
  corpora replay byte-identical to the zero-initialised oracle on a zero seed, and the RemoteFX
  corpus matches FreeRDP's digests on an opaque-black seed, the buffer FreeRDP was given. Each
  module has a property whose model of which pixels a stream writes is written apart from the
  decoder; `egfx.rs` proves each case through `GraphicsProcessor::process`. The
  `clearcodec_session` fuzz target decodes every frame through two decoders, one onto a tile of
  `0x00` bytes and one onto `0xFF`, and requires each pixel of an `Ok` to be written the same
  on both or to keep each side's seed, so a write that depends on the seed fails; a glyph-hit
  area check that let a glyph of another area through panics in the copy onto the tile. That
  target was not run (`cargo fuzz` does not link on the Windows host), and its check was not
  watched failing.
  **Timing** (2026-11-20, alternating pairs per `docs/agents/thegraph.md`, five each, pinned to
  one core, the host shared with other sessions): the codec benches moved inside their spread,
  `clearcodec` 0.96–1.12 ms on master against 0.87–1.06 ms, `remotefx` 166–182 ms against
  147–188 ms with one run at 256 ms. The seed copy is in egfx, which these benches do not time, so a
  throwaway bench replayed the same corpora through each egfx arm's old and new work. ClearCodec's
  old arm (decode onto a zeroed buffer, then `color::to_rgba` into a second one) took 1.29–1.70 ms
  and the new one (seed copy, R/B swap, decode, swap back) 1.21–1.52 ms, lower in all five pairs,
  because the swap in place replaces an allocating conversion. RemoteFX's old arm took
  158–181 ms and the new one 161–270 ms: the minimum is 2 % higher, inside the spread.
- **ClearCodec refuses trailing layer bytes, a zero residual `runLengthFactor1` and a raw
  subcodec that is not exactly `3 * width * height` bytes** (the maintainer's call, 2026-11-18,
  continuing ADR-0009's #643 amendment). Bytes after a residual layer's last whole run segment
  (1-3) or a subcodec layer's last whole subcodec (1-12) are `NotEnoughBytes`; they used to end
  the loop unread. FreeRDP 3.33.1 does not refuse them by count: `clear_decompress_residual_data`
  and `clear_decompress_subcodecs_data` read a whole segment or header from the stream regardless
  of the layer's count, so a partial one fails at the end of the stream and otherwise eats into the
  next layer. A zero `runLengthFactor1` is refused on `[MS-RDPEGFX]` 2.2.4.1.1.1.1's MUST alone;
  FreeRDP writes nothing for it, refusing it only once the tile is full. The raw count follows 2.2.4.1.1.3.1's "MUST NOT exceed", and
  a short count was already refused, which together match FreeRDP's `!= nSrcSize`. A throwaway
  census written apart from the decoder found none of the three in `replay.bin` (32 residual, 27
  subcodec layers), `replay-text.bin` (37, 84) or a second Windows 11 session the same day (551
  payloads, 102 and 273, every payload decoded; it is not the 1092-payload session above, and
  neither it nor the census is committed). No capture holds a raw subcodec region, so that refusal
  rests on authored vectors.
- **ClearCodec refuses a subcodec of any kind above `3 * width * height` bytes, a zero residual
  `runLengthFactor2` or `runLengthFactor3`, and trailing bands bytes** (#647, the maintainer's
  call, 2026-11-18, continuing ADR-0009's #643 amendment as calls 7-9). The byte bound is
  `[MS-RDPEGFX]` 2.2.4.1.1.3.1's sentence on `bitmapDataByteCount`, checked once per subcodec
  before its bitmap is decoded; FreeRDP 3.33.1 applies it to raw alone, so for NSCodec and RLEX the
  refusal is stricter than FreeRDP. An NSCodec bitmap's 20-byte header means no NSCodec subcodec
  fits a region under 7 pixels, and one without chroma subsampling whose Y, Co and Cg planes are
  all stored raw is refused at any size, so an NSCodec region must be compressed to pass. The zero factors follow 2.2.4.1.1.1.1's MUSTs, which FreeRDP does
  not check; the RLEX segment's factors carry no such sentence and are not checked. One to ten
  bytes after the last band are `NotEnoughBytes`, as in the other two layers; FreeRDP checks a
  band header against the whole stream rather than `bandsByteCount`, so it fails only where the
  stream ends and otherwise reads into the subcodec layer. Both WS2019 captures decode every entry
  under the three checks, the NSCodec region of entry 30 included. The Windows 11 sessions, and
  their 16 NSCodec regions, were not re-run against the bound.
- **ClearCodec refuses glyph flags, V-bar cache hits and bands that do not fit their tile** (#649,
  the maintainer's call, 2026-11-18, ADR-0009's #643 amendment calls 10-14): GLYPH_INDEX on a tile
  over 1,024 pixels; a GLYPH_HIT followed by any bytes; a VBAR_CACHE_HIT whose stored V-bar is not
  the band's height; a SHORT_VBAR_CACHE_HIT whose short V-bar, at its `shortVBarYOn`, runs past
  the band; and a band whose `xEnd` or `yEnd` is outside the tile. The first four rest on
  `[MS-RDPEGFX]` 2.2.4.1, 2.2.4.1.1.2.1.1.1 and 2.2.4.1.1.2.1.1.2; the band rule on ADR-0009
  §3(b). Each replaced a silent fit: an oversized glyph tile decoded and went unstored, so its
  later hit failed as a cache miss; the V-bars were clamped to the band (#116); the band's outside
  part was dropped. FreeRDP 3.33.1 differs on each. It caps a glyph tile only at `1024 * 1024`
  pixels (`clear.c:951`), an overflow ceiling, not the 1,024-pixel slot of 3.3.1.9. It draws a
  glyph hit and then ignores fewer than 12 trailing bytes or composites 12 or more
  (`clear.c:1158-1170`). It fits a V-bar to the band height: the V-bar update cuts the three fills
  of a short V-bar to the band (`clear.c:813-875`), and a check every column passes after it logs
  a stored V-bar of another height, then truncates or zero-fills it (`clear.c:881-890`); the `count > nHeight`
  cut at `clear.c:900` is to the tile's height. And it draws a band's columns past the tile onto
  the surface, failing only past the surface (`clear.c:896-909`), while its subcodec path refuses
  out-of-tile geometry (`clear.c:500-514`). Measured after the
  change: `clearcodec_corpus.rs` replays both WS2019 captures, `replay.bin` and `replay-text.bin`,
  with every entry decoded and every glyph hit drawn from its store; `real_server_corpus.rs`
  decodes all 1432 Surface Bits NSCodec streams; and a Windows 11 Enterprise session
  (192.168.136.163, 2026-11-19, `capture_clearcodec_text_corpus_against_real_vm` with
  `JUSTRDP_TEST_SERVER=win11`) sent 1634 ClearCodec payloads, 542 glyph stores and 329 glyph hits,
  every one decoded. That capture was not committed.
- **WS2019 hits no ClearCodec V-bar slot it never stored, across four resizes** (#719,
  2026-12-16). A full or short V-bar cache hit on an unstored slot is refused (`vbarIndex`,
  `shortVbarIndex`), as #127 decided; FreeRDP and the `ironrdp-graphics` 0.11.1 oracle draw it
  as zeroes, the oracle's commit (`9265fde83f`) saying Windows servers send such hits "for example
  after a cache reset". A refusal costs one region, not the session: `justrdp::egfx` logs
  `ClearCodec WTS1 decode failed` and skips it. A Notepad session with long text typed into it,
  a second Notepad opened and closed, and four Display Control resizes, each a `ResetGraphics`,
  sent 3189 payloads (954,440 bytes) with 83,701 full and 1,831 short V-bar hits, every one on a
  slot an earlier stream stored, and 2,201 glyph hits, through one decoder. Both decoders accept
  every payload, byte-identical.
  `fixtures/clearcodec/replay-reset.bin` keeps the session and `replay-reset-events.tsv` where
  each resize falls in it; `clearcodec_corpus.rs` asserts the resizes, hits after each, and no
  unstored hit in any of the three captures. The server sent no FLAG_CACHE_RESET, and the V-bar
  cursors never wrapped (6,685 of 32,768 full and 4,854 of 16,384 short slots stored), so a hit
  after a cache reset is unmeasured (Known holes). Both decoders keep stored V-bars across
  FLAG_CACHE_RESET and reset only the cursors (`VBarCache::reset` in the oracle). **The server
  keeps its V-bar state across `ResetGraphics` and draws from it**: of the V-bar hits after each
  resize, 69,225 of 76,385 full and 1,089 of 1,191 short land on a slot stored before that
  resize (per resize, full 8,565/10,488, 15,696/20,561, 34,441/34,785, 10,523/10,551). So a
  client that cleared its ClearCodec caches on `ResetGraphics` would miss tens of thousands of
  hits; `justrdp::egfx` keeps them, since `ResetGraphics` frees nothing
  ([EGFX graphics pipeline](egfx-graphics-pipeline.md)). `clearcodec_corpus.rs` asserts the
  totals and a full and a short such hit after each resize; an independent Python walk during
  #719's review counted the same totals.
- **A ClearCodec stream without GLYPH_HIT and with no composite payload is refused** (#651, the
  maintainer's call, 2026-11-19, ADR-0009's #643 amendment call 16), with GLYPH_INDEX or without,
  CACHE_RESET alone included: `NotEnoughBytes` naming `CompositePayload`. It used to draw an
  all-zero tile and, with GLYPH_INDEX, store it as the glyph. `[MS-RDPEGFX]` 2.2.4.1 calls the
  payload optional but says the glyph data "is present" in it without GLYPH_HIT; FreeRDP 3.33.1
  refuses a non-hit stream with fewer than 12 bytes left (`clear.c:1158-1170`). CACHE_RESET still
  resets the V-bar cursors on the refused stream, as 2.2.4.1 resets them "before decoding the
  stream" and FreeRDP does at `clear.c:1144-1147`;
  `a_refused_cache_reset_only_stream_still_resets_the_vbar_cursors` pins it.
- **A ClearCodec glyph hit draws the cached pixels as any rectangle of the same area** (#586).
  `[MS-RDPEGFX]` 4.1.1.5 stores a glyph as a linear pixel stream with no dimensions and hits a
  2x8 glyph as 4x4 and as 8x2; the `ironrdp-graphics` 0.11 oracle does the same. A hit of a
  different area is refused. FreeRDP also accepts any area up to the slot's buffer (`clear.c:991`
  compares with `glyphEntry->count`, which `:1020-1033` only ever grows, so a hit can read pixels
  an earlier, larger glyph left behind); that is not followed,
  the maintainer's call (2026-11-03): no server has been seen sending one, and the decoder has
  no channel to report the tolerance as ADR-0009 requires.
- **WS2019 sends glyph hits, and draws each into the rectangle its glyph was stored with**
  (#587, 2026-11-18). Hits themselves had been seen before: #272's probes on 2026-09-17 decoded
  glyph hits (`flags` 0x03) to compare kept and fresh caches
  ([EGFX graphics pipeline](egfx-graphics-pipeline.md)), but nothing recorded their shape and no
  fixture kept them. A Notepad session with text typed into it sent 781 ClearCodec payloads:
  294 glyph stores and 368 glyph hits, every hit on a slot stored earlier in the session and
  none with a different width or height, so the same-area rule above has no real-server stream
  behind it either way. A second session through the committed harness the same day: 1098
  payloads, 219 stores, 791 hits, none reshaped. A passive desktop sends few: `replay.bin` (2026-06-11) holds 0 hits in 73
  payloads, and a 20 s capture on 2026-11-18 held 1 in 34. The typed-text session is
  `fixtures/clearcodec/replay-text.bin`, captured by `capture_clearcodec_text_corpus_against_real_vm`;
  `clearcodec_corpus.rs` asserts that every hit draws its slot's rectangle and the pixels its
  store decoded to, a glyph-cache read `replay.bin` never reaches.
- **The real-VM Planar/RLE differential passes on the 0.11 oracle** (#587, 2026-11-18).
  `captured_bitmap_rectangles_decode_identically_in_ironrdp` captured 71 compressed bitmap
  rectangles from WS2019 and all 71 decoded byte-identically in both stacks, under 0.10's new
  Planar size checks and RLE dimension cap. The run does not report how many were Planar and how
  many RLE.
- **WS2019's Progressive payloads decode with no tile skipped** (#587, 2026-11-18).
  `progressive_payloads_decode_against_real_vm` now asserts it: `ok:` in the capture manifest
  counts a payload whose parse succeeded, and a tile that fails inside it is only counted in
  `tiles_skipped`, so the test compares the decoded tile total with the tiles its own parser
  found. Runs on 2026-11-18: 1 payload with 1 `TILE_FIRST`, then 3 payloads with 5, all decoded.
  No `TILE_UPGRADE` arrived, so the upgrade path is not covered by this assertion on this
  server's default connection type.
- **NSCodec accepts a zero luma, Co or Cg plane count, which `[MS-RDPNSC]` 2.2.2 forbids** (#371,
  the maintainer's call). `decode_plane` fills a zero-length plane with `0xFF`, as FreeRDP does
  for every plane (`nsc.c`, `nsc_rle_decompress_data`); the spec allows that only for alpha.
  Shown that refusing would be stricter than FreeRDP and would end a Surface Bits session (an
  NSCodec decode failure is fatal there), that neither real capture holds such a stream (the
  ClearCodec corpus and #150's 1432 Surface Bits streams), and that the cost such a stream buys
  is already bounded (#370's per-update budget, the ClearCodec region's rect), the maintainer kept
  the tolerance.
- **NSCodec ignores bytes after its last plane and truncates a plane longer than its expected size**
  (#649, the maintainer's call, ADR-0009's #643 amendment call 15, an exception to call 6).
  `[MS-RDPNSC]` 2.2.2 says nothing of trailing bytes, and says a plane's byte count "MUST NOT be
  larger than the expected size" of the plane; `decode_plane` reads such a plane as raw and keeps
  its first expected-size bytes. FreeRDP 3.33.1 does both: `nsc_stream_initialize` checks only
  that the declared planes are present, and `nsc_rle_decompress_data` copies the expected size of
  a longer plane (`nsc.c:215-224`). Kept for the reason the
  zero-count tolerance above was kept: the decoder serves Set Surface Bits, where a decode failure
  ends the session. The corpus-reach mutations behind the call reached neither branch in the
  ClearCodec corpus or #150's 1432 Surface Bits records.
- **Stage boundaries are the unit of verification** where the assembled decoder has
  no counterpart to compare against (RemoteFX, ADR-0007).
- **Decoders write into a caller-provided buffer** wherever the frame path allows
  it, rather than returning an owned `Vec` — the copy ADR-0010 removed. ClearCodec and RemoteFX
  WireToSurface1 do since #646.
- **RemoteFX has two block namespaces that collide by value.** WireToSurface1's
  `TS_RFX_*` and WireToSurface2's `RFX_PROGRESSIVE_*` both number their blocks
  `0xCCCx`, and only **two of the eight agree** — `0xCCC0` Sync and `0xCCC3` Context.
  The other six differ: `0xCCC1` CodecVersions vs FrameBegin, `0xCCC2` Channels vs
  FrameEnd, `0xCCC4` FrameBegin vs Region, `0xCCC5` FrameEnd vs TileSimple, `0xCCC6`
  Region vs TileFirst, `0xCCC7` TileSet vs TileUpgrade (WireToSurface1 first in each
  pair). So no block constant crosses between the two parsers. The same trap repeats
  one level down: progressive's `RFX_COMPONENT_CODEC_QUANT` swaps HL and LH at every
  DWT level relative to classic `TS_RFX_CODEC_QUANT`, so a quant read with the wrong
  decoder yields plausible values with two bands transposed rather than an error
  (#167). What makes both silent is that the wrong reading still *parses*: `0xCCC2`
  routed to the WireToSurface1 walker decodes as a channel list.
- **Progressive's upgrade entropy state starts at `kp = 8`, and that constant is not
  where the algorithm is.** FreeRDP sets it in `progressive_rfx_upgrade_component`
  (`progressive.c:1272`), the sole caller of the SRL reader — so a transcription that
  reads only `progressive_rfx_srl_read` gets a decoder that is correct symbol-by-symbol
  and desynchronised from the first symbol of every component, because `k = kp / 8` is
  1 rather than 0 and the zero-encoding phase reads a run-length bit the other decoder
  never reads. Both references made the mistake easy: `ironrdp-graphics` 0.9 started at 0
  (`srl.rs:26`), and FreeRDP declares the state `WINPR_C_ARRAY_INIT` before assigning
  `kp`, so stopping at the declaration also lands on 0. That is how it survived into
  #194's owned basis and out again in #168 (see
  [oracle agreement is not independence](../invariant/oracle-agreement-is-not-independence.md)).
  This is the same silence as the block-namespace collision above: the wrong reading
  still decodes.
- **A band's `num_bits` and `shift` are not 4-bit nibbles — they reach 30 and 29.** A
  bit position is `quant + prog_quant`, the *sum* of two nibbles; `num_bits` is the
  difference of two such positions and `shift` is one minus one. Sizing anything on
  "it's a nibble, so ≤ 15" is wrong in the direction that does not announce itself:
  #168 capped the truncated-unary magnitude loop at `i16::MAX` on that premise, which
  is correct for every `num_bits ≤ 15` and silently desynchronises the shared SRL
  cursor above it. Exported as `rfx::srl::MAX_BIT_POS` so #169 inherits the derivation
  rather than the conclusion.
- **A guarantee the parser proves is not held where the value is used, and this
  territory is where that bites** ([ADR-0012](../../adr/0012-consumption-site-totality.md)).
  `justrdp-pdu` masks quant nibbles to `0..=15` and rejects an NSCodec colour-loss
  level outside `1..=7`; `justrdp-codecs` then shifts by those values across a crate
  boundary, through plain `pub` fields and bare `u8` parameters that carry none of it.
  Three sites, and the census kept mis-sizing itself because each is safe for a
  *different* reason: `planar.rs`'s `cll` is safe **by construction** (`header & 0x07`),
  `progressive::dequantize_first_pass` **by a validating caller** (`first_pass_shift`),
  and `quant::dequantize` / `nscodec::reconstruct` were safe **only by the parser's
  word** — the one reason that does not survive either function being `pub`. Both
  panicked at a shift of 16 or wider, reproduced. The threshold is on the **shift**:
  an exponent of 16 shifts by 15 and is fine, so a guard written as "the nibble
  exceeds 15" is off by one and would make the two dequantizers refuse different
  inputs for the same stated reason.
- **The two RemoteFX dequantizers give one quantity one answer, and the one that
  cost a decision was `exponent == 0`** (#233, [ADR-0012](../../adr/0012-consumption-site-totality.md) §3).
  `progressive::first_pass_shift` refused it from the start (`ZeroBitPosition`);
  `quant::shifts` skipped the band, because `saturating_sub(1)` cannot tell an
  exponent of 0 — which names no shift — from an exponent of 1, which names a shift
  of zero and must stay untouched. Both behaviours were pinned by green tests that
  did not cite each other. It is now `checked_sub` on both sides. Two things this
  leaves that the width refusal does not: it is the family's **first refusal a server
  can reach** (a `0x00` byte is two zero nibbles), and it is **not corroborated by the
  VM** — the safety of refusing rests on FreeRDP agreeing, so it is recorded as a
  FreeRDP-derived position rather than an observed one. The VM sends CAVIDEO only to an
  EGFX advertisement of 8 and 8.1 with `THINCLIENT` (162 payloads in one #554 session,
  none under the default advertisement), and the 41 in `justrdp-codecs/tests/fixtures/remotefx/`
  all decode, so none of them carries a zero exponent. The
  differential oracle disagrees and stays green only because no harness quant table
  carries a zero: `Quant::default()` is the MS server's own table (6..7) and the
  harness's second table is 8..12. **If one ever carries a zero the differential goes
  red, and that is the correct signal, not a false one.**
- **A property can be green on every seed it finishes and still be the most expensive artifact
  in the repo** (#262). `color::to_rgba`'s no-panic property — added by #238/#241, mutation-
  checked, three tests red with the guard off — hung on ~43% of seeds, because a **hang is not
  a red**: the property does not fail, it runs, and a hang never shrinks so nothing lands in
  `proptest-regressions/`. Cost before anyone read a cancelled log: **10 jobs, ~56.4
  runner-hours**. This is the third distinct way a green property in this territory has meant
  nothing — after a generator *bounded* to the parser's range (#211) and one too *wide* to
  satisfy the parser (#230) — and it is the first that no mutation can detect, because the
  missing guard turns the property silent rather than red.
- **Two more members of ADR-0012's class were found by enumerating it, and both were live**
  (#238). `color::to_rgba` sizes two buffers from wire dimensions and had neither artifact — the
  member the issue named. `nscodec::plane_sizes` multiplied `tw * height` unguarded, and
  `temp_dims` rounds a declared 65535 up to 65536, so `decode`'s own `u16` parameters reach an
  overflow on a 32-bit target. **`plane_sizes` refuses rather than saturates**, and the reason is
  worth keeping: its four numbers are *bounds* `decode_plane` trusts, whose empty-input branch is
  `vec![0xFF; original_size]` — a saturated `usize::MAX` would have turned an arithmetic overflow
  into an allocation of the address space. "Total" and "does not panic" are not the same
  requirement.
- **A zero extent passes every guard and bounds no loop, and `to_rgba` is where that cost
  something** (#262, [ADR-0012](../../adr/0012-consumption-site-totality.md) §5). At
  `width == 0` the checks that exist all *succeed* rather than refusing — `0 * bpp` is 0,
  `0 * height` is 0, and `src.len() < 0` is false, so the source-length check reports a
  satisfied source — and `for out_row in 0..height` then walks a bare `usize`. **The arithmetic
  was never the undefined part; the trip count was.** The guard is `Ok(Vec::new())`, placed
  *after* the depth check (`rle::decompress`'s order, so an unsupported depth stays
  `UnsupportedBitsPerPixel` at any extent).
  **`Ok` is a deliberate divergence from FreeRDP, not agreement with it**, and the axis is the
  part to remember: the reference splits on **who owns the destination**, not on
  decoder-versus-converter. Everything writing into a caller-supplied buffer succeeds at a zero
  extent (`freerdp_image_copy` `color.c:1155`, `_no_overlap`, `_overlap`, `freerdp_image_fill`);
  everything that *allocates and returns* refuses, including `freerdp_glyph_convert_ex`
  (`color.c:265-267`, `return nullptr`), which is `to_rgba`'s exact shape. We go the other way
  on what the one reachable consumer does with the error: `justrdp::egfx`'s uncompressed WTS1
  arm propagates a `ColorError` with `?`, **fatal for the session** where every other codec arm
  there warn-and-skips, and `[MS-RDPEGFX]` 2.2.1.2 makes `RDPGFX_RECT16` exclusive with no
  non-zero requirement — so `right == left` is spec-legal and refusing would drop a healthy
  session over a legal empty rectangle ([ADR-0009](../../adr/0009-tolerant-negotiation-posture.md)
  receive-path posture). `pointer::decode_pointer` also returns empty and is **not** the
  precedent: its reason is a protocol semantic (*a zero-sized shape means "no shape"*) that a
  bitmap has no counterpart for. **The `rle`/`planar` refusal is not a divergence row against
  this** — they refuse a zero extent as *policy*, which is a different act from bounding a loop,
  so ADR-0012 §3 is not the section in play.
- **The same hole was open one module over, and closed in the same change.**
  `nscodec::reconstruct` is `pub`, took `height` as a bare `usize`, and looped
  `for y in 0..height` with no zero guard — the second and only other member of the class, per
  derivation ④ in
  [untrusted decode never panics](../invariant/untrusted-decode-never-panics.md). Probing it at
  `usize::MAX` alone reports "returns promptly" and is misleading: an unchecked multiply in
  `temp_dims` panics before the loop is reached, so **the extreme masks the hang that lives one
  bit down**. Everything else in this territory is bounded by construction (`clearcodec`'s
  region walks and `pointer::decode_pointer` are `usize::from(<u16>)`) or guarded above the
  loop.
- **A `checked_mul` is not a bound, because `Vec`'s ceiling is `isize::MAX` and not
  `usize::MAX`** (#263). Every dimension guard in this territory — `color`, `planar`,
  `pointer`, `rle`, `nscodec`, `clearcodec` — was written as a `checked_mul` on the
  strength of the invariant note's own sentence, and that leaves a **2 GiB band** on a
  32-bit target where the guard returns `Some` and the allocation panics with *capacity
  overflow* inside `raw_vec`. Measured on `i686-pc-windows-msvc`: `40000 x 20000 x 4` is
  3_200_000_000. **Every guard in this territory now narrows through
  `justrdp_codecs::allocatable`**, one crate-private helper rather than six comparisons,
  because the largest buffer any of them may ask for is one quantity and ADR-0012 §3 asks
  a family for one answer. Four sites were reproduced in the band before it existed —
  `rle::decompress` (8 bytes of source requested 2_400_000_000), `pointer::decode_pointer`
  (66 MB of 1-bpp mask requested 2_228_190_000, from two `u16` parameters),
  `color::to_rgba` (558 MB of 8-bpp source requested 2_232_000_000) and `rfx`, which was
  reached *with a `checked_mul` already in place*. What sorts them is the **amplification
  factor**, not whether a length check exists: a gate against a buffer the caller holds
  bounds the request only by how much the decoder expands, and expanding is what these
  are for. The per-site adjudication is the table in
  [decoder dimension overflow on 32-bit](../invariant/decoder-dimension-overflow-32bit.md).
  The rule the family now follows: **the guard's threshold is the one the operation that
  can fail actually enforces**, and the safe sites here all satisfy it the same way — by
  measuring against a buffer that already exists rather than against a type's maximum.
- **The rectangle a WireToSurface1 payload declares is not this territory's to bound, and
  that is a boundary rather than an omission** (#263). `rfx::decode_to_rgba` refuses a
  `destRect` whose RGBA cannot be *addressed* — that is totality for its own `u16`
  signature, [ADR-0012](../../adr/0012-consumption-site-totality.md) §1 — and does not
  refuse one that is merely enormous, because the number that would make such a cap
  principled (`MAX_TOTAL_SURFACE_BYTES`) belongs to the surface model in
  [EGFX](egfx-graphics-pipeline.md). On 64-bit the arithmetic guard refuses nothing at
  all: 65535 x 65535 x 4 fits, and a 93-byte tileset returned `Ok` after allocating
  16 GiB in 18.9 s. Two halves, two owners, stated so neither is read as covering the
  other. Since #646 the codec allocates nothing: it takes the caller's `width × height × 4`
  buffer or refuses it as `OutputLength`, and egfx's `seed_tile` refuses a rectangle above
  `MAX_TOTAL_SURFACE_BYTES` before it allocates the tile. The no-panic property hands each
  case a buffer of its rectangle's size up to 1 MiB and an empty one past that, so its widened
  dimensions reach the length refusal on 64-bit rather than an allocation.
- **A no-panic property whose generator is bounded to the parser's range asserts the
  parser, not the function.** `nscodec`'s `reconstruct_never_panics_on_arbitrary_input`
  documented itself as covering *"any colour-loss level"* and generated `1u8..=7`.
  Measured: with the guard removed and that generator restored — master's exact state —
  the property passes **green over a live panic**, while the unit test beside it goes
  red. Same shape as
  [a later stage can hide an earlier defect](../invariant/a-later-stage-can-hide-an-earlier-defect.md),
  one layer out into the harness. The opposite convention was already written twice,
  in `fuzz/fuzz_targets/progressive_srl.rs` and `progressive_multipass.rs`, both of
  which hand quant nibbles over unmasked on purpose and say why.
- **Reduce-extrapolate is a second inverse DWT, not the classic one with different
  offsets.** An `n`-sample line splits `low = (n + 2) / 2`, `high = n - low` rather
  than in half, so 64 → 33/31, 33 → 17/16, 17 → 9/8. Three things change together:
  every subband offset *and length* (not only `LL3`, which is the half the epic
  originally recorded), the lifting tail (two shapes instead of a mirror), and the
  narrowing — FreeRDP `clampi16` saturates where the classic `trunc16` deliberately
  wraps, and the two differ by a full `u16` on an overflowing tap. Every region in
  the real capture asks for it, so it is the live path and the classic transform is
  the exotic one here.
- **The reduce-extrapolate lifting is two steps over whole lines, and the line's ends are
  only the neighbours they are given** (#816). An even sample is `low - (before + after) / 2`
  over its two highpass neighbours, an odd one `(before + after) / 2 + 2 * high` over its two
  even neighbours, each saturated to 16 bits, as in FreeRDP (`progressive.c:600-742`), with the
  division truncating toward zero. No even sample depends on another output, so all of them
  are computed first and then all the odd ones; `idwt_y` does this a row at a time. FreeRDP's
  separate first and last steps fall out of the neighbours: the first even sample has the first
  highpass twice; an odd-length line's last even sample has the last highpass twice; an
  even-length line has a zero highpass after its last, and its extrapolated lowpass sample stands
  as the even neighbour after that. The unit tests keep the sample-by-sample form as the
  reference.
- **A tile's store has a history, and the history is state.** Progressive's
  cross-pass store holds coefficients, signs and bit positions — and, less
  obviously, *the band layout it was written at* and *whether it is completely
  written*. Both were missing in #169's first revision and both produced silent
  wrong pixels: region flags are per-`WBT_REGION`, so reading the current region's
  extrapolate flag to judge a refinement answers a question about the wrong pass;
  and a first pass that fails at its second component leaves one component from
  this pass and two from the last, which a later upgrade refines with `Ok(())`.
  The general form is the rule #168 already paid for — **state that describes a
  buffer belongs with the buffer, not in whoever last touched it.**
- **The DAS sign array is the *quantized* coefficient, captured off the raw entropy
  output** (`progressive.c:876`) — before the LL3 delta and before the
  dequantization shifts. The oracle captures it after both (`progressive.rs:84`),
  and the two disagree on 8369 of 8829 real components, because the LL3 delta is a
  prefix sum that runs between the two points. The error is permanent rather than
  per-frame: the sign array routes every later refinement of that coefficient
  between the SRL and raw streams.
- **`RFX_TILE_DIFFERENCE` is an inter-frame delta against the persistent store, and
  it is a different mechanism from the LL3 delta.** The LL3 reconstruction is
  unconditional (`progressive.c:879`, `:921`); the flag selects
  `buffer += current` (saturating, both operands written) over `current = buffer`
  in the DWT entry (`:821-826`). Conflating them is easy — #169's own handover
  notes did — and it decides what the tile store must be keyed by: 1405 of 2943
  real first passes carry the flag, so a store keyed by anything other than the
  surface grid position adds the difference to the wrong thing.

- **The block-ordering rules are per payload, and the mask that holds them is not decoder
  state.** FreeRDP keeps them in `WBT_STATE_FLAG` (`progressive.h:204-210`), which reads like
  decoder state and is zeroed at the top of every `progressive_decompress` call
  (`progressive.c:2463`) — one call per surface command (`gdi/gfx.c:1116`). Scope is the whole
  design here: per-payload makes ordering a pure function over one parsed message list,
  per-stream makes it a field someone has to reset. Measured over the capture, the wrong
  reading rejects **51 of 52** payloads, because 51 carry `FRAME_BEGIN` with no `SYNC` and no
  `CONTEXT` and a carried mask sees each as a duplicate. Six conditions, **three** outcomes —
  two fatal, two skip one region and continue, the rest logged — so a single "validate the
  ordering" pass is wrong on four of the six rows (#170).
- **The tile store's free paths are not the PDUs named after them.** `DELETEENCODINGCONTEXT`
  frees nothing (FreeRDP's handler is a literal no-op, `gdi/gfx.c:1239-1246`) and
  `RESETGRAPHICS` frees nothing (it reaches `progressive_context_reset`, which is a stub —
  `progressive.c:2635`); `DELETESURFACE` is the only free (`gdi/gfx.c:1366`), and creation is
  lazy and idempotent per surface (`progressive.c:543-563`). Keeping the store across a reset
  is not merely FreeRDP-shaped: the server's *encoder* holds its reference frames across one,
  and `RFX_TILE_DIFFERENCE` adds against that shared reference, so a client that cleared while
  the server did not would decode every later difference tile against zeroes. An encoder that
  *did* reset cannot send a difference tile at all, so keeping is weakly dominant (#170).
  **The guard for that is the absence of a method, not a comment:** `SurfaceStore` offers only
  `delete_surface(surface_id)`, and `RDPGFX_CMDID_RESETGRAPHICS` carries no surface id, so the
  wrong call cannot be written. Clearing everything at once is already `close()`'s whole-object
  replacement (`justrdp/src/egfx.rs:725`), which is safe precisely because it is *obviously* too
  broad to reach for in a `RESETGRAPHICS` handler.
- **A region's tiles are bounded by its declared `tileDataSize` window, and the
  `numTiles` count is not policed against it.** This is **laxer than both
  references**, not a copy of either: FreeRDP drives by the window and then rejects a
  `numTiles` mismatch (`progressive_process_tiles` returns -1044; its `WLOG_WARN`
  there is the log level, not the outcome) and also rejects unless the window is
  consumed exactly; IronRDP drives by the count and discards the window. Tolerance is
  the permitted direction on a receive path (#167).

- **Every owned codec's speed over its real-server corpus** (#555, 2026-10-26), from
  `benches/real_server_corpus.rs`: one captured session per iteration, input bytes as throughput.
  Measured on an Intel i7-14700K (Windows 11, 64 GB), pinned to one performance core at high
  priority, twice in one sitting, with the host otherwise ~40 % busy. **Run 2 against run 1 is
  the same build, so its column is the noise floor, not a change.** Unpinned, the same pair spread
  −62 % to +97 %.

  | Group | Run 1 | Run 2 | Throughput (run 1) | Run 2 vs 1 |
  |---|---|---|---|---|
  | `nscodec` | 19.3 ms | 17.9 ms | 8.05 MiB/s | −7 % |
  | `planar` | 8.07 ms | 8.73 ms | 60.7 MiB/s | +8 % |
  | `rle/ws2019-memblt-16bpp` | 2.17 ms | 3.71 ms | 60.7 MiB/s | +70 % |
  | `rle/ws2008r2-15bpp` | 23.6 ms | 30.5 ms | 16.1 MiB/s | +30 % |
  | `rle/ws2008r2-8bpp` | 325 µs | 410 µs | 1.49 GiB/s | +26 % |
  | `pointer` | 48.3 µs | 65.0 µs | 135 MiB/s | +35 % |
  | `remotefx` | 184 ms | 187 ms | 2.35 MiB/s | +2 % |
  | `clearcodec` | 1.11 ms | 1.19 ms | 159 MiB/s | +7 % |
  | `progressive` | 360 ms | 406 ms | 2.42 MiB/s | +13 % |
  | `zgfx` | 3.15 ms | 3.04 ms | 39.3 MiB/s | −4 % |
  | `mppc` | 1.13 ms | 979 µs | 53.8 MiB/s | −14 % |
  | `ncrush` | 1.25 ms | 1.25 ms | 39.1 MiB/s | 0 % |
  | `xcrush` | 1.06 ms | 1.39 ms | 50.5 MiB/s | +30 % |
  | `pcm` | 3.14 µs | 2.91 µs | 29.1 GiB/s | −8 % |
  | `g711_alaw` | 10.4 µs | 14.3 µs | 2.20 GiB/s | +37 % |
  | `adpcm_ms` | 143 µs | 181 µs | 82.2 MiB/s | +27 % |
  | `adpcm_ima` | 66.1 µs | 115 µs | 177 MiB/s | +74 % |

  How a change is compared against this floor is `docs/agents/thegraph.md`
  § *Proof of a performance claim*.

- **A Progressive region repaints what earlier regions of its EGFX frame carried** (#216).
  - **The rule.** The REGION entries of one frame share their tiles: a tile is not repeated in a
    later entry, and the frame's rects are covered by all of the frame's tiles together.
    "Frame" here is `StartFrame` to `EndFrame`, which may hold several WireToSurface2 payloads
    (`[MS-RDPEGFX]` 2.2.4.2.1.5, v20260511). So `TileGrid` keeps the tiles updated since
    `Progressive::start_frame`, and each region paints, after its own tiles, every other one of
    them that its rects meet. FreeRDP keeps the same list (`updatedTileIndices`, emptied when the
    frame id changes).
  - **What it looked like without it.** Windows 11 build 26100 sends this on an ordinary connect:
    in one frame the first payload carried tiles (0,16) and (1,16) with a rect ending at y 1067, and
    the second payload's rect asked for their other 21 rows without sending them again. A 128 x 21
    strip of wallpaper stayed over the taskbar. Replaying the EGFX PDUs of a fresh sign-in there
    (1724 x 1139 at 150 %, network detection on, 2026-12-29), 4 of 67 frames had a payload that
    needed earlier tiles, and the final surface with and without them differed in those 2,688
    pixels and no other. At 100 % without network detection, 76 frames held no such payload. The
    WS2019 capture this omission was first accepted on (2026-08-19) had two payloads in 4 of 65
    frames and no shared tile.
  - **The pixels are recomputed, not kept** (the maintainer's call, 2026-12-29). The coefficients
    in the store give the same pixels as the pass that wrote them, byte for byte over the corpus'
    6193 tiles (`a_recomputed_tile_is_the_tile_its_last_pass_painted`). Keeping each tile's RGBA
    for the frame would cost 16 KiB per tile, about 7 MiB for the 459 tiles of the frame above,
    where two tiles are needed again.
  - **Recomputing is bounded apart from painting**, because it costs a whole tile however thin the
    rect. Measured `--release` on the maintainer's host, 2026-12-29, with 5461 tiles in the frame
    (what the store budget admits): about 22 µs per tile, so one region of 127 one-pixel columns,
    1057 bytes, cost 117 ms and painted 1.4 MB. `decode` therefore takes the number of tiles it may
    recompute, and `justrdp::egfx` derives it from the
    [per-frame paint budget](egfx-graphics-pipeline.md).
  - **Meeting the frame's tiles with the rects is not bounded.** Each tile walks the region's rects
    once. Same host and day, the lowest of six rounds in one run, 5461 tiles against 65,535 rects
    (524 KB): 0.72 µs per byte where no rect meets a tile, 0.71 where only the last one does and
    nothing may be recomputed, 0.91 where it does and every tile is, against 1.51 for decoding the
    smallest tiles. It costs less per byte than a tile decode, but no budget is charged for it.
  - **A region that names a tile only a later region carries breaks the specification**, whose
    `rects` field asks for the region's own tiles and those that "previously appeared within the
    current frame". The part no earlier tile covers is not painted, as in FreeRDP.
- **Progressive decodes about 1.6 times as fast with the wavelet on whole rows and the colour
  conversion in 32 bits** (#816, measured 2026-12-28). Before and after in turn, five pairs, pinned
  to one performance core of the i7-14700K at high priority, x86-64 baseline, the host shared with
  other sessions. Criterion's estimate, in ms:

  | Group | | 1 | 2 | 3 | 4 | 5 | Lowest |
  |---|---|---|---|---|---|---|---|
  | `progressive` | before | 313 | 319 | 322 | 314 | 378 | 313 |
  | | after | 197 | 216 | 193 | 197 | 322 | 193 |
  | `remotefx` | before | 314 | 287 | 221 | 160 | 167 | 160 |
  | | after | 286 | 276 | 183 | 139 | 157 | 139 |

  Pair 5 of `progressive` ran under load on both sides. In the other four the old build stays
  within 3 % of itself and the gain is 1.5 to 1.7 times. `remotefx`, which shares only the colour
  conversion, was faster in every pair, but the host's load moved it more than the change did, so
  its size is not claimed.

- **A ClearCodec V-bar column is allocated once, at the band's height, and filled in place**
  (#649, measured 2026-11-19). `reconstruct_full_vbar` runs on every SHORT_VBAR_CACHE_MISS and
  SHORT_VBAR_CACHE_HIT. Built from `<[u8]>::repeat` runs instead (a separate allocation for the
  background above `shortVBarYOn` and for the one below the short V-bar, and up to two growths
  as the parts are appended), the `clearcodec` group was about 50 % slower than master. In place,
  a short V-bar that does not fit the band is refused by the split failing, the same inputs the
  `checked_sub` form refused, given that a short V-bar is always a whole number of 3-byte pixels.
  Measured on the #555 host with the `clearcodec` group alone, `--measurement-time 8`, each run
  pinned with `start /wait /b /high /affinity 4`. Other sessions shared the host, so the builds
  were rotated in one sitting rather than run as `docs/agents/thegraph.md`'s saved-baseline
  sequence, and each build's own spread is its noise floor. First sitting: master (7a3d08f), the
  `repeat` form and the in-place form, which differ in this function only, rotated five times.
  Criterion point estimates in ms, interval half-width in brackets:

  | Build | Run 1 | Run 2 | Run 3 | Run 4 | Run 5 |
  |---|---|---|---|---|---|
  | master | 1.789 (0.6 %) | 1.825 (0.8 %) | 1.107 (6.4 %) | 1.834 (1.1 %) | 1.788 (0.5 %) |
  | `repeat` | 2.718 (0.5 %) | 2.744 (0.7 %) | 2.744 (0.7 %) | 2.699 (0.6 %) | 2.726 (0.6 %) |
  | in place | 1.689 (0.3 %) | 1.376 (4.6 %) | 1.721 (0.6 %) | 1.714 (0.5 %) | 1.690 (0.5 %) |

  Second sitting, five master/in-place pairs on the committed code with the host busier:

  | Build | Run 1 | Run 2 | Run 3 | Run 4 | Run 5 |
  |---|---|---|---|---|---|
  | master | 1.174 (7.7 %) | 1.423 (5.0 %) | 1.645 (4.0 %) | 1.797 (1.9 %) | 1.782 (0.7 %) |
  | in place | 1.032 (1.7 %) | 1.175 (7.8 %) | 1.700 (2.3 %) | 1.756 (0.9 %) | 1.702 (0.4 %) |

  The `repeat` form lies outside master's spread in every run. The in-place form lies inside
  master's full spread in both sittings; it sits about 5 % under master's narrow-interval runs in
  the first sitting, which is less than that spread, so against master there is no measurable
  difference.

- **The RDP6 planar encoder writes one form: ARGB (CLL 0), no alpha plane, no subsampling**
  (#690). That is what the host's test server sends today through `ironrdp`'s
  `BitmapStreamEncoder::encode_bitmap`, and the decoder covers every other form.
  - **Plane order is red, green, blue.** `[MS-RDPEGDI]` 2.2.2.5.1 names the planes
    `LumaOrRedPlane`, `OrangeChromaOrGreenPlane`, `GreenChromaOrBluePlane`; the R/B swap of
    3.1.9.1.2 is a client step after the *YCoCg* inverse transform and does not touch ARGB.
    Read from the v20240423 PDF, 2026-12-16; `ironrdp-graphics` 0.11.2 encodes and decodes the
    same order.
  - **Segmentation**: a run of the scanline's last raw byte (zero before the first) is a
    run-only segment, 47 at most per segment (2.2.2.5.1.2's long forms); any other run of
    three or more rides on the segment holding the byte it repeats, 15 at most; a run of one
    or two stays raw. This reproduces the three worked examples of 3.1.9.2, 3.1.9.2.1 and
    3.1.9.2.2 byte for byte, which `rle_planes_encode_as_the_spec_examples` asserts.
  - **The output is reserved once, at its bound.** Every segment but a raw-only one carries a
    run of at least three, and a raw-only segment holds 15 raw bytes unless it ends its
    scanline, so a scanline costs at most `width + width / 15 + 1` bytes. `compress`
    reserves `1 + 3 × height × (width + width / 15 + 1)` through `allocatable` before any
    plane is written, so no push reallocates; the round-trip property asserts the bound on
    every case. The `width × height × 3` product is refused on `i686-pc-windows-msvc`
    (`compress_refuses_dimensions_past_usize_as_a_typed_error`, both factors mutated off once,
    2026-12-16); the `allocatable` band past it is closed on the contract, since reaching it
    needs an input of about 2 GB in a 32-bit address space.
  - **The scanline above is copied, one channel wide, instead of read from the input** (#726,
    2026-12-22). `compress_rle_plane` keeps it in `above`, which the three planes share with
    `line`. Read from the previous BGR24 row instead, the 1016 bitmaps of `planar/ws2019-32bpp.bin`
    took a median 26 to 32 % longer to RLE-encode in each of five alternating rounds against the
    code before #726 (12.63 to 16.48 ms in the second; i7-14700K, one pinned core, host busy). Two
    other forms without the copy were slower too; the copy with both buffers shared was within 3 %.
    The `planar_compress` benchmark group times the encoder: 9.2 to 12.6 ms as it is against 14.6 to
    16.1 ms without the copy, three alternating rounds; the `planar` group times `decompress` only.

## Code

- `justrdp-codecs/benches/real_server_corpus.rs` — one criterion group per owned codec over its
  real-server corpus (#555), and `planar_compress` for the encoder (#726)
- `justrdp-codecs/src/rle.rs` — `decompress`, `RleError`
- `justrdp-codecs/src/planar.rs` — `decompress`, `compress`, `PlanarError`
- `justrdp-codecs/src/nscodec.rs` — `decode`, `parse_header`, `split_planes`,
  `decode_plane`, `reconstruct`, `plane_sizes`, `NscHeader`, `NscError`
- `justrdp-codecs/src/clearcodec.rs` — `Clear`, `ClearDecoder`, `ClearError`
- `justrdp-codecs/src/rfx/` — `mod.rs` (`RemoteFx`, `RfxError`), `rlgr.rs`
  (`decode`), `dwt.rs` (`decode`), `dwt_extrapolate.rs` (`decode`), `quant.rs`
  (`shifts`, `dequantize`, `ll3_delta_decode`, `BANDS_STANDARD`,
  `BANDS_EXTRAPOLATE`),
  `srl.rs` (`upgrade_component`, `SrlError`), `progressive.rs` (`Progressive`,
  `PaintedRect`, `PayloadOutcome`, `TileGrid`, `TileState`, `Scratch`,
  `ProgressiveError`, `SurfaceStore`, `order_payload`, `PayloadOrder`,
  `OrderAnomaly`, `TILE_STATE_BYTES`, `MAX_STORE_BYTES`)
- `justrdp-codecs/src/color.rs` — `to_rgba`, `rfx_ycbcr_to_rgba`, `bytes_per_pixel`,
  `Palette`
- `justrdp-pdu/src/rfx.rs` — `RfxMessage`, `TileSet`, `Tile`, `Quant`, `RfxRect`,
  `EntropyAlgorithm`, `decode_all`
- `justrdp-pdu/src/rfx/progressive.rs` — `ProgressiveMessage`, `ProgressiveRegion`,
  `ProgressiveTile`, `FirstPassTile`, `UpgradeTile`, `ProgressiveQuant`,
  `ProgressiveCodecQuant`, `decode_all`
- Spec sections cited inline: `[MS-RDPBCGR]` 3.1.9, 2.2.9.1.1.3.1.2.4;
  `[MS-RDPEGDI]` 2.2.2.5.1, 3.1.9.1.2; `[MS-RDPRFX]` 3.1.8.1.3/.4/.7;
  `[MS-RDPEGFX]` 2.2.4.1.x

## Reference behaviour

**NSCodec over Set Surface Bits is bottom-up** (#150, 2026-10-01). Neither `[MS-RDPNSC]` nor
`[MS-RDPEGDI]` states a row order; FreeRDP's encoder writes plane row 0 as the bottom image row
(`nsc_encode.c`) and its client decodes Surface Bits with `FREERDP_FLIP_VERTICAL` (`gdi.c`). The
real VM agrees: 1432 NSCodec tiles replayed bottom-up render the desktop as the server drew it,
and the framebuffer hash pinned in `justrdp/tests/real_server_surface_bits.rs` was taken after
that render was looked at. The stream there is 64×64 tiles (64×32 on the last row), colour-loss
level 3, 1409 of 1432 chroma-subsampled, none with an alpha plane.

**The RemoteFX ICT rounds its coefficients as FreeRDP does** (#560, 2026-11-02). FreeRDP rounds the
constants times 2^16 (`prim_colors.c`, `ycbcr_constants[16]`); `ironrdp-graphics` truncates them
(`yuv` 0.8.14, `rdp.rs:381-384`), and `rfx_ycbcr_to_rgba` did too, to match it. Over the 41 real
RemoteFX payloads the truncation differed from FreeRDP 3.32.1's generic C decoder in 62 pixels of 15
records, by one in one channel, and the rounding matches it in every tile. FreeRDP's own SIMD build,
primitives autodetected, differs from its C decoder in 92,849 pixels of the same corpus, each
channel by one, the margin its own `TestPrimitivesYCbCr.c` allows, so "FreeRDP's pixels" means the C
decoder's. Progressive shares the function: over its 52 real payloads (#566) its surface matches
FreeRDP's C decoder in R, G and B after every payload, where the truncation differs in 4248 of
13,520 tiles. FreeRDP writes alpha 0 there and this decoder 255.

**The colour conversion truncates its last shift, and stays that way** (#816, decided 2026-12-28).
FreeRDP truncates too. The author of `IronRDP#2705` reports that mstsc 10.0.26100 rounds half up,
from one test tile whose 4096 pixels all matched; that was not reproduced here. Over the final
state of the corpus's 260 tiles, against the real-valued inverse, truncation differs in 41.2 % of
the channels, by at most one level and −0.41 on average, and rounding half up in 0.4 % (measured
in #816). A difference of one level is hardly visible, while rounding would end the exact
comparison with FreeRDP's pixels, the strongest check these two codecs have.

**The conversion fits 32 bits because each coefficient is split at the nearest whole number**
(#816). `91_916 * i16::MIN` is past `i32`; `cr + ((26_380 * cr) >> 16)` is the same value, since a
multiple of 2^16 leaves the shift unchanged. The green sum is shifted once, after both products:
two shifts would each round down. Every remainder also fits `i16`, so SSE2 can multiply
with its 16-bit instructions; its packed 32-bit one, `pmulld`, arrives only with SSE4.1.

Beyond that, no verified external-fact store — despite this being the territory with the *most*
reference-derived behaviour in the repo (FreeRDP's OOB fixes, IronRDP's decoders). What exists
instead: the differential tests themselves, and the `clearcodec_corpus` fixtures, which encode
reference behaviour as data rather than as citations.

## Cross-cutting invariants

- [Untrusted decode never panics](../invariant/untrusted-decode-never-panics.md)
- [Decoder dimension overflow on 32-bit](../invariant/decoder-dimension-overflow-32bit.md)
- [Oracle agreement is not independence](../invariant/oracle-agreement-is-not-independence.md)
- [The frame path carries no owned pixels](../invariant/frame-path-carries-no-owned-pixels.md)
- [Capture coverage follows what we advertise](../invariant/capture-coverage-follows-what-we-advertise.md)
- [A later stage can hide an earlier defect](../invariant/a-later-stage-can-hide-an-earlier-defect.md)

## Blast radius

- [EGFX graphics pipeline](egfx-graphics-pipeline.md) — the consumer of most codec
  output. It used to say *"and the home of the two decoders still on bootstrap wrappers"*;
  there are none since #172 and #189. What the edge actually carries now is a bound: the
  `destRect` that layer admits is what sizes every expanding codec's output here, so its
  `MAX_TOTAL_SURFACE_BYTES` is the magnitude ceiling none of these decoders can write for
  itself (#263).
- [Framebuffer & frame delivery](framebuffer-frame-delivery.md) — stride, colour
  order and the blit target.
- [Pointer & cursor](pointer-cursor.md) — `decode_pointer` shares this territory's
  dimension arithmetic and was where the 32-bit overflow was first found.
- [Verification harness](verification-harness.md) — every claim in this territory is
  only as good as the oracle, corpus and property lanes.
- [Capability exchange & activation](capability-exchange-activation.md) —
  `BitmapCodecsCapabilitySet` decides which of these can be reached at all.
- [Supply chain & gates](supply-chain-and-gates.md) — this territory's properties are what the
  gates actually spend their minutes on, in **four** workflows (`test`, `coverage`,
  `overflow-32bit`, and `fuzz` for the targeted decoders). #262 is the measurement that made
  this edge worth drawing rather than assuming: a test-only change here ran three of those
  lanes to their kill. That territory already listed this one.

## Known holes / open

- **No capture holds a ClearCodec stream with FLAG_CACHE_RESET** (#719). The `ironrdp-graphics`
  commit that draws an unstored V-bar hit as zeroes names a cache reset as when Windows servers
  send one. Four Display Control resizes, window open and close and long typed text on WS2019
  did not draw a cache reset (2026-12-16), and none of the three committed captures holds one;
  what makes a Windows server send it is not known. A capture that does is what would test that
  claim: `reset_capture_holds_four_resizes_and_no_cache_reset` asserts the resize capture holds
  none, so it reddens when one is added there.
- **NSCodec arrives two ways since #150**: as the ClearCodec subcodec and as Set Surface Bits
  (`justrdp::session`'s `apply_surface_bits`). The two disagree on orientation: Surface Bits
  planes are bottom-up, which no `[MS-*]` section states (see `## Reference behaviour`).
  RemoteFX and Image RemoteFX over Set Surface Bits are not built; the connect layer refuses
  their GUIDs, so no server is invited to send them.
- **RemoteFX Progressive is self-owned and live** — epic #158, closed by #172. Slices 1–5
  landed the wire parser (#167), the upgrade-pass entropy layer (#168, `rfx/srl.rs`), the
  multi-pass tile decode plus the reduce-extrapolate inverse DWT (#169), the store's lifecycle
  plus the per-payload block ordering (#170) and the full-pipeline assembly (#171,
  `Progressive`); slice 6 (#172) wired it into `justrdp::egfx` and retired the bootstrap
  delegation. What the wiring inverted, and why a green test had to be inverted with it:
  `justrdp::egfx` used to free Progressive state on `RESETGRAPHICS` and on
  `DELETEENCODINGCONTEXT`, which is correct for the id-keyed bootstrap decoder (#83) and a
  **desync** once the store is keyed by surface — the server's encoder keeps its reference
  frames across a reset and `RFX_TILE_DIFFERENCE` adds against them. Both frees are gone;
  `DELETESURFACE` and the `CREATESURFACE` replace path are the only things that free now.
  #91 proposed a word-buffered RLGR bit reader and **the measurement rejected it**: `rlgr::decode`
  is **4.6%** of a real corpus decode, and real streams have a **mean run length of 1.0 bits**
  (66.7% of runs are zero-length, 0.01% reach 64 bits, none reaches 256), so leading-zero
  counting has nothing to count. Two implementations were measured — a peek-per-call reader at
  2.1× slower and FreeRDP's incremental-accumulator shape at 6–12% slower on the dominant path
  against 1.93× faster on long runs the server never sends. What landed instead is the reader's
  **contract tests**, which the ADR-0007 stage differential structurally cannot supply: it
  compares only streams *both* implementations accept, so truncation and end-of-stream behaviour
  are outside it. **Its verification basis is owned as of #194** — a real-server corpus plus
  FreeRDP-derived SRL expectations, not an oracle diff, because the oracle decoded 2 of 52 real
  payloads when the basis was set (ADR-0011; 0.11 decodes all 52 and agrees with the SRL vectors,
  #576); the *stage* differential remains valid and discriminating, which is a
  different layer from the whole-payload one. The SRL half of that basis was **re-derived in
  #168**: five of its eight vectors had been computed at the oracle's initial `kp`.

  **#249 closed the follow-up that investigation left, and it did not unify the readers.** The
  three bit readers stay separate — their end-of-stream contracts genuinely differ, `rlgr`
  answering `None` where `srl` zero-fills past the end, and the code says so at both sites.
  What they now share is the one **quantity** each used to compute for itself: how many bits a
  slice holds, through `justrdp_codecs::bit_len`, stored once at construction. `zgfx` already
  had that shape and the other two adopted it. **Sharing an answer is not sharing a reader**,
  and a reader touched here should reach for the helper rather than write `len() * 8` again.
  The threshold's own record is in
  [decoder dimension overflow on 32-bit](../invariant/decoder-dimension-overflow-32bit.md),
  which is also where the measurement lives that this family's *second* quantity existed at
  all.
- **The upgrade path's band walk has no non-extrapolate variant**, matching FreeRDP
  (`progressive.c:1281-1322`) and the capture, where all 52 payloads set
  `RFX_DWT_REDUCE_EXTRAPOLATE`. The first-pass decoder does branch on it, so #169 needs
  both layouts where #168 needed one — and `quant.rs`'s `LL3_OFFSET` is the
  **non**-extrapolate constant.
- **`nscodec::reconstruct` had `to_rgba`'s zero-extent hole; closed 2026-08-31 (#262).** `pub fn`, `height`
  a bare `usize`, `for y in 0..height` with no guard above it, and the inner `for x in 0..width`
  contributes nothing at `width == 0`. Not wire-reachable — `nscodec::decode`'s own parameters
  are `u16` — so it was the same priority `to_rgba`'s was, and the same contract question.
  Closed alongside it rather than filed, because the two are one quantity with one answer; the
  same change made `round_up` refuse instead of wrapping (its caller's doc-comment had named
  that multiply as *the* reachable overflow path while it stayed unchecked) and capped the
  output reservation against `y_plane`, which is what let the property's dimension generators be
  widened past `0..=32`. Derivation ④ of
  [untrusted decode never panics](../invariant/untrusted-decode-never-panics.md) is the census
  that finds the next one.
- **Closed in #263: four decoders carried the `usize::MAX` threshold in a band that was reproduced.**
  `decompress(&[0u8; 8], 40_000, 20_000, 24)` on `i686-pc-windows-msvc` panics with
  *capacity overflow*: `dst` is `vec![0; total]`, sized from the dimensions with no
  source-length check above it, so 8 bytes of input request 2_400_000_000. Two more were
  reproduced the same way: `pointer::decode_pointer(65535, 8500, 1, &[0u8; 69_632_000],
  &[], ..)` requests 2_228_190_000 — and **its dimensions are `u16`**, so it is the
  cleanest instance of ADR-0012 §1 in the crate — and `to_rgba(&vec![0u8; 558_000_000],
  30_000, 18_600, 8, .., false)` requested 2_232_000_000. **The exact mask-length gate in
  `pointer` is why "there is a length check above it" was the wrong sorting question**: it
  bounds the request by the 32x amplification of 1-bpp, not by the allocator. None was
  wire-reachable — `apply_bitmap` bounds a slow-path rectangle to the negotiated desktop
  and `decode_fastpath` caps a pointer at `MAX_LARGE_POINTER_DIMENSION` — so all of them sat at
  the priority ADR-0012 §1 gives that class, and at its contract, which is why they were fixed rather
  than filed. All now narrow through `justrdp_codecs::allocatable`; `planar::decompress`
  carried the same threshold behind preconditions that outrun a 32-bit address space and
  is closed on the contract rather than on a reproduction. The adjudication per site, and
  what is and is not asserted, is the table in
  [decoder dimension overflow on 32-bit](../invariant/decoder-dimension-overflow-32bit.md).
- H.264 (epic #21) has neither an implementation nor an oracle.
- The fuzz lane runs weekly and on no PR, so a newly added target is unfuzzed until its
  next run (ADR-0008).
