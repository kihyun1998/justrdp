# ClearCodec corpus (issue #56)

`replay.bin` is one full session's worth of genuine ClearCodec (`RDPGFX_CODECID_CLEARCODEC`)
bitmap streams harvested from the live test VM (192.168.136.136, Windows Server 2019) by the
`capture_clearcodec_corpus_against_real_vm` `#[ignore]` test in `justrdp-tokio`, **in arrival
order**. Each payload is one post-zgfx `CODECID_CLEARCODEC` stream exactly as it reached
`ClearDecoder::decode` on the wire, with the destination-rectangle dimensions it was decoded
against.

## Why a single ordered file (not per-stream fixtures)

ClearCodec is **stateful**: the V-bar cache and glyph cache persist across PDUs. A cache-hit
stream only resolves when the earlier streams that populated those cache entries are replayed
first. Decoding a captured payload in isolation would spuriously miss the cache (this is exactly
why one of the oracle's rejections, `vbarIndex` "V-bar cache miss on hit", is *transitive* — it
disappears once the preceding bands decode and store their columns). So the corpus is the whole
session in order, replayed through one decoder, the way the live session runs.

## `replay.bin` format

Little-endian, no padding:

```
u32   count
count × {
  u16  width        // destination rectangle width
  u16  height       // destination rectangle height
  u32  len          // payload byte length
  u8   payload[len] // raw post-zgfx CODECID_CLEARCODEC stream
}
```

## What the tests assert (`tests/clearcodec_corpus.rs`)

- The self-owned `ClearDecoder` replays the **entire** capture without error — matching the live
  session, which had 0 rejections under the fixed decoder.
- The `ironrdp-graphics` oracle accepts every entry too, and the self-owned output is
  **byte-identical** to it (ADR-0003 phase-2 acceptance).
- A parser in the test, independent of the decoder, counts the shapes #56 fixed: short V-bar
  cache misses the swapped field layout rejects, and full V-bar cache hits. It also asserts that
  every RLEX region and every residual layer fills its rectangle exactly.
- The same parser finds no full or short V-bar cache hit on a slot no earlier stream stored, in
  any of the three captures (#719).

## `replay-text.bin`

Same format. Captured 2026-11-18 from the same VM (#587) by the
`capture_clearcodec_text_corpus_against_real_vm` `#[ignore]` test in `justrdp-tokio`: an EGFX
session that opens Notepad from the Start menu and types three lines of text four times. 781 payloads, 294
glyph stores and 368 glyph hits, all decoding. `replay.bin` holds no glyph hit, so this file is
what drives the glyph cache. The tests replay it through one decoder against the oracle and
assert that it holds glyph hits, each drawn into the rectangle its slot was stored with and
equal to the pixels its store decoded to.

## `replay.bin` provenance

Captured 2026-06-11 from a normal interactive desktop session (taskbar/tray + open windows).
Which regions a server Clear-codes is non-deterministic; re-running the capture harness yields a
different mix. This run produced 73 payloads.

## `replay-reset.bin` and `replay-reset-events.tsv`

Captured 2026-12-16 from the same VM (#719) by the
`capture_clearcodec_reset_corpus_against_real_vm` `#[ignore]` test in `justrdp-tokio`, to see
whether a Windows server hits a V-bar slot it never stored. The session opens Notepad from the
Start menu, then runs four rounds: three long lines typed twice, Win+D sent twice, a second
Notepad opened from the Start menu and closed with Alt+F4, and a Display Control resize, to
1024x768, 1600x900, 1152x864 and back to 1280x800. Win+D reached Notepad as a typed "d", so no
window was minimized: the harness's `test_config` leaves out `ENABLE_WINDOWS_KEY`, and the
Windows key does nothing in its sessions (#461, `docs/map/territory/verification-harness.md`). `replay-reset.bin` is the whole session in the format above: 3189 payloads,
954,440 bytes, with 83,701 full V-bar cache hits, 1,831 short V-bar cache hits and 2,201 glyph
hits; no V-bar hit lands on a slot no earlier stream stored. The server keeps its V-bar state
across each resize and draws from it: of the hits after a resize, 69,225 of 76,385 full and
1,089 of 1,191 short land on a slot stored before that resize. No stream sets FLAG_CACHE_RESET, and one decoder
served the session (no EGFX channel reset). The V-bar cursors never wrapped: 6,685 full and 4,854
short V-bars were stored.

`replay-reset-events.tsv` places the session's EGFX events in it, one per line:

```
<ClearCodec payloads before it> \t <kind> \t <detail>
```

The kinds are `caps-confirm` (the confirmed version), `reset-graphics` (`WIDTHxHEIGHT`),
`channel-reset` and `clear-refused`. The harness reads them from the session's own trace records,
where each ClearCodec WireToSurface1 counts as one payload, and checks that count against the
capture's. This session has the connect `ResetGraphics` at 0 and the four resizes at payloads
812, 1487, 2161 and 2821.

It is a whole session, larger than the 512 KB prefix the biggest corpora keep
(`docs/map/territory/verification-harness.md`, Known holes). That was the maintainer's call
(2026-12-16): the four resizes are what the fixture is evidence of, and a 512 KB prefix keeps
1,503 payloads and two of them. The prefix rule was set against whole sessions of about 5 MB.

The tests replay it through one decoder against the oracle, and assert the four resizes, a full
and a short V-bar hit after each on a slot stored before it (69,225 and 1,089 in all, counted
also by an independent Python walk during #719's review), no FLAG_CACHE_RESET, and no hit on an
unstored slot. With no
cache reset in it, a hit after one stays unmeasured.
