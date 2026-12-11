# Pointer & cursor

## What it is

Everything about the mouse pointer *as an image*: the server sends colour, cached,
monochrome or large pointer updates with a hotspot; the client decodes the
XOR/AND masks into RGBA and hands the host a cursor event. The host draws it — the
library never composites a cursor into the framebuffer.

## Governing decisions

**None.** No ADR mentions the cursor at all (measured: 0 of 10 records).

Adjacent but not governing: [ADR-0001](../../adr/0001-sans-io-state-machine-core.md)
implies the host owns presentation, which is *why* a cursor is an event rather than
pixels in the frame — but nothing records that as a decision.

## Design model

- **A cursor is an event, not a frame.** `CursorEvent` carries a `CursorImage`
  (RGBA + hotspot) or a hide/show; compositing is the host's, so a cursor change
  never dirties the framebuffer.
- **Pointer caching is server-driven**: a cached pointer arrives once and is
  referenced by index later, so dropping a cache entry silently shows the wrong
  cursor rather than failing.
- **A pointer's RGBA bytes are charged to the call as painted bytes are** (#507), whether
  decoded or re-emitted from the cache. A cursor never dirties the framebuffer, but each
  `CursorImage` is an owned copy: uncharged, 6,552 Cached Pointers in one 32 KB PDU held 236 MB
  of them in one call's outputs ([Session loop](session-loop-dispatch.md)).
- **A 4 bpp pointer is refused** (`PointerError::UnsupportedBpp`, #586). `[MS-RDPBCGR]`
  2.2.9.1.1.4.5 allows it (two palette indices per byte) and the `ironrdp-graphics` 0.11 oracle
  decodes it, but FreeRDP refuses it too (`color.c`, `freerdp_image_copy_from_pointer_data`
  takes 1, 8, 16, 24 and 32), and a server sends one only in a 4 bpp session, which justrdp
  cannot render: no bitmap decoder takes 4 bpp.
- **A 15 bpp pointer is refused too, in a session depth the core honours** (#590). A New Pointer
  with `xorBpp` 15 ends the session with `SessionError::Pointer`. xrdp's `libxrdp_send_pointer`
  accepts 15 and writes it as `xorBpp`. No server has been seen to send one: on 2026-11-06 a 15 bpp
  session on the WS2019 VM painted 2,502 frames and xrdp 0.9.24's 15 bpp login screen sent two
  New Pointer updates, neither ending the session.
- **The XOR/AND mask arithmetic is the same shape as a bitmap decoder's**, which is
  precisely why the 32-bit overflow was found here first (#151) and only then in the
  bitmap decoders (#155).

## Code

- `justrdp/src/cursor.rs` — `CursorEvent`, `CursorImage`
- `justrdp-codecs/src/pointer.rs` — `decode_pointer`, `PointerError`
- `justrdp-pdu/src/pointer.rs` — `PointerUpdate`, `ColorPointerAttribute`,
  `encode_pointer_attribute` (#688)
- `justrdp/src/session.rs` — `cursor_event_for`, `SessionOutput::Cursor`
- Spec sections cited inline: `[MS-RDPBCGR]` 2.2.9.1.1.4, 2.2.9.1.1.4.4

## Reference behaviour

No verified external-fact store; `differential_pointer_ironrdp` compares
behaviour as a test rather than recording it as a citable fact.

**Measured against the WS2019 test VM (#310, 2026-09-22), over fast-path:**

| What is under the pointer | What the server sends |
|---|---|
| Logon, before any input | either one `FP_UPDATE_NEW_POINTER` (32 bpp, 32×32, hotspot 16,16) or a stream of `FP_UPDATE_PTR_DEFAULT` at ~20 Hz; it varies between runs of the same code |
| The first move after typing | `FP_UPDATE_PTR_NULL`, just before the shape for the new position (why was not checked) |
| From the edit area to the desktop | `FP_UPDATE_PTR_DEFAULT`: the arrow is `SYSPTR_DEFAULT` |
| From Notepad's menu bar to the desktop | nothing: arrow to arrow is no change |
| Notepad's edit area | `FP_UPDATE_NEW_POINTER` (1 bpp, 32×32, hotspot 8,9): the I-beam |
| The edit area again, after leaving it | `FP_UPDATE_CACHED_POINTER` index 0 |

`FP_UPDATE_LARGE_POINTER` never arrived (it is not advertised). So a live proof of the
decoder needs the pointer **over a text field**. Anywhere else, the server has no
shape to decode.

## Cross-cutting invariants

- [Decoder dimension overflow on 32-bit](../invariant/decoder-dimension-overflow-32bit.md)
  — this is the invariant's **first discovery site** (`decode_pointer`, #151).
- [Untrusted decode never panics](../invariant/untrusted-decode-never-panics.md)
- [Oracle agreement is not independence](../invariant/oracle-agreement-is-not-independence.md)
- [A later stage can hide an earlier defect](../invariant/a-later-stage-can-hide-an-earlier-defect.md)

## Blast radius

- [Session loop & PDU dispatch](session-loop-dispatch.md) — pointer updates are
  dispatched there and become one of the session outputs (`SessionOutput::Cursor`), and are
  charged to the call's pause.
- [Bitmap codecs](bitmap-codecs.md) — shares the mask/stride arithmetic and the
  colour conversion helpers.
- [Capability exchange & activation](capability-exchange-activation.md) —
  `PointerCapabilitySet` decides which pointer forms the server may send.

## Known holes / open

- **No governing record**, and the cursor is invisible in the decision trail — the
  0/10 measurement above is itself the finding.
- **Closed in #263: `decode_pointer`'s dimension guard was bounded at the wrong ceiling.**
  This territory found the class (#151) and held its cleanest instance: the three guards
  were `checked_mul`s, so they stopped at `usize::MAX`, while `Vec` refuses above
  `isize::MAX`. `out_len` now narrows through `justrdp_codecs::allocatable`. `decode_pointer(65535, 8500, 1, &[0u8; 69_632_000], &[], ..)` panics with
  *capacity overflow* on `i686-pc-windows-msvc`, requesting 2_228_190_000 bytes. **The exact
  mask-length checks do not close it** — at 1 bpp the output is 32x the mask, so 66 MB of
  `xorMaskData` is enough — which is why "is there a length check above it" was the wrong
  question. Both parameters are `u16`, so this is
  [ADR-0012](../../adr/0012-consumption-site-totality.md) §1's shape exactly: not
  wire-reachable (`decode_fastpath` caps a pointer at 96 pixels), and admitted by the
  signature anyway — which is why it was fixed rather than filed. The rest of the family:
  [decoder dimension overflow on 32-bit](../invariant/decoder-dimension-overflow-32bit.md).
- Nothing pins the *behavioural* contract on cache eviction: an out-of-range cache
  index has a defined decode result but no recorded intent.
