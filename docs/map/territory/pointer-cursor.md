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
- **A 1 bpp shape's rows are read top-down, both masks; every other depth's bottom-up** (#782).
  This departs from the spec. `[MS-RDPBCGR]` 2.2.9.1.1.4.4 calls both masks bottom-up, and
  2.2.9.1.1.4.5 and 2.2.9.1.2.1.11 name no exception for 1 bpp. Servers send 1 bpp top-down, and
  what a server sends binds the receive path (see `## Reference behaviour`). FreeRDP
  (`color.c`, `vFlip = (xorBpp != 1)`) and `ironrdp-graphics` 0.11.2 (`flip_vertical`) do the
  same. The hot spot needs no conversion: it counts from the top left of the upright shape. A host
  that encodes a 1 bpp shape orders its rows the same way.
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
- **Large pointers are the host's to turn on** (#767, off by default by the maintainer's decision).
  The host adds `CapabilitySet::LargePointer`; `default_client_capabilities` holds none, and a
  connect that does not ask writes the bytes it wrote before. Two things change for a host that
  asks, both measured below: a cursor the server hid now arrives as a shape, and the ordinary
  arrow arrives as a shape too, where it was `SYSPTR_DEFAULT`.
- **`advertise::check` holds the set to what 2.2.7.2.7 requires**: no undefined flag, and a
  Multifragment Update set beside it whose `MaxRequestSize` is at least 38,055 bytes for the
  96×96 flag and 608,299 for the 384×384 one. The default set's 1 MiB + 64 KiB passes both.
  `FASTPATH_OUTPUT` is **not** required, unlike for Surface Commands: 2.2.7.2.7 does not ask for
  it, and without it the server has only the slow-path shapes, up to 96×96, which the session
  takes.
- **A Large Pointer Update is a New Pointer with a higher bound**: `PointerUpdate::Large` goes
  through the same cache, the same `decode_pointer` and the same `CursorEvent::Set`. Its two mask
  lengths are 32 bits wide, since 384×384 at 32 bpp has a 589,824-byte XOR mask. The spec calls
  `xorMaskData` 24-bpp, but the server sends 32 bpp with `xorBpp` 32, so `xorBpp` is what is read.
  A width or height past 384 is `DecodeError::InvalidField`; a mask length that is not the shape's
  is `PointerError::BadMaskSize`. Color and New Pointers keep their cap of 96, with or without the
  set.
- **A shape past what the flags allow is decoded and logged** (`note_unadvertised_pointer`, target
  `rdp_pointer`): a Large Pointer Update without the 384×384 flag, and a Color or New Pointer past
  32×32 with neither flag (2.2.9.1.1.4.4). That is what
  [ADR-0009](../../adr/0009-tolerant-negotiation-posture.md) §2 asks for a rendering feature never
  advertised. Skipping it would leave its cache slot empty, and the Cached Pointer that re-selects
  the slot would then end the session. FreeRDP decodes a Large Pointer Update without checking the
  flag as well (`fastpath.c`, `FASTPATH_UPDATETYPE_LARGE_POINTER`), but refuses a Color or New Pointer
  past 32×32 where the 96×96 flag was not sent (`update.c`, `s_update_read_pointer_color`).
- **What a server can make the cache hold** is 589,824 bytes a slot, times the slots the host's
  Pointer set asks for: 11.8 MB at the default 20. Before #767 a slot held at most 36,864. The
  bound does not depend on the flag, since an unadvertised one is decoded too.
- **A hotspot outside the shape is passed on as sent**, for all three shape messages. FreeRDP sets
  it to 0 in all three (`update.c`, `s_update_read_pointer_color` and `s_update_read_pointer_large`).
- **The XOR/AND mask arithmetic is the same shape as a bitmap decoder's**, which is
  precisely why the 32-bit overflow was found here first (#151) and only then in the
  bitmap decoders (#155).

## Code

- `justrdp/src/cursor.rs` — `CursorEvent`, `CursorImage`
- `justrdp-codecs/src/pointer.rs` — `decode_pointer`, `PointerError`
- `justrdp-pdu/src/pointer.rs` — `PointerUpdate`, `ColorPointerAttribute`,
  `encode_pointer_attribute` (#688), `MAX_POINTER_DIMENSION`, `MAX_LARGE_POINTER_DIMENSION` (#767),
  `mask_scan_line_len` (#760)
- `justrdp-pdu/src/capability.rs` — `LargePointerCapabilitySet` (#767)
- `justrdp/src/advertise.rs` — `HONOURED_LARGE_POINTER_FLAGS`, `check_large_pointers` (#767)
- `justrdp/src/session.rs` — `cursor_event_for`, `SessionOutput::Cursor`
- Spec sections cited inline: `[MS-RDPBCGR]` 2.2.9.1.1.4, 2.2.9.1.1.4.4,
  2.2.7.2.7, 2.2.9.1.2.1.11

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

No Large Pointer set was advertised, so a live proof of the decoder needs the pointer **over a
text field**. Anywhere else, the server has no shape to decode.

**Row order at 1 bpp, read from the committed captures (#782).** Both servers store the masks
top-down. In stored order, records counted from 0
(`justrdp-codecs/tests/fixtures/pointer/`):

| Capture | Shape | Rows with ink, as stored |
|---|---|---|
| `ws2019.bin` record 1, hotspot 8,9 on the wire | the I-beam | 2–17, columns 7–13: the rows of Windows' own `IDC_IBEAM` |
| `ws2008r2.bin` record 0 | an arrow | 10–30, its tip at row 10, column 10 |

Read bottom-up, the I-beam's ink lands in rows 14–29, 12 pixels below its hot spot. A host saw that
on a live WS2019 session, where the 32 bpp shapes were upright. `real_server_corpus.rs` pins both
shapes. Not measured: 8 bpp row order (no capture holds an 8 bpp shape), other servers, and 1 bpp
shapes past 32×32.

**Measured with the Large Pointer set (#767, 2026-12-22)**, over fast-path, in a session without
the Graphics Pipeline. A full-screen window took cursors of 32, 48, 64, 96, 97, 128, 192, 256 and
384 pixels a side in turn; all were 32 bpp and carried an AND mask.

| VM, client flags, display scale | Server's own set | Cursors up to 96×96 | Larger cursors | The arrow |
|---|---|---|---|---|
| WS2019, no set, 100% | flags 1, `MaxRequestSize` 38,055 | 32×32 as a New Pointer; past it hidden (`FP_UPDATE_PTR_NULL`) | hidden | `FP_UPDATE_PTR_DEFAULT` |
| WS2019, 1, 100% | the same | New Pointer | hidden | a 41×39 New Pointer |
| WS2019, 3, 100% | the same | New Pointer | hidden, never a Large Pointer Update | a 41×39 New Pointer |
| WS2019, 3, 200% | the same | New Pointer | hidden, never a Large Pointer Update | a 73×71 New Pointer |
| Windows 11, 3, 100% | flags 3, `MaxRequestSize` 608,299 | New Pointer | **Large Pointer Update** at every size, 97×97 (39,014 bytes) to 384×384 (608,276) | a 41×39 New Pointer |
| Windows 11, 3, 200% | the same | New Pointer | **Large Pointer Update** at every size | a 73×71 New Pointer |

So a server hides a cursor it may not send rather than shrinking it, and its own set tells which
sizes it sends. Not measured: Windows 11 with no set or with flag 1, flag 2 alone, and a session
on the Graphics Pipeline. `large_pointers_reach_the_host_on_the_real_vm` repeats 96 and 384 on
the Windows 11 VM and compares every pixel.

## Cross-cutting invariants

- [Decoder dimension overflow on 32-bit](../invariant/decoder-dimension-overflow-32bit.md)
  — this is the invariant's **first discovery site** (`decode_pointer`, #151).
- [Untrusted decode never panics](../invariant/untrusted-decode-never-panics.md)
- [What we advertise, we must implement](../invariant/what-we-advertise-we-must-implement.md) —
  the 384×384 flag invites the Fast-Path Large Pointer Update (#767)
- [Oracle agreement is not independence](../invariant/oracle-agreement-is-not-independence.md)
- [A later stage can hide an earlier defect](../invariant/a-later-stage-can-hide-an-earlier-defect.md)

## Blast radius

- [Session loop & PDU dispatch](session-loop-dispatch.md) — pointer updates are
  dispatched there and become one of the session outputs (`SessionOutput::Cursor`), and are
  charged to the call's pause.
- [Bitmap codecs](bitmap-codecs.md) — shares the mask/stride arithmetic and the
  colour conversion helpers.
- [Capability exchange & activation](capability-exchange-activation.md) —
  `PointerCapabilitySet` sizes the cache, and `LargePointerCapabilitySet` decides how large a
  shape the server may send.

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
  wire-reachable (`decode_fastpath` caps a pointer at `MAX_LARGE_POINTER_DIMENSION`), and admitted
  by the signature anyway — which is why it was fixed rather than filed. The rest of the family:
  [decoder dimension overflow on 32-bit](../invariant/decoder-dimension-overflow-32bit.md).
- Nothing pins the *behavioural* contract on cache eviction: an out-of-range cache
  index has a defined decode result but no recorded intent.
