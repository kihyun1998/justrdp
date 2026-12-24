# Framebuffer & frame delivery

## What it is

The retained client-side picture and the contract by which the host reads it: an
RGBA8888, top-down buffer at the negotiated desktop size, into which every decoded
rectangle is blitted, plus the `FrameUpdate` (position and size only) that tells the
host *what changed*. This is the seam where the library stops and the host's
renderer begins.

## Governing decisions

- [ADR-0010](../../adr/0010-frameupdate-dirty-rect-contract.md) — `FrameUpdate`
  carries the dirty rectangle, **not** owned pixels; the host reads the retained
  framebuffer by borrow inside the synchronous frame sink (issue #85).
- [ADR-0001](../../adr/0001-sans-io-state-machine-core.md) — the frame sink is
  host-injected policy; the core neither renders nor schedules.
- [ADR-0009](../../adr/0009-tolerant-negotiation-posture.md) — the 2026-09-16 amendment
  (#286) records `MAX_DESKTOP_DIM` as a **deliberate divergence**: a resource ceiling that is
  ours, kept at 16384 against a spec that allows 32766 and a conformance suite that exercises
  it. The refusal is also §3(b)'s *refuse rather than clamp*.
- [ADR-0014](../../adr/0014-dvc-processor-error-posture.md) — the same amendment attributes
  the refusal to the channel that declared the size, when one did.

## Design model

- **The buffer is allocated from the *negotiated* desktop size**, not the requested
  one (see [capability exchange](capability-exchange-activation.md)).
- **Resize discards content on purpose** — after Deactivation–Reactivation the
  server repaints, so carrying stale pixels forward would only show a torn frame.
- **A fresh buffer is opaque black, not transparent black** — alpha is filled to
  255. A host compositing an RGBA surface would otherwise show through. A new EGFX surface
  starts the same way, so mapping one keeps this true
  ([EGFX graphics pipeline](egfx-graphics-pipeline.md), #655).
- **The borrow is bounded by the sink call.** `pixels()` + the rect, or
  `copy_rect_into`, are valid *inside* the synchronous frame sink; the host that
  wants to keep pixels copies them itself, which is what makes the zero-copy path
  possible at all.
- `full_frame()` exists for the cases where the whole surface changed (activation,
  resize) so the same contract covers them.

## Code

- `justrdp/src/framebuffer.rs` — `Framebuffer`, `FrameUpdate`, `Framebuffer::blit`,
  `region_mut` (the crate's in-place paint, which a drawing-order fill uses), `copy_rect_into`,
  `pixels`, `full_frame`, `resize`
- `justrdp/src/session.rs` — `SessionOutput::Frame`
- Module doc: mirrors ironrdp-session's decode-complete image-buffer model

## Reference behaviour

**None.** No verified external-fact store. The module doc names ironrdp-session's
image buffer as the model it mirrors, in prose, with no pinned citation — which is
the exact shape the map's *reference behaviour* section exists to make visible.

## Cross-cutting invariants

- [The frame path carries no owned pixels](../invariant/frame-path-carries-no-owned-pixels.md)
  — this territory is where the invariant is stated; the others are where it is
  obeyed.
- [Decoder dimension overflow on 32-bit](../invariant/decoder-dimension-overflow-32bit.md)
  — `width × height × 4` is computed here too.

- **The framebuffer's own geometry is server-declared, and until #241/#238 nothing bounded
  it.** `resize` computed `width * height * 4` unguarded from `DemandActive`'s desktop size and
  from an EGFX `OutputResized`, neither clamped on the way in. On a 32-bit target that
  product passes `u32::MAX` at the type's own maximum (reproduced on `i686-pc-windows-msvc`:
  *"attempt to multiply with overflow"*; in release it wraps and leaves `width`/`height`
  describing a buffer that was never allocated). It is now capped at `MAX_DESKTOP_DIM = 16384` —
  **the same constant `justrdp::egfx` caps a surface at**, because an EGFX surface tracks the
  desktop and two ceilings would differ only by accident — and at the cap the product is exactly
  1 GiB, so it fits by construction rather than by a check. **Also under `isize::MAX`**, which
  is the ceiling `Vec` enforces and the one the invariant names after #263 — the two agree only
  because 1 GiB is below both, and at the spec's own 32766 the product is *twice* `isize::MAX`.
- **The cap is ours, not the spec's, and the two ends of it are different quantities**
  (#286). `[MS-RDPEGFX]` 2.2.2.14 allows a Graphics Output Buffer of 32766 per axis (fields are
  `u32`) with `monitorCount` up to 16; `[MS-RDPEDISP]` 2.2.2.2.1 caps a **single monitor** at
  8192, which `SessionStateMachine::request_resize` already enforces outbound. So 32766 describes
  a multi-monitor span. A connect with several monitors (#764) and a resize to several (#765) are built and this one buffer holds their Virtual
  Desktop; the Known hole below says what it does not cover. A resize past `MAX_DESKTOP_DIM` a side
  is refused before it is sent, and so is a connect with several monitors (#775); one monitor past it
  is sent, since the server clamps it
  ([MCS / GCC channel setup](mcs-gcc-channel-setup.md)). Microsoft's
  conformance suite exercises 32766 on one axis in two positive tests; justrdp fails both, at the
  `ResetGraphics`. Kept rather than raised, as a judgement, in
  [ADR-0009](../../adr/0009-tolerant-negotiation-posture.md)'s 2026-09-16 amendment.
- **`region_mut` clips to the edge.** A region past the edge yields only the rows and columns on
  the framebuffer, and one wholly off it yields `None`. Its one caller, a drawing-order fill,
  passes an area `clip_blt` already clipped.
- **`blit` counts the last row of its source by the width it copies, and each row before it by the
  whole stride** (#804). EGFX passes a surface's pixels from the region's first one on, with the
  surface's stride, so a region that reaches the surface's bottom at `x > 0` ends less than a stride
  after its last row starts. Dividing the source's length by the stride dropped that row, from the
  pixels and from the `FrameUpdate`. A source shorter than the copied width yields no row, and one
  shorter than a stride that holds that width yields one. The stride is a bare `usize`, so its byte
  width saturates: a stride past the whole source leaves at most the one row.
- **`blit` clips to the framebuffer, `copy_rect_into` refuses a rect outside it, and neither's bad
  geometry is wire-reachable.** Both are `pub` and both had a total-arithmetic hole (`src_stride_px * 4` overflowing on *every*
  target; an out-of-range slice index on a rect outside the buffer). Their callers pass values
  a `FrameUpdate` produced, so reachability sets the priority and not the contract
  ([ADR-0012](../../adr/0012-consumption-site-totality.md) §1).

## Blast radius

- [Session loop & PDU dispatch](session-loop-dispatch.md) — emits the frame updates
  and owns their ordering.
- [EGFX graphics pipeline](egfx-graphics-pipeline.md) — surfaces blit straight into
  this buffer (#163); a change to the blit signature is a change there.
- [Drawing orders](drawing-orders.md) — a fill whose ROP reads no destination paints this
  buffer in place through `region_mut` (#506); every other order blits.
- [Bitmap codecs](bitmap-codecs.md) — decoders write into this buffer's stride and
  colour order; a codec that returns its own `Vec` reintroduces the copy ADR-0010
  removed.
- [Capability exchange & activation](capability-exchange-activation.md) — supplies
  the size, and re-supplies it on reactivation.
- [MCS / GCC channel setup](mcs-gcc-channel-setup.md) and [virtual channels](virtual-channels.md) —
  `MAX_DESKTOP_DIM` is also the largest Virtual Desktop the connect with several monitors and a
  resize send.
- [Adapter drive loop](adapter-drive-loop.md) — the frame sink is called from there,
  synchronously, which is what bounds the borrow.

## Known holes / open

- **Nothing enforces the borrow's bound** except the sink's signature — a host that
  stores the slice is a compile error today only because of lifetimes, and there is
  no test asserting the contract's *intent* (no copy occurs).
- Multi-monitor (epic #27): since #764 a connect with several monitors, and since #765 a resize to
  several, gets one buffer of the Virtual Desktop, and a `FrameUpdate` is measured from its top-left corner; the host splits it per
  monitor, by the rectangles the server tells in the same coordinates (#766,
  [session loop](session-loop-dispatch.md)). Sessions of several monitors were run on WS2019 with
  legacy graphics and with EGFX, and on Windows 11 with legacy graphics
  ([MCS / GCC channel setup](mcs-gcc-channel-setup.md)). On Windows 11 with EGFX one resize from one
  monitor to two was run (#770, 2026-12-22): the server sent a `ResetGraphics` of 2304x800 and one
  surface per monitor, mapped where the layout puts it. The picture after it and the monitors that
  `ResetGraphics` named were not read.
