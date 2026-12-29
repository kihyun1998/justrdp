# 0001 — sans-IO state machine core

- Status: Accepted — the workspace sketch in Decision superseded by the Amendment below (2026-09-04), which states the tree rule as concrete paths
- Date: 2026-06-08

## Context

A from-scratch RDP client must be tested without network access, portable across async runtimes (tokio, blocking, WASM), and isolated from host concerns (frame sinks, I/O loops). Additionally, the phased-codec strategy (ADR-0003) requires feeding identical bytes to both justrdp and ironrdp simultaneously to verify bit-for-bit output equivalence — the differential test oracle.

Traditional async-coupled designs embed socket I/O directly in connection logic (e.g., `async fn connect() { socket.write(...).await; socket.read(...).await }`), which makes all three goals impossible:

- **Offline testing.** Logic awaiting the socket cannot be tested without a live network or mock async executor.
- **Runtime portability.** Tokio-coupled code cannot run on a blocking executor or WASM runtime.
- **Differential oracle.** To feed identical bytes to justrdp and ironrdp in the same test, both must receive the same sequence of inputs; but if justrdp's connect logic owns the socket and drives reads/writes, it cannot receive pre-recorded bytes from a test harness.
- **Host isolation.** The Frame Update sink and input command queue must cross a boundary without exposing the runtime's internal types to the host adaptor.

## Decision

The `connect` and `session` logic are **sans-IO state machines**: pure functions (modulo a nominal `RngCore` for nonces) that accept bytes in and yield actions (connect-to-host, write-bytes-to-socket, emit-FrameUpdate) and a next state, with no embedded async or socket I/O.

**Structure:**

```
Core state machines (justrdp crate, sans-IO):
  - ConnectStateMachine: TCP → TLS → NLA → MCS/GCC → Activation
  - SessionStateMachine: post-activation frame loop

Workspace:
  - justrdp-pdu: wire encode/decode + every PDU
  - justrdp: the state machines + channel processors + surface model
  - justrdp-codecs: phased-c2 codec re-exports (transitional)
  - justrdp-tokio (later): ~30-line I/O adapter (per runtime)

I/O adapter (justrdp-tokio, ~30 lines):
  - Single-threaded Tokio runtime
  - Socket read loop feeds bytes to ConnectStateMachine
  - ConnectStateMachine actions (write, timeout, proceed) drive the socket
  - Session-active state transitions to SessionStateMachine
  - SessionStateMachine outputs (FrameUpdate, disconnect reason) routed to host sinks
  - Per-stage timeout/cancel via tokio::timeout / CancellationToken

Host integration (application-specific):
  - Frame sink: fn(FrameUpdate) — synchronous, non-blocking
  - Input queue: mpsc::UnboundedReceiver<InputEvent>
  - Resize queue: mpsc::UnboundedReceiver<(u32, u32)> for Display Control
  - Connect-stage progress callback: fn(&str) for diagnostic UI
```

> **Two lines of the sketch above are false as written**, and are corrected in the
> [Amendment](#amendment-2026-09-04-the-tree-rule-as-concrete-paths) below rather than here:
> `justrdp-codecs` is **not** a re-export shim (codecs are fully self-owned since #189), and
> `justrdp-tokio` is **~1,000 lines**, not ~30 — that figure described one function and was
> read as describing the crate. The Amendment also states the tree rule this block only
> sketches, as concrete per-directory paths.

## Consequences

**Positive:**

- **Offline codec testing.** Capture a byte sequence from a real RDP server (via pcap or a test VM), feed the identical bytes to both justrdp's SessionStateMachine and ironrdp's session loop in the same test, decode the frame outputs, and byte-diff the pixels. This unlocks confidence in phased-c2 (codec rewrites).
- **Runtime portability.** The state machines are pure — they run on any runtime (tokio/blocking/WASM) via a thin adapter. Swapping runtimes requires only a new adapter crate, not rewriting the machines.
- **Per-stage timeout/cancel.** The adapter can apply `tokio::timeout` to each stage independently (e.g., TCP connect gets 10s, TLS gets 15s, NLA gets 30s). If a stage hangs, the adapter cancels and surfaces the stage name to the UI.
- **Host isolation.** The state machines emit plain `enum Action { WriteBytes, Timeout, Proceed, EmitFrameUpdate }` and take plain bytes in. The adapter and host glue (`lib.rs` or equivalent) can layer async, Tauri channels, and other host concerns without the machines knowing about them.
- **Testability.** The connect/session logic can be tested in sync code (`#[test]` with `Vec<u8>` I/O buffers) without a runtime, socket, or VM. State assertions are direct struct inspection.

**Negative:**

- **More boilerplate.** The adapter loop is straightforward (~30 lines per runtime) but non-trivial. A naive async-coupled design would be 10 lines shorter. This cost is acceptable for the testing + portability + isolation wins.
- **Explicit state threading.** Each state machine transition must be explicit: `(new_state, actions) = state.process(bytes)`. The machine does not maintain internal position across a buffer (e.g., "read 5 bytes, pause, wait for more"). *(Superseded for the session machine — see the 2026-10-20 Amendment.)* The adapter must buffer partial frames and retry `process` on each new byte batch. This is a one-time design cost per machine, not a per-call cost; it is well-understood (see ironrdp's `ClientConnectorState::step` or FreeRDP's state machine).
- **Cannot await within the machines.** Any I/O (socket, timer, KDC lookup) must happen in the adapter layer, not the machines. For CredSSP/NLA (which yields KDC network requests to the caller — SSPI's design), this is a natural fit; for custom channel processors, it means a processor cannot directly spawn a blocking syscall. This constraint is intentional and aligns with ADR-0005 (channels use plain seams).

## Alternatives considered

**Async-coupled design (rejected):**

```
async fn connect(socket: &mut TcpStream) {
  socket.write_all(&X224_REQ).await?;
  let resp = socket.read_exact(...).await?;
  ...  // NLA, MCS, etc., all await socket
}
```

Pros: shorter code, no explicit state threading.

Cons: 
- Testing requires a mock async executor or real network.
- Runtime-locked to whichever executor the logic used (`tokio`, `async-std`, etc.).
- Cannot feed captured bytes to both justrdp and ironrdp in the same test harness.
- Host adaptor cannot isolate host concerns; the async machinery is baked in.

**Trait-based abstraction over I/O (rejected):**

```
trait RdpSocket: Send {
  async fn write(&mut self, bytes: &[u8]);
  async fn read(&mut self, buf: &mut [u8]) -> usize;
}
```

This defers the problem: the machines are now trait-generic, but the trait is still async, still runtime-coupled, and still makes differential testing harder (the trait impl must be mocked differently for justrdp vs ironrdp). The sans-IO design achieves the same decoupling without the trait indirection.

---

## Amendment (2026-09-04): the tree rule, as concrete paths

**Gap this closes.** Decision's `Structure:` block sketches the workspace at crate
granularity and says nothing about which directory owns which *file*. A directory
boundary is where the seam is physically expressed, so a file written to the wrong one
breaks the seam while producing **no error, no failing test and no warning** — the one
class of mistake this repo's gates structurally cannot catch. The rule below was compiled
by `plat` against four maintainer-confirmed peers (`quinn-proto`/`quinn`/`quinn-udp`,
`ironrdp-pdu`/`-graphics`/`-tokio`, `rustls`, `h2`) and lived only in a generated build
document until that document was retired; **no other file in the repo restates it.**

**Two lines of Decision's block are now false, and are corrected here** rather than left
to be read as current:

- `justrdp-codecs: phased-c2 codec re-exports (transitional)` — codecs are **fully
  self-owned** since #189; `ironrdp-graphics` is a **dev-dependency oracle only** and is
  absent from the runtime graph.
- `justrdp-tokio (later): ~30-line I/O adapter` — the *drive loop* is a few dozen lines
  of `match` on `Action`, but the crate is **~1,000 lines**: the TLS handshake, the
  CredSSP token loop, per-stage timeouts and the session runner live there too. The
  "~30 lines" figure describes one function and was read as describing the crate.

**A declared rule outranks what the tree merely looks like** — and here the two never
conflicted. Measured: the declared dependency boundary has **zero violators**, and the
measurement is *stricter* than the declaration (`justrdp-codecs` has no external
dependency at all; the four crates depend only downward).

| Path | Owns | Grounds |
|---|---|---|
| `crates/justrdp-pdu/src/*.rs` | one file per `[MS-*]` protocol area — bytes↔types only. **No external dependency but `zeroize`** (2026-12-23 note) | this record + ADR-0002, measured 0 violators |
| `crates/justrdp-pdu/src/<area>/` | a protocol area that outgrew one file. Module root is **`<area>.rs` beside it**, never `mod.rs` | spelling rule |
| `crates/justrdp-security/src/*.rs` | the legacy RDP cryptography, for a host that needs it without the session or the codecs. Depends on `justrdp-pdu` and `zeroize`, and nothing else (2026-12-23 note); no socket and no runtime | a consumer that needs the part alone, the crate-count rule below (#597) |
| `crates/justrdp-codecs/src/*.rs` | one codec per file — **pixel and sample math only**. Depends on `justrdp-pdu` and `zeroize`, and nothing else (2026-12-24 note) | ADR-0003 / ADR-0007, measured |
| `crates/justrdp-codecs/src/<codec>/` | a codec that outgrew one file | spelling rule |
| `crates/justrdp/src/*.rs` | the sans-IO state machines and the host-facing output types. **No `tokio`, no `rustls`, no `sspi`** | this record; measured: `x509-cert`, `tracing` and, since #658, `zeroize` |
| `crates/justrdp-tokio/src/*.rs` | **the only place `tokio`, `rustls`, `sspi` or `ring` may appear.** Policy injection | ADR-0002, measured 0 violators |
| `crates/*/tests/*.rs` | **differential-oracle and real-corpus tests only** | see the test-layout rule below |
| `crates/*/benches/*.rs` | **criterion benchmarks only**, their inputs read from that crate's `tests/fixtures/`. `criterion` is a dev-dependency and never in `cargo tree -e normal` | #555 |
| `bench/e2e/*` | the end-to-end baseline against FreeRDP (#556): the VM workload, the WSL runner and the log parser. **Run by hand, never a CI gate**; how and when is `docs/map/territory/verification-harness.md` | #556 |
| `crates/*/tests/fixtures/<name>/` | captured real-server bytes plus a `README.md`. Appears **only** in a crate whose tests replay them | which is why `crates/justrdp/tests/` has none — both its tests are differential |
| `crates/*/proptest-regressions/` | generated. Never authored | — |
| `fuzz/fuzz_targets/*.rs` | fuzz targets, **out of the workspace** | matches 3/3 peers that run a fuzz lane |
| `.github/workflows/*.yml` · `.github/scripts/*.py` | things that **are** CI gates | — |
| `docs/adr/NNNN-<kebab>.md` · `docs/agents/*.md` · `docs/map/territory/<area>.md` · `docs/map/invariant/<claim>.md` | decision records · agent contracts · the wiring map | — |
| `logo/<kind>/` | brand assets. Read by `README.md` and by each crate root's `#![doc(html_logo_url, html_favicon_url)]` through `raw.githubusercontent.com/…/master/logo/…`, so a rename breaks rustdoc silently | — |

**Note (2026-12-08, #677): the adapter row names `ring`, which has left the build graph.**
[ADR-0022](0022-the-tls-crypto-provider-is-the-hosts-and-prefers-hybrid-post-quantum-key-exchange.md) put `aws-lc-rs` in its place in `justrdp-tokio`: rustls's provider, the pin
fingerprint, the RD Gateway's random bytes and the WebSocket accept key. Read `aws-lc-rs` where the
row says `ring`. The row's point, the one directory where these may appear, is unchanged.

**Note (2026-10-07, #386): the codecs row says "pixel and sample math only".** Audio codecs are
owned in `justrdp-codecs` too, as epic #11's grilling decided (2026-10-06); `pcm.rs` is the first.
The row's point, codec math with no protocol state, is unchanged.

**Note (2026-10-01, #150): the fixtures row's grounds no longer hold, and the rule does.**
`crates/justrdp/tests/` now has a corpus test, `real_server_surface_bits.rs`, which replays a
capture through `SessionStateMachine`, so its fixture lives in `crates/justrdp/tests/fixtures/session/`
— the crate whose test replays it, as the row requires.

**Note (2026-10-26, #554): a fixture can be read by a second crate's test without moving.**
The codec-level corpora in `crates/justrdp-codecs/tests/fixtures/` are replayed by that crate's
`real_server_corpus.rs`, so they live there. `crates/justrdp/tests/codec_corpus.rs` reads the
ones carved from `crates/justrdp/tests/fixtures/session/` too, to check them against a fresh carve;
that is a check of where the bytes came from, not a second replay.

**Note (2026-11-09, #603): a fixture can hold a second implementation's test vector.**
`crates/justrdp/tests/fixtures/x509_chain/` is copied from IronRDP's tests, because no server here
sends an X.509 chain. Its `README.md` says so and that the capture's origin is unknown, and
`differential_x509_chain_ironrdp.rs` compares against the key IronRDP's test expects.

**Note (2026-11-16, #613): the adapter row also holds the owned WebSocket client.**
`crates/justrdp-tokio/src/websocket.rs` and `gateway.rs` are the RD Gateway transport, placed there
by [ADR-0002's amendment](0002-dependency-boundary.md) of the same day. The frame reader and the
upgrade response check in `websocket.rs` do no I/O; the fuzz crate reaches them through
`justrdp-tokio`'s `fuzzing` feature. The MS-TSGU sequence is `crates/justrdp/src/gateway.rs`. Since
#825 the same row holds `two_connections.rs`, the HTTP body reader of the transport's other form, and
since #826 `gateway_http.rs`, the requests, response header, 401 reader and cookies that
`websocket.rs` held until then.

**Note (2026-12-23, #658): the `justrdp-pdu` and `justrdp-security` rows allow `zeroize`.** They
said "zero external dependencies" and "`justrdp-pdu` and nothing else" until
[ADR-0002's amendment](0002-dependency-boundary.md) of that day. Nothing else may enter either
crate by it. `freed_blocks.rs` and `logon_extended_body.rs` in `crates/justrdp-pdu/src/` are
`#[cfg(test)]` support that other crates' unit tests include by path; the test-layout rule leaves `crates/*/tests/` to
differential and corpus tests.

**Note (2026-12-24, #791): the `justrdp-codecs` row allows `zeroize`.** It said "`justrdp-pdu` and
nothing else" until [ADR-0002's amendment](0002-dependency-boundary.md) of that day, and nothing else
may enter the crate by it. The measurement above, that the crate has no external dependency at all,
is of 2026-09-04.

**`fuzz/` is out of the workspace, by design.** `cargo <cmd> --workspace` does not build it,
so it has its own gate: `test.yml` runs `cargo check --manifest-path fuzz/Cargo.toml` on every
PR (#578). Until then this was a blind spot left to a manual run, and a rename or a public-path
change could leave `fuzz/` broken while every gate stayed green.

### Two layout rules that were previously declared nowhere

Both were carried as *deliberate divergences from prior art* in the retired build document
and, unlike every other row there, **neither named a decision record** — so both are
recorded here rather than dropped.

- **`justrdp-pdu/src/` is flat** — one file per `[MS-*]` protocol area, 25 of them, where
  **IronRDP** nests by area (`basic_output/`, `gcc/`, `input/`, `rdp/`, `connection/`).
  The grounds are not taste: `docs/map/territory/` depends on a **1:1 area↔file
  correspondence**, so nesting would break the map's addressing scheme, which is how a
  change's blast radius is looked up before it is designed.
- **Unit tests are inline `#[cfg(test)]`; `crates/*/tests/` holds differential and corpus
  tests only** — where **h2** and **quinn** put ordinary integration tests in `tests/`.
  Measured 15/15 conforming at the time of writing. Keeping `tests/` reserved is what
  makes "does an owned basis exist for this codec?" answerable by listing a directory.

### The crate count grows only when a boundary hardens (2026-06-08, recorded 2026-10-12)

Decided while grilling the build plan ("pragmatic 3+1") and recorded here when that plan was
retired. The workspace started as `justrdp-pdu`, `justrdp` and `justrdp-codecs`, plus
`justrdp-tokio` once the I/O loop existed. **A per-channel, `-svc` or `-dvc` crate is split out
only when a boundary has actually hardened** — a dependency that must not reach the rest, or a
consumer that needs the part alone — never upfront to mirror IronRDP's crate-per-channel
layout. Every channel shipped so far (clipboard, device redirection, audio, Display Control,
EGFX) is a module, under the tree rule above.

---

## Amendment (2026-10-20): the session machine keeps its position across calls

**What changed.** The Negative bullet's "the machine does not maintain internal position
across a buffer" no longer holds for `SessionStateMachine`:

- since #86 it keeps its own inbox of unprocessed bytes;
- since #496 a `process_bytes` call stops starting PDUs and fast-path sections once it has bought
  one update's paint budget, keeps the next section of its first PDU, and reports
  `has_pending_input()`; a call with no bytes resumes.

**Why.** A hostile server could make one call take minutes (#496). The bound needs a pause
point inside the machine, and a sans-IO machine has no clock, so the pause is counted in work
done. It is not a step back from sans-IO: the machine still performs no I/O, and the adapter
decides when to resume. The maintainer chose pausing over skipping (#496, 2026-10-20).

**Since #498 (2026-10-21)** the pause also falls between the drawing orders of one Orders Update;
the machine keeps the orders not yet reached, and a resumed call starts with them.
