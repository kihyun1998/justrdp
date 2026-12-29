# Adapter drive loop (tokio)

## What it is

The only place in the repo that owns a socket. It drains the core's `Action`s (open,
write, start TLS, start NLA), feeds it `Event`s, applies a per-stage timeout, runs
the TLS and CredSSP sub-protocols that deliberately live outside the core, and then
drives the session: reading bytes, delivering frames and cursor events to
host-supplied sinks, accepting input and resize commands, and cancelling cleanly.

**Its size is a finding, not a detail.** Measured 2026-11-16 (#615): the crate's four files
hold 21,299 lines, of which **3,349 come before each file's `#[cfg(test)]` module** and the
rest are tests: `lib.rs` 1,805 of 17,695, `gateway.rs` 758 of 2,190, `websocket.rs` 447 of
940, `trust.rs` 339 of 474. The non-test count includes doc comments. `CLAUDE.md` and
`justrdp/src/lib.rs` used to call the adapter *"~30 lines"*, which is true of the *drive
loop* (a match over `Action`) and false of the crate, and it shipped verbatim to docs.rs. Both
were corrected when this map was written; the numbers above are what to keep it honest
against, measured the same way each time.

Keep both numbers, because they move apart: on 2026-08-20 this note gave 4,875 lines with
1,032 of code (counted by a method it did not record), and the ~1,250 lines #197 and #198
added were all harness. A single "lines in this file" figure would have read as the adapter
growing a third of its size.

## Governing decisions

- [ADR-0001](../../adr/0001-sans-io-state-machine-core.md) — the adapter/core split
  is this territory's reason to exist.
- [ADR-0002](../../adr/0002-dependency-boundary.md) — `tokio`, `sspi` and
  `tokio-rustls` are confined here.
- [ADR-0005](../../adr/0005-tls-trust-policy.md) — the trust policy the adapter
  injects.

## Design model

- **A session may run over the plain socket** (#599): under Standard RDP Security `connect` returns
  `SessionStream::Tcp`, and the session runners take any `SessionTransport`. `TrustPolicy`
  applies to the certificate the server sent: `Chain` refuses it, `Tofu` pins its bytes under a key of
  its own, `Decider` asks the host's `TrustDecider` (#682), `DangerAcceptAny` passes. `Chain` refuses
  because no CA chain stands behind a proprietary certificate and Standard RDP Security
  authenticates nothing by itself; `Tofu`'s pin is keyed `standard-rdp-security:<host>`, so it
  stays apart from the host's TLS pin, and a mismatch reports both SHA-256 fingerprints.

- **A connect may run inside an RD Gateway tunnel** (#613): `connect_inner` is generic over the
  wire it dials (`ConnectWire`), a `TcpStream` or a `GatewayStream`. `connect_over_gateway` hands
  it a tunnel already open, so `tcp-connect` completes at once, and the session comes back as
  `SessionStream::GatewayTls` or `SessionStream::Gateway`. The core connect machine is the same
  one ([RD Gateway](rd-gateway.md)).

- **On Windows the OS `CREDSSP` package may own the stream** (#729): with
  `ConnectOptions::nla = NlaPath::OsCredSsp(_)` the `Action::StartTls` arm hands the socket to
  `OsCredSspStream`, `Transport::OsCredSsp` carries it through NLA and the Early User Authorization
  Result, and the session comes back as `SessionStream::OsCredSsp`. `ConnectWire` is `'static`
  for it, because the package's stream boxes the wire ([NLA / CredSSP](nla-credssp.md)).

- **A connect signs in with `Credentials` or with a redirection's RDSTLS sign-in** (#821): `connect_with_options`
  and `connect_over_gateway` take either as a `SignIn`, and the other entry points take `Credentials`.
  `SignIn::check` holds it against `requested` before the dial, and `Action::SendRdstlsRequest` writes what it
  holds ([Server redirection](server-redirection.md)).

- **Policy is injected, never decided here either** — the host supplies credentials,
  the trust policy, the frame sink, the cursor sink, an RD Gateway's PAA cookie and the answer to
  its consent message; the adapter wires them.
- **One timeout seam.** Every stage's I/O goes through `with_stage_timeout`, so the
  timeout/error policy exists once and a failure is reported *with its stage name*. In the
  X.224, CredSSP and MCS stages the bound is per read, not per stage as a whole: each X.224/MCS
  read, and in `nla-credssp` each read that waits for a server `TsRequest` (#615) or for one of RDSTLS's two messages, gets the full
  `ConnectTimeouts::stage`, so a CredSSP exchange of several round trips may take longer than
  `stage` in total. A whole-exchange bound would fail a slow server that answers every message in
  time, and would not match what `ConnectTimeouts` promises. Writes in those stages are not
  bounded. The TLS handshake and each gateway-opening stage are bounded as a whole, their writes
  included, except a gateway upgrade that signs in with a password, which is bounded per request
  (#744), and `gateway-in-connection`, whose dial, TLS handshake and requests are each bounded
  (#825). No bound covers the whole connect; a host that wants one wraps the `connect` future. Opening an
  RD Gateway tunnel has its own, `in_stage`, because its failure is a `GatewayFailure`. Four
  waits are under no timeout: the host's PAA cookie or account for a gateway, its answer to the
  gateway's consent message, the second connection it dials for `open_gateway_over`
  ([RD Gateway](rd-gateway.md)), and a `TrustDecider`'s decision on a certificate
  ([TLS transport security](tls-transport-security.md), #682).
- **Three entry points, increasing in capability**: `connect`,
  `connect_with_timeouts`, `connect_with_options`; `open_gateway` (or
  `open_gateway_over`, on a connection the host dialled) and `connect_over_gateway` for a server
  behind an RD Gateway, with `reauthenticate_gateway` (and its `_over`) beside the session it opened; `run_credssp` for a host that needs only
  the CredSSP leg; and three session runners:
  `run_session`, `run_session_with_input`, `run_session_with_commands`.
- **Cancellation is a token, not a drop** — `tokio-util`'s `CancellationToken` lets
  a resize or teardown race the select loop safely. The loop sees it between machine calls
  only, so a call's length bounds how late it lands.
- **A paused machine resumes through the select loop** (#496). When the machine reports
  `has_pending_input()`, the runners arm a `yield_now()` branch that resumes it with no bytes.
  The yield first returns to the scheduler, so a cancellation, input or the open-frame timer
  already due wins over the resume. The socket is not read while the machine is paused, so a
  server sending faster than the client paints is held back by TCP rather than growing the
  inbox. A reader that does nothing between calls drains instead (the test harness's
  `feed_drained`, the `real_server_*` tests, the session fuzz targets).
- **Each connect stage is a tracing span** — a no-op without a subscriber, so observability
  does not compromise portability. Core records use `rdp_<area>` targets
  (`rdp_finalization`, `rdp_drdynvc`, …), so `RUST_LOG=rdp_drdynvc=debug` isolates one area.
- **Only the read is raced; every write runs to completion.** The session runners'
  `tokio::select!` races `stream.read` against the input/command receivers, and the writes
  happen inside the winning arm's body, never as a raced future. A read is cancel-safe: a
  cancelled read has consumed nothing. A write is not: cancelling a partial `write_all` and
  retrying duplicates the bytes already sent, which desynchronises the stream (the same trap
  IronRDP's `Framed::write_all` documents). A new arm that awaits a write *as the raced
  future* reintroduces it.
- **The runners tell the stream which writes are the host's** (#818). They take a `SessionTransport`,
  which is `AsyncRead + AsyncWrite` and `host_sends`, and `write_host_frame` calls it before each
  frame of input or of a request, such as a resize. A message on a channel (#828), a frame
  acknowledgement, the machine's own output and the answers to a bandwidth measurement go out through
  `write_frame`, without it. `restarts_idle_timeout` decides it for a `SessionCommand`, in a `match`
  without a `_` arm, so a new command does not compile until it is on one side (#826). Only a stream
  through an RD Gateway acts on it, for the gateway's idle timeout ([RD Gateway](rd-gateway.md)).
- **A frame left open is released after 1 s** (#470). `run_session_with_input` and
  `run_session_with_commands` (which `run_session` reaches through the first) look at the
  machine once per batch of outputs, which is once per socket read. `OpenFrameRelease` arms a
  deadline `OPEN_FRAME_RELEASE` after the first batch that leaves a frame open, and a `select!`
  arm then calls `release_open_frames` and feeds what it returns through the same output loop as
  the socket's. A batch that leaves no frame open disarms it; one still open after a release
  re-arms it, and so does a frame open across a Deactivation, whose releases return nothing.
  **`has_open_frame` alone cannot say a frame ended**: a read that ends one frame and
  opens the next leaves it true on both sides, and the first frame's deadline would release the
  second one milliseconds in. So the runner also compares `SessionStateMachine::frames_ended`,
  which only grows (a frame a reactivation or a channel close drops counts too), and restarts the
  interval when it moved.
  That the host releases, and the core only provides the means, was the maintainer's call
  (2026-10-16); **the 1 s is a derivation, not their call**: it only has to sit far above any
  frame a server ends. Measured on the WS2019 VM (2026-10-16, throwaway instrumentation of
  `feed_session`, never committed), over one order Frame Marker session and two Graphics Pipeline
  sessions: 3 frames were still open when a socket read had been fed, open for 0.4, 3.5 and
  7.6 ms; every other frame started and ended inside one read. The arm is a sleep, so it is
  cancel-safe like the read, and it adds no read site: the capture funnel stays the only path from
  the socket. The interval is not host-configurable. The VM tests drive the machine themselves,
  not through a runner, so they never release. The proof is
  `run_session_with_input_releases_an_unended_frame` and its `run_session_with_commands` twin, on
  tokio's paused clock over a loopback TLS server, and
  `the_release_deadline_follows_the_frame_open_now` for the restart.
- **The adapter times the server's bandwidth measurements, from read to read** (#771). The core has no
  clock, so it signals the Start and the Stop, and `BandwidthTimer` gives it the milliseconds between
  the two reads that brought them, in `connect_inner` and in both session loops. The moment is the
  read's and not the signal's: outputs run in order, so what the runner decodes and paints between
  a read and its Stop would otherwise count as network time. On WS2019 with a debug build one Stop was
  handled 185 ms after its Start and 32 ms after it by the reads. Time the runner spends between two
  reads does count, and the bytes wait in the socket meanwhile. A Start and a Stop in one read are
  0 ms apart, which the core sends as 1. A measurement the connect left open, and a Start in the
  bytes it left over, are timed from the runner's start
  (`a_bandwidth_measurement_across_the_font_map_is_timed_from_the_sessions_start`).
  `a_connect_time_bandwidth_measurement_is_timed_and_the_connect_completes` and
  `run_session_with_input_times_a_bandwidth_measurement`, with its `run_session_with_commands` twin,
  run on the real clock with wide bounds.
- **With host acknowledgement the release also announces frames** (#683). A frame that ends in
  the same read that opens the next one keeps its pixels, and so its `GraphicsFrameEnded`, until
  a later flush or this release, so on such a server the host's acknowledgements wait on
  `OPEN_FRAME_RELEASE` ([Graphics Pipeline](egfx-graphics-pipeline.md)). WS2019 (.136) did not
  send that shape: with the host acknowledging each notice at once and the Start button clicked
  every 300 ms for 30 s, 220 frames ended, the release announced none of them, and no two
  notices were more than 662 ms apart (2026-12-11, a throwaway probe). Only
  `run_session_with_commands` can answer them.
- **The two runners that cannot acknowledge refuse such a machine at start** (#697), as
  `SessionFailure::CannotAcknowledgeFrames`. The machine knows the mode
  (`SessionStateMachine::host_acknowledges_frames`) and only the runner knows whether it can
  acknowledge, so the runner's entry is the one place that knows both. The check comes before the
  first `process_bytes`, which would consume the connect's leftover bytes: the host can hand the
  same stream and machine to `run_session_with_commands`. It follows the setting alone, so it also
  refuses where the server would never open the Graphics Pipeline. The maintainer chose it
  (2026-12-28) over:
  - a type that carries the mode, which stops the same misuse but changes
    `run_session_with_commands`' signature and splits a host that picks the mode at run time;
  - documentation alone, which leaves the stall;
  - acknowledging on the host's behalf once `on_frame` returned. A host that queues pixels has not
    presented them by then. Written at the `GraphicsFrameEnded` itself it would also overtake a
    `WriteBytes` later in the same batch, which Standard RDP Security had already encrypted first:
    the peer's decryption failed with a MAC mismatch (reproduced by the decision's review).

  `run_session_with_commands` can still stall the same way when the host ignores the notice or drops
  its command sender. No other output the two runners drop is known to stop the whole session.
- **Tokio's paused clock does not wait for a loopback socket.** It jumps to the next timer
  whenever the runtime has nothing ready, and a byte written on loopback is not always readable
  by then (presumably because readiness reaches the runtime through IOCP on this Windows host; not
  measured). A test whose server sleeps between
  writes therefore lets virtual time pass the client's deadline before the client has read: #470's
  first restart test saw a frame end at 1.536 s that was sent at 0.6 s. A paused-clock test over a
  socket is sound only while the client's own timer is the only one, as in the two release tests;
  timing across several writes is tested on the machine directly.
- **The VM-dependent tests live here and are `#[ignore]`d**, which is why the
  coverage job excludes this crate.
- **Every write goes out through `write_frame`, which flushes** (#325). The connect driver, the
  CredSSP loop and all three session runners use it. The trap: `tokio-rustls`'s
  `poll_write` returns `Ok(n)` once rustls has taken the plaintext, even when the socket
  would block on the ciphertext (0.26.5, `common/mod.rs`). Unflushed, that ciphertext stays
  in the TLS session until the next write, and before #325 nothing flushed. Small messages
  never filled the socket, and later traffic always pushed the rest out, so the bug stayed
  hidden until a 262,156-byte clipboard response was the last thing written. Measured on the
  VM (#325): with nothing written after it, the server never got the rest, 3 of 3 runs; with
  the flush, 3 of 3 arrived. A Format List written after it by chance rescued 4 of 6 runs.
  Flushing every write, rather than once per batch, is a derivation; the flush on an empty
  session costs one socket poll. `a_large_channel_message_is_written_whole` is the
  regression test: a mock server stops reading so the client's socket fills mid-message.
  **Fixing it in #325 rather than in its own issue was the maintainer's call (2026-09-28)**,
  after being shown two alternatives: file it and fix it first, or fix only the channel path.

## Code

- `justrdp-tokio/src/lib.rs` — `connect`, `connect_with_timeouts`,
  `connect_with_options`, `connect_over_gateway`, `connect_inner`, `ConnectWire`, `dial_tcp`,
  `with_stage_timeout`, `announce_stage`,
  `configure_session_socket`, `Transport`, `SessionStream`, `SessionTransport`, `ConnectOutcome`, `ConnectOptions`,
  `NlaPath`, `OsCredential`,
  `ConnectTimeouts`, `ConnectFailure`, `Credentials`, `ServerAddr`, `run_session`,
  `run_session_with_input`, `run_session_with_commands`, `drive_session_with_input`,
  `drive_session_with_commands`, `command_frames`, `restarts_idle_timeout`, `SessionCommand`,
  `SessionEvent`, `SessionFailure`, `generate_license_entropy`, `write_frame`, `write_host_frame`,
  `OPEN_FRAME_RELEASE`, `OpenFrameRelease`, `BandwidthTimer` (#771)
- `justrdp-tokio/src/trust.rs` — the injected policy (see
  [TLS transport security](tls-transport-security.md))

## Reference behaviour

**None.** No verified external-fact store.

## Cross-cutting invariants

- [Freed memory holds no secret](../invariant/freed-memory-holds-no-secret.md) — the read buffers are zeroed
  when they are dropped, and a session runner's as soon as a Save Session Info (#658) or a host dynamic
  channel's message (#795) came out of it. The runner also zeroes the message of a
  `SessionCommand::DynamicChannelData`, the frames made from it, and the outputs left undelivered when it
  ends (`Undelivered`). It zeroes every `SessionOutput::WriteBytes`, since the core does not say which one
  releases a held message; the others are the session's own short answers.
- [The frame path carries no owned pixels](../invariant/frame-path-carries-no-owned-pixels.md)
  — the sink is invoked **synchronously** from this loop, and that is what makes the
  borrow sound; an async or deferred sink would force a copy back into the library.

## Blast radius

- [X.224 negotiation](x224-negotiation.md), [TLS transport security](tls-transport-security.md),
  [NLA / CredSSP authentication](nla-credssp.md) — each `Action` variant is a match
  arm here; a new one is a change in this file.
- [Session loop & PDU dispatch](session-loop-dispatch.md) — the read/write/select
  loop and the ordering between input and output.
- [Framebuffer & frame delivery](framebuffer-frame-delivery.md) — the frame sink is
  invoked here, synchronously, which is what bounds ADR-0010's borrow.
- [Input & platform scancode tables](input-scancodes.md) — `SessionCommand` and the
  platform toggle-flag read.
- [Verification harness](verification-harness.md) — the loopback CredSSP test and
  every VM test live here.
- [RD Gateway](rd-gateway.md) — the second wire `connect_inner` runs over, and the stream a
  session inside a tunnel reads and writes.
- [Server redirection](server-redirection.md) — ends a connect as `ConnectFailure::Redirected` and a session
  as an event and a reason; `ConnectOptions::dial_address` dials its target.

## Known holes / open

- **Reconnect is not implemented** — no auto-reconnect loop, so a transient network drop
  ends the session. The cookie half shipped in #306; when and how often to reconnect is the
  host's reconnect strategy (CLAUDE.md, "the host owns").
- Multi-transport / UDP (epic #16) would add a second transport under this loop;
  nothing here anticipates it.
