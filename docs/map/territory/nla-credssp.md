# NLA / CredSSP authentication

## What it is

Network Level Authentication: after TLS is up, a CredSSP token exchange
(SPNEGO/NTLM, Kerberos later) authenticates the user *before* the RDP session is
established, and delegates the credential to the server. `sspi` owns the protocol;
this territory owns driving its loop, framing the `TSRequest`s over the TLS stream,
and binding the exchange to the server's public key.

## Governing decisions

- [ADR-0002](../../adr/0002-dependency-boundary.md) — `sspi` is security-critical
  and non-RDP, so it is delegated verbatim and lives in the adapter. **The core
  never sees a `TSRequest`.**
- [ADR-0004](../../adr/0004-sspi-contribute-and-bridge.md) — contribute upstream and
  bridge with `[patch.crates-io]` in the meantime, with an exact version pin and the
  real-VM suite as the version-bump gate. The bridge was carried (#61) and **exited on
  2026-08-10** (Amendment). The long-term direction (*not yet scheduled*, per the
  record itself) moves the ADR-0002 boundary one layer down and owns the RDP-adjacent
  auth layers.
- [ADR-0023](../../adr/0023-on-windows-a-host-may-run-nla-through-the-operating-systems-credssp-package.md) — on Windows a host may choose to run
  CredSSP through the OS `CREDSSP` package, so the password stays out of its process; the
  package owns TLS, and the adapter applies the host's `TrustPolicy` to the certificate before
  any CredSSP message leaves. Decided 2026-12-16 (#728), not built (#729); the probe measurements are
  in the record.

## Design model

- **The core delegates by construction, not by convenience.** The connect machine
  emits `Action::StartNla { selected, server_public_key }` and waits for
  `Event::NlaComplete`; the token round-trips never enter it. Same shape as the TLS
  handshake, and for the same reason: `sspi` is itself a state machine, so shuttling
  its records through ours would add a layer and no information.
- **The public-key binding is the security content of the exchange.** `pubKeyAuth`
  binds to the server's `subjectPublicKey` — the inner BIT STRING, not the whole
  SPKI (see [TLS transport security](tls-transport-security.md)). A wrong binding
  still *completes* a loopback handshake, which is precisely why the loopback test
  is not sufficient proof here.
- **Tokens are SPNEGO-wrapped, never bare NTLM.** `run_credssp` builds
  `ClientMode::Negotiate` with the package list pinned to `"ntlm,!kerberos,!pku2u"`, so SPNEGO
  wraps NTLM and `sspi` never yields a KDC request. Measured on the VM (slice-3):
  `ClientMode::Ntlm` sends raw NTLM messages and the Windows server aborts the TLS session
  with a fatal `internal_error` alert. CredSSP over TLS 1.3 works against the same VM; no
  TLS-version pin is needed. Widening the package list is #45's work.
- **HYBRID_EX adds a fourth message**: after CredSSP finishes, the server sends a
  4-byte Early User Authorization Result PDU that `connect` reads before MCS, and that a
  host calling `run_credssp` directly reads itself. Left unread, capability exchange desyncs
  and hangs.
- **`run_credssp` is public for a host that runs X.224 and TLS itself** (#614); `connect` runs
  the same loop, `drive_credssp`, over any `AsyncRead + AsyncWrite` stream.
  - Only `connect` bounds it (#615): each read that waits for a server `TsRequest` gets
    `ConnectTimeouts::stage` and fails with `Timeout { stage: "nla-credssp" }`. `run_credssp` applies no
    timeout and its caller bounds the future, since a host running its own X.224 and TLS
    holds its own timeout policy. The per-read grain is the
    [adapter's](adapter-drive-loop.md) one timeout rule.
  - It takes `&mut S` and returns no leftover bytes. The framing reads declared lengths and
    nothing follows the client's final message, so nothing is read past the last `TsRequest`.
    A test pins the server's next bytes staying on the stream. The maintainer chose this on
    2026-11-10 over returning the stream with a `leftover` field that would always be empty.
  - `Ok(())` is not admission: under HYBRID_EX the Early User Authorization Result can still
    deny the user.
  - A host reads a refused login from `Nla { status }`, not from `reason` (#672). `status` is
    the NTSTATUS the server put in a `TSRequest`'s `errorCode`, as sent, and `None` for every
    other NLA failure. Only `nla_failure`, the conversion from `sspi::Error`, sets it, from that
    error's `nstatus`. In `sspi` 0.23.1 the CredSSP client sets `nstatus` only in
    `TsRequest::check_error` (`src/credssp/ts_request/mod.rs`), for an `errorCode` other than
    success; its one other site is PKU2U, which the package list disables. `reason` keeps
    `sspi`'s text, `; status is …` included. The maintainer chose a raw `u32` at #672's triage on
    2026-12-02 over an `sspi` type, a separate variant or an accessor, so no `sspi` type enters
    the adapter's public API. ADR-0002 states no such rule; its 2026-11-20 amendment gives the cost
    such a type carries: a dependency's type in the public API makes that dependency's major
    release a breaking change of `justrdp-tokio`. The status `sspi`'s own `CredSspServer` sends is not `STATUS_LOGON_FAILURE` but
    an NTSTATUS built from its error type, so the tests against it compare with what it sent.
  - The peer's identity is the caller's. The account name and NTLM response are sent before
    `pubKeyAuth` is checked; only the delegated password waits for it.
- **No secret enters the sans-IO machine.** Credentials are an input to `connect()` or
  `run_credssp` that the adapter holds; the machine's `Action::StartNla` carries only the selected protocol and the
  server key it extracted itself. This is why `justrdp-pdu` has no `TSRequest` codec and the
  core hand-rolls none of the CredSSP crypto (ADR-0002).
- **Credentials are host-supplied and zeroed on drop** (#616). `Credentials::password` is a
  `zeroize::Zeroizing<String>` (ADR-0002's 2026-11-20 amendment). `Debug` is implemented by hand
  and `connect`'s tracing span skips the credentials, so justrdp itself writes no password to a
  log. `sspi` 0.23.1 does: `write_password_credentials` (`src/credssp/ts_request/mod.rs`) carries
  `#[instrument(ret, level = "debug")]`, so a host that enables DEBUG for `sspi` logs the DER
  `TSPasswordCreds` with the password in plaintext UTF-16 (seen in the real-VM test output of
  #680, 2026-12-07); `write_ts_credentials` does the same at TRACE. Upstream PR 792 of
  `Devolutions/sspi-rs` ("make `DEBUG` logging safe in production", merged 2026-11-10) removes the
  DEBUG leak and leaves TRACE unsafe; no release carries it yet (crates.io's newest is 0.23.1, read
  2026-12-08). Until the bump, which ADR-0004's real-VM gate admits, DEBUG and TRACE for `sspi`
  are not safe in a host's logs.
  - Under NLA the adapter makes one copy: `to_sspi` clones the password into the
    `sspi::Secret` of the auth identity, and `Secret` derives `ZeroizeOnDrop` (`sspi` 0.23.1,
    `src/secret.rs`). `ClientInfo.password` is sent empty (`connect.rs`).
  - Not reached: a copy the host made before handing the password over; a buffer the `String`
    left behind by reallocating, which `zeroize` 1.8.2 documents it cannot reach; what `sspi`
    and `rustls` copy inside themselves.
  - The secrets under Standard RDP Security and on the gateway path are #658's.

## Code

- `justrdp-tokio/src/lib.rs` — `run_credssp`, `drive_credssp`, `nla_failure`, `credssp_spn`, `write_ts_request`, `read_ts_request`,
  `Credentials`, the `Action::StartNla` arm
- `justrdp/src/connect.rs` — `Action::StartNla`, `Event::NlaComplete`,
  `ConnectStateMachine`
- `Cargo.toml` — `sspi = "=0.23.1"`, the exact pin ADR-0004 requires (the
  `[patch.crates-io]` bridge that used to sit here was removed 2026-08-10); `zeroize = "1.8.2"`, which
  the adapter's `Cargo.toml` takes for the password's type
- Stage string: `nla-credssp`

## Reference behaviour

**None.** No verified external-fact store. The upstream facts this territory rests
on are recorded as *issue* text instead: Devolutions/sspi-rs#687 (the loopback
defect), #689 (the maintainer's rework that fixed it).

## Cross-cutting invariants

**None.**

## Blast radius

- [RD Gateway](rd-gateway.md) — through a gateway the exchange runs over the target's TLS
  inside the tunnel, a `TlsStream<GatewayStream>`.
- [TLS transport security & trust](tls-transport-security.md) — supplies the bound
  public key; a change to its extraction silently breaks the binding.
- [X.224 negotiation](x224-negotiation.md) — decides whether NLA runs, and whether
  the HYBRID_EX extra read is expected.
- [MCS / GCC channel setup](mcs-gcc-channel-setup.md) — the stage that follows; an
  NLA failure surfaces as a stage-named connect failure, not an MCS error.
- [Supply chain & gates](supply-chain-and-gates.md) — the fork bridge is a
  dependency-graph fact with a removal obligation attached.
- [Verification harness](verification-harness.md) — the full-CredSSP tests against sspi's own
  server, through `connect` and through `run_credssp`, are CI's only positive NLA paths.

## Known holes / open

- **A wrong password was measured on one server.** Called directly against the WS2019 VM on
  2026-11-10, `run_credssp` returned `Nla` with `STATUS_LOGON_FAILURE`; with the right password
  it returned `Ok` and the 4-byte result `00 00 00 00` was read from the stream next. On
  2026-12-02 (#672) `connect` with a wrong password against the same VM returned
  `Nla { status: Some(0xC000_006D) }`, so WS2019 encodes `errorCode` in a form `sspi`'s BER
  reader takes; `sspi` 0.23.1 reads an INTEGER of 1, 2, 3, 4 or 8 bytes only
  (`src/ber/mod.rs`), and a server writing another length would reach the host as
  `status: None`. A server that ends the stream or sends a fatal TLS alert would be `Io`; no run has shown which servers
  do that. `sspi` reads `errorCode` only from a peer at version 3 or later.
- **The version-bump gate ADR-0004 requires is satisfied for the current pin** (`sspi
  = "=0.23.1"`, 2026-11-09, Dependabot #582). 0.23.1 leaves `src/ntlm` as it was and changes
  `src/negotiate`, `src/credssp` and username parsing. The client now exchanges `mechListMIC`
  whenever the server sent one; an NTLM logon other than Guest already did, so only a Guest
  account changes. `Username::new` and `Username::parse` now drop a `.\` in front of an
  already-qualified name, which both arms of `Credentials::to_sspi` reach. The main suite ran on a clone of the WS2019
  VM at `.131`, because the maintainer needed the original: 66 of 67 passed. The two
  Standard RDP Security tests need their own server and did not run. The row probe passed on
  WS2008 R2 and Win11, and the five GDI orders tests passed on WS2008 R2. Three results were
  not clean:
  - `capture_progressive_corpus_against_real_vm` fails on the clone (it never reaches its
    2,000 lit pixels) with 0.23.1 and with 0.23.0, and passed with 0.23.1 on the original.
  - The two audio input tests ran five times with each version, on Win11: PCM passed 3 of 5
    with 0.23.1 and 5 of 5 with 0.23.0; A-law passed 1 of 5 and 2 of 5. A-law fails on both
    versions. PCM failed only on 0.23.1 here, at the rate [Audio input](audio-input.md) measured
    before this bump (13 of 34). Five runs cannot tell the rates apart, and `sspi` is called
    only during CredSSP, before the session starts.
- **`picky-krb` 0.13.1 understates two of its minimums.** It declares `picky-asn1-der ^0.5` and
  `picky-asn1-x509 ^0.15` but does not compile below 0.5.7 and 0.15.5, so a lockfile that keeps
  older ones fails to build once `sspi` 0.23.1 brings it in. `Cargo.lock` holds those two
  versions; no `[patch.crates-io]` is involved.
- **The pin before it** (`=0.23.0`, 2026-10-12, Dependabot #413) passed
  `connect_reaches_session_active_against_real_vm` — the whole X.224 → TLS → CredSSP →
  MCS/GCC → activation sequence against the live test VM —
  `first_frames_render_the_desktop_against_real_vm` and the loopback full-CredSSP test
  (`connect_completes_credssp_against_a_loopback_server`). That bump took in 0.22.1, which
  stopped NTLM MIC generation resetting the RC4 sealing state CredSSP's `pubKeyAuth` is
  wrapped with, so it touched this path; 0.23.0 itself changed only Kerberos and `winscard`,
  neither of which this client builds. The pin before it (`=0.22.0`,
  2026-10-06) passed the same gate. The first exact pin after the fork bridge (`=0.21.3`,
  2026-08-10) passed the same gate; see ADR-0004's *Result* section for that run and
  for the suite's session-isolation caveat.
- **A bump also runs the row probe on every other interop-matrix row** (ADR-0004 Amendment
  2026-10-22, #428): `JUSTRDP_TEST_SERVER=ws2008r2` and `=win11`, then
  `interop_matrix_row_probe_against_real_vm`. The rows negotiate NLA differently: WS2008 R2
  selects HYBRID, while WS2019 and Win11 select HYBRID_EX.
- **0.22 made `TsRequest::buffer_len()` fallible** (`Result<u16>`): a request whose
  encoded length overflows `u16` is now an error rather than a truncated size.
  `write_ts_request` surfaces it as `ConnectFailure::Nla`, the same as an encode
  failure. The same bump moved `md4` 0.10 → 0.11, the hash under the NTLM password
  — one more reason the real-VM run, not the loopback test, is the gate.
- **Why it took six weeks, recorded because the mechanism is reusable.** #61 — named
  as the removal tracker by `Cargo.toml`, `.github/dependabot.yml` *and* ADR-0004 —
  was closed against its own comment; Dependabot's "new release is the signal"
  tripwire cannot fire for a condition already met; and ADR-0004's earlier amendment
  asserted the bridge *did not exist*. Nothing greppable disagreed with anything.
- **Kerberos NLA is not built** — epic #45 (sspi `NetworkRequest` driving + KDC
  discovery). Today's path is SPNEGO/NTLM only.
- ADR-0004's end state ("own the RDP-adjacent auth layers") is explicitly *not
  scheduled*; nothing tracks it as work.
