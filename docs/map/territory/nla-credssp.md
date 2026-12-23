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
  any CredSSP message leaves. Decided 2026-12-16 (#728), built by #729; the probe measurements are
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
    error's `nstatus`. In `sspi` 0.23.1 and 0.24.0 the CredSSP client sets `nstatus` only in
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
- **On Windows a host may hand NLA to the OS `CREDSSP` package** (#729, ADR-0023).
  `ConnectOptions::nla` is `NlaPath::InProcess` by default, the `sspi` path above;
  `NlaPath::OsCredSsp(OsCredential)`, `cfg(windows)` only, hands the TLS handshake and CredSSP to
  `OsCredSspStream` (`os_credssp.rs`), which drives secur32 over the socket.
  - The credential: `OsCredential::Password` passes the `Credentials` as a
    `SEC_WINNT_AUTH_IDENTITY_W` in a `CREDSSP_CRED` (`CredsspSubmitBufferBoth`, beside the
    `SCHANNEL_CRED`), built as UTF-16 copies at their final capacity and zeroed as soon as
    `AcquireCredentialsHandleW` returns; a `DOMAIN\user` name with no domain is split, since the
    package takes the two apart. `OsCredential::Saved` passes no identity, and the package takes what
    Credential Manager holds for `TERMSRV/<host>`: a domain-password credential
    (`cmdkey /add`); one saved with `/generic` is refused by the default delegation policy (#728).
  - The order: `OsCredSspStream::handshake_tls` calls `InitializeSecurityContextW` until
    `SECPKG_ATTR_REMOTE_CERT_CONTEXT` returns the server's certificate, which happens on the call that
    consumes the server's Finished; that call's output token is the first CredSSP message and is
    held, unwritten (#728's measurement). The adapter then applies `TrustPolicy`
    ([TLS transport security](tls-transport-security.md)), feeds `Event::TlsEstablished` the leaf,
    and only on `Action::StartNla` does `complete_nla` write the held token and run the rest of
    the exchange. Each read that waits for the server is bounded by `ConnectTimeouts::stage` on its
    own, as on the `sspi` path; the TLS part is bounded as a whole. `AwaitEarlyUserAuth` reads the
    4-byte result through `DecryptMessage` (`Transport::read_exact_secured`).
  - Each `InitializeSecurityContextW` call runs on tokio's blocking pool (`spawn_blocking`): the
    handles and the unconsumed input move there and back, so a connect future dropped mid-call (a
    timeout) leaves the call to finish on that thread, which then releases the handles. The call
    blocks neither the runtime thread nor uses its stack, and the TLS part's stage timeout, which
    bounds the part as a whole, can fire while a call runs.
  - Reads from the socket go straight into the stream's buffer: `receive` uses `read_buf`, and
    `poll_read` grows the buffer, reads into its tail and truncates it to what arrived, `Pending`
    included. A 16 KiB array on the stack in `receive` overflowed a 2 MiB test thread
    (`STATUS_STACK_OVERFLOW`, the process ends) in a test whose one future held the connect, a
    session loop and a second connect. Measured 2026-12-16 against the WS2019 VM with
    `GetCurrentThreadStackLimits` (#729's check-it): 165 KiB was left at the TLS part's calls and
    70 KiB at the top of `complete_nla`, whose two `with_stage_timeout(…, receive())` sites a debug
    build lays out with their own copies of the array; the connect future itself is 46 KiB. Moving
    `InitializeSecurityContextW` to the blocking pool alone left the test overflowing at the same
    point; reading into the buffer alone made it pass; `NlaPath::InProcess` passed the same shape
    throughout. The test keeps the shape
    (`the_os_credssp_path_runs_where_one_future_holds_the_session_and_another_connect_against_real_vm`);
    whether it goes red without the fix depends on how large a debug build's frames are.
  - Two consecutive OS-path connects in one process each ran a full TLS handshake (the server's
    1206 B flight carried the certificate), and the certificate became readable only at the call
    that consumed the server's Finished (measured 2026-12-16), so no cached certificate is judged
    before the server presents it.
  - The context flags are `DELEGATE | CONFIDENTIALITY | ALLOCATE_MEMORY | STREAM |
    MANUAL_CRED_VALIDATION`. `ISC_REQ_MUTUAL_AUTH` is left out: against the WS2019 VM it fails the
    exchange with `SEC_E_MUTUAL_AUTH_FAILED` after the server's `pubKeyAuth` (#728).
  - The session runs over `SessionStream::OsCredSsp`: `EncryptMessage`/`DecryptMessage` at the
    `SECPKG_ATTR_STREAM_SIZES` the package reports once CredSSP completes. Shutdown sends no TLS
    `close_notify`.
  - A failed logon is `ConnectFailure::Nla { status: None }` with the package's HRESULT in `reason`.
    The server's `errorCode` travels in TLS records only the package can open, and the package
    returns its own status: `SEC_E_LOGON_DENIED` (0x8009030C) for a wrong password against the
    WS2019 VM (measured 2026-12-16). `SECPKG_ATTR_NEGO_STATUS` on the failed context answers
    `SEC_E_UNSUPPORTED_FUNCTION` (0x80090302, measured the same day by a throwaway probe), and no
    other `SECPKG_ATTR_` in windows-sys 0.61.2 names a peer status, so the NTSTATUS is not readable
    on this path.
  - The path covers NLA only: `NlaPath::os_credential` hands the package a connect whose
    negotiation selected `HYBRID` or `HYBRID_EX`; a server that selects TLS alone gets the rustls
    handshake. `connect_over_gateway` refuses `OsCredSsp` before anything enters the tunnel, with
    `ConnectFailure::OsCredSspOverGateway`, since the scope of #729 left the gateway out.
  - What the real-VM tests measured against WS2019 on 2026-12-16, each connect in a child process
    that never had the password in its environment (`run_os_credssp_child`) and was dumped with
    `MiniDumpWithFullMemory`: with `Password`, the dump before the connect held the password once
    as UTF-8 (the stdin copy, the positive control) and the dump after the session was dropped held
    it 0 times in UTF-8 and UTF-16LE; with `Saved`, the password 0 times and the user name 8 times
    in UTF-8 and twice in UTF-16LE (the control). Both reached the desktop (1469 and 1238 frame
    updates in 8 s). Keeping the identity alive instead of dropping it after
    `AcquireCredentialsHandleW` left one UTF-16LE copy in the post-connect dump, so the test sees
    the copy the adapter makes.
  - The bindings are `windows-sys` 0.61.2, on Windows only; the features the path turns on are
    listed in `crates/justrdp-tokio/Cargo.toml`. What the manifest does not say, read from
    windows-sys 0.61.2's source: `SCHANNEL_CRED` is gated by `Win32_Security_Cryptography`,
    `SEC_WINNT_AUTH_IDENTITY_W` and `SEC_WINNT_AUTH_IDENTITY_UNICODE` by `Win32_System_Rpc`, and
    the `SEC_E_`/`SEC_I_` constants by `Win32_Foundation`. Of those features,
    `Win32_Security_Authentication_Identity` (with its parent `Win32_Security_Authentication`),
    `Win32_Security_Credentials` and `Win32_System_Rpc` are new to the adapter's Windows graph;
    `Win32_Foundation` and `Win32_Security_Cryptography` were on already, through
    rustls-platform-verifier 0.7.1 (measured 2026-12-16 by comparing
    `cargo tree -e normal --target x86_64-pc-windows-msvc -f '{p} [{f}]' -i windows-sys@0.61.2`
    before and after #729). ADR-0002's 2026-12-16 amendment names two of the three,
    `Win32_Security_Authentication_Identity` and `Win32_Security_Credentials`.

- **The host's password never enters the sans-IO machine.** Credentials are an input to `connect()` or
  `run_credssp` that the adapter holds; the machine's `Action::StartNla` carries only the selected protocol and the
  server key it extracted itself. This is why `justrdp-pdu` has no `TSRequest` codec and the
  core hand-rolls none of the CredSSP crypto (ADR-0002). Which other secrets the machines hold is in
  [Freed memory holds no secret](../invariant/freed-memory-holds-no-secret.md).
- **Credentials are host-supplied and zeroed on drop** (#616). `Credentials::password` is a
  `zeroize::Zeroizing<String>` (ADR-0002's 2026-11-20 amendment). `Debug` is implemented by hand
  and `connect`'s tracing span skips the credentials, so justrdp itself writes no password to a
  log. `sspi` writes it at TRACE (#759):
  - `sspi` 0.24.0's `write_ts_credentials` (`src/credssp/ts_request/mod.rs`) carries
    `#[instrument(level = "trace", ret)]` and returns the DER TSCredentials before encryption, so a
    host that enables TRACE for `sspi::credssp::ts_request` logs the password in plaintext UTF-16LE.
    Upstream means it: 0.24.0's CHANGELOG says "Do not enable `TRACE` in production: it may expose
    unencrypted data." DEBUG is safe from 0.24.0 on: `write_password_credentials` returns a
    `SecretBox`, printed `[REDACTED]`, and `encrypt_message` records only buffer kinds and
    lengths.
  - 0.23.1 also wrote it at DEBUG, through `write_password_credentials`' return (seen in the
    real-VM test output of #680 and #741). Upstream PR 792 of `Devolutions/sspi-rs` removed that;
    0.24.0 is the first release that carries it.
  - The test harness captures every target at TRACE, so it captures
    `sspi::credssp::ts_request` at DEBUG only ([Verification harness](verification-harness.md),
    *tracing-test's capture*). `credssp_writes_no_password_to_the_captured_log` runs a whole
    CredSSP exchange, delegation included, under that capture and finds the password in none of
    its lines, as text or as UTF-8 or UTF-16LE bytes printed in decimal or hex. Measured
    2026-12-21: red on 0.23.1 (the DEBUG and the TRACE line), red on 0.24.0 with the capture at
    TRACE for every target (the TRACE line), green with the one target lowered.
  - Under NLA the adapter makes one copy: `to_sspi` clones the password into the auth
    identity's `SecretString`, `secrecy` 0.10's `SecretBox<str>` (`sspi` 0.24.0 replaced its own
    `Secret` with it). `SecretBox`'s `Drop` zeroizes the boxed value (`secrecy` 0.10.3,
    `src/lib.rs`). `From<String>` goes through `into_boxed_str`, which keeps the allocation
    when capacity equals length; a cloned `String` has capacity equal to its length (measured
    2026-12-21 with a throwaway probe on Rust 1.100.0), so no second buffer is left behind.
    `ClientInfo.password` is sent empty (`connect.rs`).
  - Not reached: a copy the host made before handing the password over; a buffer the `String`
    left behind by reallocating, which `zeroize` 1.8.2 documents it cannot reach; what `sspi`
    and `rustls` copy inside themselves.

## Code

- `justrdp-tokio/src/lib.rs` — `run_credssp`, `drive_credssp`, `nla_failure`, `credssp_spn`, `write_ts_request`, `read_ts_request`,
  `Credentials`, the `Action::StartNla` arm, `NlaPath`, `OsCredential`,
  `Transport::read_exact_secured`
- `justrdp-tokio/src/os_credssp.rs` (Windows only) — `OsCredSspStream` (`handshake_tls`,
  `complete_nla`, the sealed stream), `Handles`, `Identity`
- `justrdp/src/connect.rs` — `Action::StartNla`, `Event::NlaComplete`,
  `ConnectStateMachine`
- `Cargo.toml` — `sspi = "=0.24.0"`, the exact pin ADR-0004 requires (the
  `[patch.crates-io]` bridge that used to sit here was removed 2026-08-10); `zeroize = "1.8.2"`, which
  every crate but `justrdp-codecs` takes for its secrets' types; `windows-sys = "0.61.2"`, the OS
  package's bindings, which the adapter takes on Windows only
- Stage string: `nla-credssp`

## Reference behaviour

**None.** No verified external-fact store. The upstream facts this territory rests
on are recorded as *issue* text instead: Devolutions/sspi-rs#687 (the loopback
defect), #689 (the maintainer's rework that fixed it).

## Cross-cutting invariants

- [Freed memory holds no secret](../invariant/freed-memory-holds-no-secret.md) — `Credentials::password` was
  its first instance (#616).

## Blast radius

- [RD Gateway](rd-gateway.md) — through a gateway the exchange runs over the target's TLS
  inside the tunnel, a `TlsStream<GatewayStream>`. Signing in to the gateway itself with a password
  (#744) is HTTP NTLM, not CredSSP, on the same `sspi`, `Credentials` and `ntlm_only_negotiate`.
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
  (`src/ber/mod.rs`, unchanged in 0.24.0), and a server writing another length would reach the host as
  `status: None`. A server that ends the stream or sends a fatal TLS alert would be `Io`; no run has shown which servers
  do that. `sspi` reads `errorCode` only from a peer at version 3 or later.
- **The version-bump gate ADR-0004 requires is satisfied for the current pin** (`sspi
  = "=0.24.0"`, 2026-12-21, #759). What 0.24.0 changes on this path:
  - The logging the credentials bullet above describes, and `secrecy` 0.10 in place of `sspi`'s
    own `Secret` (the NTLM signing and session keys too).
  - The NTLM client keeps the NTLMv2 proof and timestamp for the acceptor's new check of the
    response (CHANGELOG: "Authenticate credentials on the NTLM acceptor"), and an `MsvAvFlags` value with bits `sspi` does not define is
    kept instead of read as empty. `sspi`'s own `CredSspServer`, the loopback tests' peer, now
    authenticates the client's response.
  - It requires `rustls ^0.23.48`, so the bump moved rustls under the whole session to 0.23.49,
    whose default group order changed ([ADR-0022](../../adr/0022-the-tls-crypto-provider-is-the-hosts-and-prefers-hybrid-post-quantum-key-exchange.md)'s
    2026-12-21 amendment). The 0.23.1 reasoning that `sspi` runs only during CredSSP does not hold
    for this bump.
  - What ran on 2026-12-21: the main suite on WS2019 (.136), 79 of its 91 tests passed in 82 min.
    The row probe passed on WS2008 R2 (HYBRID, 16 bpp, NSCodec) and on Win11 (HYBRID_EX, EGFX
    `0x000a0400`); neither probe's output held the password in any of the forms
    `credssp_writes_no_password_to_the_captured_log` checks. The suite's binary was built before
    the harness lowered `sspi::credssp::ts_request`, and its output held the password 4 times, each
    the TRACE `write_ts_credentials` return. `cargo test --workspace` passed.
    Twelve results were not clean:
    - Seven need a server the run did not name, and fail at once without it, alone as well: the
      two Standard RDP Security tests (`JUSTRDP_STANDARD_SECURITY_SERVER`), the real RD Gateway
      (`JUSTRDP_TEST_GATEWAY`) and the four xrdp tests (`JUSTRDP_XRDP_ADDR`).
    - Three target Win11, which was off while they ran (`Timeout { stage: "tcp-connect" }`): the two
      audio input tests and `connect_negotiates_the_hybrid_group_against_the_real_win11_vm`. Not
      rerun.
    - `announcing_while_holding_a_server_lock_keeps_the_server_working_on_the_real_vm` failed in the
      suite ("the file list failed: None") and passed alone.
    - `the_gdi_orders_vm_paints_a_maximised_window_in_polylines_as_without` on WS2008 R2 failed in
      the suite and alone ("Server Manager opens", after four Start clicks that drew nothing), and
      failed the same way on the tree without this change (`sspi` 0.23.1), so the bump did not
      cause it.
- **The pin before it** (`sspi
  = "=0.23.1"`, 2026-11-09, Dependabot #582) passed the same gate. 0.23.1 leaves `src/ntlm` as it was and changes
  `src/negotiate`, `src/credssp` and username parsing. The client now exchanges `mechListMIC`
  whenever the server sent one; an NTLM logon other than Guest already did, so only a Guest
  account changes. `Username::new` and `Username::parse` now drop a `.\` in front of an
  already-qualified name, which both arms of `Credentials::to_sspi` reach. The main suite ran on a clone of the WS2019
  VM at `.131`, because the maintainer needed the original: 66 of 67 passed. The two
  Standard RDP Security tests need their own server and did not run. The row probe passed on
  WS2008 R2 and Win11, and the five GDI orders tests passed on WS2008 R2. Three results were
  not clean:
  - `capture_progressive_corpus_against_real_vm` fails on the clone (it never reaches its
    2,000 lit pixels) with 0.23.1 and with 0.23.0, and passed with 0.23.1 on the original. It
    passed on the clone with 0.23.1 in #681's main-suite run (2026-12-21).
  - The two audio input tests ran five times with each version, on Win11: PCM passed 3 of 5
    with 0.23.1 and 5 of 5 with 0.23.0; A-law passed 1 of 5 and 2 of 5. A-law fails on both
    versions. PCM failed only on 0.23.1 here, at the rate [Audio input](audio-input.md) measured
    before this bump (13 of 34). Five runs cannot tell the rates apart, and `sspi` is called
    only during CredSSP, before the session starts.
- **`picky-krb` 0.13.1 understates two of its minimums.** It declares `picky-asn1-der ^0.5` and
  `picky-asn1-x509 ^0.15` but does not compile below 0.5.7 and 0.15.5, so a lockfile that keeps
  older ones fails to build once `sspi` 0.23.1 brings it in. `sspi` 0.24.0 requires `picky-krb`
  0.13.3, which declares `picky-asn1-x509 ^0.16` and `picky-asn1-der ^0.5`; `Cargo.lock` holds
  0.16.2 and 0.5.7. Whether 0.13.3 builds below 0.5.7 was not measured. No `[patch.crates-io]` is
  involved.
- **The pin before that** (`=0.23.0`, 2026-10-12, Dependabot #413) passed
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
- **A bump also signs in to the RD Gateway lab with a password** (ADR-0004 Amendment 2026-12-22,
  which says what passes). `sspi` 0.24.0 did on 2026-12-22 (#744).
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
- **The OS CredSSP path is checked on Windows only by hand.** CI runs on ubuntu, where its code
  does not compile; #729 ran clippy and the tests on a Windows host. Untested there:
  `DecryptMessage` returning `SEC_I_RENEGOTIATE`, which the sealed stream reports as an I/O error
  and so ends the session, where curl's `lib/vtls/schannel.c` (read 2026-12-16) runs the handshake
  again and resumes reading; `SEC_I_INCOMPLETE_CREDENTIALS`, which no server asked for.
  `EncryptMessage`/`DecryptMessage` run on the async task. In CredSSP no timeout bounds an
  `InitializeSecurityContextW` call, only the reads between them, so a call that blocks (Kerberos to
  an unreachable KDC, say; unmeasured) holds the connect, though no longer the runtime thread.
- **The OS CredSSP path offers no TLS 1.3.** It passes the package a `SCHANNEL_CRED`, and with it
  the package's ClientHello has record and legacy version 0x0303 and no `supported_versions`
  extension; with a `SCH_CREDENTIALS` in its place the same call offers 0x0304, 0x0303, 0x0302 and
  0x0301 (measured 2026-12-16 on Windows 11 10.0.26300 by parsing the first
  `InitializeSecurityContextW` token, no server involved, in #729's check-it). A server that
  accepts only TLS 1.3 cannot be reached on this path. Microsoft documents `SCHANNEL_CRED` as
  deprecated in favour of `SCH_CREDENTIALS`. A move to it would also offer TLS 1.0 and 1.1 by
  default on that host, and bring `DecryptMessage`'s `SEC_I_RENEGOTIATE` (above) within reach;
  neither change is made.
- **Kerberos NLA is not built** — epic #45 (sspi `NetworkRequest` driving + KDC
  discovery). Today's path is SPNEGO/NTLM only.
- ADR-0004's end state ("own the RDP-adjacent auth layers") is explicitly *not
  scheduled*; nothing tracks it as work.
