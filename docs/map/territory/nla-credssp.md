# NLA / CredSSP authentication

## What it is

Network Level Authentication: after TLS is up, a CredSSP token exchange
(SPNEGO/NTLM, Kerberos later) authenticates the user *before* the RDP session is
established, and delegates the credential to the server, or an empty one in Restricted
Admin mode. `sspi` owns the protocol; this territory owns driving its loop, framing the
`TSRequest`s over the TLS stream, and binding the exchange to the server's public key.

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
- **RDSTLS takes this stage's place at a redirection's target** (#821). `nla-credssp` is then the stage of its three
  messages, with no CredSSP in it: the core reads the server's two and `SignIn` holds the password blob instead of
  `Credentials` ([Server redirection](server-redirection.md)).
- **Restricted Admin mode delegates empty credentials** (#798, decided in #425).
  - `ConnectConfig::restricted_admin` is the one switch: the core negotiates with it
    ([X.224 negotiation](x224-negotiation.md)) and `connect_inner` reads the same field before it
    hands the config to the machine, so the two cannot differ. `run_credssp` takes it as an argument,
    since its caller ran the negotiation and holds the server's answer.
  - `drive_credssp` passes `sspi` `CredSspMode::CredentialLess`. In 0.24.0 that authenticates with
    the credential it is given and then writes a `TSPasswordCreds` with an empty domain, user name
    and password (`write_password_credentials`, `src/credssp/ts_request/mod.rs`). The loopback tests
    encode the identity the server took from the exchange again and compare it with bytes worked out
    by hand from `[MS-CSSP]` 2.2.1.2.
  - On `NlaPath::OsCredSsp` the package is asked for its context without `ISC_REQ_DELEGATE` (#799).
    Microsoft's page on `InitializeSecurityContext` for CredSSP says an empty set of credentials is
    then delegated. The loopback tests measured it over TLS 1.2 and 1.3: the user is authenticated and
    the `TSCredentials` are the same bytes as in process. With the mode off the flags are the ones
    before #799.
  - **With `OsCredential::Saved` and nothing saved for the host, the connect is refused before TLS**
    (#799; the maintainer chose it on 2026-12-24 over documenting the package's behaviour). Without
    `ISC_REQ_DELEGATE` the package signs in as the Windows user where it finds no saved password
    credential, and the server gets that user's name and NTLM response. With the flag the default
    delegation policy refuses the same connect first (0x8009035E). `ISC_REQ_USE_SUPPLIED_CREDS` did
    not stop it. So `holds_saved_password` asks Credential Manager first.
    - It calls `CredReadDomainCredentialsW` for `TERMSRV/<host>` and for `<host>`, password type
      only. `CredReadW` finds the exact name alone and misses entries the package uses.
    - Measured 2026-12-24 on Windows 11 10.0.26300 by a throwaway probe against the loopback server:
      over the entries listed under *The credential* below and the ones the package leaves alone, the
      two lookups together found an entry exactly where the package used one.
    - An entry with no password or a wrong one is found, and the package then signs in with its user
      name and fails. A certificate entry the package prefers makes it fail with no name sent, beside
      a password entry or alone. In no measured case was an entry found and the Windows user used.
    - Not measured: an entry for `*` or `*Session`, since every other sign-in on the machine would have
      used it meanwhile. The lookup does not count one (`names_every_server`), so where it is the only
      entry the connect is refused. Nor a machine with `CredentialsDelegation` policies, nor an entry
      deleted between the lookup and the package's own.
    - A server that announces its own names in the NTLM challenge changes nothing (measured the same
      day with a copy of `sspi` changed to announce some): the package used every entry the lookup
      found, and none saved only under an announced name, where it tried the Windows user.
  - **The mode signs in to a real server on both paths** (#801, 2026-12-24, the Windows 11 VM, .163).
    With `DisableRestrictedAdmin` = 0 there (read in each measuring session) and the account an
    administrator, `NlaPath::InProcess`, `OsCredential::Password` and `OsCredential::Saved` (a
    `cmdkey /add` entry for `TERMSRV/<VM ip>`, one run, deleted after it, no kept test) each reached
    the desktop.
    - The proof is what PowerShell in the session reads: its own user name, and the
      `RestrictedAdminMode` field of the logon's event 4624 in the server's Security log. It was
      `%%1842` in every run with the mode on and `%%1843` in the two with it off. A session that
      becomes active and paints proves nothing: a refused logon does both (Known holes).
    - The two kept tests read both values. With the mode turned off in the test the in-process one
      fails on `%%1843`.
  - **The Client Info PDU carries the user name and domain the host gave, and no password, as in every
    connect.** The same VM signed the user in, in this mode, whether the PDU held the user name alone,
    both, or neither, on both paths (#801, 2026-12-24, one run of each at least). So nothing is left
    out in this mode; FreeRDP leaves both out (`libfreerdp/core/info.c`, read 2026-12-24). A name
    other than the one NLA authenticated was not tried.
- **On Windows a host may hand NLA to the OS `CREDSSP` package** (#729, ADR-0023).
  `ConnectOptions::nla` is `NlaPath::InProcess` by default, the `sspi` path above;
  `NlaPath::OsCredSsp(OsCredential)`, `cfg(windows)` only, hands the TLS handshake and CredSSP to
  `OsCredSspStream` (`os_credssp.rs`), which drives secur32 over the socket.
  - The credential: `OsCredential::Password` passes the `Credentials` as a
    `SEC_WINNT_AUTH_IDENTITY_W` in a `CREDSSP_CRED` (`CredsspSubmitBufferBoth`, beside the
    Schannel credential), built as UTF-16 copies at their final capacity and zeroed as soon as
    `AcquireCredentialsHandleW` returns; a `DOMAIN\user` name with no domain is split, since the
    package takes the two apart. An empty field goes over as a pointer to its NUL with length 0 (the
    next bullet). `OsCredential::Saved` passes no identity, and the package takes what
    Credential Manager holds for `TERMSRV/<host>`: a domain-password credential
    (`cmdkey /add`); one saved with `/generic` is refused by the default delegation policy (#728).
    It takes other names too. With `srv.example.test` dialed it used an entry saved for
    `TERMSRV/srv.example.test`, `srv.example.test`, `*.example.test`, `*.test`, `TERMSRV/srv` or `srv`,
    with Restricted Admin mode on and off, and the full names and the wildcard of an IP address
    likewise; it used no generic and no visible-password entry (measured 2026-12-24, Windows 11
    10.0.26300, #799).
  - **An empty field of the given credentials is passed as empty, never as a null pointer** (#799; the
    maintainer decided on 2026-12-24 that the signed-in Windows user is never used in place of a given
    credential, with Restricted Admin mode on or off). The package takes a null pointer as a field that
    was not given, and for the user name puts the Windows user's in its place; Microsoft's page on
    `SEC_WINNT_AUTH_IDENTITY_W` does not say so.
    Measured 2026-12-24 on Windows 11 10.0.26300, on a machine in no domain, by the name the loopback
    server was sent, the mode on and off alike:

    | Empty field | As a null pointer (before) | As empty (now) |
    |---|---|---|
    | user name | the Windows user's name and an NTLM response; with a password given, CredSSP completes | the given domain and no name, then 0x80090304 |
    | domain, `None` or `""` | `.` as the domain; CredSSP completes | no domain; CredSSP completes |
    | password | the given name, then 0x80090304 | CredSSP completes, as in process |
    | all three | the Windows user's name, then 0x80090304 | no TLS and no CredSSP: `AcquireCredentialsHandleW` answers 0x80090308 |

    `sspi` in process also sends no domain for `None` and `""`, and refuses an empty user name itself
    ("Got empty identity"). `user@domain`, and `DOMAIN\user` with `None` or `""`, reach the server as
    before.
  - The Schannel credential offers TLS 1.3 and 1.2 and nothing older (#733; the maintainer chose
    the floor on 2026-12-23, over the Windows defaults, to match the rustls path). It is an
    `SCH_CREDENTIALS` whose `TLS_PARAMETERS::grbitDisabledProtocols` names every other version, so
    TLS 1.3 stays off where Windows leaves it off. Without that member the ClientHello on Windows 11
    10.0.26300 also offers 0x0302 and 0x0301. Where the package answers
    `SEC_E_UNKNOWN_CREDENTIALS` the adapter passes a `SCHANNEL_CRED` limited to TLS 1.2 instead, for
    Windows before 10 1809 and Server 2019, which Microsoft's page on `SCH_CREDENTIALS` gives as its
    minimum. That status is what `AcquireCredentialsHandleW` returned for an unknown `dwVersion` in
    either structure (measured 2026-12-23 with 6 and 99 in `SCH_CREDENTIALS` and 77 in
    `SCHANNEL_CRED`); every other failure of `AcquireCredentialsHandleW` is reported and not tried
    again.
  - **A connect's first `InitializeSecurityContextW` call is made again where it answers exactly
    `SEC_E_INTERNAL_ERROR`** (0x80090304), at most three more times, with the same credential handle
    (`first_call`, #794). Four such answers in a row end the connect with that status. No other
    status is tried again, and no call that has a context. Where connects start together on a
    Windows that has not used the package since it started, that call can answer this before any TLS
    byte is sent.
    - The decision: this works around a Windows defect, and the maintainer made it an exception to
      *Fix upstream defects upstream* (`CLAUDE.md`) on 2026-12-24, since Windows cannot be fixed
      here. It stays inside one connect on one TCP connection, so the reconnect strategy is still the
      host's. Not chosen: starting the package once per process, which leaves processes that start
      together (with 16 processes of one call each, one of 16 machines failed); and leaving it to
      the host, for which `TlsHandshake` stands for refused certificates too, so telling this
      failure apart takes a breaking change to the public API.
    - How often, measured 2026-12-24, one machine or one restart a sample, its first process only. On
      fresh GitHub runners (Windows Server 2025, 10.0.26100, 4 CPUs) the loopback tests started
      together failed on 17 of 46. In a probe that starts 4 or 16 first calls together, the
      `SCH_CREDENTIALS` of today failed on 11 of 76 and the `SCHANNEL_CRED` of before #733 on 13 of
      36. On the Windows 11 VM (kernel build 26300.10251), 72 to 127 s after a restart, with nobody
      signed in and the loopback tests run four at a time under the SYSTEM account, a first call
      failed on one of 20 restarts. On all 20, Defender had connected to port 443 before; whether it
      used Windows' own TLS was not seen. The VM's figure counts first calls and not finished
      connects: 17 of the 21 tests failed there on every restart, for a reason not looked into. No
      second process on the same boot failed, and `AcquireCredentialsHandleW` never did.
    - When: a call that starts before the machine's first successful one has ended can fail, and most
      do not (67 of 1,347 on the runners). Of the 3,129 in the same groups that started later, none
      did. That Windows initialises something once, and answers some calls that arrive meanwhile with
      this status, is an inference; the cause is not known.
    - What the repeat rests on: all 68 failed calls succeeded when made once more with the same
      handle. 34 of those repeats came at once (median 2 µs later); the other 34 came 117 µs or more
      later, after a log line was written. Only 12 repeats started before the first success had ended,
      so the bound is three and not one. A failed call took a median of 1.7 ms and a repeat 1.2 ms,
      so a lasting failure is reported about 5 ms later than before.
    - That the repeat is joined to the real call: on 2026-12-24 the first process of the loopback
      tests, started together on fresh runners, failed with this status on 5 of 10 machines without
      the repeat, and with it on none of 20 in the same run and none of 20 in a second one. At 17 of
      46, 20 machines without a failure would come up by chance once in about 10,000 runs.
  - The order: `OsCredSspStream::handshake_tls` calls `InitializeSecurityContextW` until
    `SECPKG_ATTR_REMOTE_CERT_CONTEXT` returns the server's certificate, which happens on the call that
    consumes the server's Finished; that call's output token is the first CredSSP message and is
    held, unwritten (#728's measurement). Over TLS 1.3 the same call's token is the client's own
    ChangeCipherSpec and Finished with the first CredSSP message behind them (159 B, measured
    2026-12-23), so all of it waits for the trust policy: the server's handshake stays open while a
    `TrustDecider` decides. The adapter then applies `TrustPolicy`
    ([TLS transport security](tls-transport-security.md)), feeds `Event::TlsEstablished` the leaf,
    and only on `Action::StartNla` does `complete_nla` write the held token and run the rest of
    the exchange. Each read that waits for the server is bounded by `ConnectTimeouts::stage` on its
    own, as on the `sspi` path; the TLS part is bounded as a whole, together with the platform
    verifier's verdict on the certificate (#802). `AwaitEarlyUserAuth` reads the
    4-byte result through `DecryptMessage` (`Transport::read_exact_secured`).
  - Each `InitializeSecurityContextW` call runs on tokio's blocking pool (`spawn_blocking`): the
    handles and the unconsumed input move there and back, so a connect future dropped mid-call (a
    timeout) leaves the call to finish on that thread, which then releases the handles. The call
    blocks neither the runtime thread nor uses its stack, and the TLS part's stage timeout, which
    bounds the part as a whole, can fire while a call runs.
  - Reads from the socket go straight into the stream's buffer: `SessionBytes::poll_read_from`, which
    `receive` and `poll_read` share, grows the buffer, reads into its tail and truncates it to what
    arrived, `Pending` included. A 16 KiB array on the stack in `receive` overflowed a 2 MiB test thread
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
    MANUAL_CRED_VALIDATION`, without `DELEGATE` in Restricted Admin mode (above).
    `ISC_REQ_MUTUAL_AUTH` is left out: against the WS2019 VM it fails the exchange with
    `SEC_E_MUTUAL_AUTH_FAILED` after the server's `pubKeyAuth` (#728).
  - The session runs over `SessionStream::OsCredSsp`: `EncryptMessage`/`DecryptMessage` at the
    `SECPKG_ATTR_STREAM_SIZES` the package reports once CredSSP completes.
  - **`SEC_I_RENEGOTIATE` starts an exchange that holds the whole channel** (#733). The socket, the
    handles and the buffers are a `Channel`; `Channel::renegotiate` is a future that owns it, calls
    `InitializeSecurityContextW` until `SEC_E_OK` and gives it back, and `poll_channel` drives it from
    whichever of the stream's reads and writes is polled. No application data is sent meanwhile:
    Microsoft documents that `EncryptMessage` fails until that call was made. A record sealed
    before and written in part goes out ahead of a handshake token, and only then: a TLS 1.3 key
    update has none, so it holds no read back while a write is blocked. The two directions may be
    polled by a task each (`tokio::io::split`) and a socket keeps one waker a direction, so the
    exchange is always polled with a waker for both (`waking_all`, shared with the RD Gateway): a
    read that waits is woken even when a write polled last and was then given up. That is not enough
    alone: a `JoinHandle` that completes while one poll replaces the waker of another returns to
    that poll and wakes nobody, so the poll that takes the answer also wakes the other direction.
    Without that, a session that kept writing stopped reading after 283 to 13,732 key updates, in 12
    of 12 runs; with it, 12 of 12 read through 20,000 (2026-12-23, Windows 11 10.0.26300). No timeout bounds
    it, as none bounds the session's other reads and writes; shutting the stream down abandons one
    that waits for the server.
    - Over TLS 1.3 a key update, with and without `update_requested`, and a session ticket sent
      after CredSSP each return it once; the one handshake call takes the record back, as
      `DecryptMessage` rewrote it, and answers `SEC_E_OK` with no token.
    - Over TLS 1.2 a HelloRequest returns it with no `SECBUFFER_EXTRA`, and the first call gets no
      input. Two things lose the session or its data there, both measured. Data records the server
      sent before it read the new ClientHello are swallowed by `InitializeSecurityContextW`, which
      answers `SEC_I_CONTINUE_NEEDED`; so a record of type 23 goes to `DecryptMessage`, which opens it
      under the old keys, and only the records before it to the handshake. And given a HelloRequest
      with records behind it in one buffer, `DecryptMessage` returns the whole buffer as extra and
      opens none of what follows (`SEC_E_DECRYPT_FAILURE`), whether the HelloRequest is passed on or
      dropped; so `Channel::open` gives it one record a call.
    - Data opened during an exchange waits for the host in `Unread`, and is read before anything
      else, however the exchange ends. A server that ends the connection instead of taking the
      renegotiation up, with a `close_notify` (`InitializeSecurityContextW` then answers
      `SEC_I_CONTEXT_EXPIRED`) or without one, ends the stream as it does outside a renegotiation;
      an exchange that fails leaves `State::Ended`, which holds the unread data and the error every
      later call gets, and closes the socket. More than 16 MiB of it ends the
      connection: a judgement, about the 16,776,960 B a TCP window has at scale factor 8, so that a
      server that never takes the renegotiation up cannot grow it without end.
    - The certificate is compared, as DER, with the one `handshake_tls` returned for the trust policy.
      A different one ends the connection before anything more is sent.
    - How it was measured (2026-12-23, Windows 11 10.0.26300): the TLS 1.3 key update against the
      loopback server, in the tests; the rest by a throwaway probe, the public `connect` against
      OpenSSL 3.0.13 in WSL, driven through Python's `ssl` with `SSL_renegotiate`,
      `SSL_key_update` and `SSL_new_session_ticket` called through `ctypes`, with sspi's
      `CredSspServer` behind it. Five renegotiations in one session lost no data, three with data in
      the same write as the HelloRequest and two with it in a later one, in each of 102 runs; a
      server that changed its certificate was refused. (The probe's three connections pass WSL's
      localhost relay, which delivered them out of order in 36 of 400 tries: a connect that times
      out there is the probe's.)
  - **What the stream decrypted is zeroed where its memory is freed** (#792). `Channel::received`, which
    `DecryptMessage` decrypts in place, and `Unread::data` are `SessionBytes`: the block a growing buffer
    leaves is zeroed, and so is the whole capacity when the stream, an exchange or `State::Ended` is
    dropped. The type hands out no `Vec`, so nothing outside it can grow one. Underneath it, and under
    `record` below, is `SecretBytes`, which zeroes in bulk (#795,
    [Virtual channels](virtual-channels.md)).
    - It is not zeroed on each read, since every byte of the session passes here. The buffers keep
      plaintext the host has read until later data overwrites it or the stream is dropped.
    - A handshake call on the blocking pool gets the records as a slice and says how much of it the
      package took, so nothing is copied or grown on that thread. The one thing freed there is the
      buffer of an exchange dropped during the call. `freed_holding` does not see that thread, so no kept
      test covers it. A throwaway run on 2026-12-23, with `freed_holding` counting every thread's frees,
      found the secret in 0 blocks there, and in 1 before the change.
    - Receive throughput, measured 2026-12-23 on Windows 11 10.0.26300: TLS 1.2 over loopback, records
      sealed beforehand, a release build of the unit tests (their allocator included), 40 runs of each
      build in turn, pinned to four cores, on a machine other sessions also use. The build before
      the change ran as two of the three, and the gap between those two is the noise floor. Median
      MiB/s, before, before again, after: 1399, 1606, 1442 in 16 KiB records (512 MiB a run); 969,
      990, 967 in 1 KiB records (128 MiB a run). One run spreads from 690 to 2010 in 16 KiB records, so
      this shows no slowdown larger than that floor and cannot rule out a smaller one. TLS 1.3 was not
      timed.
  - **What the stream could not seal is zeroed too** (#792). `Channel::seal` copies the host's bytes into
    `record`, which `EncryptMessage` encrypts in place, and on every return without a sealed record
    `record` is zeroed whole before it is freed. A sealed one moves to `Channel::sealed` and is freed as it is,
    since it holds ciphertext, so a write that succeeds zeroes nothing. The failure a test reaches is a write
    after the stream was shut down: `EncryptMessage` answers 0x80090317, over TLS 1.2 and 1.3.
  - **Against Windows servers** (#733, 2026-12-23, from Windows 11 10.0.26300): the path's five
    real-VM tests pass on WS2019 (.136) over TLS 1.2 and on Windows 11 (.163) over TLS 1.3. The
    version is read from what the client had sent when the trust policy was asked, by the
    refusing-decider test: 618 B in records of types 22, 22, 20, 22 on WS2019, and 460 B in one record
    of type 22, the ClientHello, on Windows 11. A session on each reached the settled desktop, and
    the memory dumps after the connect held no password. No run showed whether either server sent
    a key update or asked for a renegotiation.
  - **Shutting down sends `close_notify`** (#733): `ApplyControlToken` with `SCHANNEL_SHUTDOWN`, then
    one `InitializeSecurityContextW` call with no input, whose token is the alert record (31 B over
    TLS 1.2, 24 B over 1.3), and then the socket is shut down. What the server still sends is read
    after it, on both versions, except behind a TLS 1.2 HelloRequest (Known holes). It goes out
    when the host shuts the stream down, as on the rustls path; the session runners do not shut
    streams down.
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
  `complete_nla`, the sealed stream), `State`, `Channel` (`renegotiate`, `close`),
  `Exchange`, `SessionBytes`, `Unread`, `Handles`, `first_call`, `Identity`,
  `holds_saved_password`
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
  its first instance (#616), and the OS CredSSP stream's buffers are one (#792).

## Blast radius

- [RD Gateway](rd-gateway.md) — through a gateway the exchange runs over the target's TLS
  inside the tunnel, a `TlsStream<GatewayStream>`. Signing in to the gateway itself with a password
  (#744) is HTTP NTLM, not CredSSP, on the same `sspi`, `Credentials` and `ntlm_only_negotiate`.
  The OS CredSSP stream wakes its two directions through the gateway's `waking_all` (#733).
- [TLS transport security & trust](tls-transport-security.md) — supplies the bound
  public key; a change to its extraction silently breaks the binding.
- [X.224 negotiation](x224-negotiation.md) — decides whether NLA runs, and whether
  the HYBRID_EX extra read is expected.
- [MCS / GCC channel setup](mcs-gcc-channel-setup.md) — the stage that follows; an
  NLA failure surfaces as a stage-named connect failure, not an MCS error.
- [Server redirection](server-redirection.md) — names the user and the domain of the next sign-in
  (`Credentials::redirected`), and the SPN is that target's name, not the address dialed.
- [Supply chain & gates](supply-chain-and-gates.md) — the fork bridge is a
  dependency-graph fact with a removal obligation attached.
- [Verification harness](verification-harness.md) — the full-CredSSP tests against sspi's own
  server, through `connect` and through `run_credssp`, are CI's only positive NLA paths.

## Known holes / open

- **`RESTRICTED_ADMIN_MODE_SUPPORTED` does not promise a logon.** #425 records a throwaway probe of
  2026-12-24, before `DisableRestrictedAdmin` was set on the Win11 VM (the value was not read then):
  that server sent the flag, NLA passed and the session became active, and nobody was signed in. The
  screen read "Account restrictions are preventing this user from signing in" in process and asked for
  the password on the OS CredSSP path. The host is not told.
- **Restricted Admin mode has signed in to one server** (#801), the Win11 VM. On the WS2019 VM (.136),
  where the test account was not an administrator, the same probe saw a black screen and a disconnect
  after about 31 s with error info 0x0B; the cause was not established.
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
- **CI runs the OS CredSSP path's loopback tests and not its real-VM ones** (`windows.yml`, on
  Windows Server 2025). The loopback tests drive the package against rustls and sspi's
  `CredSspServer` in `ServerMode::Ntlm`: to `127.0.0.1` the package sends NTLM without SPNEGO,
  which a `ServerMode::Negotiate` server refuses.
- **No test shows that the repeat of a connect's first `InitializeSecurityContextW` call is joined
  to the real call** (#794). The status cannot be made on demand, so the tests of `first_call` hold
  the rule alone, over made-up answers. Without the repeat the loopback tests in `windows.yml`,
  which start together, fail on about one fresh runner in three, so a repeat that is lost shows there
  as a test that fails now and then with 0x80090304. Not measured: a connect with
  `OsCredential::Saved`, for which the same rule holds.
- **The OS CredSSP path sends an empty domain for an account that has none** (#799). Until then the
  package sent `.` for it, and in process it goes as empty too. With `domain: None` it signed in to the
  WS2019 VM and reached the desktop (2026-12-24, a client in no domain, Restricted Admin mode off). A
  client in a domain was not measured, before or after.
- **A `user@domain` name with `domain: None` goes out whole on the in-process path, and no domain
  account has been tried** (#803). `sspi` 0.24.0 puts the whole name in the user field and leaves the
  domain empty (`From<AuthIdentity> for AuthIdentityBuffers`); FreeRDP does the same
  (`freerdp_parse_username_ptr`, `client/common/cmdline.c`).
  `connect_signs_in_and_delegates_a_user_at_domain_name_whole` holds it against the loopback server.
  - The WS2019 VM (.136) answered the same on both NLA paths, given the right password each time
    (2026-12-28, a client in no domain, dialed by IP address, stopped before a session):

    | User name, `domain: None` | In process | OS CredSSP path |
    |---|---|---|
    | `rdptest` | accepted | accepted |
    | `WIN-R21QJTDL2C2\rdptest` | accepted | accepted |
    | `rdptest@WIN-R21QJTDL2C2` | 0xC000006D (`STATUS_LOGON_FAILURE`) | 0x8009030C |
    | `rdptest@example.test` | 0xC000006D | 0x8009030C |

    That server is in no domain: the NetBIOS and DNS domain names in the NTLM challenge it sends over
    WinRM are its own computer name. So this shows that it refuses the `@` form of a local account,
    and not what a domain controller answers for a domain account.
  - The loopback server refuses such a name with 0xC007030E when the account it stores is the bare
    one. Behind SPNEGO, `sspi`'s `Negotiate::set_auth_identity` keeps only the stored accounts whose
    name equals the one sent, in format and in parts, ignoring ASCII case. A test
    that signs in with a `user@domain` name stores that name. The mismatch passes on the OS CredSSP path,
    whose loopback server runs in `ServerMode::Ntlm`: that mode asks for the account by the name sent,
    and the tests' `SingleUser` answers for any name. The in-process client cannot use that mode; it
    is refused with 0xC0070308 whatever the name, since its tokens are SPNEGO-wrapped.
- **No test in the repository completes a TLS 1.2 renegotiation on the OS CredSSP path**, since
  rustls's server offers none. The tests seal a HelloRequest themselves with the keys rustls hands
  out (`RecordServer`) and so cover what comes before the answer: the data behind the request, both
  directions waiting, the abandoning shutdown. The completed handshake and the certificate check
  after it were run against the probe above only. Nor does a test cover
  the `SCHANNEL_CRED` fallback: no Windows without `SCH_CREDENTIALS` was at hand, and it was run only
  by passing an unknown structure version, which reached session-active over TLS 1.2 and no TLS 1.3
  server.
- **A TLS 1.2 renegotiation waits for a write the server does not take.** Its ClientHello goes out
  behind the record the socket has taken part of, and no read is answered until then; a server
  that itself waits for its own write to be read leaves both sides waiting until the host drops
  the stream, since shutting it down has to send the rest of that record too.
- **A TLS 1.2 server that asks for a renegotiation after the host shut the stream down ends the
  stream with an error**, and the data behind the request is lost: the handshake call answers
  0x80090318, and leaving the request out does not help, since `DecryptMessage` then answers
  0x80090317 (measured 2026-12-23 against the loopback server). Whether a Windows RDP server ever
  asks for a renegotiation is not measured.
- **A server that asks for a client certificate ends the OS CredSSP path**: the package answers
  `SEC_I_INCOMPLETE_CREDENTIALS` (0x00090320), measured in a renegotiation on 2026-12-23, and the
  adapter reports it as a failure in either handshake.
- `EncryptMessage`/`DecryptMessage` run on the async task. In CredSSP no timeout bounds an
  `InitializeSecurityContextW` call, only the reads between them, so a call that blocks (Kerberos to
  an unreachable KDC, say; unmeasured) holds the connect, though no longer the runtime thread.
- **Kerberos NLA is not built** — epic #45 (sspi `NetworkRequest` driving + KDC
  discovery). Today's path is SPNEGO/NTLM only.
- ADR-0004's end state ("own the RDP-adjacent auth layers") is explicitly *not
  scheduled*; nothing tracks it as work.
