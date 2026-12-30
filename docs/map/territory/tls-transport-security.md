# TLS transport security & server trust

## What it is

Upgrading the plaintext socket to TLS after the negotiation selected it, and
deciding **whether to believe the server's certificate**. The handshake itself is
`rustls`; the trust decision is a policy the host injects. This territory also owns
the extraction of the server's `subjectPublicKey`, which is not a TLS concern at all
— it exists because CredSSP binds its token exchange to that value.

## Governing decisions

- [ADR-0005](../../adr/0005-tls-trust-policy.md) — chain validation against the OS
  trust store by default (`rustls-platform-verifier`), with TOFU and accept-any as
  **explicit opt-ins**; the host chooses, the core never does. Its 2026-12-11 amendment (#682)
  adds a third opt-in, the host's own decider; its 2026-12-24 amendments say where `Chain`
  checks revocation (#800) and that the platform verifier is asked after the handshake, on another
  thread (#802).
- [ADR-0002](../../adr/0002-dependency-boundary.md) — `rustls` is a leaf,
  security-critical, non-RDP dependency used verbatim, and therefore lives in the
  adapter.
- [ADR-0022](../../adr/0022-the-tls-crypto-provider-is-the-hosts-and-prefers-hybrid-post-quantum-key-exchange.md)
  — the crypto provider is the host's policy, and the default (aws-lc-rs) offers hybrid
  post-quantum key exchange first.
- [ADR-0023](../../adr/0023-on-windows-a-host-may-run-nla-through-the-operating-systems-credssp-package.md) — on the
  host-chosen Windows NLA path the handshake is Schannel's inside the OS `CREDSSP` package: the
  trust policy still decides the certificate, the crypto provider is not applied. Built by #729.

## Design model

- **The trust decision is policy, so it lives in the adapter** — the sans-IO core
  emits `Action::StartTls` and receives `Event::TlsEstablished` with the extracted
  public key. It never sees a certificate chain.
- Four policies, one of which is the default and three of which are opt-ins the host
  must name: OS-store chain validation · TOFU pinning (a pin store) · the host's decider ·
  accept-any.
  A pin mismatch reports a SHA-256 fingerprint, which is why `aws-lc-rs` is a direct
  dependency of the adapter.
- **aws-lc-rs is the rustls provider** (ADR-0022, #677). The
  handshake offers `X25519MLKEM768`, `secp384r1`, `X25519`, `secp256r1` in that order (rustls
  0.23.49, ADR-0022's 2026-12-21 amendment); `ring`, the provider before, had the three classical
  groups only. The order is guarded by `the_default_handshake_offers_the_hybrid_group_first`, and
  the loopback tests read the group the server side negotiated: `X25519MLKEM768` against a server
  offering it, `secp384r1` against a classical one and against a TLS 1.2 one, since the hybrid
  groups are TLS 1.3 only. Up to rustls 0.23.46 the classical order was `X25519`, `secp256r1`,
  `secp384r1`, and `prefer-post-quantum` put the hybrid group first; from 0.23.48 the order is
  the same with or without it, rustls calls the feature obsolete, and the workspace no longer turns it on. `verified_config` builds every config on the provider it is given, so no
  process-default provider needs installing, and keeps rustls's default protocol versions, TLS 1.2
  and 1.3 (CredSSP/NLA over TLS 1.3 was verified against the real VM in slice-3). The adapter's
  direct `aws-lc-rs` dependency takes the features rustls's `aws_lc_rs` turns on (`aws-lc-sys`,
  `prebuilt-nasm`), and serves the pin fingerprint's SHA-256, the RD Gateway's random bytes and
  the WebSocket accept key's SHA-1. `ring` had been chosen to avoid NASM on Windows; rustls's
  `aws_lc_rs` feature now brings prebuilt NASM objects for x86-64, and what is left of the cost is in
  [Supply chain & gates](supply-chain-and-gates.md).
- **`extract_subject_public_key` returns the inner BIT STRING contents of the
  `SubjectPublicKeyInfo`, not the whole SPKI.** The distinction is load-bearing and
  is stated at the `Action::StartNla` docs; getting it wrong produces a CredSSP
  exchange that completes locally and fails against a real server.
- **Under TLS-only security the trust policy is the whole of server authentication** (#474).
  With `PROTOCOL_SSL` selected there is no CredSSP, so no `pubKeyAuth` binds the session to the
  certificate's key and nothing after the handshake checks the server again. Whatever the
  `TrustPolicy` accepts is the server. The machine does not parse the certificate on this path.

- **`Decider` hands the decision to the host, after the handshake** (#682, ADR-0005's 2026-12-11
  amendment). The handshake verifies the server's signatures with the provider through
  `SignatureCheckingVerifier`, which stands around the certificate judgement of every policy but
  `DangerAcceptAny`, since the host's decision, like a TOFU pin, means something
  only if the peer holds the leaf's key. The platform verifier, `Chain`'s own, then reaches its
  verdict on `ServerAddr::host` (next bullet).
  `tls_handshake`, the one place
  both the target's and the gateway's handshake run, hands the decider the chain the server
  presented and that verdict, outside `timeout(stage, …)`, before `Event::TlsEstablished`
  reaches the core. Standard RDP Security asks the same decider from the `Action::ServerCertificate`
  arm. The loopback tests prove each edge: an accept reaches `nla-credssp` and CredSSP writes; a
  refusal ends in `tls-handshake` with `refused_by_host` and the server reads nothing over TLS,
  while `Chain`'s refusal of the same certificate carries `false`; a server presenting a
  certificate whose key it does not hold fails with `BadSignature` and the decider is not asked; a
  decider sleeping ten stage timeouts on a paused clock does not time the stage out. The
  `Trusted` verdict is proved at the verifier seam, the platform verifier given the test's root as
  an extra root (`Verifier::new_with_extra_roots`, rustls-platform-verifier 0.7.1), so nothing is
  installed on the machine.
- **Under RDSTLS the certificate has to be the redirection's first** (#821). `verified_config` puts
  `RedirectedServerVerifier` in front of the policy's own verifier: it refuses any other leaf inside the handshake, before
  a pin is stored or the host is asked. A `SignatureCheckingVerifier` of its own checks the handshake signature under
  every policy, `DangerAcceptAny` included: the policy's verifier is asked about the certificate alone. Why is in [Server redirection](server-redirection.md).
- **The platform verifier is asked after the handshake, on a thread of its own** (#802, ADR-0005's
  amendment). Its call is synchronous and on Windows may wait for a CRL or OCSP server, so inside
  rustls's verifier it held the thread that polls the connect. For `Chain` and `Decider`,
  `verified_config` installs `RecordingVerifier` in a `SignatureCheckingVerifier`, which verifies the handshake signatures;
  `RecordingVerifier` accepts any certificate and records a `Presented` (chain, stapled OCSP response, time) in the slot
  returned beside the config. **A handshake completed on a config that came with a slot has not
  judged the certificate**: `handshake_then_judge` does, through `platform_verdict` and
  `apply_verdict`, the verdict under the same `timeout(stage, …)` as the handshake. A verifier that
  panics refuses. The thread is not tokio's blocking pool because dropping a runtime waits for a
  started `spawn_blocking` task (5.49 s with a 5 s verifier under a 1 s stage, measured 2026-12-24).
  A check nobody waits for any more runs on until the OS answers, and a paused tokio clock runs past
  it, so a paused-clock test that connects under `Chain` or `Decider` can time out at once.
  The tests inject a slow `ServerCertVerifier` at `handshake_then_judge` and `evaluate_tls_chain`:
  the stage times out on time and another task on the same current-thread runtime keeps running.
  On Windows `a_crl_server_that_never_answers_does_not_outlast_the_stage` does it with the platform
  verifier and a loopback CRL address that accepts and never answers, the test's root an extra root;
  its address is new on each run, since Windows can cache a retrieval by URL. On a loaded machine the
  stage can time out before the check has started or asked for the CRL, so the tests wait for that.
  A server a policy refuses reads nothing over TLS, tested on `connect` and the gateway for `Chain`,
  `Tofu` and `Decider`.
- **WS2019 gives a decider about 90 s** (#682). The VM resets (RST, `ConnectionReset`) a
  connection that finished TLS under `HYBRID_EX` and sent nothing after it at 90.08 s and 89.88 s
  (two runs, 2026-12-11, `the_vm_drops_a_connection_left_idle_after_tls`). A host that accepts
  after that takes the connect into `nla-credssp`, where the first CredSSP exchange meets the
  reset and the connect ends as `ConnectFailure::Io` (`ConnectionReset`), measured with a decider
  waiting 105 s (`a_host_that_accepts_after_the_vm_dropped_the_connection_fails_in_nla`); the
  loopback test `a_host_that_accepts_after_the_server_dropped_fails_in_nla` fixes the same ending
  without the VM. The library does not shorten or extend that window: a host showing a dialog
  has about a minute and a half on this server before its accept can only fail. Other server
  versions are unmeasured.
- **The host supplies the provider** (ADR-0022 Decision 2, #678): `ConnectOptions::crypto_provider`
  and `GatewayOptions::crypto_provider`, both defaulting to the aws-lc-rs provider above. The
  adapter takes it verbatim: the `ClientConfig` is built on it, and every `TrustPolicy` offers its
  signature schemes. `Tofu` and `Decider` verify the server's handshake signature with it, and so
  does `Chain`, through the same `SignatureCheckingVerifier`.
  `Chain`'s certificate-chain validation, though, is the operating system's on Windows, Apple
  platforms and Android, not the provider's; only rustls-platform-verifier 0.7.1's backend for
  platforms without a native verifier (`verification/others.rs`, Linux among them) validates the
  chain with the provider, through webpki. `DangerAcceptAny` verifies nothing, except under RDSTLS (above), but still offers the
  provider's schemes. Its groups are neither filtered nor reordered. A provider with no group, or
  with no cipher suite for TLS 1.2 or 1.3, fails while the config is built (rustls refuses it in
  `with_protocol_versions`); one that shares no group or signature scheme with the server fails in
  the handshake. Both surface as `ConnectFailure::TlsHandshake` in `tls-handshake` for the target,
  and as `GatewayFailureKind::Tls` in `gateway-tls-handshake` for the gateway, or in
  `gateway-in-connection` for its second connection (#825). The loopback tests
  prove each case: a provider that does not offer ECDSA fails under every policy before a
  certificate is judged, and one that offers ECDSA but refuses every ECDSA signature fails `Tofu`
  with `BadSignature` on TLS 1.3 and 1.2. Under `Chain` and `Decider` a server that does not hold the
  leaf's key fails with `BadSignature` before the platform verifier or the host is asked. `generate_client_random` and `generate_license_entropy` take no options and
  stay on the default provider's random source.
- **`Chain` checks revocation only as far as the platform verifier does** (#800, ADR-0005's
  2026-12-24 amendment). Read from rustls-platform-verifier 0.7.1's source and the
  platforms', not measured on them:
  - **Windows** (`verification/windows.rs`): `CertGetCertificateChain` with
    `CERT_CHAIN_REVOCATION_CHECK_END_CERT`, so the server certificate only, with a URL retrieval
    timeout of 10 s accumulated over the retrievals. The SSL policy check then runs with
    `CERT_CHAIN_POLICY_IGNORE_ALL_REV_UNKNOWN_FLAGS`, so an unknown status passes and
    `CRYPT_E_REVOKED` refuses.
  - **macOS and iOS** (`verification/apple.rs`): `SecTrustEvaluateWithError` under
    `SecPolicyCreateSSL` alone, with no revocation policy added. In Apple's published source
    (`apple-oss-distributions/Security` at `db15acb`, Security-61901.0.87.0.1) that policy names no
    revocation method (`SecPolicy.c`). `SecPathBuilderCheckRevocation` (`SecRevocationServer.c`)
    then uses the stapled OCSP response, the cache and Apple's revocation database, and asks the
    CA's responder only for an EV chain, when that database calls for it, to replace an outdated
    cached answer, or for a CA the device is configured to check. A missing answer fails the chain
    only where a response is required (`SecPVCPathCheckRevocationResponsesReceived`), which this
    policy does not ask for. Which release of macOS or iOS runs that source was not established.
  - **Android** (`CertificateVerifier.kt` in the crate's repository, at the commit 0.7.1 was
    published from, `252e251`): from API 24, `PKIXRevocationChecker` with `ONLY_END_ENTITY` and
    `SOFT_FAIL`. Android documents that option as passing when a network error keeps the CRL or
    OCSP response away, and, where both are tried, only if both fail that way. A certificate that
    names no OCSP responder is not such a failure (`RevocationChecker.java` in Android's libcore),
    so with no stapled response it is refused if its CRL cannot be fetched or it names none, and
    the verifier reports every such failure as `CertificateError::Revoked`. Reproduced on JDK
    17.0.16 with the same options (2026-12-24), not on Android: an OCSP address that does not
    answer passed, alone and beside a CRL address; a CRL address alone that does not answer, and
    no address at all, were refused; a CRL address alone that answers passed. Other failures, an
    OCSP responder answering with an error among them, were not established. With no stapled
    response, a chain whose root is not one the system ships (`isKnownRoot`) skips the check.
  - **Linux and the rest** (`verification/others.rs`): webpki, built with no CRLs, so no check.
- **A connection through an RD Gateway has two handshakes and two policies** (#613, ADR-0005's
  2026-11-16 amendment): `GatewayOptions::trust` and `GatewayOptions::crypto_provider` for the
  gateway's handshake, `ConnectOptions::trust` and `ConnectOptions::crypto_provider` for the
  target's, inside the tunnel. `tls_handshake` runs both. Each reports the key-exchange group
  its own handshake negotiated (#679): `GatewayStream::tls_key_exchange_group` the gateway's,
  `ConnectOutcome::tls_key_exchange_group` the target's, which is `None` under Standard RDP
  Security. A gateway used over two connections has a handshake on each, both under `GatewayOptions`,
  so a `TrustDecider` is asked twice; the group reported is the first one's (#825). Against the WS2019 VM the target's is `secp384r1`, on TLS 1.2 with
  `TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384` under `HYBRID_EX` (measured 2026-12-07, #679): the
  server picked by its own order, not the client's, which then offered `X25519` before it (rustls
  0.23.46; from 0.23.48 the client offers `secp384r1` first among the classical groups).
  One `PinStore` shared by the two holds one pin for a name both use
  ([RD Gateway](rd-gateway.md)).
- **A real Windows server negotiates the hybrid group** (#680): the Windows 11 VM (192.168.136.163,
  26H2, build 26300.9974) under default options. As installed it took TLS 1.3 with
  `TLS13_AES_256_GCM_SHA384` and `X25519`: Windows ships the ML-KEM groups disabled (Microsoft
  Learn, *TLS supported groups in Windows 11 24H2 and later*). After
  `Enable-TlsEccCurve -Name "X25519_MLKEM768" -Position 0` on the VM's console, with no restart,
  the target's group is `X25519MLKEM768` (measured 2026-12-07,
  `connect_negotiates_the_hybrid_group_against_the_real_win11_vm`), and again after the VM
  rebooted (2026-12-08): the setting survives a reboot. `-Position 0` puts it first,
  which Microsoft's FAQ says is needed, because the server picks by its own order. The change is
  system-wide on that VM and is kept as its baseline; `Disable-TlsEccCurve -Name
  "X25519_MLKEM768"` reverts it, and a VM rebuilt without it fails the test with that setup in its
  message. KB5089573, the update Microsoft's FAQ names for the hybrid groups, is the 26100/26200
  branch's; it does not apply to build 26300, and the group was enabled without it.

- **On `NlaPath::OsCredSsp` the handshake is Schannel's and the policy is applied to its chain**
  (#729). `evaluate_tls_chain` takes the DER chain `SECPKG_ATTR_REMOTE_CERT_CONTEXT` returns (the
  leaf, then the other certificates of its store) and applies the same policy the rustls verifiers
  apply, through the pieces they share: `Chain` asks the platform verifier for `chain_verdict` on
  `ServerAddr::host`, with the rest of the chain as intermediates; `Tofu` runs `check_pin`, the
  `subjectPublicKey` pin `TofuVerifier` checks, so a pin taken on one path holds on the other;
  `Decider` is handed `CertificateKind::Tls { chain, verdict }`; `DangerAcceptAny` accepts. A
  refusal is `TlsHandshake`, `refused_by_host` set for the decider's, as on the rustls path. It runs
  after the package's TLS part and before the first CredSSP message is written ([NLA /
  CredSSP](nla-credssp.md)). The platform verifier's verdict has what the TLS part left of the
  `tls-handshake` stage timeout (#802), and the decider is outside it, as on the rustls path; that
  the `StartTls` arm takes the start time before the TLS part is read from the code, not tested. The platform verifier is built only
  for `Chain` and `Decider`, the two policies that read its verdict, as `verified_config` does.
  Against the WS2019 VM a refusing decider ended the connect in `tls-handshake` with 351 B sent,
  all before the decider was asked, in TLS records of types 22, 22, 20, 22: TLS 1.2, no application
  data (measured 2026-12-16). Over TLS 1.3 the ClientHello alone was sent (#733, against the
  loopback server and the Windows 11 VM). A renegotiation that brings another leaf certificate
  ends the connection; the policy is not asked again. Schannel verifies the handshake signatures;
  the provider does not.
  `ConnectOptions::crypto_provider` is not applied: the handshake's groups, suites and versions are
  Schannel's, within the TLS 1.3 and 1.2 the adapter limits it to ([NLA /
  CredSSP](nla-credssp.md)); and the platform verifier it is passed to validates on Windows with the OS
  (rustls-platform-verifier 0.7.1, `verification/windows.rs`), not with the provider.
  `ConnectOutcome::tls_key_exchange_group` is `None` on this path: the adapter does not read the
  group Schannel negotiated. The trust step is tested platform-neutrally in `trust.rs`, against an
  rcgen chain, so CI on ubuntu covers it.

## Code

- `justrdp-tokio/src/trust.rs` — `TrustPolicy`, `FilePinStore`, `MemoryPinStore`,
  `pin_fingerprint`, `verified_config` (the config each policy asks for; `client_config` is its
  test-only wrapper), `TrustDecider` and what it is handed, `tls_handshake` (the
  handshake of the target and of the gateway, then the verdict and the decider, in
  `handshake_then_judge`), `ServerTrust` (the policy, the provider and the redirection's certificate a handshake
  takes), `SignatureCheckingVerifier`, `CertificateJudge` and its `RedirectedServerVerifier`, `RecordingVerifier` and
  `TofuVerifier`, `evaluate_tls_chain` (the policy on another stack's
  chain), `platform_verdict`, `chain_verdict`, `apply_verdict`, `check_pin`
- `justrdp-tokio/src/os_credssp.rs` (Windows only) — `OsCredSspStream::handshake_tls`, the
  Schannel handshake inside the OS `CREDSSP` package, and `Handles::remote_chain`
- `justrdp/src/tls.rs` — `extract_subject_public_key`, `TlsCertError`, and `end_point_hash` for the
  gateway's channel binding (#744, [RD Gateway](rd-gateway.md))
- `justrdp-tokio/src/lib.rs` — `Transport`, the `Action::StartTls` arm, `tls_failure`, `peer_certificate`,
  `tls_server_public_key` (the key for a host running `run_credssp` itself; it verifies nothing),
  `tls_key_exchange_group` and `ConnectOutcome::tls_key_exchange_group` (the group the target's
  handshake negotiated), `session_active_server` (the loopback server its tests reach
  session-active against, under TLS-only security or Standard RDP Security)
- `justrdp-tokio/src/gateway.rs` — `GatewayStream::tls_key_exchange_group` (the gateway hop's
  group)
- Stage string: `tls-handshake`

## Reference behaviour

**None.** No verified external-fact store exists. Worth noting what that costs
*here* specifically: whether other clients accept a given enterprise-CA chain is a
behavioural question no spec section answers, and it is unrecorded.

## Cross-cutting invariants

**None.**

- **`extract_subject_public_key` carries a no-panic property and a fuzz target since
  #241** — the first of either in `justrdp`. It parses a server certificate at three live call
  sites (the TLS leaf, the licensing `X509Chain` leaf, and the adapter's TOFU pin comparison),
  and the census that names what must carry them was scoped to `crates/justrdp-pdu/src`, so it
  was invisible **by construction**. No defect: the parse is `x509_cert::Certificate::from_der`,
  a leaf dependency, and 500k probes found zero panics before the artifacts existed. What the
  work fixed is that the census can see the path.
- **The property's generator mutates a real certificate rather than emitting random bytes**, and
  that distinction is asserted rather than assumed: undirected buffers bounce off the outer DER
  tag, while 355 of 512 single-byte mutants still reach a successful extraction. A separate test
  pins that number, so a future change that makes every mutant bounce goes red instead of leaving
  a green property asserting the tag.

## Blast radius

- [NLA / CredSSP authentication](nla-credssp.md) — consumes the extracted public
  key; a change to what `extract_subject_public_key` returns breaks the binding.
- [X.224 negotiation](x224-negotiation.md) — decides whether this runs at all and
  under which protocol.
- [Server redirection](server-redirection.md) — a target is dialed by address and its certificate checked
  against another name (`ConnectOptions::dial_address`), and under RDSTLS against the packet's certificate too.
- [Adapter drive loop](adapter-drive-loop.md) — owns the `Transport` switch from
  plaintext to TLS stream, so every later write goes through code this territory
  changed.
- [Supply chain & gates](supply-chain-and-gates.md) — the provider choice (aws-lc-rs)
  and `rustls-platform-verifier` are dependencies with a build-time consequence: aws-lc-sys
  compiles C everywhere and needs NASM on 32-bit Windows.

## Known holes / open

- **A revoked certificate can still be accepted under `Chain`** (ADR-0005's 2026-12-24 amendment):
  on Linux always; on Windows, macOS and iOS whenever the platform has no status for it; on Android
  where the check is skipped or a network error is passed over (*Design model*). Nothing tells the
  host that no status was obtained. Not run: a revoked certificate on any platform.
- **Pin-store schema versioning** is unspecified: `FilePinStore` writes a format
  nothing versions, so a later format change has no migration path.
- **A wrong trust decision here produces a working session and no error anywhere**, so a
  change to this territory is reviewed unconditionally rather than on a risk judgement
  (ADR-0005).
