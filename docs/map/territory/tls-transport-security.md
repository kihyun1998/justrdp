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
  **explicit opt-ins**; the host chooses, the core never does.
- [ADR-0002](../../adr/0002-dependency-boundary.md) — `rustls` is a leaf,
  security-critical, non-RDP dependency used verbatim, and therefore lives in the
  adapter.
- [ADR-0022](../../adr/0022-the-tls-crypto-provider-is-the-hosts-and-prefers-hybrid-post-quantum-key-exchange.md)
  — the crypto provider is the host's policy, and the default (aws-lc-rs) offers hybrid
  post-quantum key exchange first.

## Design model

- **The trust decision is policy, so it lives in the adapter** — the sans-IO core
  emits `Action::StartTls` and receives `Event::TlsEstablished` with the extracted
  public key. It never sees a certificate chain.
- Three policies, one of which is the default and two of which are opt-ins the host
  must name: OS-store chain validation · TOFU pinning (a pin store) · accept-any.
  A pin mismatch reports a SHA-256 fingerprint, which is why `aws-lc-rs` is a direct
  dependency of the adapter.
- **aws-lc-rs with `prefer-post-quantum` is the rustls provider** (ADR-0022, #677). The
  handshake offers `X25519MLKEM768`, `X25519`, `secp256r1`, `secp384r1` in that order (rustls
  0.23.46); `ring`, the provider before, had the last three only. The order is guarded by
  `the_default_handshake_offers_the_hybrid_group_first`, and the loopback tests read the group
  the server side negotiated: `X25519MLKEM768` against a server offering it, `X25519` against a
  classical one and against a TLS 1.2 one, since the hybrid groups are TLS 1.3 only. Without
  `prefer-post-quantum` the hybrid group is offered last and the loopback server takes `X25519`
  (measured). `client_config` builds every config on this provider explicitly, so no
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

- **A connection through an RD Gateway has two handshakes and two policies** (#613, ADR-0005's
  2026-11-16 amendment): `GatewayOptions::trust` for the gateway's certificate and
  `ConnectOptions::trust` for the target's, inside the tunnel. `client_config` builds both.
  One `PinStore` shared by the two holds one pin for a name both use
  ([RD Gateway](rd-gateway.md)).

## Code

- `justrdp-tokio/src/trust.rs` — `TrustPolicy`, `FilePinStore`, `MemoryPinStore`,
  `pin_fingerprint`, `client_config`
- `justrdp/src/tls.rs` — `extract_subject_public_key`, `TlsCertError`
- `justrdp-tokio/src/lib.rs` — `Transport`, the `Action::StartTls` arm, `peer_certificate`,
  `tls_server_public_key` (the key for a host running `run_credssp` itself; it verifies nothing)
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
- [Adapter drive loop](adapter-drive-loop.md) — owns the `Transport` switch from
  plaintext to TLS stream, so every later write goes through code this territory
  changed.
- [Supply chain & gates](supply-chain-and-gates.md) — the provider choice (aws-lc-rs)
  and `rustls-platform-verifier` are dependencies with a build-time consequence: aws-lc-sys
  compiles C everywhere and needs NASM on 32-bit Windows.

## Known holes / open

- **CRL / OCSP revocation is deliberately out of scope** (ADR-0005; tracked
  for a future decision in epic #425) — a certificate revoked after issuance is accepted.
- **Pin-store schema versioning** is unspecified: `FilePinStore` writes a format
  nothing versions, so a later format change has no migration path.
- **A wrong trust decision here produces a working session and no error anywhere**, so a
  change to this territory is reviewed unconditionally rather than on a risk judgement
  (ADR-0005).
