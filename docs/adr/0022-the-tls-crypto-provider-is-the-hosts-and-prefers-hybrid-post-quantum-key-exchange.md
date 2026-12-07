# 0022 — The TLS crypto provider is the host's, and the default prefers hybrid post-quantum key exchange

- Status: Accepted (#676; first slice #677)
- Date: 2026-12-07
- Kind: **judgement**. The maintainer chose it in #676 and at #677's stops; a better derivation
  does not reopen it, the maintainer does.

## Context

The adapter built every rustls client config on the `ring` provider. In rustls 0.23.46 `ring`'s
key-exchange groups are `X25519`, `secp256r1` and `secp384r1`, so no handshake ever offered a
post-quantum key exchange. Traffic recorded today could then be decrypted once a cryptanalytically
relevant quantum computer exists, and an RDP session carries the CredSSP exchange, the clipboard,
redirected drives and the screen.

#676 records why this now matters: Windows Server 2025 and Windows 11 24H2/25H2 RDP servers
negotiate TLS 1.3 hybrid groups once an administrator enables them, and NIST IR 8547 names TLS 1.3
hybrid key exchange with ML-KEM as the near-term path, with ML-KEM-768 as the default parameter
set. A host under FIPS or CNSA rules may need other groups, or a validated module, than a general
default.

`ring` was chosen to avoid the NASM build requirement of `aws-lc-rs` on Windows. That reason has
weakened: rustls's `aws_lc_rs` feature turns on `aws-lc-rs/prebuilt-nasm`, and aws-lc-sys
0.45.0 ships prebuilt NASM objects for x86-64 Windows (`builder/main.rs`, `use_prebuilt_nasm`).

## Decision

1. **The default provider is aws-lc-rs with rustls's `prefer-post-quantum` feature.** The client
   offers `X25519MLKEM768`, `X25519`, `secp256r1`, `secp384r1`, in that order (measured on rustls
   0.23.46). Without `prefer-post-quantum` the hybrid group is offered last, and a server holding a
   key share for `X25519` takes that instead. A TLS 1.2 server negotiates a classical group as
   before, since the hybrid groups are TLS 1.3 only. The test
   `the_default_handshake_offers_the_hybrid_group_first` guards the order, as ADR-0005's test
   guards the default trust policy.
2. **The crypto provider is a policy flag** by [ADR-0016](0016-policy-flags-are-the-hosts.md)'s
   test: the key-exchange groups and the crypto module are values a host may want different for
   security reasons. The host-supplied provider arrives with #678; until then the adapter fixes the
   default above. Once the host supplies one, the adapter uses it as given and does not filter or
   reorder its groups.
3. **One provider per handshake, used throughout**: the same provider builds the `ClientConfig`
   and verifies signatures under every `TrustPolicy` (`rustls-platform-verifier` builds its
   verifier from the builder's provider).
4. **`ring` leaves the build graph.** The adapter's other crypto (the SHA-256 pin fingerprint, the
   RD Gateway's random bytes, the WebSocket accept key's SHA-1) moves to aws-lc-rs, which becomes a
   direct dependency of `justrdp-tokio` in `ring`'s place. That replaces `ring` in
   [ADR-0001](0001-sans-io-state-machine-core.md)'s Amendment table and
   [ADR-0002](0002-dependency-boundary.md)'s 2026-09-04 and 2026-11-16 Amendments. The workspace
   `rcgen` dev-dependency moves to its `aws_lc_rs` feature, so the dev graph holds one native
   crypto library too.

## What the maintainer was shown

- #676's implementation decisions: aws-lc-rs with post-quantum preference as the default, the
  provider as a host field on `ConnectOptions` and `GatewayOptions`, the negotiated group made
  observable, and `ring` removed. This record covers the parts #677 builds; the rest lands with
  #678 and #679.
- At #677: aws-lc-sys cannot build for `i686-pc-windows-msvc` without NASM, and
  `overflow-32bit.yml` builds `justrdp`'s tests, `rcgen` included, for that target on a runner
  with no NASM. Shown four options: install NASM in that job with a SHA-pinned `ilammy/setup-nasm`
  (chosen), the same through Chocolatey, keep `ring` for the core's `rcgen`, or replace `rcgen` in
  the core's tests with a fixture certificate.

## Consequences

- aws-lc-sys compiles C on every build host. On 32-bit Windows it also needs NASM. The measured
  build cost and what a Windows machine without NASM or CMake needs are in
  `docs/map/territory/supply-chain-and-gates.md`.
- `Cargo.lock` still lists a `ring` package, because `rustls-webpki`'s `alloc` feature names
  `ring?/alloc`. No feature in the graph enables `webpki/ring`, and
  `cargo tree -i ring --workspace -e all --target all` prints nothing.

## What this did not cover

- Post-quantum certificates and signatures, a pure ML-KEM default, and a FIPS build feature in
  the adapter (#676's out-of-scope list).
- Proof against a real server offering the hybrid groups (#680). The WS2019 test VM speaks TLS 1.2.
