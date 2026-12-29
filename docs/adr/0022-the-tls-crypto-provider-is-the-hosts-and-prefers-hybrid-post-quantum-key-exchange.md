# 0022 — The TLS crypto provider is the host's, and the default prefers hybrid post-quantum key exchange

- Status: Accepted (#676; slices #677, #678, #679)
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
   security reasons. `ConnectOptions::crypto_provider` and `GatewayOptions::crypto_provider`
   (`Arc<rustls::crypto::CryptoProvider>`, #678) carry it, and both default to the provider of
   Decision 1. The adapter uses the host's provider as given and does not filter or reorder its
   groups. A provider that shares no group, cipher suite or signature scheme with the server, or
   that has none, fails the handshake: `ConnectFailure::TlsHandshake` in `tls-handshake` for
   the target, `GatewayFailureKind::Tls` in `gateway-tls-handshake` for the gateway, or in
   `gateway-in-connection` for its second connection (#825). The default guard covers both options' defaults.
3. **One provider per handshake, used throughout**: the same provider builds the `ClientConfig`
   and its signature schemes are the ones offered. `Tofu` and `Chain` verify the server's
   handshake signature with it (since #802 `Chain` through the adapter's own verifier, not
   `rustls-platform-verifier`'s). `Chain`'s certificate-chain validation is the platform verifier's: on Windows, Apple
   platforms and Android it is the operating system's, not the provider's; only the backend for
   platforms without a native verifier (Linux among them) validates with the provider, through
   webpki (`rustls-platform-verifier` 0.7.1 `src/verification/`: `windows.rs`
   `verify_server_cert`, `apple.rs` `SecTrust`, `others.rs`
   `WebPkiServerVerifier::builder_with_provider`). `DangerAcceptAny` verifies nothing. The
   gateway's handshake takes `GatewayOptions`' provider and the target's takes
   `ConnectOptions`', as the trust policy is split in [ADR-0005](0005-tls-trust-policy.md)'s
   2026-11-16 amendment.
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
  observable, and `ring` removed. This record covers the parts #677, #678 and #679 build.
- At #678's confirm stop: the provider field on both options defaulting to Decision 1's
  provider, used for the whole handshake under every `TrustPolicy`, each hop taking its own
  options' provider, no group filtering, and the free functions `generate_client_random` and
  `generate_license_entropy` left on the aws-lc-rs default provider's random source because they
  take no options.
- At #679's confirm stop: `ConnectOutcome` reporting the target handshake's negotiated group
  (`None` when no TLS ran, under Standard RDP Security), `GatewayStream` reporting its own hop's
  group, a public function on an established TLS stream beside `tls_server_public_key` for a host
  running `run_credssp`, and no enforcement option: the host enforces with the value.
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
- The random source of `generate_client_random` and `generate_license_entropy`: they take no
  options, so a host's provider does not reach them.
- `Chain`'s certificate-chain validation on Windows, Apple platforms and Android, which is the
  operating system's and not the host's provider (Decision 3). #678's confirm stop showed the
  provider "used for the whole handshake under every `TrustPolicy`"; this was found by its
  review afterwards, so whether it matters to a FIPS host is not decided here.
- Proof against a real server offering the hybrid groups (#680). The WS2019 test VM speaks TLS 1.2.

## Amendment (2026-12-16, #728): not applied on the OS CredSSP path

On the Windows path of [ADR-0023](0023-on-windows-a-host-may-run-nla-through-the-operating-systems-credssp-package.md) the TLS handshake is Schannel's, inside the OS `CREDSSP`
package, and `ConnectOptions::crypto_provider` is not applied: groups, cipher suites and TLS
versions are the OS's. The host chooses that path, and with it this trade. (Since 2026-12-23 the
adapter bounds the versions to TLS 1.2 and 1.3: ADR-0023's Amendment, #733.)

## Amendment (2026-12-21, #759): rustls 0.23.49 offers `secp384r1` before `X25519`

**The judgement of Decision 1 is unchanged; a measurement under it is replaced.** `sspi` 0.24.0
requires `rustls ^0.23.48` (its `Cargo.toml`), so #759's bump moved rustls from 0.23.46 to
0.23.49. From 0.23.48 the aws-lc-rs provider's `DEFAULT_KX_GROUPS` no longer depends on
`prefer-post-quantum`: it is `X25519MLKEM768`, `secp384r1`, `X25519`, `secp256r1` (rustls
0.23.49 `src/crypto/aws_lc_rs/mod.rs`), and rustls documents the feature as "now obsolete and has
no effect" (`src/lib.rs`). Measured on 0.23.49 on 2026-12-21: the default handshake offers that
order, and a loopback server offering only classical groups, or speaking TLS 1.2 only, negotiates
`secp384r1` where 0.23.46 negotiated `X25519`.

- **What holds:** aws-lc-rs is the default provider and the hybrid group is offered first. The
  classical order after it was written as a measurement of rustls 0.23.46, not chosen, and
  Decision 2 has the adapter use a provider's groups as given, never reordering them.
- **What the maintainer chose** at #759's check-it: the new order, over setting `kx_groups` to
  0.23.46's order. They were shown the four tests that went red, the two orders read from rustls's
  source, and that `cargo update -p rustls --precise 0.23.46` is refused under `sspi` 0.24.0.
- **What no longer holds:** "Without `prefer-post-quantum` the hybrid group is offered last"
  describes rustls before 0.23.48. Having no effect, the feature was dropped from the workspace's rustls features the same day.
- **Not covered:** which group a real server negotiates under the new order; the measurements
  above are loopback ones.
