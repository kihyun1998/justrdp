# 0002 — Dependency boundary: own RDP protocol, depend on crypto

- Status: Accepted — the `sspi` half refined by [ADR-0004](0004-sspi-contribute-and-bridge.md) (2026-06-11); the codec-ownership half given an independent rationale in the Amendment below (#100, 2026-07-02)
- Date: 2026-06-08

## Context

justrdp is a full from-scratch RDP client library written in Rust, built to replace the reliance on the `ironrdp` crates. The motivation is specific: `ironrdp-connector` 0.9 hardcodes the list of capability flags in GCC's `earlyCapabilityFlags` and omits `SUPPORT_DYN_VC_GFX_PROTOCOL` (0x0100), with no knob to override it. This single omission gates the server from opening the Graphics Pipeline dynamic virtual channel — the production codec path — leaving clients stuck with slow-path bitmap decompression. The bottleneck is not a subtle implementation bug but a **protocol-negotiation omission**: a flag the RDP spec allows was hardcoded off.

This motivates the question: what boundaries should justrdp maintain to ensure we are never gated by someone else's protocol omission again, while avoiding the trap of reimplementing security-critical crypto from scratch?

The core tension: **"own everything" is infeasible and reckless; "own nothing" repeats the bottleneck.** The decision pins the line.

## Decision

justrdp owns **all RDP-specific protocol** but depends on **leaf, non-RDP-specific security libraries**.

### What we own

- **X.224 negotiation and connection sequencing** (TPKT, X.224 TPDU, RDP_NEG_REQ/RSP, negotiate TLS/HYBRID/HYBRID_EX/RDSTLS/RDSAAD).
- **MCS (T.125) and GCC** (Conference Create, all client GCC blocks: Core, Security, Network; channel join).
- **Capability exchange and activation** (Demand Active, Confirm Active, DeactivateAll, finalization; deserialize all capset types; make every flag caller-settable so no future SUPPORT_DYN_VC_GFX_PROTOCOL-like omission can sneak in).
- **Session loop and virtual channel infrastructure** (both SVC and DVC; the `drdynvc` manager; channel PDU framing; surface model for EGFX).
- **Graphics codecs** (RemoteFX full, RemoteFX Progressive, ClearCodec, NSCodec, zgfx; initially via `ironrdp-graphics` as a differential-test oracle, then self-owned per the phased-c2 strategy).
- **Input event encoding** (fast-path and slow-path; keyboard scancode mapping OS→set-1; mouse, wheel, relative input).

### What we depend on

- **`rustls`** (TLS 1.2+): We use it verbatim. We do not reimplement or patch it. It is non-RDP-specific, security-critical, and has no hardcoded-flag negotiation bottleneck — RFC 5246/8446 defines the cipher suite negotiation, and `rustls` exposes the full set to the client, including the ability to extract the server's `subjectPublicKey` after handshake for CredSSP binding.
- **`sspi`** (Security Support Provider Interface, Windows; or a compatible userland SSPI wrapper): We depend on the `sspi` crate for NLA authentication — CredSSP, SPNEGO, NTLM (NTLMv2 + channel bindings + signing/sealing), Kerberos (AS/TGS/AP exchanges, KDC discovery, SPN resolution) — verbatim, without reimplementation. `sspi` is not RDP-specific (it is the Windows security stack abstraction); it is security-critical (every deviation from RFC 2478 / RFC 2104 / RFC 1964 is a potential authentication bypass); and it is free of hardcoded-flag omissions — it exposes the full SSPI API: acquire credentials, multi-step context initialization with caller-driven network I/O, per-direction encryption/signing, and channel-binding injection. Reimplementing it would be months of work for a codebase with the same attack surface; the payoff (independence) is illusory because a new NTLMv2 implementation is as security-critical as the original.

### Rationale for the boundary

1. **Protocol omissions are the bottleneck, not crypto complexity.** The EGFX gate was closed because a flag was hardcoded off, not because TLS or NTLM was too complicated to call. Owning RDP protocol ensures we can always advertise every capability the spec allows and let the server and caller decide.
2. **Crypto is not RDP-specific.** TLS and NLA (CredSSP/SPNEGO/NTLM/Kerberos) are used by thousands of applications and systems; they have been RFC-standardised and vetted for 20+ years. Their completeness is not a justrdp problem — it is a platform problem. If Windows' `sspi` or `rustls` is incomplete, that is a concern shared with all other TLS clients and Windows applications; it is not a justrdp-unique risk.
3. **"Don't roll your own crypto" is not paranoia.** Cryptographic implementations have a decades-long track record of subtle bugs with exploitable consequences (side-channel leaks, padding-oracle vulnerabilities, integer overflows in modular exponentiation). Silent exploits are the risk. By contrast, protocol bugs (e.g. a hardcoded flag) are visible — a feature simply does not work, and the cause surfaces during integration testing or customer debugging. The risk profile is inverted.
4. **`rustls` and `sspi` are API-complete for RDP.** `rustls` exposes cipher negotiation, server certificate inspection, and key material extraction; `sspi` exposes credential acquisition, multi-step context initialization with caller-driven I/O, and channel-binding injection. Neither is a thin wrapper — both are production stacks used by real applications. Depending on them does not cap our RDP feature set.
5. **Crypto is a moving target; RDP is stable.** RDP as a protocol has stabilized (Microsoft's last major version was RDP 10.x in Windows Server 2019; current is RDP 11 for Windows 11, with incremental additions). By contrast, cryptography standards evolve: TLS 1.2 → 1.3, and post-quantum key exchange is on the horizon. Owning crypto means committing to track that evolution forever; outsourcing it to `rustls` means we benefit from its maintenance automatically.

### Trade-offs accepted

- **Dependency on the Devolutions `sspi` crate ecosystem** (and on Devolutions' prioritization of NTLM/Kerberos bug fixes). This is acceptable because (a) the crate is actively maintained by the FreeRDP/Devolutions team, (b) NTLM/Kerberos are not RDP-specific (any Windows integrator benefits), and (c) the risk profile is different from ironrdp's protocol omissions — if `sspi` is incomplete, the symptom is "authentication fails on a niche setup" (visible, debuggable, discoverable before production), not "a feature silently does not work."
- **If hyperindependence is ever wanted,** the only tractable carve-out is NTLM-only (Kerberos can be deferred, and workgroup environments use NTLM). NTLM is still security-critical (NTLMv2 is a keyed hash and signature scheme), so this does not solve the "don't roll your own crypto" problem — it just reduces scope. Evaluate only if `sspi` Kerberos support becomes a blocker.

## Consequences

- justrdp's surface area is **RDP protocol negotiation and state machines**, not crypto. The codebase will be ~3–5k LOC (PDU codecs + connector/session state + channel processors) rather than ~50k (which would include NTLMv2, Kerberos, TLS, plus RDP).
- Every RDP capability flag is caller-settable by default, preventing a repeat of the EGFX gate incident.
- CI can run against real Windows VMs without needing to stub crypto or maintain a parallel mock authentication stack.
- Porting to non-Windows platforms (Linux/macOS SPNEGO via MIT Kerberos or Heimdal) is an `sspi` crate concern, not justrdp's.

## Alternatives considered

- **(A) Own all crypto too (TLS + NTLM + Kerberos).** Rejected. TLS alone is 50k+ LOC (`rustls` is a lean, carefully-scoped implementation); adding NTLM/Kerberos is +20k–40k LOC, a 6–12 month undertaking, with a security risk profile that makes this team uncomfortable. The payoff is "we are not dependent on Devolutions or Mozilla," but (i) both are actively maintained and reputable, (ii) the bottleneck that motivated justrdp (protocol omissions) is solved by owning RDP alone, and (iii) a homegrown crypto stack is more risky than the dependency.
- **(B) Pure minimal: depend on librdp or use a thin ironrdp wrapper.** Rejected. We evaluated `ironrdp` and found the capability-flag hardcoding is baked into the connector's API — forking would require maintaining a parallel `ironrdp-connector` with minimal deltas, accepting all of ironrdp's architecture decisions. The EGFX gate motivated a clean rethink of the connector's negotiation model; a thin wrapper would not solve it.
- **(C) Hybrid ownership: own TLS (re-export `rustls` codecs but wrap the handshake).** Rejected. Wrapping `rustls` adds no value — the RFC 5246/8246 handshake is standardised and complete in `rustls`. We gain no control over protocol omissions by inserting a wrapper layer.

## Open questions resolved

This decision resolves the build plan's design question 13 (the plan has since been retired; its open questions were answered by these ADRs): "Pure-Rust only, or allow the `sspi` crate?" **Answer: allow `sspi` (and `rustls`); they are non-RDP-specific, security-critical, and free of the negotiation bottleneck.** The outcome is a dependency graph of: `justrdp-pdu` (wire + PDUs) → `justrdp` (sans-IO core) → { `rustls`, `sspi`, `ironrdp-graphics` (temporary) } rather than `justrdp` → everything in `ironrdp` or nothing. *("Temporary" gained a terminal condition in [ADR-0011](0011-zero-ironrdp-terminal-state.md): zero `ironrdp` crates, development graph included — and the **runtime** half of it is real as of #189 (2026-08-19). The graph above is now literally what `cargo tree -p justrdp-tokio -e normal` prints, with no `ironrdp` node in it.)*

## Amendment (2026-07-02, #100): independent rationale for full codec self-ownership

### Gap this closes

The original decision (§What we own) lists "Graphics codecs … initially via `ironrdp-graphics` as a differential-test oracle, then self-owned per the phased-c2 strategy," but the *why* leans on the same premise as the whole rebuild: ADR-0017 (then `GLOSSARY.md`) motivates justrdp via a **connector** defect (`ironrdp-connector` 0.9 hardcoding away `SUPPORT_DYN_VC_GFX_PROTOCOL`). That argues for owning the **connector** and negotiation — it does **not**, on its own, argue for rewriting **codecs** (RemoteFX, ClearCodec, …) that IronRDP already implements. So codec self-ownership currently rests on an implicit rationale. This amendment records the independent rationale so the decision stands on its own, without borrowing the connector's motivation.

### Independent rationale

1. **No-C trust boundary.** These decoders parse **untrusted server bytes**; a memory-safety bug is a direct attack surface (cf. the FreeRDP OOB CVE history in rle/planar/clearcodec/nsc). Pure-Rust decoders keep "zero C in the trust boundary" (ADR-0002's thesis). The realistic alternatives for *not* owning a codec — binding OpenH264 or FFmpeg for H.264, for instance — reintroduce C into exactly the path that must be safe, and break the pure-Rust property outright.
2. **`no_std` / WASM reach.** A pure-Rust codec core is portable and embeddable, independent of any C codec library's build system. Owning the decoders keeps the core reachable in `no_std`/WASM targets that a C dependency would foreclose.
3. **Governance independence.** Owning the codecs decouples us from a single vendor's (Devolutions) roadmap and release cadence. This is not hypothetical: ADR-0004's `sspi` fork-bridge already demonstrates the cost of that coupling, and — verified against the real source on 2026-07-02 — **every** IronRDP codec crate is still pre-1.0 (`ironrdp-graphics` 0.8.1, `ironrdp-nscodec` 0.1.0; the umbrella `ironrdp` 0.16.0), so under semver each carries no cross-minor API-stability guarantee. Leaning on them as a *runtime* dependency inherits that churn; using them only as a version-pinned dev-dependency oracle (ADR-0003) does not.

The earlier counterargument — "is full self-ownership worth the labor, given IronRDP already has these?" — has been explicitly rejected: AI-assisted development makes the codec/channel long tail tractable for a small team, which strengthens this decision rather than weakening it.

### Forward-looking note: oracle availability is not uniform (verified 2026-07-02)

Self-ownership is *chosen* for most codecs and *forced* for one — and the distinction turns on what IronRDP actually ships, not on its version number. Checked against `Devolutions/IronRDP` real source:

- **RemoteFX (full), RLGR, zgfx, RLE, planar (rdp6), ClearCodec, RemoteFX Progressive** — implemented and `pub` in `ironrdp-graphics`; **NSCodec** ships as the separate `ironrdp-nscodec` crate. All are pre-1.0, but a **version-pinned dev-dependency** oracle (ADR-0003/0007) does not need a stable API — it needs a fixed, reproducible one. So for these, byte-identical differential testing against IronRDP is available.
- **H.264 / AVC420 / AVC444** — **absent** from IronRDP entirely (no crate, no module). Here there is **no oracle at all**, so stage-boundary verification (ADR-0007) is the only path, and self-ownership is **forced, not merely chosen**.

This corrects a conflation in the originating issue (#100), which stated IronRDP "cannot be a complete oracle" for ClearCodec/NSCodec/Progressive/H.264 alike: the accurate statement is that pre-1.0 status bounds them as a *runtime* dependency (rationale 3), not as an oracle — only H.264/AVC lacks an oracle, because the code does not exist.

## Amendment (2026-09-04): the boundary was measured, and the measurement is stricter than the declaration

Recorded because this record declares a boundary and, until now, nothing in the repo said
whether the tree actually kept it. Measured against the four crates:

- **Zero violators.** `tokio`, `rustls`, `sspi` and `ring` appear in `crates/justrdp-tokio/`
  and nowhere else; `crates/justrdp/` carries `x509-cert` + `tracing` only.
- **`justrdp-codecs` has no external dependency at all** — stricter than "own the codecs",
  which this record only ever required.
- The four crates depend **only downward**.

The concrete per-directory rule this measurement was taken against is in
[ADR-0001's Amendment](0001-sans-io-state-machine-core.md) (2026-09-04). It is stated
there rather than here because it covers file placement across the whole tree, of which
the dependency boundary is one column.

## Amendment (2026-11-16, #613): the WebSocket client is owned

- Kind: **judgement**. The maintainer chose it at #613's confirm stop; the maintainer reopens it.

The RD Gateway transport rides WebSocket (RFC 6455). The client for it is owned: a small one
inside `justrdp-tokio`, with no new dependency. The SHA-1 of `Sec-WebSocket-Accept` and the
randomness of the key and the frame masks come from `ring`, already a dependency of the adapter.

What the choice was made on: `tungstenite`'s client handshake refuses any method but `GET`
(`src/handshake/client.rs`), and the gateway's upgrade request uses the `RDG_OUT_DATA` method
(`[MS-TSGU]` 2.2.3.1.2). WebSocket is neither security-critical nor delegated by this record's
rule, and the part of it a gateway needs is a frame header and one hash.

The parts of that client that do no I/O (the frame reader and the upgrade response check) stay
in `justrdp-tokio` with the rest, and the `fuzz/` crate depends on `justrdp-tokio` to reach them
([RD Gateway](../map/territory/rd-gateway.md)). Kind: **judgement**, the maintainer's at #613's
close (2026-11-16), shown the cost: `fuzz/Cargo.lock` about 2,300 lines longer and the fuzz
crate check 21 to 25 s warm, against 10.5 to 16.5 s cold before (#578); the alternative shown
was moving the two parsers into the core.

## Amendment (2026-11-20, #616): `zeroize` enters the adapter

- Kind: **judgement**. The maintainer chose it on 2026-11-20 in #616; the maintainer reopens it.

`zeroize` is a direct dependency of `justrdp-tokio` and of no other crate. It fits this record's
terms: leaf (its two dependencies, `serde` and `zeroize_derive`, are both optional, and only
`zeroize_derive` is on here, turned on by `sspi`), security-critical (it clears a secret from
memory), non-RDP. It was already in `Cargo.lock` through `sspi`, at 1.8.2, so no crate
entered the graph.

It holds the host's password: `Credentials::password` is a `zeroize::Zeroizing<String>`. The type
is in the adapter's public API, so a major release of `zeroize` is a breaking change of
`justrdp-tokio`. What the choice was made on: under NLA the password goes from `Credentials` into
one `sspi::Secret`, which zeroes itself, and `ClientInfo.password` is sent empty, so the field was
the one copy the adapter left unzeroed. What is zeroed on that path is in
[NLA / CredSSP](../map/territory/nla-credssp.md).

What it did not cover: the secrets below the adapter (the PAA cookie, `ClientInfo.password` under
Standard RDP Security, `justrdp-security`'s key material) need a decision on those crates' rule
of no dependency, and are #658's.

## Amendment (2026-12-08, #677): `aws-lc-rs` takes `ring`'s place in the adapter

- Kind: **judgement**, the maintainer's in #676 and at #677's stops ([ADR-0022](0022-the-tls-crypto-provider-is-the-hosts-and-prefers-hybrid-post-quantum-key-exchange.md)).

The 2026-09-04 Amendment lists `ring` among the crates that appear only in `crates/justrdp-tokio/`,
and the 2026-11-16 Amendment takes the WebSocket SHA-1 and random bytes from `ring`. Since #677
`ring` is in no build graph of the workspace: `aws-lc-rs` is rustls's provider and a direct
dependency of `justrdp-tokio`, and it computes the pin fingerprint, the RD Gateway's random bytes
and the WebSocket accept key. Read `aws-lc-rs` for `ring` in both. `Cargo.lock` still lists `ring`
through `rustls-webpki`'s weak `ring?/alloc` feature, which nothing in the graph enables. Why the
provider changed, and what it costs a build, is ADR-0022.

## Amendment (2026-12-16, #728): `windows-sys` features for the OS CredSSP package

- Kind: **judgement**, the maintainer's in #728 ([ADR-0023](0023-on-windows-a-host-may-run-nla-through-the-operating-systems-credssp-package.md)).

On Windows `justrdp-tokio` calls secur32's `CREDSSP` package through `windows-sys`, when the host
chooses that path. `windows-sys` 0.61.2 was already in the adapter's graph through `tokio`, `mio`,
`socket2` and `rustls-platform-verifier`; the path adds its `Win32_Security_Authentication_Identity`,
`Win32_Security_Credentials` and `Win32_System_Rpc` features (`SEC_WINNT_AUTH_IDENTITY_W` sits behind
the last), with their parent `Win32_Security_Authentication`, and no crate. Measured in #729 with
`cargo tree -e features -i windows-sys@0.61.2` before and after; the list the path enables is
`crates/justrdp-tokio/Cargo.toml`. It is a leaf OS binding, security-critical
and non-RDP. `sspi` stays the in-process path and the only one off Windows.

## Amendment (2026-12-22, #744): `sspi` also signs in to an RD Gateway

- Kind: **derivation**, from this record's own criterion: NTLM is security-critical and not RDP's.

The Decision takes `sspi` for NLA. Since #744 `justrdp-tokio` also runs `sspi`'s Negotiate and NTLM
clients over HTTP, to sign in to an RD Gateway with a password. No crate and no feature is added, and
`sspi` stays in the adapter: the core opens the tunnel without a cookie and sees no NTLM message.
What the HTTP exchange does is in [RD Gateway](../map/territory/rd-gateway.md).

## Amendment (2026-12-23, #658): `zeroize` enters `justrdp-pdu`, `justrdp-security` and the core

- Kind: **judgement**. The maintainer chose it on 2026-12-23 in #658; the maintainer reopens it.

`zeroize` is now a direct dependency of `justrdp-pdu`, `justrdp-security` and `justrdp` too, and the
2026-11-20 Amendment's "and of no other crate" ends. `justrdp-pdu` had no dependency and
`justrdp-security` only `justrdp-pdu`. A record that says so (ADR-0012, ADR-0021) is read as "none but
`zeroize`". No crate entered `Cargo.lock`. `justrdp-codecs` stays without one.

Every secret justrdp holds below the adapter is covered: the RD Gateway's cookies,
`ClientInfo::password`, the randoms and keys of Standard RDP Security and of licensing, and the
auto-reconnect random and its verifier. A copy justrdp need not make is not made; one it does make is
zeroed before its memory is freed. A public field that holds one has `zeroize`'s own type, as
`Credentials::password` does.

What the choice was made on:

- **Accepted:** the type is in the public API of all four crates, so a major release of `zeroize`
  breaks each. The fields' types changed at once, in one breaking change.
- **Not chosen:** a wrapper type of our own in the API; zeroing written by hand, which needs `unsafe`
  volatile writes; documenting the copies and leaving them.
- **Left as they are:** the copies inside `rustls` and `sspi`, and the NLA path #616 closed.

What is zeroed, what is not, and where the next copy would appear are in
[Freed memory holds no secret](../map/invariant/freed-memory-holds-no-secret.md).

## Amendment (2026-12-24, #791): `zeroize` enters `justrdp-codecs`

- Kind: **judgement**. The maintainer chose it on 2026-12-24 in #791; the maintainer reopens it.

`zeroize` is now a direct dependency of `justrdp-codecs`, so the 2026-12-23 Amendment's
"`justrdp-codecs` stays without one" ends, and so does the 2026-09-04 Amendment's "no external
dependency at all": it is read as "none but `zeroize`". The crate was already in the graph through
`justrdp-pdu`, and none entered `Cargo.lock` or `fuzz/Cargo.lock`.

It holds the history buffers of the bulk decompressors (`Mppc`, `Ncrush`, and both levels of
`Xcrush`). They keep the plaintext of a compressed Save Session Info, the auto-reconnect random
included, and are zeroed when their memory is freed.

What the choice was made on:

- **The API is unchanged:** `zeroize`'s type is in private fields only.
- **Not chosen:** zeroing written by hand, for the 2026-12-23 Amendment's reason.
- **Left as it is:** ZGFX's history, which holds graphics only.
