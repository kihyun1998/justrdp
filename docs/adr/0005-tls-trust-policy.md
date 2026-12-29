# 0005 — TLS server trust: chain validation by default via the OS trust store, TOFU and accept-any as explicit opt-ins

- Status: Accepted — scope of "credentials are never offered to an unauthenticated peer" narrowed by the Amendment below (#614, 2026-11-10)
- Date: 2026-06-11
- Closes the build plan's "(a) chain vs (b) TOFU" question tracked by issue #36

## Context

slice-2 (#2) shipped a deliberately permissive TLS verifier — `AcceptAnyServerCert` trusted every certificate so the connect sequence could be built before validation existed. That left a MITM hole on the production path, tracked as a ship-blocker by issue #36 lest it become a documented-but-unenforced requirement (the failure mode the build plan warned of).

The build plan offered two validation options: (a) chain-of-trust, recommended for multi-server deployments, and (b) TOFU pinning, recommended for the single-server PoC target. Both have real constituencies among RDP deployments: enterprise fleets have CA-issued certificates; standalone hosts (like our test VM) present self-signed ones that no chain can validate.

## Decision

Implement **both**, expose the choice as a public `TrustPolicy` on the adapter's `ConnectOptions`, and make **chain validation the default**:

1. **`Chain` (default)** — chain + SAN/hostname validation against `ServerAddr::host` (the name #43 threaded to TLS SNI, whatever address was dialed), via the **operating-system trust store** (`rustls-platform-verifier`), not `webpki-roots`: real RDP server certificates are overwhelmingly issued by enterprise/AD CAs that live in the OS store and would all be rejected by a Mozilla-roots-only verifier.
2. **`Tofu(Arc<dyn PinStore>)`** — per-host pinning of the certificate's inner `subjectPublicKey` (the same material CredSSP's `pubKeyAuth` binds to, extracted by the same function). First use stores; a changed key fails the handshake naming the host and both SHA-256 fingerprints and never overwrites the pin. The store is a trait (host-owned persistence); `MemoryPinStore` and a minimal `FilePinStore` ship in the adapter. Unlike accept-any, TOFU really verifies handshake signatures — a pin is only meaningful if the peer proves possession of the key.
3. **`DangerAcceptAny`** — the slice-2 behavior, danger-named, reachable only by explicit construction, never via `Default`. A CI test asserts the default policy is chain validation (the "cannot silently ship" guard #36 demanded).

Trust failures of every policy surface as the existing typed `ConnectFailure::TlsHandshake` during the `tls-handshake` stage (the #802 amendment says at which point in it) — the connect never reaches NLA, so credentials are never offered to an unauthenticated peer.

## Consequences

- The default-constructed connect is safe but **strict**: self-signed servers (labs, fresh VMs) no longer connect out of the box; callers choose TOFU or the danger policy deliberately. Mock-server and real-VM tests opt in at the test site rather than weakening the default.
- The trust decision is the host's, the enforcement is ours: interactive allow-once/allow-always UX stays out of the library (hosts get the typed error plus `pin_fingerprint` to build it).
- Out of scope, deliberately: CRL/OCSP revocation checks of our own (what `Chain` gets from the platform verifier is in the 2026-12-24 amendment), RD Gateway certificates (epic #23), and pin-store schema/profile integration beyond the minimal trait.
- `rustls-platform-verifier` joins the ADR-0002 dependency set as a leaf, security-critical, non-RDP crate on the rustls side of the boundary (OS bindings: `windows-sys` / Security.framework / JNI — no aws-lc, no new crypto).

## Amendment (2026-11-10, #614): the guarantee belongs to `connect`

`justrdp_tokio::run_credssp` runs the CredSSP leg over a stream the caller took through TLS. The Decision's "credentials are never offered to an unauthenticated peer" holds for `connect`, which applies `TrustPolicy` itself. A host calling `run_credssp` directly holds that decision, which matches this record's "the trust decision is the host's". `tls_server_public_key` reads the key and verifies nothing.

## Amendment (2026-11-16, #613): an RD Gateway's certificate has its own policy

- Kind: **judgement**. The maintainer chose it at #613's confirm stop; the maintainer reopens it.

Consequences left RD Gateway certificates out of scope. A connection through a gateway has two
TLS handshakes: the client's with the gateway, and the client's with the target inside the
tunnel. Each is checked under its own `TrustPolicy`, and the host chooses both:
`GatewayOptions::trust` for the gateway and `ConnectOptions::trust` for the target. Both default
to `Chain`. A gateway the policy refuses fails the `gateway-tls-handshake` stage before the
upgrade request, or `gateway-in-connection` before the first request on the second connection to a
gateway that does not take that upgrade (#825), so neither the PAA cookie nor an NTLM message made
from a password (#744) is ever sent to it.

What it did not cover: pin-store keys. `Tofu` keys a pin by host name, so one store shared by
both policies holds one pin for a name the gateway and a target share.

## Amendment (2026-12-11, #682): the host may decide, as long as a person takes

- Kind: **judgement**. The maintainer chose the shape at #682's triage (2026-12-09); the maintainer
  reopens it.

A desktop host that shows its user the target's certificate could not do it through any policy:
`Chain` refuses what the user would accept, `Tofu` pins without asking, and each decides inside
rustls' synchronous verifier, which cannot wait for a person. `TrustPolicy::Decider` holds the
host's `TrustDecider`, whose decision is a boxed future. The handshake records `Chain`'s verdict for
`ServerAddr::host` without failing on it, still verifies the server's signatures with the leaf's
key, and once it completes the decider is handed `ServerAddr`'s host and port, the chain the server
presented (DER, leaf first) and that verdict. Nothing is sent over TLS before it answers, so
credentials still never reach a peer the host has not accepted. Under Standard RDP Security the
same decider gets the server's certificate, marked as such, with no verdict.

Why a policy variant, over a connect that pauses with the certificate or the host driving the core
itself (`Action::StartTls`, then `run_credssp`): `TrustPolicy` is the type of both
`ConnectOptions::trust` and `GatewayOptions::trust`, so one variant reaches `connect`,
`connect_over_gateway`, the gateway's own handshake and Standard RDP Security alike, and the stage
timeouts, stage reporting and the gateway and Standard RDP Security paths stay in `connect` instead
of being rewritten by every host that wants to ask. The decider's time is under no stage timeout
and the library sets no timer on it; a host cancels by dropping the connect future.

A refusal is `ConnectFailure::TlsHandshake` with `refused_by_host` set (`GatewayFailureKind::Tls`
for the gateway, in `gateway-tls-handshake`, or in `gateway-in-connection` for its second
connection), and `ServerCertificateRefused` under Standard RDP Security, so a host tells its own
refusal from a chain or pin refusal. The interactive experience stays the host's, as Consequences
says: what to show, how to word it, and where an accepted certificate is remembered.

What it did not cover: the decider is not told which hop a certificate belongs to, so a host that
judges the gateway and the target differently gives each its own decider; revocation (the
2026-12-24 amendment); and what `Tofu` pins.

## Amendment (2026-12-16, #728): the OS CredSSP path applies the same policy

On the Windows path of [ADR-0023](0023-on-windows-a-host-may-run-nla-through-the-operating-systems-credssp-package.md) the TLS handshake is the OS package's, not rustls's. The
adapter reads the server certificate from the package before any CredSSP message is written and
applies `TrustPolicy` to it, so the Decision's guarantee holds for `connect` on that path too.

## Amendment (2026-12-24, #800): `Chain` checks revocation where the platform verifier does

- Kind: **derivation**, read from `rustls-platform-verifier` 0.7.1 and the platform sources the map
  note names. No revoked certificate was tried on any platform, and Android's refusals were
  reproduced on a desktop JDK only. A version bump of that crate can change it.

Consequences called CRL/OCSP revocation out of scope, which read as "never checked". justrdp has no
revocation code and no switch for it, but `Chain` takes the platform verifier's answer, and that
answer includes revocation on some platforms:

| Platform | Is the server certificate's revocation checked? | When the status cannot be obtained |
|---|---|---|
| Windows | Yes, over the network where needed | Accepted |
| macOS, iOS | Yes, but mostly from what the system already has: a stapled OCSP response, its cache, Apple's own revocation data | Accepted, by Apple's published source; not run on a device |
| Android 7.0 (API 24) and later | Yes, if the chain ends in a root the system ships or the server staples an OCSP response; otherwise no | After a network error, accepted if the certificate names an OCSP responder. If it names none and its CRL is missing or cannot be fetched, refused as revoked. Other causes not established |
| Android before 7.0 | No | Not applicable |
| Linux and the other platforms on the webpki backend | No | Not applicable |

A certificate reported as revoked is refused, like any other certificate `Chain` does not trust.
So a revoked certificate can still be accepted on every platform, and `Chain` does not report whether
a status was obtained. RDP server certificates mostly come from an enterprise CA. Unless the server
staples an OCSP response, Android does not check those, and Apple platforms normally do not ask the
CA's responder about them.

A host that needs a stricter check makes it itself in `TrustPolicy::Decider`, which is handed the
presented chain. `ChainVerdict::Trusted` means what `Chain` means, so it does not say that a
revocation status was obtained. The sources are in
[TLS transport security & server trust](../map/territory/tls-transport-security.md).

## Amendment (2026-12-24, #802): the platform verifier is asked after the handshake, on another thread

- Kind: **judgement** for what the server sees and what the timeout covers, chosen by the maintainer
  at #802's confirm stop; the maintainer reopens it. **Derivation** for the thread, from the
  measurement below.

The Decision had every policy judge the certificate inside rustls' verifier, which is synchronous.
On Windows `Chain` asks for the revocation status there, over the network where needed, so a CRL
server that accepts and never answers held the thread that polls the connect for about 5 s: the
`tls-handshake` timeout could not fire, and no other task of a single-threaded runtime ran.
`Decider` reached its verdict the same way.

Under `Chain` and `Decider` the handshake now verifies the server's signatures and records what the
server presented: its chain, its stapled OCSP response and the time. Once it has completed, and
before anything else is sent, the platform verifier judges that on a thread of its own. One stage
timeout bounds the handshake and the verdict together (`gateway-tls-handshake` for the gateway,
`gateway-in-connection` for its second connection); the decider's own time stays unbounded. The OS
CredSSP path gives the verdict what the package's TLS part left of its stage. `Tofu` still checks its pin inside the handshake.

What the verdict decides, and how a refusal is reported, are unchanged, and credentials still never
reach a peer the policy has not accepted. **Accepted consequence:** on the rustls path a server
`Chain` refuses sees the handshake complete and the connection close, where it saw an alert in the
middle of the handshake. No cookie, credential or RDP data is sent to it. On the OS CredSSP path the
moment is unchanged: over TLS 1.3 the client's Finished is still unsent when the certificate is
judged.

Why a thread and not tokio's blocking pool: a started `spawn_blocking` task cannot be aborted, and
dropping a runtime waits for it. With a verifier that takes 5 s under a 1 s stage, connecting and then
dropping the runtime took 5.49 s on the blocking pool; on a thread of its own it ends within 3 s, the
bound the test asserts. The costs: a check whose connect timed out or was dropped runs on until the
operating system answers, one thread for each such connect; and a paused tokio clock does not wait for
the thread, so a host's test that connects on one under `Chain` or `Decider` can time out at once.

What it did not cover: `Tofu`'s pin store is still read and written inside the handshake, so a slow
`PinStore` blocks the thread as before.

## Amendment (2026-12-29, #821): under RDSTLS the certificate also has to be the redirection's

- Kind: **judgement**. The maintainer decided it in #821, on [MS-RDPBCGR] 5.4.5.3.1; the maintainer reopens it.

A connect that signs in with RDSTLS sends a password the first server encrypted for one target. It compares
the certificate the server presents with the one the redirection names, byte for byte, and verifies the
handshake signature, both under every policy: `DangerAcceptAny` accepts nothing else there. This is added to
the host's decision and does not replace it: the policy is asked about a certificate that matched. A mismatch is
`ConnectFailure::NotTheRedirectedServer`, before the policy pins or asks anything.
