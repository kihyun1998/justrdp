# Licensing

## What it is

The RDP licensing exchange that runs between NLA and capability exchange: the server
sends a Server License Request (with its certificate and a random), the client
answers with a New License Request carrying an RSA-encrypted premaster secret, may
answer a Platform Challenge, and finally receives either a New License or —
overwhelmingly, in practice — a licensing error PDU that means *"proceed anyway"*.
The crypto is hand-rolled here: MD5/SHA-1 salted hashes, RC4, and a small bignum for
the RSA public-key operation.

## Governing decisions

[ADR-0020](../../adr/0020-standard-rdp-security-when-the-host-opts-in.md) on what the server's
certificate is for, and its #603 amendment on who reaches the key in an X.509 chain. No ADR is about
the licensing exchange itself.

Adjacent but not governing: [ADR-0002](../../adr/0002-dependency-boundary.md)
decides that security-critical *non-RDP* crypto is delegated — licensing crypto is
RDP-native (`[MS-RDPELE]` 5.1), so it stays in-house by that rule rather than by a
decision of its own. That inference has never been written down as a record.

## Design model

- **A licensing "error" is the normal path.** Per-device CAL grants are the
  exception; the common outcome is `STATUS_VALID_CLIENT`, and treating a licensing
  error as a connect failure would break almost every real server.
- **A host's test server sends that error with `LicenseError::encode`** (#687, ADR-0021's
  2026-12-09 amendment), through the `encode_license_message` the client's messages use: the
  codes it is given and an empty `BB_ERROR_BLOB`, the bytes IronRDP 0.11's
  `LicensingErrorMessage::new_valid_client` writes for `STATUS_VALID_CLIENT`.
- The premaster secret and the derived license keys follow `[MS-RDPELE]` 5.1.x
  verbatim; the entropy is host-supplied (`LicenseEntropy`) so the core stays
  deterministic and testable.
- **The secrets are zeroed before their memory is freed** (#658): the premaster and master secrets,
  `LicenseKeys`, `BigUint`'s values computed from a secret, and Standard RDP Security's client random,
  keys and `Rc4` state. The hashes take their input in parts (`md5_of`, `sha1_of`), so no key is
  joined with anything in a buffer; before, each MAC copied the MAC key and the whole PDU twice.
  `LicenseKeys` and `LicenseEntropy` print no secret in `Debug`.
- **A server's modulus is checked before the exponentiation** (`usable_modulus`, #601): with a zero
  one `BigUint::reduce` reduces nothing and `modpow` squares without bound. The same arithmetic with the
  guard removed ran past 280 s against `u32::MAX` as the exponent. The server supplies both, on the
  default TLS path too.
- **A Platform Challenge whose response would exceed 0x7FFF bytes fails the connect** (#670); the
  error and why it is not an `expect` are in [MCS/GCC channel setup](mcs-gcc-channel-setup.md).
- `BigUint` exists only to do one modular exponentiation — a deliberate refusal to
  pull an RSA crate in for a single operation.
- **The crypto is a crate of its own** (#597), `justrdp-security`, because a host that relays RDP
  needs it without the session or the codecs, and `justrdp` depends on `justrdp-codecs`
  unconditionally. That is the ADR-0001 crate-count rule's "a consumer that needs the part alone".
  An outside crate depending on it by path has only `justrdp-security` and `justrdp-pdu` in its
  `cargo tree -e normal` (measured 2026-11-09).

## Code

- `justrdp-pdu/src/license.rs` — `LicensePreamble`, `ServerLicenseRequest`,
  `ServerCertificate`, `RsaPublicKey`, `PlatformChallenge`, `NewLicense`,
  `encode_new_license_request`, `encode_platform_challenge_response`, `LicenseError`,
  `LicenseError::encode` (#687)
- `justrdp-security/src/license_crypto.rs` — `derive_license_keys`,
  `encrypt_premaster_secret`, `usable_modulus`, `salted_hash`, `salted_hashes`, `mac_data`, `rc4`, `md5`,
  `md5_of`, `sha1`, `sha1_of`, `for_each_block`, `BigUint`, `LicenseKeys`
- `justrdp-security/src/license_crypto.rs` — `Rc4`, `rsa_public_le`, which
  `justrdp-security/src/standard.rs` builds Standard RDP Security on: `StandardSecurity`,
  `ClientRandom`, `EncryptionMethod`, `EncryptionLevel`, `encrypt_client_random`,
  `StandardSecurityError`
- `justrdp-pdu/src/client_info.rs` — `encode_security_exchange`
- `justrdp/src/connect.rs` — `LicenseConfig`, `LicenseEntropy`
- `justrdp/tests/differential_x509_chain_ironrdp.rs` — `a_host_reaches_the_key_from_the_last_certificate_of_the_chain`,
  `the_servers_certificate_is_not_an_ordinary_rsa_certificate`
- `justrdp-tokio/src/lib.rs` — `generate_license_entropy`
- Spec sections cited inline: `[MS-RDPELE]` 2.2.2.5.1, 2.2.2.7, 3.2.5, 5.1.2, 5.1.5

## Reference behaviour

**The test VM takes the valid-client short-circuit** (#429, 2026-10-12): an Error Alert with
`STATUS_VALID_CLIENT` (`0x7`) right after Client Info, on 5 of 5 connects in one run, recorded as
`rdp_licensing` `branch="valid-client"`. The full exchange (License Request, Platform Challenge,
New License) has never been observed live here; it is proven against the scripted server in
`full_license_negotiation_answers_request_challenge_and_accepts_grant`. Which branch a server takes
is its state, so `connect_reaches_session_active_against_real_vm` asserts that a licensing record
fired and prints its branch rather than pinning one. One WS2019 box in Remote Desktop for
Administration mode; the RD Session Host role made it send a License Request instead
([verification harness](verification-harness.md), #400).

**Standard RDP Security's arithmetic against FreeRDP** (#598, 2026-11-06, commit `9e9f2148`):
`libfreerdp/core/security.c` compiled unchanged and driven for 8200 packets each way at 40, 56 and
128 bits, past two key updates, with every third MAC salted. `justrdp_security::standard` produces
the same signatures and ciphertexts (`crates/justrdp-security/tests/fixtures/freerdp_vectors/`). The
spec has no such vector: section 4.1's dump does not state its client random, and 4.8's key is not
that server's. The RSA value rests on 4.8's key and random, computed outside this code and recovered
with 4.8's private exponent. 26 mutations of the layer each turned a named test red, or hung it where the guard they removed is the only bound.

**What hashing in parts and zeroing cost Standard RDP Security** (#658, 2026-12-23). Time in ns for one
call, `--release`, Windows, 128-bit RC4, the least of five runs before and after in turn, other work on
the machine:

| Call | Before | After |
|---|---|---|
| `protect`, 16 bytes | 651 | 446 |
| `unprotect`, 16 bytes | 642 | 465 |
| `protect`, 1,400 bytes | 4,935 | 4,616 |
| `unprotect`, 1,400 bytes | 4,911 | 4,702 |
| `protect`, 16,000 bytes | 52,345 | 48,628 |
| `unprotect`, 16,000 bytes | 51,575 | 48,908 |
| `StandardSecurity::new` | 4,761 | 4,188 |

`encrypt_client_random` to a 2048-bit key took 7.02 ms before and 6.94 ms after. Runs of one build
differ by up to a third, so what the table shows is that nothing got slower.

**Which certificate form a server sends** (#603, 2026-11-09). Read from Server Security Data with
`JUSTRDP_CONNECT_CAPTURE_FILE`, requesting Standard RDP Security:

| Server | `dwVersion` | Key | Method, level |
|---|---|---|---|
| Windows at `192.168.136.131`, Korean UI, edition not read, `SecurityLayer=0`, `UserAuthentication=0`, Server Core version `0x0008000B` | 1, permanent, Proprietary | 2048 bits | 2, 2 |
| xrdp 0.9.24, `security_layer=negotiate`, `crypt_level=high` | 1, permanent, Proprietary | 2048 bits | 2, 3 |

`[MS-RDPBCGR]` 5.3.3.2 gives this form to a server with no certificate from a license server.
Whether the Windows server has a license server was not read. **No server here has sent a chain.** The chain under `crates/justrdp/tests/fixtures/x509_chain/` is from
IronRDP's tests and does not say where it was captured. It decodes through `server_license_key` and
through the steps ADR-0020's amendment gives a host, to the key IronRDP expects. Its server
certificate has public-key algorithm `1.3.14.3.2.15` and five critical extensions.

**What the licensing differentials still catch on `ironrdp-pdu` 0.11** (#587).
`justrdp-pdu/tests/differential_activation.rs` decodes the New License Request and the Platform
Challenge Response this crate encodes, and a test-built Server License Request, with
`ironrdp_pdu::decode`. The 0.9 → 0.11 diff of that path (`src/rdp/server_license/` and
`BasicSecurityHeader`) changes error context, an accessor in `get_public_key` and an import, none
of which moves what is accepted. The one other change: `BasicSecurityHeader` reads its flags with
`from_bits_truncate` instead of `from_bits` (0.11 `src/rdp/headers.rs:80`). Both versions define
all 16 bits of `BasicSecurityHeaderFlags`, so neither ever refused a value: nothing new is
accepted, `LICENSE_PKT` is still required, and the three tests still discriminate as they did on
0.9. No owned check was added. The same holds for `justrdp-security/tests/differential_license_crypto.rs`,
whose frames carry this crate's basic security header around test-built bodies.

## Cross-cutting invariants

- [Freed memory holds no secret](../invariant/freed-memory-holds-no-secret.md) — every secret of
  `justrdp-security`.
- [A decoded field with no reader is an unstated decision](../invariant/a-decoded-field-with-no-reader-is-an-unstated-decision.md)
  — `LicensePreamble.flags` (the protocol version in its low nibble) and `msg_size` (a
  declared length never compared to the actual body) have no readers anywhere, tests
  included.
- [Oracle agreement is not independence](../invariant/oracle-agreement-is-not-independence.md)
  — `differential_license_crypto` is this territory's *only* proof, and it compares
  against a codebase sharing this project's lineage. The VM cannot supplement it: it
  has no licensing server.
- [Untrusted decode never panics](../invariant/untrusted-decode-never-panics.md) — every
  message here is server-supplied, and #230 found four of the five parsers driven by neither
  artifact while the module read as covered. Listed only from that issue onward: the omission
  is why it read as covered.

## Blast radius

- [Capability exchange & activation](capability-exchange-activation.md) — licensing
  sits immediately before it; a mis-parse here surfaces there as a missing Demand
  Active.
- [NLA / CredSSP authentication](nla-credssp.md) — supplies the authenticated
  identity the licensing exchange assumes.
- [Verification harness](verification-harness.md) — `differential_license_crypto`
  is the only proof this crypto is right, and it compares against `ironrdp`.
- [Server redirection](server-redirection.md) — may arrive in this exchange's place, and is looked for first.

## Known holes / open

- **Under Standard RDP Security licensing goes out unencrypted**, which 5.3.6 allows, and the Security
  Exchange still offers `SEC_LICENSE_ENCRYPT_SC`, so an encrypted server message is read. Only the
  `valid-client` branch was seen (#599).
- **The grant path is effectively unexercised.** The test VM has no licensing server,
  so only the "error = proceed" branch is proven end-to-end; New License and Platform
  Challenge rest on the differential test alone. **An RD Session Host takes the request
  path** (#400, 2026-10-07): with the role installed on the test VM, FreeRDP 3.31 logged a
  Server License Request, its own New License Request, and an error alert with an empty
  `BB_ERROR_BLOB`, where the administration-mode VM answers `STATUS_VALID_CLIENT` at once.
  justrdp's `MSG_LICENSE_REQUEST` branch was not run against it, and the VM was reverted.
- Per-device CAL storage / reuse is not built, and nothing tracks it.
- The hand-rolled `rc4` / `md5` / `sha1` here are *protocol* primitives, not the
  security boundary — but nothing in the repo says so in a place a reader of this
  file would find, which is why this line exists.
