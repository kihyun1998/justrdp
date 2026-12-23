# 0023 — On Windows, a host may run NLA through the operating system's CredSSP package

- Status: Accepted (#728); built by #729; amended 2026-12-23 (#733), see the Amendment below
- Date: 2026-12-16
- Kind: **judgement**. The maintainer chose it on 2026-12-16 in #728, between the options below,
  each shown with its consequences; the maintainer reopens it.

## Context

Under NLA the adapter runs CredSSP in the host's process with `sspi`: the NTLM exchange and the
`TSCredentials` are computed there, so the password is in that process for as long as CredSSP
runs. #616 zeroes `Credentials` on drop and #658 tracks the copies below the adapter; both
clear the password after use and neither keeps it out of the process while it is in use.

mstsc does not compute CredSSP itself. It calls Windows' SSPI, whose `CREDSSP` package runs in
LSASS. `sspi` 0.23.1 cannot reach that package: on Windows it binds only
`Win32::Security::Cryptography` (smart card, PKU2U certificates) and the registry, and none of
secur32's context calls (read 2026-12-16).

A probe on a Windows 11 host against the WS2019 VM measured the native package (#728's comments,
2026-12-16). It drove `AcquireCredentialsHandleW("CREDSSP")` and `InitializeSecurityContextW` over
TCP after the X.224 exchange and stopped at the Early User Authorization Result:

- **The package owns TLS.** Its first output token is a TLS 1.2 ClientHello; the CredSSP
  messages follow as TLS application data.
- **The server certificate is readable before any CredSSP message leaves.** After the call that
  consumes the server's Finished, `QueryContextAttributesW(SECPKG_ATTR_REMOTE_CERT_CONTEXT)`
  returns it, and that call's output token (the first SPNEGO message) has not been written yet.
- **`ISC_REQ_MUTUAL_AUTH` blocks delegation to this server.** With it the call fails with
  `SEC_E_MUTUAL_AUTH_FAILED` after the server's `pubKeyAuth`; without it, `TSCredentials` go out
  and the server grants the user. The machine had no `CredentialsDelegation` policy keys.
- **No plaintext password stays in the process.** A full-memory dump finds the password once
  while the probe holds it, and zero times after the connect once the probe zeroed its copy. With
  a saved `TERMSRV/<target>` credential of the domain-password type and no credential passed,
  the probe never read the password and the dump holds none; the user name does come back. A
  saved credential of the generic type is refused with `SEC_E_DELEGATION_POLICY`.
- **A wrong password** returns `SEC_E_LOGON_DENIED`.
- TCP connect to the Early User Authorization Result took 30–37 ms over 5 runs on a LAN.

## Options

1. **A Windows-only NLA path in `justrdp-tokio`, chosen by the host.** The adapter drives the
   OS package. The host's trust policy still decides the certificate; the TLS stack is Schannel.
2. **An entry point only.** `justrdp-tokio` exposes a connect that continues after a security
   leg the host ran itself, and the host calls SSPI. No Windows binding enters the adapter, but
   the host carries the token loop, the trust check and an encrypting stream of its own. Today no
   such entry exists: `connect` and its variants run TLS on rustls, and `run_session` starts
   after MCS.
3. **Neither.** CredSSP stays in-process and #616/#658 stay the only measures.

## Decision

Option 1.

- **Opt-in, per connect, by the host.** Where the password is held is the host's policy
  ([ADR-0016](0016-policy-flags-are-the-hosts.md)). The in-process path stays the default and the
  only path off Windows.
- **What the host passes:** a password, held as `Credentials` holds it today, or no credential, in
  which case the OS uses what is saved for `TERMSRV/<target>`. A Windows credential prompt is not
  part of this decision; presentation is the host's.
- **Trust stays the host's.** The adapter reads the server certificate after the TLS part of the
  exchange and before writing the first CredSSP message, and applies `ConnectOptions::trust` to
  it. A refusal ends the connect in the `tls-handshake` stage, as on the rustls path, so
  [ADR-0005](0005-tls-trust-policy.md)'s "credentials are never offered to an unauthenticated
  peer" holds here too.
- **`ISC_REQ_MUTUAL_AUTH` is not requested.** Server authentication is the trust policy's, as
  above; the package's own check refused a server the host may trust.
- **The core does not change.** It already leaves TLS and CredSSP to the adapter: the adapter
  answers `Action::StartTls` with `Event::TlsEstablished` carrying the certificate read from the
  package, keeps the first CredSSP message until `Action::StartNla`, and answers it with
  `Event::NlaComplete`. After NLA the session stream is the package context's
  `EncryptMessage`/`DecryptMessage`, behind the same `AsyncRead + AsyncWrite` the session loop
  takes.
- **The binding is `windows-sys`**, under `cfg(windows)` in `justrdp-tokio` only. It is already
  in the adapter's graph at 0.61.2 through `tokio`, `mio`, `socket2` and
  `rustls-platform-verifier`; this path adds features, not a crate. It meets
  [ADR-0002](0002-dependency-boundary.md)'s terms: leaf, security-critical, non-RDP.

## Consequences

- On this path the password is not in the host's process as plaintext after the connect, and with
  a saved credential it never enters it. Not shown: encrypted copies in the process, what LSASS
  holds, and the effect of Credential Guard, which was not checked on the measuring host.
- **TLS on this path is Schannel's.** `ConnectOptions::crypto_provider`
  ([ADR-0022](0022-the-tls-crypto-provider-is-the-hosts-and-prefers-hybrid-post-quantum-key-exchange.md))
  is not applied: the groups, cipher suites and TLS versions are the OS's, and vary with the
  Windows version. A host that needs both a chosen provider and the password out of its process
  cannot have both.
- `justrdp-tokio` gains public items that exist only on Windows, and `unsafe` FFI calls.
- The path's proof is a real-VM run from a Windows host: CI's loopback CredSSP server
  (`sspi`'s) has not been tried against the native client.

## Not measured

- That a native-path connect reaches the desktop (the probe stopped before MCS).
- Whether the server's `errorCode` NTSTATUS (#672's `Nla { status }`) can be read from the
  package after a refusal.
- Kerberos through the package (#45), and the package's Remote Credential Guard entry
  (`CREDSSP_CRED_EX` with `CREDSSP_FLAG_REDIRECT`, #425).
- The connect time of the in-process path measured the same way, for comparison.

## Amendment (2026-12-23, #733): the adapter sets the TLS versions, 1.2 and 1.3

- Kind: **judgement**. The maintainer chose both points on 2026-12-23, at #733's confirm stop; the
  maintainer reopens them.

Consequences says the TLS versions on this path are the OS's. The groups and cipher suites still
are; the versions are now bounded by the adapter.

- **TLS 1.2 and 1.3 are offered, and nothing older**, as on the rustls path. The adapter passes
  `SCH_CREDENTIALS` and disables the other versions rather than enabling these, so TLS 1.3 stays off
  where Windows leaves it off. The alternative shown was the Windows defaults, which on Windows 11
  10.0.26300 also offer TLS 1.1 and 1.0. The price: a server that speaks nothing newer than TLS 1.1
  cannot be reached on this path.
- **Where the package refuses `SCH_CREDENTIALS`** (Windows before 10 1809 and Server 2019), the
  adapter passes `SCHANNEL_CRED` limited to TLS 1.2, so a host that works there today keeps
  working. The alternative shown was no fallback. No such Windows was at hand to test it on.

Consequences also says that CI's loopback CredSSP server has not been tried against the native
client. It has now: the package completes CredSSP with it over TLS 1.2 and 1.3, in tests that run
on a Windows host and not in CI. The measurements are in
[NLA / CredSSP](../map/territory/nla-credssp.md).
