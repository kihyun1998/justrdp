# WebAuthn redirection

## What it is

The WebAuthn channel (`[MS-RDPEWA]`): when an application in the session calls the Windows WebAuthn
API, the server opens the dynamic channel `WebAuthN_Channel`, passes the call on and gives the
application what the client answers. So a site opened in the session is signed in to with a security
key or a platform authenticator of the client. `justrdp-pdu::webauthn` holds the requests and the
answers, over the CBOR reader and writer in `justrdp-pdu::cbor`, and
`justrdp::webauthn::WebAuthnRedirection` is a sans-IO helper the host drives over the host dynamic
channel seam (ADR-0018), as it drives the location helper. #746.

## Governing decisions

- [ADR-0018](../../adr/0018-host-terminated-dynamic-channels.md) — the channel is a Host-terminated
  Dynamic Virtual Channel: the host registers the name and runs the helper.
- [ADR-0001](../../adr/0001-sans-io-state-machine-core.md) — reaching an authenticator, asking the
  user and ending a ceremony that takes too long are the host's.
- [ADR-0002](../../adr/0002-dependency-boundary.md) — CBOR is read and written by our own code, so
  no dependency came in for it (**the maintainer's call, 2026-12-23**, #746).
- [ADR-0009](../../adr/0009-tolerant-negotiation-posture.md) — the receive posture: §3(a), what a
  message holds is always validated.

## Design model

- **Registering the channel name is the opt-in.** Until a host puts `CHANNEL_NAME` in
  `SessionConfig::dynamic_channels` the server's Create Request is refused and nothing is sent.
- **One helper serves every opening of the channel**, unlike the location helper's one. Windows
  opens the channel anew for each call, and a cancel comes on another opening than the ceremony it
  ends (Reference behaviour). The cancel names the ceremony by the `cancellationId` in its
  `webAuthNPara`, so the helper has to see both.
- **A request reaches the host decoded and as the bytes that came**, and the CTAP request in it as
  its own bytes: a host with a security key forwards those, and one with the operating system's
  WebAuthn API reads the fields. CTAP extensions and the hmac-secret salts are handed over as CBOR
  and not taken apart.
- **The host answers every request**, at the latest once its timeout has passed, since Windows
  keeps none (Reference behaviour); the helper's documentation says so. A request that waits holds
  its channel open, and the channel manager keeps up to 9999 channels of a host name open since
  #784 ([Virtual channels](virtual-channels.md)). It was 4 at first, and a cancel was refused while
  four requests waited; #746 raised it to 128. A refused opening carries neither a
  request nor a cancel (reproduced with the core's channel manager, 2026-12-23).
- **The host answers when it is ready.** An answer names no request, so the helper keeps which kind
  waits on which channel. It refuses an answer of another kind, a second answer, and one for a
  channel that closed. A second request on a channel whose first still waits is ignored, because
  its answer could be read as the first one's.
- **The helper answers alone in four cases**: a cancel (`S_OK`, as FreeRDP does), a request that
  cannot be read (`E_INVALIDARG`), an unknown command (`E_NOTIMPL`, as FreeRDP does) and a request
  past the bound of the next bullet (`0x800705AA`, the `HRESULT` of the
  `ERROR_NO_SYSTEM_RESOURCES` that [Easy Print](easy-print.md) refuses with). Windows was
  not seen to stop waiting by itself, so leaving one unanswered would hang the application.
- **The requests that wait may take 16 MiB together** (`MAX_WAITING_BYTES`, #797), and one that would
  pass that does not reach the host. A host keeps a request until it answers, so without a bound the
  9999 openings of 4 MiB each would let a hostile server make it keep 39 GiB of messages. **That the
  helper bounds this, over the sum and not one request's size, at the 16 MiB four openings could hold
  before #746, was the maintainer's call (2026-12-24)**. The room comes back when a request is answered
  or its channel closes. A cancel is not kept, so it is always taken; a cancelled request still counts,
  since the host still has it.
- **What is counted is the memory the request takes, not its message's length** (#797,
  **derivation**): the message, the decoded structures, and every string and list in them with its
  spare room, and 16 bytes for each heap block. The message alone would not hold the bound, because
  the decoded copy can be many times larger (Reference behaviour). The message is handed over without
  the spare room reassembly left in it. What is not counted: the helper's own entry for each request,
  and any copy the host makes.
- **A single request that takes more than 16 MiB is refused too, and no real one does**
  (**derivation**). It takes tens of thousands of credentials without a type, or hundreds of
  thousands of algorithms or of credentials with IDs of a few bytes. WebAuthn Level 3 has a
  credential ID the authenticator chose hold at least 16 bytes, and a descriptor its type, so a
  credential is at least 37 bytes in the message. A 4 MiB message, the largest the channel takes,
  stays under the bound with a list of those, whether the list fills it or is of the length with
  the most spare room; a unit test holds both. A large blob or another extension is copied at most
  twice, so it takes at most 12 MiB.
- **A cancelled ceremony is still the host's to answer.** The authenticator may have finished
  already, so `WebAuthnEvent::Cancelled` asks the host to end it, and the host's answer is what the
  application gets.
- **An unknown key is skipped and a known one is held to its type**: a wrong type, a key given
  twice, a GUID that is not 16 bytes, a missing required key and bytes after the map are errors.
  The numbers of `webAuthNPara` are passed on without a range check, since the host reads them.
  **Derivation.**
- **The CBOR reader takes what the channel uses and refuses the rest.** Indefinite lengths and tags
  are refused; no server measured sends them, and CTAP forbids both (2.2, message encoding). Floats and simple values are
  taken only inside an item that is skipped. A declared length never sizes an allocation, an item
  is skipped through at most 16 levels (CTAP allows a message four), and a loop over a declared
  count ends with the bytes, since every turn consumes at least one.
- **A failure goes as an `HRESULT`.** `Response::Failed` reaches the application as it is, and none
  of the four CTAP error statuses measured does (Reference behaviour), so there is no typed variant
  for one;
  `Outcome::Ctap` still carries one for a host that forwards a key's answer.
- **`providerName` is the one field of `deviceInfo` that is not an `Option`**, because Windows
  refuses an answer without it.
- **`manufacturer` and `product` are written in lower case**, as the bytes of the specification's
  examples have them (4.4.1.2, 4.4.2.2); its table (2.2.2.1) writes them with a capital, as FreeRDP
  and IronRDP send them.
- **No site, account, credential or answer is printed.** `Debug` for a request prints its command,
  flags and timeout, and for an answer its kind, a failure's `HRESULT` or the API version. A decode
  error names the field. The helper logs the same under `rdp_webauthn`. As with every channel,
  `SessionEvent::DynamicChannelData` and `SessionCommand::DynamicChannelData` print the bytes they
  carry in their `Debug`, so a host that logs either logs them.
- **Salts and a PRF's output are cleared when they are freed**
  ([Freed memory holds no secret](../invariant/freed-memory-holds-no-secret.md)) in the codec and
  the helper. `process` takes the message by value for that. The session zeroes its own copies of the
  message on the way in and out, as for every host dynamic channel (#795,
  [Virtual channels](virtual-channels.md)).

## Code

- `crates/justrdp-pdu/src/webauthn.rs` — `CHANNEL_NAME`, `Request`, `Command`, `Response`,
  `Ceremony`, `Outcome`, `DeviceInfo`
- `crates/justrdp-pdu/src/cbor.rs` — `Reader`, `Writer`, `MAX_DEPTH`
- `crates/justrdp/src/webauthn.rs` — `WebAuthnRedirection`, `WebAuthnEvent`, `WebAuthnError`,
  `MAX_WAITING_BYTES`, `request_bytes`
- `crates/justrdp-tokio/src/lib.rs` —
  `an_application_on_the_server_uses_the_hosts_authenticator_on_the_real_vm`, `AuthenticatorHost`
- `crates/justrdp-tokio/tests/fixtures/webauthn-probe.ps1` — the application in the session
- `crates/justrdp-pdu/tests/fixtures/webauthn/` — files named spec, the examples of 4.2 to 4.6, and
  files named win11, requests the Windows 11 VM sent for made-up accounts at the probe's site, captured with
  earlier versions of the probe, so their user and timeout are not the committed script's
- `fuzz/fuzz_targets/webauthn.rs` — the request parser, and the helper over split input, seeded by
  `.github/scripts/seed_fuzz_corpus.py` from the captured requests and the specification's
- Spec sections cited inline: `[MS-RDPEWA]` 2.1, 2.2.1 to 2.2.2.3

## Reference behaviour

**Measured against the Windows 11 Enterprise evaluation VM (#746, 2026-12-23, `webauthn.dll`
10.0.26100.9278)**, with a PowerShell script in the session that calls `webauthn.dll`:

- **The channel opens per call and closes once it is answered.** Nothing opens at logon. A call
  opens and closes zero to two instances without a message, then one that carries the request, all
  within about 20 ms.
- **All six commands come**: 8 for `WebAuthNGetApiVersionNumber`, 6 for the platform authenticator
  check, 9 for `WebAuthNGetPlatformCredentialList`, 12 for `WebAuthNGetAuthenticatorList`, 5 for a
  registration and a sign-in, 7 for a cancel.
- **What the host answers is what the application gets**: the API version, the platform check, a
  credential's ID, an authenticator's name, and byte for byte the authenticator data, the credential
  ID and the signature of a registration and a sign-in with an ES256 key.
- **A cancel comes on another opening while the ceremony waits.** Answered with `S_OK` alone, the
  application's call had not returned when the test gave up about 15 s later; once the ceremony was
  answered with `0x800704C7` it returned that.
- **The server keeps no timeout.** A sign-in called with 8 s was still waiting when the test gave up
  after 60 s.
- **Two keys come that 2.2.1 does not list**, `pluginAutofillScenarioSupported` and
  `uvTransactionId`; the example of 4.5.1 has them too. The client data JSON came with every
  ceremony, and its SHA-256 was the hash in the CTAP request.
- **How a ceremony's answer is taken**, one registration for each form:

  | answer | the application gets |
  |---|---|
  | an `HRESULT` that is an error, with or without a map after it | that `HRESULT` (`0x8009000F`, `0x80004005`, `0x800704C7`) |
  | `S_OK` and a CTAP status of 0x19, 0x27, 0x2E or 0x2F, `status` zero or not | `0x8007000D` |
  | `S_OK` and a credential, `deviceInfo` without `providerName` | `0x8007070C` |
  | the same, without the key `status` | `0x8007070C` |
  | the same, without any one of `maxMsgSize`, `providerType`, `aaGuid`, `residentKey`, `uvStatus`, `transports` | the credential |

**Measured against the Windows Server 2019 VM (#746, 2026-12-23, build 17763.1158)**: the channel
never opened, in three sessions that registered it. A registration and a sign-in ended in
`0x80090029` (`NTE_NOT_SUPPORTED`), the platform check answered no without the channel, and the
exports for the API version and the two lists are missing. Its `webauthn.dll` (10.0.17763.1),
`rdpcorets.dll`, `termsrv.dll` and `wtsapi32.dll` do not hold the channel's name, which the same
search finds in a Windows 11 `webauthn.dll`, and no policy was set (`fDisableWebAuthn`). So this
build cannot prove the channel. Appendix A lists Windows Server 2019 without an update level, and
whether an updated one opens the channel is unknown.

**The specification's example 4.1.1 is wrong**: under the API version command its text and its bytes
both hold command 5. The captured request holds 8.

**What a request takes in memory, measured (#797, 2026-12-24, x86-64 Windows, release build)** with a
counting allocator and the process's private bytes, for messages just under 4 MiB:

| what fills the message | message and decoded copy | peak while decoding, without the message |
|---|---|---|
| credentials with an empty ID (5 bytes each, 32 decoded) | 40 MiB | 48 MiB |
| credentials with a one-byte ID | 41 MiB, 51 MiB of private bytes | 48.5 MiB |
| algorithms (6 bytes each, 8 decoded) | 16 MiB | 12 MiB |
| credentials with a 16-byte ID and a type | 13.7 MiB | 9.7 MiB |
| one extension | 12 MiB | 8 MiB |

A list of 524,289 empty IDs, one past where it doubles its room, takes 14.8 times its message. The
smallest request, 10 bytes, takes 218. With one shape of request sent until the helper refused, over
eighteen shapes, what waited never asked the allocator for more than 16 MiB, and the process grew by at
most 17.6 MiB: the allocator rounds a small block up by 5 to 16 bytes, and the helper's own entries
are in that number. A refused request was decoded first, since only that shows its size and that it is
no cancel, so the peak above comes on top of what waits, for one message at a time.

FreeRDP (`rdpewa` client channel) and IronRDP (`ironrdp-rdpewa`) were read, not run. FreeRDP
always writes `status` as zero; IronRDP sends a failure as an `HRESULT` alone.

## Cross-cutting invariants

- [Untrusted decode never panics](../invariant/untrusted-decode-never-panics.md) — every request is
  the server's; `Request::decode` has two proptests and a fuzz target that drives the helper too.
- [Freed memory holds no secret](../invariant/freed-memory-holds-no-secret.md) — the hmac-secret
  salts in and the PRF's output out.

## Blast radius

- [Virtual channels](virtual-channels.md) — the host dynamic channel seam this rides on, and the
  copies of a message it makes.
- [Verification harness](verification-harness.md) — the live proof runs on the Windows 11 VM, and
  its probe is pasted through the clipboard.

## Known holes / open

- **A physical key, Windows Hello and a browser's own sign-in are unmeasured.** The live test's
  authenticator is a key in the test's memory, and its application a script.
- **Extensions are unmeasured**: no request with a PRF salt, a large blob or `credProtect` was
  captured. The salts' layout is known from the example of 4.4.2.1 only.
- **What an application gets when an opening past the cap is refused is unmeasured.** Since #784
  that takes 9999 channels of this name open at once.
- **What an application gets for `0x800705AA` is unmeasured** (#797). Three other error `HRESULT`s
  reached it as they were (Reference behaviour).
- **The 16 bytes a heap block is counted with are measured on Windows only** (#797). Another allocator
  may round small blocks up further, and what waits then takes more than 16 MiB.
- **Windows Server 2022, 2025 and an updated 2019 are unmeasured.**
