# Logon & Save Session Info

## What it is

The one PDU that says **who logged on** — `PDUTYPE2_SAVE_SESSION_INFO` (0x26),
`[MS-RDPBCGR]` 2.2.10.1. It carries the account and domain the logon used, the server's
session ID, a logon error or warning, and the auto-reconnect cookie that would let this
client resume that session. Four `infoType` variants share one Share Data body, and a
server picks one per PDU.

It is **received on two legs and never sent**. justrdp is a client, so this area has a
decoder and no encoder; the cookie the client eventually *sends* is a different structure
(`ARC_CS_PRIVATE_PACKET`) derived from this one, and since #306 the core derives it
(`auto_reconnect::client_cookie`) from the cookie the host hands back.

## Governing decisions

**None.** No ADR is about logon notifications.

Adjacent but not governing: [ADR-0009](../../adr/0009-tolerant-negotiation-posture.md)
supplies the receive-path posture that settles what an undefined `infoType` does, and
[ADR-0001](../../adr/0001-sans-io-state-machine-core.md) is why storing any of it is the
host's rather than the core's. Neither is about this PDU.

## Design model

- **Two legs, one decoder, and the host reads whichever arrived.** The PDU may precede the
  Font Map (connect leg, accumulated into `ActivationResult::save_session_info`) or follow
  it (session leg, surfaced as `SessionOutput::SaveSessionInfo`). The connect machine's
  `Action`s are instructions to the *adapter* and the host sees none of them, so a new
  `Action` would have had nowhere to go; the handover struct already crosses that seam.
- **A `Vec`, not an `Option`.** Nothing bounds how many arrive: 3.2.5.10.1 phrases the
  logon notification and the auto-reconnect cookie as separate cases, and FreeRDP fills
  `logon_info` and `logon_info_ex` from separate PDUs into separate settings. One
  overwriting the other would relocate the defect this area was built to close.
- **The cookie is credential material and never reaches a log.** `arcRandomBits` keys the
  HMAC that proves, on reconnect, that this client last held the session (5.5, which has
  the client store it *"never allowing programmatic access to it"*).
  `ServerAutoReconnect` hand-writes `Debug` to redact it, because it travels inside a
  `SessionOutput` that derives `Debug`; `log_save_session_info` has no field for it.
  `ClientAutoReconnect` redacts its `securityVerifier` the same way, and `ClientInfo` its
  `password`: the core writes an empty one, but a host that builds a `ClientInfo` with a
  password and logs it would otherwise print it (#619). `Action::WriteBytes`,
  `ActivationResult::leftover` and `ReceiveBuffer` print a length, since a cookie or a verifier can be
  among their bytes (#658).
- **What held the cookie is zeroed** (#658). `random_bits` and `security_verifier` are zeroed when
  dropped. On the way in the cookie passes the adapter's read buffer, the machine's `ReceiveBuffer`,
  and, encrypted or compressed, a payload of its own. The session zeroes each in the call the Save
  Session Info arrived in, decoded or not; the connect machine, when it frees them. A payload whose
  signature does not match is zeroed before it is refused. On the way out the Client Info body, its
  frame and the HMAC's pads are `Zeroizing`. The bulk decompressor's history keeps a
  compressed cookie while the session runs, and is zeroed when it is freed (#791,
  [Freed memory holds no secret](../invariant/freed-memory-holds-no-secret.md)).
- **Three declared lengths are read and deliberately decide nothing** — Logon Info V2's
  `Size`, Logon Info Extended's `Length`, and each `TS_LOGON_INFO_FIELD`'s `cbFieldData`.
  Each is recorded in its decoder's doc rather than enforced, which is way #2 of
  [a decoded field with no reader](../invariant/a-decoded-field-with-no-reader-is-an-unstated-decision.md)'s
  three exits. `cbFieldData` keeps one check — that it does not exceed what is left —
  because a length past the buffer is malformed whatever it frames.
- **An undefined `infoType` is carried, not rejected.** `SaveSessionInfo::Unknown` is not a
  wire value. The references split (FreeRDP warns and succeeds, IronRDP errors) and neither
  can tell the host it happened; failing a session over a future RDP version's fifth type
  would be worse than any client in the field.
- **Everything past the decode is the host's.** 3.2.5.10.1 says only that the client SHOULD
  save the cookie and MAY act on the rest — where it is stored, whether a logon error is
  shown, and whether a reconnect is attempted are all policy (CLAUDE.md).
- **A logon error is a notification, not a disconnect.** It may precede one; the attribution
  for a close that follows is still Set Error Info.
- **`errorNotificationType` is typed, `errorNotificationData` is not**, and the split is the
  measurement. The type has eight catalogued values, so it gets the enum-with-`Other(u32)`
  shape [`errinfo::ErrorInfo`](../../../crates/justrdp-pdu/src/errinfo.rs) already uses for
  this repo's other server status code. The data field's *meaning* is discriminated by the
  type rather than by its own value — `LogonErrorNotification::data_is_session_id` is that
  rule — so typing it by value is wrong, which is exactly what IronRDP does.
- **The client half (#306): the host carries `ARC_SC` across connections, the core derives
  `ARC_CS`.** The host stores the `ServerAutoReconnect` a session surfaced and returns it as
  `ClientInfoConfig::reconnect_cookie`. The Client Info PDU then carries `Version` and
  `LogonId` echoed and `SecurityVerifier = HMAC-MD5(ArcRandomBits, 32 × 0x00)`, since 5.5 has
  the client random assumed zero under Enhanced RDP Security. The random itself never goes out.
  A [server redirection](server-redirection.md) ends that: `RedirectionChain::next_config` takes the cookie
  out, so it is not sent to the server a redirection names.
  Three calls here are the **maintainer's**, not derivations: `ARC_SC` rather than `ARC_CS`
  crosses the seam (2026-09-21, on ADR-0001's mechanism/policy split); `Version` is echoed
  rather than fixed at 1 (FreeRDP's behaviour, IronRDP's differs); and
  **`AUTORECONNECT_SUPPORTED` is on in `default_client_capabilities`** (2026-09-22; the
  alternative shown was host opt-in), because it is what makes the server issue a cookie.
- **HMAC-MD5 is built on `license_crypto::md5_of`**, whose use rule was widened in #306 from the
  licensing exchange to licensing plus 5.5: both are MD5 by a frozen spec, inside
  authenticated TLS. No crypto dependency entered (ADR-0002).
- `clientSessionId` stays 0: 2.2.1.11.1.1.1 says the server ignores it and it SHOULD be zero.

## Code

- `justrdp-pdu/src/session_info.rs` — `SaveSessionInfo`, `LogonInfo`, `LogonInfoExtended`,
  `ServerAutoReconnect`, `LogonErrorsInfo`, `LogonErrorsInfo::description`,
  `LogonErrorNotification`, `LogonErrorNotification::data_is_session_id`,
  `INFOTYPE_LOGON`, `INFOTYPE_LOGON_LONG`, `INFOTYPE_LOGON_PLAINNOTIFY`,
  `INFOTYPE_LOGON_EXTENDED_INFO`, `LOGON_EX_AUTORECONNECTCOOKIE`, `LOGON_EX_LOGONERRORS`
- `justrdp-pdu/src/share.rs` — `PDU_TYPE2_SAVE_SESSION_INFO`
- `justrdp-pdu/src/cursor.rs` — `utf16_string`, `utf16_secret`
- `justrdp/src/receive_buffer.rs` — `ReceiveBuffer`
- `justrdp/src/session.rs` — `SessionOutput::SaveSessionInfo`, `log_save_session_info`
- `justrdp/src/connect.rs` — `ActivationResult`, `ClientInfoConfig`
- `justrdp/src/auto_reconnect.rs` — `client_cookie`, `security_verifier`, `hmac_md5`
- `justrdp-pdu/src/client_info.rs` — `ClientInfo`, `ClientAutoReconnect`, `ExtendedClientInfo`,
  `MAX_TIME_ZONE_NAME_UNITS` (#674)
- `justrdp-pdu/src/capability.rs` — `GENERAL_AUTORECONNECT_SUPPORTED`,
  `default_client_capabilities`
- `justrdp-tokio/src/lib.rs` — `SessionEvent`,
  `auto_reconnect_cookie_is_accepted_on_reconnect_against_real_vm`
- `justrdp-pdu/tests/real_server_session.rs` — `decode_all`
- `justrdp-pdu/tests/fixtures/session/` — the capture and its README

## Reference behaviour

Opened by **#304**, and this territory was born with it —
`crates/justrdp-pdu/tests/fixtures/session/save-session-info.bin`, two whole TPKT frames carved
from a 27 260-byte session read on 2026-09-21. Its README carries the decode; the assertions are
in `justrdp-pdu/tests/real_server_session.rs`, and the live half is
`justrdp-tokio`'s `save_session_info_reaches_the_host_against_real_vm`.

**Always the session leg, never the connect leg. One or two PDUs, and which is not established.**
Five logons: four sent `LogonLong` + `Extended`, one sent `LogonLong` alone — the run that
lacked `Extended` was the first after the VM's account was reset, but no condition has been
pinned. The first three runs all sent two, which is how a transient nearly became a contract
here: the real-VM test asserted `>= 2` and was flaky by construction until the fourth run
refuted it.

**That variance is what makes `ActivationResult::save_session_info` a `Vec`**, and more strongly
than the original argument did: one logon has been observed to produce both one notification and
two, so no fixed-arity carrier is right.

Only `LogonLong` names the account, and exactly one of it arrives per logon.

| Order | `infoType` | Content |
|---|---|---|
| 1 | `INFOTYPE_LOGON_EXTENDED_INFO` | `FieldsPresent = 0x2` (errors only, **no cookie**), type `0xFFFFFFFE`, data = the session ID |
| 2 | `INFOTYPE_LOGON_LONG` | `Version = 1`, `Size = 18`, `Domain = "WIN-R21QJTDL2C2"`, `UserName = "rdptest"` |

Three places this server disagrees with a reading somebody holds, each now a test:

- **`Size = 18`, where 2.2.10.1.1.2 defines it as 576** (the structure excluding the two variable
  strings). FreeRDP records Windows Server 2019 doing this and accepts both; **IronRDP accepts
  only 18** and so would reject a server that obeyed the spec. This box *is* WS2019, so it
  confirms FreeRDP's note on the same version rather than adding a second one.
- **`Length = 18`** — the fields without the 570-byte pad. 2.2.10.1.1.4 calls it *"the total size
  in bytes of this structure, including the variable LogonFields field"*, and this structure ends
  with that pad. A decoder framing from `Length` under the spec's own sentence mis-parses this
  conforming server.
- **`errorNotificationData` is a session ID, not an error code.** It was 2, 3 and 6 on logons
  whose `SessionId` was 2, 3 and 6 — it tracks the session. IronRDP maps `0..=3` to
  `LogonErrorNotificationDataErrorCode`, so it reads all three as `FailedOther` / `Warning`.

One further fact taken from FreeRDP rather than observed here: **Windows 11 appends undocumented
trailing padding** after Logon Info V2's strings, and FreeRDP seeks past it. That is why full
consumption is not an invariant of this PDU and why the decoder does not assert it — the corpus
test does, because *this* server consumes exactly.

**A full WS2019 answers with `0xFFFFFFFB`** (`LogonErrorNotification::BumpOptions`; .136, 2026-12-30, #824's
runs). Two other users held the VM's two places, and every sign-in got that type in place of
`0xFFFFFFFE`, on the session leg, 0.8 to 3.2 s after the MCS connect in the 11 sessions whose log shows
both. The screen was the list of signed-in users. Esc on it brought `0xFFFFFFFD` (`SessionTerminate`) within 0.2 s,
8 of 8, and the session then ended as `LogoffByUser`.

**The cookie is gated by `AUTORECONNECT_SUPPORTED`** (#306, 2026-09-22). A FreeRDP stream
dump showed its General capability set advertising `extraFlags = 0x041d`, while justrdp sent
`0x0405`. Changing only that bit: **0 of 19** justrdp logons without it were issued a cookie,
and **16 of 16** with it were. The cookie comes in a Logon Info Extended of its own,
`FieldsPresent = 0x1`, beside the logon-errors one (`0x2`) — FreeRDP's log shows the same
split.

**Under enforced NLA the verifier is unobservable.** Reconnecting with the right verifier,
with a corrupted one, and with no cookie at all produced the same thing: the same session, a
fresh cookie, no logon notification, no Auto-Reconnect Status PDU. CredSSP has already
authenticated the user by the time Client Info arrives, so the server reattaches the session
either way. The VM refuses a TLS-only connect (`HYBRID_REQUIRED_BY_SERVER`), so the differential
that would expose the verifier, a credential-less reconnect, is not available here. justrdp has
had a TLS-only path since #474 ([X.224 negotiation](x224-negotiation.md)), but only against a
server that allows one.

**What does stand behind the verifier.** RFC 2202's HMAC-MD5 vectors, Python's `hmac` for
5.5's own input, and a cross-check on real server bytes: FreeRDP auto-reconnected through a
proxy that cut its connection, and our derivation of the cookie it had been issued equals the
`ARC_CS` verifier it sent (`d1734b75…`). A malformed `ARC_CS` (the inner `cbLen` dropped) makes
the server refuse the connect, so the live test does guard the framing.

**Bounded: one WS2019 box, one advertised configuration, one account.** It proves what this
server sends, never what servers send.

## Cross-cutting invariants

- [Freed memory holds no secret](../invariant/freed-memory-holds-no-secret.md) — the random this PDU brings and
  the verifier sent from it.
- [Untrusted decode never panics](../invariant/untrusted-decode-never-panics.md) — every byte
  here came from the network, and the three pads (576, 570, 558) are the longest reads in the
  area and the easiest to truncate into.
- [A decoded field with no reader is an unstated decision](../invariant/a-decoded-field-with-no-reader-is-an-unstated-decision.md)
  — `Size`, `Length` and `cbFieldData` are three instances taken the *recorded* way out in the
  same change, and `ServerAutoReconnect::version` is a fourth, read by #306's echo.
- [Capture coverage follows what we advertise](../invariant/capture-coverage-follows-what-we-advertise.md)
  — the cookie is the sharpest instance: absent from every justrdp logon for a day and a half,
  and gated by one advertised bit.

## Blast radius

- [Session loop & PDU dispatch](session-loop-dispatch.md) — owns the session leg's arm and
  the output set this adds a sixth member to.
- [Capability exchange & activation](capability-exchange-activation.md) — owns the connect
  leg's arm and `ActivationResult`, the struct that carries the connect-leg copy across.
- [Adapter drive loop](adapter-drive-loop.md) — `SessionEvent` is where a host actually
  receives this, and one of the two session entry points has no event sink at all.
- [PDU constants & flag tables](pdu-constants.md) — `PDU_TYPE2_SAVE_SESSION_INFO` had been a
  constant nothing read.
- [Verification harness](verification-harness.md) — its `LogonWatch` reads the target and fields of the
  `rdp_logon_error` record `log_save_session_info` writes, to tell a desktop from a sign-in message;
  the capture hook that would produce this
  area's first fixture runs on the connect leg only.

## Known holes / open

- ~~The capture hook stops at session-active.~~ **Closed by #308**, which this area surfaced:
  `capture_session_chunk` now tees every session read, so a session-leg PDU can become a
  committable fixture without a hand-written drive loop. This area's fixture was teed by hand
  first and then **re-captured through the new hook** — same two frames, 625 + 661 bytes, and a
  third the hand-tee never saw because the capture is per process and spans the harness's own
  teardown reconnect.
- **A logon can produce one notification or two, and the difference is per *logon*, not per
  server state.** The #308 re-capture caught three 0x26 frames in one process: `Extended` +
  `LogonLong` for the test's own session, then `LogonLong` **alone** for the harness's teardown
  reconnect to the same `SessionId`. So whatever selects `Extended` is decided at logon time and
  is still unidentified.
- **Three of the five decoder arms have no server here — and one of them is unreachable by
  our own configuration, not by the server's choice.** 2.2.10.1.1 ties `INFOTYPE_LOGON_LONG` to
  the `LONG_CREDENTIALS_SUPPORTED` flag, and `capability.rs`'s `GeneralCapabilitySet` sets it,
  so **Logon Info V1 cannot arrive while this client advertises what it advertises**. That is
  [capture coverage follows what we advertise](../invariant/capture-coverage-follows-what-we-advertise.md)
  at its sharpest: the V1 arm is not waiting on a different server, it is waiting on a different
  capability set. **Plain Notify** and an undefined `infoType` are genuinely unobserved. All
  three rest on hand-built bodies and the two references.
- ~~**No auto-reconnect cookie for justrdp on this VM.**~~ **Closed by #306**: it was
  `AUTORECONNECT_SUPPORTED`, which justrdp did not advertise (`## Reference behaviour`).
- ~~**The cookie is decoded and nothing replays it.**~~ **Closed by #306.**
- **Whether the server checks our verifier is not observable on this VM.** Enforced NLA
  reattaches the session whatever the cookie holds. A Windows server that accepts TLS-only would
  show it; justrdp has a TLS-only path since #474 ([X.224 negotiation](x224-negotiation.md)), but
  no such Windows server is at hand. xrdp accepts TLS-only but issues no auto-reconnect cookie that
  has been seen. The verifier stands on the known answers and the FreeRDP cross-check instead.
- **No committed fixture of an `ARC_SC_PRIVATE_PACKET`.** The real bytes carry a live session
  credential; the cookie branch is still covered by hand-built bodies in `session_info.rs`.
- ~~**Set Keyboard Indicators (0x29) is still in the catch-all** (#305).~~ **Closed by #305**
  on the session leg. It lives in [Input & platform scancode tables](input-scancodes.md),
  next to the Synchronize event whose bits it shares. This VM has sent one to FreeRDP and none
  to justrdp.
- **`LogonErrorsInfo::notification_data` is polymorphic and typed as `u32`.** Which meaning it
  has is decided by the type, per 2.2.10.1.1.4.1.1: a session ID for all seven `LOGON_MSG_*`
  types, to be ignored for `ERROR_CODE_ACCESS_DENIED`, and a `LOGON_FAILED_*` code when the type
  is an NTSTATUS. `LogonErrorNotification::data_is_session_id` encodes that rule; the field
  itself stays raw. **#304 first shipped this rule wrong** — four types instead of seven, taken
  from the build plan and IronRDP without reading the section — and its test shared the model, so the
  two agreed. Corrected against the spec text, which is now the test's stated source.
