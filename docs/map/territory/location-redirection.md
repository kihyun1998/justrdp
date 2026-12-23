# Location redirection

## What it is

The location channel (`[MS-RDPEL]`): the server opens the dynamic channel
`Microsoft::Windows::RDS::Location`, says it is ready and in which protocol version, the client
answers with its own, and from then on the client tells the server where the client device is.
`justrdp-pdu::location` holds the PDUs, and `justrdp::location::LocationRedirection` is a sans-IO
helper the host drives over the host dynamic channel seam (ADR-0018), as it drives the audio input
helper. #20.

## Governing decisions

- [ADR-0018](../../adr/0018-host-terminated-dynamic-channels.md) — the channel is a Host-terminated
  Dynamic Virtual Channel: the host registers the name and runs the helper.
- [ADR-0009](../../adr/0009-tolerant-negotiation-posture.md) — the receive posture; 3.1.5.1 asks
  for the tolerant side of it here: malformed and unexpected messages SHOULD be ignored.
- [ADR-0001](../../adr/0001-sans-io-state-machine-core.md) — finding the position, asking the
  user for consent and choosing when to send are the host's.

## Design model

- **Registering the channel name is the opt-in.** Until a host puts `CHANNEL_NAME` in
  `SessionConfig::dynamic_channels` the server's Create Request is refused and nothing is sent. A
  host that cannot supply a location should not register it (3.3.3).
- **Every update is a whole position**, a Base Location 3D PDU. The two delta PDUs (2.2.2.4,
  2.2.2.5) save bytes and add state; they are not built (#20).
- **Speed, heading, horizontal accuracy and source are one `Option`.** 2.2.2.3 makes the first
  three each require the field after it, and a reader tells which are present only by position, so
  a subset cannot be told from another one. FreeRDP's client also sends three fields or seven.
  **Derivation**, from 2.2.2.3. A device that knows its accuracy and not its speed or heading gives
  0 for those, which is what Windows reads when no details are sent (Reference behaviour); **the
  maintainer's call (2026-12-23)**.
- **A version 1 server is not sent the four, and that is not an error**: `update` leaves them out,
  and the host learns it beforehand from `LocationEvent::Ready`'s `takes_details`. FreeRDP's client
  drops them too. **Derivation.**
- **The version answered is 2.0 to a server at 2.0 or above and 1.0 to any other**, as FreeRDP's
  client does. A Client Ready PDU carries `flags` of zero, since the protocol defines no flag, and
  the server's `flags` are not read.
- **A message ends at its `pduLength`**, which counts the header. A length below the header or past
  the message is an error the helper logs and ignores; bytes past it are ignored, as Display Control
  does ([Virtual channels](virtual-channels.md)). The type is looked at before the length, the order
  3.1.5.1 gives. A second Server Ready PDU is unexpected, so it changes nothing: one helper serves
  one opening of the channel.
- **A number is rounded to the nearest its field can carry.** A `FOUR_BYTE_FLOAT` (2.2.1.2) is 26
  bits of digits and a power of ten up to 7. The encoder takes the largest power whose digits fit,
  then drops trailing zeros, so below 67.1 a number keeps six or seven decimals and a longitude
  above it keeps five, about a metre. FreeRDP truncates. **Derivation.**
- **What a field cannot carry is refused, not clamped**: a number that is not finite, a latitude
  outside ±90, a longitude outside ±180, a heading outside 0 to 360, a negative speed or accuracy or
  one above the field's 67,108,863, and an altitude above 29 bits. The spec states the encodings
  and no ranges for the values; the angles' ranges are what a latitude, a longitude and a heading
  mean. **Derivation.**
- **No position is printed.** `Debug` for `Position` and `PositionDetails` prints no value, a
  refusal names the field and not its value, and the helper logs versions and PDU types only. The
  channel layers log ids, names and lengths. The encoded message itself is not covered:
  `update` returns it as ordinary channel bytes, and `SessionCommand::DynamicChannelData`, which
  carries them, prints them in its `Debug` as for every channel, so a host that logs either logs
  the position.

## Code

- `crates/justrdp-pdu/src/location.rs` — `CHANNEL_NAME`, `ServerPdu`, `Position`,
  `PositionDetails`, `LocationSource`, `encode_client_ready`, `encode_base_location3d`
- `crates/justrdp/src/location.rs` — `LocationRedirection`, `LocationEvent`, `LocationError`
- `crates/justrdp-tokio/src/lib.rs` —
  `the_hosts_position_is_where_windows_says_the_session_is_on_the_real_vm`, `LOCATION_PROBE`,
  `probe_session`
- `fuzz/fuzz_targets/location.rs` — the PDU parser, and the helper over split input
- Spec sections cited inline: `[MS-RDPEL]` 2.1, 2.2.1.1–2.2.2.3, 3.1.5.1, 3.3.3

## Reference behaviour

**Measured against the Windows 11 Enterprise evaluation VM (#20, 2026-12-23)**:

- **The server opens the channel at logon**, within about three seconds of the `drdynvc` capability
  exchange, and sends Server Ready at version 2.0 at once: in 10 of 10 sessions that registered it, 3
  of them with location turned off on the VM. So `LocationEvent::Ready` does not say that an
  application in the session may read the position.
- **What the host sends is what an application reads.** `GeoCoordinateWatcher`, the .NET location
  API Microsoft's redirection guide checks with, returned every coordinate as the field carried it:

  | sent | read | decimals on the wire |
  |---|---|---|
  | -48.8767, -123.3933 | the same | 4, 4 |
  | -48.876667, -123.393333 | -48.876667, -123.39333 | 6, 5 |
  | 1.3521768, 6.7108863 | the same | 7, 7 |

  It read 1234 m, heading 270 and accuracy 25 m for exactly those, and 1.49999653333333 m/s for 1.5
  (`the_hosts_position_is_where_windows_says_the_session_is_on_the_real_vm`). 1.5 × 1.94384 ×
  1852 ÷ 3600 is that number, so Windows converting to knots and back with a rounded factor is the
  likely cause (inferred); the test allows 1e-5 m/s for it. The test's position is the oceanic pole
  of inaccessibility, which no lookup of the VM's address gives.
- **A position without details reads as speed 0, heading 0 and accuracy 10,000 m** (one run), not
  as unknown.
- **With location off on the VM the API says `NoData;Denied`**, and the session goes on as usual.
  Which settings it takes is in [Verification harness](verification-harness.md).

Windows Server 2019 is not among the products the spec lists (Appendix A: Windows 11, Windows
Server 2022 23H2, Windows Server 2025), so the main VM cannot prove this channel.

## Cross-cutting invariants

- [Untrusted decode never panics](../invariant/untrusted-decode-never-panics.md) — the server's
  messages are untrusted; `ServerPdu::decode` has a proptest and a fuzz target that drives the
  helper too (#20).

## Blast radius

- [Virtual channels](virtual-channels.md) — the host dynamic channel seam this rides on.
- [Verification harness](verification-harness.md) — the live proof runs on the Windows 11 VM, and
  needs location turned on there.

## Known holes / open

- **A second update in one session is unmeasured**: the live test sends one position, right after
  the channel is ready.
- **A version 1 server is unmeasured.** The only server measured speaks 2.0.
- **The delta PDUs are not built** (2.2.2.4, 2.2.2.5).
