# Input & platform scancode tables

## What it is

Turning host input into RDP input PDUs: mouse movement and buttons, and — the hard
half — keyboard events, which RDP expresses as **PC/AT scancodes with an extended
flag**, not as characters or platform key codes. So the library carries three
translation tables (Windows virtual-key, macOS keycode, Linux evdev), the multi-event
Pause sequence, and the toggle-key state a session must synchronise on — sent as the
Synchronize event, and heard back as the server's Set Keyboard Indicators PDU (0x29).

**This is a "nobody touches it, and it breaks silently" area.** A wrong row shows up
as *one key that does nothing* on *one platform*, and neither the test suite nor the
VM suite can see it.

## Governing decisions

**None.** No ADR is about input.

Adjacent but not governing: [ADR-0001](../../adr/0001-sans-io-state-machine-core.md)
puts the mapping in the core (it is a pure function, no I/O), and
[ADR-0002](../../adr/0002-dependency-boundary.md) explains why no platform keyboard
crate is pulled in — neither decides the mapping itself.

## Design model

- **The tables are the contract.** `scancode_from_windows_vk`,
  `scancode_from_macos_keycode` and `scancode_from_linux_evdev` are total functions
  returning `Option<Scancode>`; an unmapped key is `None`, never a guess.
- **Extended keys are a flag, not a different code** — the same scancode with
  `extended` set is a different physical key, and dropping the flag produces a key
  that "works but does the wrong thing".
- **Pause is not a key.** `pause_sequence()` returns four events; anything modelling
  it as one is wrong by construction.
- **A wheel rotation the field cannot carry is clamped** (#720). `WheelRotationMask` is a 9-bit
  two's complement number, so `InputEvent::Mouse::wheel_units` outside -256..=255 is written as the
  nearest of the two ends, on the fast path and the slow path alike. Before #720 the value wrapped:
  360 went out as 104, 256 as 0 and -300 as -44. **The clamp was the maintainer's call**
  (2026-12-24, #720's confirm stop); not taken were splitting the rotation into several events,
  keeping the wrap, and a separate issue. Shown with it: IronRDP master clamps in
  `ironrdp-input`, FreeRDP's Windows client does not check, and the session already clamps
  coordinates.
- **Toggle state is synchronised, not inferred.** `keyboard_toggle_flags()` is
  `cfg`-split per platform in the adapter — it reads real OS state, which is why it
  lives outside the core.
- **The server's lock state comes back as data, not as action** (#305). Set Keyboard
  Indicators decodes to `KeyboardIndicators` and surfaces as
  `SessionOutput::KeyboardIndicators` / `SessionEvent::KeyboardIndicators`; driving an LED,
  or showing a lock where the OS has none, is the host's. `ledFlags` stays a raw `u16`
  with the four `SYNC_*` accessors, because 2.2.8.2.1.1 says its bits are the Synchronize
  event's, and an undefined bit is passed through rather than dropped.
- **`unitId` is not decoded.** 2.2.8.2.1.1: *"This field SHOULD be ignored by the client"*.
  That is way #3 of [a decoded field with no reader](../invariant/a-decoded-field-with-no-reader-is-an-unstated-decision.md),
  taken on the spec's word. FreeRDP warns on a non-zero one and IronRDP never parses the
  body; neither acts on it. A truncated body (under 4 bytes) is a typed error, as in FreeRDP.
  **Not logged either — the maintainer's call** (#305): the plan first shown logged a
  non-zero `unitId` as FreeRDP does, which would have needed a field whose only reader is
  that record; the maintainer kept the skip. No real `unitId` has ever been observed.
- **Session leg only — the maintainer's call, not a derivation** (#305, 2026-09-22). The
  connect leg's finalization catch-all still skips 0x29. The alternative shown was carrying
  it across in `ActivationResult` the way #304 carries Save Session Info. What it was decided
  on: FreeRDP's handler returns `FALSE` below `CONNECTION_STATE_ACTIVE` and its finalization
  states route data PDUs into it, so a pre-Font-Map 0x29 fails FreeRDP's connect, which
  suggests servers do not send one. That was prior art, not a measurement. The one observed
  0x29 (FreeRDP's run) arrived about 16 s after session-active, so it says nothing about the
  connect leg either; the decision stays **untested** against a server that sends one there.

## Code

- `justrdp/src/input.rs` — `Scancode`, `scancode_from_windows_vk`,
  `scancode_from_macos_keycode`, `scancode_from_linux_evdev`, `pause_sequence`
- `justrdp-pdu/src/input.rs` — `InputEvent`, `encode_fastpath_input`,
  `encode_slowpath_input_body`, `KeyboardIndicators`, `SYNC_*`, `decode_fastpath_input` (#688)
- `justrdp-pdu/src/share.rs` — `PDU_TYPE2_SET_KEYBOARD_INDICATORS`
- `justrdp/src/session.rs` — `SessionOutput::KeyboardIndicators`
- `justrdp-tokio/src/lib.rs` — `keyboard_toggle_flags` (two `cfg` variants),
  `run_session_with_input`, `SessionCommand`, `SessionEvent::KeyboardIndicators`,
  `keyboard_indicators_probe_against_real_vm`
- Spec sections cited inline: `[MS-RDPBCGR]` 2.2.8.1.2.2.1, 2.2.8.2.1.1

## Reference behaviour

**The scancode tables: none.** No verified external-fact store — and for this territory
that is the single largest gap in the map: the three tables were derived once, and there
is no recorded comparison against FreeRDP's keyboard maps, which is the only artifact that
could settle a disputed row.

**Set Keyboard Indicators: this VM sends it, and not to justrdp's stimuli** (#305,
2026-09-22). Five justrdp runs, raw session and connect captures scanned for every `pduType2`:
0x26, 0x2F and the finalization replies are there, 0x29 never. The stimuli covered a client
Synchronize of none, Caps, and Scroll+Num+Caps, and Caps, Num and Scroll Lock each pressed
twice, with and without a focusing click first. **#305 first recorded that as "this server
never sends it", which was wrong**: one FreeRDP session against the same VM received
`Set Keyboard Indicators Data PDU (0x29), length: 22` — 18 bytes of Share Data header and the
4-byte body this decoder reads — once, while Caps Lock was pressed and the on-screen keyboard
used. Which of the two provoked it, and what justrdp does differently, is not established.
The procedure is in [Verification harness](verification-harness.md) §Reference behaviour. The layout rests on the spec and FreeRDP's handler agreeing (`unitId` u16 LE,
then `ledFlags` u16 LE), plus hand-built bodies. `keyboard_indicators_probe_against_real_vm`
re-runs the stimuli, prints any 0x29 it sees, and asserts only that the session survives —
advisory by the maintainer's call, made when no justrdp stimulus had produced a 0x29.

## Cross-cutting invariants

- [Untrusted decode never panics](../invariant/untrusted-decode-never-panics.md) —
  `KeyboardIndicators::decode` reads server bytes; its proptest and fuzz target are #354's.
- [A decoded field with no reader is an unstated decision](../invariant/a-decoded-field-with-no-reader-is-an-unstated-decision.md)
  — `unitId`, taken the third way out.
- [Capture coverage follows what we advertise](../invariant/capture-coverage-follows-what-we-advertise.md)
  — 0x29 reached FreeRDP and never justrdp on the same server.

## Blast radius

- [Session loop & PDU dispatch](session-loop-dispatch.md) — input is written through
  the session's byte output, interleaved with graphics traffic; and the Set Keyboard
  Indicators arm and its output live there.
- [Adapter drive loop](adapter-drive-loop.md) — owns `SessionCommand`, the input
  channel, and the platform toggle-flag read.
- [Capability exchange & activation](capability-exchange-activation.md) —
  `InputCapabilitySet` and the keyboard layout advertised at GCC decide how the
  server interprets what is sent.
- [PDU constants & flag tables](pdu-constants.md) — input event type codes and
  keyboard flags.

## Known holes / open

- **No table has ever been verified against a reference implementation.** They are
  the repo's clearest instance of "derived once, never checked".
- IME / dead keys / Unicode input are unbuilt; composing them is host input-device
  semantics (CLAUDE.md, "the host owns"). The server's IME Status PDU is skipped on purpose
  (#439; [Session loop & PDU dispatch](session-loop-dispatch.md), Reference behaviour). The
  Unicode path is a different PDU shape, not a table row.
- **Windows 11 24H2's console ignores Unicode keyboard events** (#529, measured 2026-10-22, with
  FreeRDP too); its Start search and the new Notepad take them. So text sent as Unicode is not
  a way to type into every Windows app.
- Multitouch and pen (epic #15), relative-mouse mode (a GCC early flag exists,
  `RELATIVE_MOUSE_INPUT`) are not implemented.
- Nothing tests the macOS or Linux tables on their own platform — the CI runner is
  Ubuntu and the maintainer's box is Windows.
- **`keyboard_toggle_flags()` is a stub off Windows.** The `#[cfg(windows)]` arm
  reads `GetKeyState`; the `#[cfg(not(windows))]` arm returns `0`, so on Linux/macOS
  hosts the initial Caps/Num/Scroll sync silently reports "no toggles set" and the
  server's modifier state starts out disagreeing with the host's. The doc-comment
  says a X11/evdev reader can replace it; nothing tracks that as work.
