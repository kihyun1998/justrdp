//! Input Event PDUs (MS-RDPBCGR 2.2.8) — keyboard and mouse events, client → server.
//!
//! One [`InputEvent`] value encodes into either transport:
//!
//! - **Fast-path** (`TS_FP_INPUT_PDU`, 2.2.8.1.2): the compact form servers prefer; sent when
//!   the server's Input capability set advertised `INPUT_FLAG_FASTPATH_INPUT` /
//!   `INPUT_FLAG_FASTPATH_INPUT2` ([`encode_fastpath_input`]).
//! - **Slow-path** (`TS_INPUT_PDU_DATA`, 2.2.8.1.1.3): the Share Data PDU body
//!   (`pduType2` = [`crate::share::PDU_TYPE2_INPUT`]) used as the fallback
//!   ([`encode_slowpath_input_body`]).
//!
//! And the one server → client keyboard PDU, [`KeyboardIndicators`] (2.2.8.2.1.1), whose
//! `ledFlags` use the same bits as the Synchronize event's `toggleFlags`.
//!
//! A host's test server reads the fast-path form a client sends with [`decode_fastpath_input`]
//! (ADR-0021's 2026-12-09 amendment).

use crate::DecodeError;
use crate::cursor::ReadCursor;
use crate::{fastpath, per};

/// `pointerFlags`: the wheel rotation is negative (toward the user).
pub const PTRFLAGS_WHEEL_NEGATIVE: u16 = 0x0100;
/// `pointerFlags`: a vertical wheel rotation (the low 9 bits carry the amount).
pub const PTRFLAGS_WHEEL: u16 = 0x0200;
/// `pointerFlags`: a horizontal wheel rotation.
pub const PTRFLAGS_HWHEEL: u16 = 0x0400;
/// `pointerFlags`: pointer moved to (x, y).
pub const PTRFLAGS_MOVE: u16 = 0x0800;
/// `pointerFlags`: left button.
pub const PTRFLAGS_BUTTON1: u16 = 0x1000;
/// `pointerFlags`: right button.
pub const PTRFLAGS_BUTTON2: u16 = 0x2000;
/// `pointerFlags`: middle button / wheel button.
pub const PTRFLAGS_BUTTON3: u16 = 0x4000;
/// `pointerFlags`: button down (absent = button released).
pub const PTRFLAGS_DOWN: u16 = 0x8000;

/// `pointerFlags` (extended mouse event): first extended button (XBUTTON1).
pub const PTRXFLAGS_BUTTON1: u16 = 0x0001;
/// `pointerFlags` (extended mouse event): second extended button (XBUTTON2).
pub const PTRXFLAGS_BUTTON2: u16 = 0x0002;
/// `pointerFlags` (extended mouse event): button down.
pub const PTRXFLAGS_DOWN: u16 = 0x8000;

/// Sync toggle flag: Scroll Lock is on.
pub const SYNC_SCROLL_LOCK: u8 = 0x01;
/// Sync toggle flag: Num Lock is on.
pub const SYNC_NUM_LOCK: u8 = 0x02;
/// Sync toggle flag: Caps Lock is on.
pub const SYNC_CAPS_LOCK: u8 = 0x04;
/// Sync toggle flag: Kana Lock is on.
pub const SYNC_KANA_LOCK: u8 = 0x08;

/// Set Keyboard Indicators PDU Data (`TS_SET_KEYBOARD_INDICATORS_PDU`, `[MS-RDPBCGR]`
/// 2.2.8.2.1.1) — the server's view of the keyboard locks, the Share Data body of
/// [`crate::share::PDU_TYPE2_SET_KEYBOARD_INDICATORS`].
///
/// `unitId` is not decoded: the spec says the client SHOULD ignore it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyboardIndicators {
    /// `ledFlags` as sent: the `SYNC_*` bits for the locks that are on. Bits the spec does not
    /// define are kept.
    pub led_flags: u16,
}

impl KeyboardIndicators {
    /// Decode the Share Data body.
    pub fn decode(cur: &mut ReadCursor<'_>) -> Result<Self, DecodeError> {
        cur.read_u16_le()?; // unitId
        let led_flags = cur.read_u16_le()?;
        Ok(Self { led_flags })
    }

    fn is_set(self, bit: u8) -> bool {
        self.led_flags & u16::from(bit) != 0
    }

    /// Scroll Lock is on ([`SYNC_SCROLL_LOCK`]).
    pub fn scroll_lock(self) -> bool {
        self.is_set(SYNC_SCROLL_LOCK)
    }

    /// Num Lock is on ([`SYNC_NUM_LOCK`]).
    pub fn num_lock(self) -> bool {
        self.is_set(SYNC_NUM_LOCK)
    }

    /// Caps Lock is on ([`SYNC_CAPS_LOCK`]).
    pub fn caps_lock(self) -> bool {
        self.is_set(SYNC_CAPS_LOCK)
    }

    /// Kana Lock is on ([`SYNC_KANA_LOCK`]).
    pub fn kana_lock(self) -> bool {
        self.is_set(SYNC_KANA_LOCK)
    }
}

// Fast-path eventCode values (the high 3 bits of the event header byte).
const FP_EVENT_SCANCODE: u8 = 0;
const FP_EVENT_MOUSE: u8 = 1;
const FP_EVENT_MOUSEX: u8 = 2;
const FP_EVENT_SYNC: u8 = 3;
const FP_EVENT_UNICODE: u8 = 4;

const FP_EVENT_FLAGS_MASK: u8 = 0x1F;

const PTRFLAGS_WHEEL_ROTATION_MASK: u16 = 0x01FF;

// Fast-path keyboard eventFlags (the low 5 bits of the event header byte).
const FP_KBDFLAGS_RELEASE: u8 = 0x01;
const FP_KBDFLAGS_EXTENDED: u8 = 0x02;
const FP_KBDFLAGS_EXTENDED1: u8 = 0x04;

// Slow-path messageType values (TS_INPUT_EVENT, 2.2.8.1.1.3.1.1).
const INPUT_EVENT_SYNC: u16 = 0x0000;
const INPUT_EVENT_SCANCODE: u16 = 0x0004;
const INPUT_EVENT_UNICODE: u16 = 0x0005;
const INPUT_EVENT_MOUSE: u16 = 0x8001;
const INPUT_EVENT_MOUSEX: u16 = 0x8002;

// Slow-path keyboardFlags (TS_KEYBOARD_EVENT). The fast-path flags are a compressed form of
// these; only the release/extended semantics exist in both.
const KBDFLAGS_EXTENDED: u16 = 0x0100;
const KBDFLAGS_EXTENDED1: u16 = 0x0200;
const KBDFLAGS_RELEASE: u16 = 0x8000;

/// One client input event, transport-agnostic. The same value encodes into the fast-path or
/// slow-path wire form; the session machine picks the transport from what the server's Input
/// capability set advertised.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputEvent {
    /// A keyboard key transition, as a **set-1 scancode** (TS_FP_KEYBOARD_EVENT /
    /// TS_KEYBOARD_EVENT).
    ScanCode {
        /// The set-1 make code (the `E0`/`E1` prefix is carried by the flags, not the code).
        code: u8,
        /// Key released (`true`) or pressed (`false`).
        release: bool,
        /// The scancode carries the `E0` extended prefix (navigation cluster, right-side
        /// modifiers, numpad Enter / divide, Windows keys).
        extended: bool,
        /// The scancode carries the `E1` prefix (the Pause key sequence).
        extended1: bool,
    },
    /// A Unicode text event (TS_FP_UNICODE_KEYBOARD_EVENT) — one UTF-16 code unit, for hosts
    /// that deliver text rather than key positions. Requires `INPUT_FLAG_UNICODE` from the
    /// server; the session drops it otherwise.
    Unicode {
        /// The UTF-16 code unit.
        code_unit: u16,
        /// Key released (`true`) or pressed (`false`).
        release: bool,
    },
    /// Keyboard toggle-state synchronization (TS_FP_SYNC_EVENT / TS_SYNC_EVENT): sent on
    /// session start and whenever a lock LED changes host-side.
    Sync {
        /// `SYNC_*` bits for the locks currently on.
        toggle_flags: u8,
    },
    /// A mouse move / button / vertical-or-horizontal wheel event (TS_FP_POINTER_EVENT /
    /// TS_POINTER_EVENT), in absolute desktop coordinates. A horizontal-wheel event
    /// ([`PTRFLAGS_HWHEEL`]) requires `INPUT_FLAG_MOUSE_HWHEEL` from the server; the session
    /// drops it otherwise.
    Mouse {
        /// `PTRFLAGS_*` bits (move/buttons/wheel selectors).
        flags: u16,
        /// Signed wheel rotation, written as the 9-bit two's complement `WheelRotationMask` of
        /// the wire flags, whose sign bit is [`PTRFLAGS_WHEEL_NEGATIVE`]. A value outside
        /// -256..=255, the range nine bits carry, is clamped to it. Ignored unless a wheel flag
        /// is set.
        wheel_units: i16,
        /// Absolute x in desktop coordinates.
        x: u16,
        /// Absolute y in desktop coordinates.
        y: u16,
    },
    /// An extended mouse-button event (TS_FP_POINTERX_EVENT / TS_POINTERX_EVENT): the
    /// XBUTTON1/XBUTTON2 side buttons. Requires `INPUT_FLAG_MOUSEX` from the server; the
    /// session drops it otherwise.
    MouseX {
        /// `PTRXFLAGS_*` bits.
        flags: u16,
        /// Absolute x in desktop coordinates.
        x: u16,
        /// Absolute y in desktop coordinates.
        y: u16,
    },
}

impl InputEvent {
    /// The on-wire `pointerFlags` of a mouse event: caller flags plus the wheel rotation,
    /// clamped to what the low 9 bits carry.
    fn mouse_wire_flags(flags: u16, wheel_units: i16) -> u16 {
        if flags & (PTRFLAGS_WHEEL | PTRFLAGS_HWHEEL) == 0 {
            return flags;
        }
        flags | wheel_units.clamp(-256, 255) as u16 & PTRFLAGS_WHEEL_ROTATION_MASK
    }

    /// Append the fast-path form (event header byte + payload).
    fn encode_fastpath(&self, out: &mut Vec<u8>) {
        match *self {
            InputEvent::ScanCode {
                code,
                release,
                extended,
                extended1,
            } => {
                let mut flags = 0u8;
                if release {
                    flags |= FP_KBDFLAGS_RELEASE;
                }
                if extended {
                    flags |= FP_KBDFLAGS_EXTENDED;
                }
                if extended1 {
                    flags |= FP_KBDFLAGS_EXTENDED1;
                }
                out.push(flags | FP_EVENT_SCANCODE << 5);
                out.push(code);
            }
            InputEvent::Unicode { code_unit, release } => {
                let flags = if release { FP_KBDFLAGS_RELEASE } else { 0 };
                out.push(flags | FP_EVENT_UNICODE << 5);
                out.extend_from_slice(&code_unit.to_le_bytes());
            }
            InputEvent::Sync { toggle_flags } => {
                out.push(toggle_flags & FP_EVENT_FLAGS_MASK | FP_EVENT_SYNC << 5);
            }
            InputEvent::Mouse {
                flags,
                wheel_units,
                x,
                y,
            } => {
                out.push(FP_EVENT_MOUSE << 5);
                out.extend_from_slice(&Self::mouse_wire_flags(flags, wheel_units).to_le_bytes());
                out.extend_from_slice(&x.to_le_bytes());
                out.extend_from_slice(&y.to_le_bytes());
            }
            InputEvent::MouseX { flags, x, y } => {
                out.push(FP_EVENT_MOUSEX << 5);
                out.extend_from_slice(&flags.to_le_bytes());
                out.extend_from_slice(&x.to_le_bytes());
                out.extend_from_slice(&y.to_le_bytes());
            }
        }
    }

    fn decode_fastpath(cur: &mut ReadCursor<'_>) -> Result<Self, DecodeError> {
        let header = cur.read_u8()?;
        let flags = header & FP_EVENT_FLAGS_MASK;
        let release = flags & FP_KBDFLAGS_RELEASE != 0;
        match header >> 5 {
            FP_EVENT_SCANCODE => Ok(InputEvent::ScanCode {
                code: cur.read_u8()?,
                release,
                extended: flags & FP_KBDFLAGS_EXTENDED != 0,
                extended1: flags & FP_KBDFLAGS_EXTENDED1 != 0,
            }),
            FP_EVENT_UNICODE => Ok(InputEvent::Unicode {
                code_unit: cur.read_u16_le()?,
                release,
            }),
            FP_EVENT_SYNC => Ok(InputEvent::Sync {
                toggle_flags: flags,
            }),
            FP_EVENT_MOUSE => {
                let wire = cur.read_u16_le()?;
                let (flags, wheel_units) = if wire & (PTRFLAGS_WHEEL | PTRFLAGS_HWHEEL) != 0 {
                    let rotation = (wire & PTRFLAGS_WHEEL_ROTATION_MASK) as i16;
                    let wheel_units = if wire & PTRFLAGS_WHEEL_NEGATIVE != 0 {
                        rotation - 0x200
                    } else {
                        rotation
                    };
                    (wire & !PTRFLAGS_WHEEL_ROTATION_MASK, wheel_units)
                } else {
                    (wire, 0)
                };
                Ok(InputEvent::Mouse {
                    flags,
                    wheel_units,
                    x: cur.read_u16_le()?,
                    y: cur.read_u16_le()?,
                })
            }
            FP_EVENT_MOUSEX => Ok(InputEvent::MouseX {
                flags: cur.read_u16_le()?,
                x: cur.read_u16_le()?,
                y: cur.read_u16_le()?,
            }),
            _ => Err(DecodeError::InvalidField {
                field: "TS_FP_INPUT_EVENT.eventCode",
                reason: "an event InputEvent does not carry",
            }),
        }
    }

    /// Append the slow-path form (eventTime + messageType + body). `eventTime` is always 0 —
    /// the field is ignored by servers (MS-RDPBCGR 2.2.8.1.1.3.1.1).
    fn encode_slowpath(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&0u32.to_le_bytes()); // eventTime
        match *self {
            InputEvent::ScanCode {
                code,
                release,
                extended,
                extended1,
            } => {
                let mut flags = 0u16;
                if release {
                    flags |= KBDFLAGS_RELEASE;
                }
                if extended {
                    flags |= KBDFLAGS_EXTENDED;
                }
                if extended1 {
                    flags |= KBDFLAGS_EXTENDED1;
                }
                out.extend_from_slice(&INPUT_EVENT_SCANCODE.to_le_bytes());
                out.extend_from_slice(&flags.to_le_bytes());
                out.extend_from_slice(&u16::from(code).to_le_bytes());
                out.extend_from_slice(&0u16.to_le_bytes()); // pad2Octets
            }
            InputEvent::Unicode { code_unit, release } => {
                let flags = if release { KBDFLAGS_RELEASE } else { 0 };
                out.extend_from_slice(&INPUT_EVENT_UNICODE.to_le_bytes());
                out.extend_from_slice(&flags.to_le_bytes());
                out.extend_from_slice(&code_unit.to_le_bytes());
                out.extend_from_slice(&0u16.to_le_bytes()); // pad2Octets
            }
            InputEvent::Sync { toggle_flags } => {
                out.extend_from_slice(&INPUT_EVENT_SYNC.to_le_bytes());
                out.extend_from_slice(&0u16.to_le_bytes()); // pad2Octets
                out.extend_from_slice(&u32::from(toggle_flags).to_le_bytes());
            }
            InputEvent::Mouse {
                flags,
                wheel_units,
                x,
                y,
            } => {
                out.extend_from_slice(&INPUT_EVENT_MOUSE.to_le_bytes());
                out.extend_from_slice(&Self::mouse_wire_flags(flags, wheel_units).to_le_bytes());
                out.extend_from_slice(&x.to_le_bytes());
                out.extend_from_slice(&y.to_le_bytes());
            }
            InputEvent::MouseX { flags, x, y } => {
                out.extend_from_slice(&INPUT_EVENT_MOUSEX.to_le_bytes());
                out.extend_from_slice(&flags.to_le_bytes());
                out.extend_from_slice(&x.to_le_bytes());
                out.extend_from_slice(&y.to_le_bytes());
            }
        }
    }
}

/// Encode one complete fast-path input PDU (`TS_FP_INPUT_PDU`) around 1–255 events.
///
/// The `fpInputHeader` byte packs `action` (low 2 bits, always 0), `numEvents` (4 bits — when
/// the count exceeds 15 the field is 0 and an explicit count byte follows the length), and
/// `flags` (high 2 bits — always 0 under TLS transport security; the encryption flags belong
/// to legacy RDP security). The length field covers the whole PDU and uses the same 7-bit /
/// high-bit-continuation form as fast-path output.
///
/// # Panics
///
/// If `events` is empty or holds more than 255 events — the per-PDU bounds of the wire format.
/// Callers batching larger streams split them first (the session machine does).
pub fn encode_fastpath_input(events: &[InputEvent]) -> Vec<u8> {
    let count = match u8::try_from(events.len()) {
        Ok(count @ 1..) => count,
        Ok(0) | Err(_) => panic!(
            "a fast-path input PDU carries 1-255 events, got {}",
            events.len()
        ),
    };
    let mut body = Vec::new();
    for event in events {
        event.encode_fastpath(&mut body);
    }
    let (header_events, explicit_count) = if count <= 15 {
        (count, None)
    } else {
        (0, Some(count))
    };
    let extra = usize::from(explicit_count.is_some());
    // The length field covers the entire PDU including itself; adding the second length byte
    // can only grow the total, never shrink it back under the one-byte boundary.
    let mut total = 2 + extra + body.len();
    if total > 0x7F {
        total += 1;
    }
    let mut out = Vec::with_capacity(total);
    out.push(header_events << 2); // action 0 | numEvents | flags 0
    per::write_length(&mut out, "TS_FP_INPUT_PDU.length", total)
        .expect("255 events of at most 7 bytes are at most 1789 bytes");
    if let Some(count) = explicit_count {
        out.push(count);
    }
    out.extend_from_slice(&body);
    out
}

/// Decode one complete fast-path input PDU (`TS_FP_INPUT_PDU`, 2.2.8.1.2) into its events, the
/// pair of [`encode_fastpath_input`].
///
/// The PDU's length field must equal `frame.len()` and the events must fill it exactly; a host
/// frames the stream with [`crate::fastpath::frame_len`] first. A mouse event's `pointerFlags`
/// give their low nine bits to [`InputEvent::Mouse::wheel_units`] when [`PTRFLAGS_WHEEL`] or
/// [`PTRFLAGS_HWHEEL`] is set, and keep them otherwise. Keyboard flag bits [`InputEvent`] has no
/// field for are dropped.
///
/// # Errors
///
/// [`DecodeError::InvalidField`] for a header whose `action` is not fast-path, for an encrypted
/// PDU (`flags` set: Standard RDP Security, which this decoder does not read), for a length that
/// is not the frame's, for bytes after the last event, and for an event [`InputEvent`] does not
/// carry (the relative mouse and QoE timestamp events, and the undefined code 7);
/// [`DecodeError::NotEnoughBytes`] for a truncated frame.
pub fn decode_fastpath_input(frame: &[u8]) -> Result<Vec<InputEvent>, DecodeError> {
    let mut cur = ReadCursor::new(frame, "fast-path input pdu");
    let header = cur.read_u8()?;
    if !fastpath::is_fastpath(header) {
        return Err(DecodeError::InvalidField {
            field: "fpInputHeader.action",
            reason: "not a fast-path PDU",
        });
    }
    if header & 0xC0 != 0 {
        return Err(DecodeError::InvalidField {
            field: "fpInputHeader.flags",
            reason: "encrypted fast-path input",
        });
    }
    if fastpath::read_length(&mut cur)? != frame.len() {
        return Err(DecodeError::InvalidField {
            field: "TS_FP_INPUT_PDU.length",
            reason: "not the length of the frame",
        });
    }
    let count = match header >> 2 & 0x0F {
        0 => cur.read_u8()?,
        n => n,
    };
    let events = (0..count)
        .map(|_| InputEvent::decode_fastpath(&mut cur))
        .collect::<Result<Vec<_>, _>>()?;
    if cur.remaining() != 0 {
        return Err(DecodeError::InvalidField {
            field: "TS_FP_INPUT_PDU.fpInputEvents",
            reason: "bytes after the last event",
        });
    }
    Ok(events)
}

/// Encode the body of a slow-path Input Event PDU (`TS_INPUT_PDU_DATA` after its Share Data
/// header): `numEvents`, padding, then the events. Wrap it with
/// [`crate::share::encode_share_data`] under [`crate::share::PDU_TYPE2_INPUT`].
///
/// # Panics
///
/// If `events` is empty or holds more than 65535 events (the `numEvents` field width).
pub fn encode_slowpath_input_body(events: &[InputEvent]) -> Vec<u8> {
    let count = match u16::try_from(events.len()) {
        Ok(count @ 1..) => count,
        Ok(0) | Err(_) => panic!(
            "a slow-path input PDU carries 1-65535 events, got {}",
            events.len()
        ),
    };
    let mut out = Vec::new();
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // pad2Octets
    for event in events {
        event.encode_slowpath(&mut out);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn arb_event() -> impl Strategy<Value = InputEvent> {
        let wheel = prop_oneof![Just(0u16), Just(PTRFLAGS_WHEEL), Just(PTRFLAGS_HWHEEL)];
        prop_oneof![
            (any::<u8>(), any::<bool>(), any::<bool>(), any::<bool>()).prop_map(
                |(code, release, extended, extended1)| InputEvent::ScanCode {
                    code,
                    release,
                    extended,
                    extended1,
                }
            ),
            (any::<u16>(), any::<bool>())
                .prop_map(|(code_unit, release)| InputEvent::Unicode { code_unit, release }),
            (0u8..=0x1F).prop_map(|toggle_flags| InputEvent::Sync { toggle_flags }),
            (
                any::<u16>(),
                wheel,
                -256i16..=255,
                any::<u16>(),
                any::<u16>()
            )
                .prop_map(|(flags, wheel, units, x, y)| InputEvent::Mouse {
                    flags: flags & 0xF800 | wheel,
                    wheel_units: if wheel == 0 { 0 } else { units },
                    x,
                    y,
                }),
            (any::<u16>(), any::<u16>(), any::<u16>())
                .prop_map(|(flags, x, y)| InputEvent::MouseX { flags, x, y }),
        ]
    }

    fn fastpath_event_bytes() -> impl Strategy<Value = Vec<u8>> {
        (
            prop_oneof![4 => 0u8..=4, 1 => 5u8..=7],
            any::<u8>(),
            proptest::collection::vec(any::<u8>(), 0..=6),
        )
            .prop_map(|(code, flags, payload)| {
                let mut out = vec![code << 5 | flags & FP_EVENT_FLAGS_MASK];
                out.extend_from_slice(&payload);
                out
            })
    }

    proptest! {
        // ADR-0008: the no-panic property for the one server-to-client keyboard PDU.
        #![proptest_config(ProptestConfig::with_cases(2048))]
        #[test]
        fn keyboard_indicators_decode_never_panics_on_arbitrary_input(
            data in proptest::collection::vec(any::<u8>(), 0..=8),
        ) {
            let _ = KeyboardIndicators::decode(&mut crate::cursor::ReadCursor::new(
                &data,
                "proptest keyboard indicators",
            ));
        }

        #[test]
        fn decode_fastpath_input_never_panics_on_arbitrary_input(
            header in prop_oneof![3 => (0u8..=0x0F).prop_map(|n| n << 2), 1 => any::<u8>()],
            count in any::<u8>(),
            events in proptest::collection::vec(fastpath_event_bytes(), 0..=20),
            length in prop_oneof![3 => Just(None), 1 => any::<u16>().prop_map(Some)],
            truncate_to in prop_oneof![9 => Just(usize::MAX), 1 => 0usize..=8],
            raw in proptest::collection::vec(any::<u8>(), 0..=64),
        ) {
            let mut body = Vec::new();
            if header >> 2 & 0x0F == 0 {
                body.push(count);
            }
            body.extend(events.concat());
            let short = 2 + body.len();
            let total = length.map_or(if short <= 0x7F { short } else { short + 1 }, usize::from);
            let mut frame = vec![header];
            if total <= 0x7F {
                frame.push(total as u8);
            } else {
                frame.push(0x80 | (total >> 8 & 0x7F) as u8);
                frame.push(total as u8);
            }
            frame.extend_from_slice(&body);
            frame.truncate(truncate_to);
            let _ = decode_fastpath_input(&frame);
            let _ = decode_fastpath_input(&raw);
        }

        #[test]
        fn fastpath_input_round_trips(events in proptest::collection::vec(arb_event(), 1..=40)) {
            let pdu = encode_fastpath_input(&events);
            prop_assert_eq!(decode_fastpath_input(&pdu).unwrap(), events);
        }

        #[test]
        fn a_fastpath_wheel_rotation_reads_back_as_the_nearest_the_field_carries(
            wheel_units in any::<i16>(),
        ) {
            let pdu = encode_fastpath_input(&[wheel(PTRFLAGS_WHEEL, wheel_units)]);
            prop_assert_eq!(
                decode_fastpath_input(&pdu).unwrap(),
                [wheel(PTRFLAGS_WHEEL, wheel_units.clamp(-256, 255))]
            );
        }
    }

    fn wheel(flags: u16, wheel_units: i16) -> InputEvent {
        InputEvent::Mouse {
            flags,
            wheel_units,
            x: 10,
            y: 20,
        }
    }

    #[test]
    fn a_wheel_rotation_past_its_nine_bits_is_clamped_on_both_transports() {
        for (wheel_units, rotation) in [
            (255, 0x00FF),
            (256, 0x00FF),
            (360, 0x00FF),
            (i16::MAX, 0x00FF),
            (-256, 0x0100),
            (-257, 0x0100),
            (-300, 0x0100),
            (i16::MIN, 0x0100),
        ] {
            for flag in [PTRFLAGS_WHEEL, PTRFLAGS_HWHEEL] {
                let event = [wheel(flag, wheel_units)];
                let expected = (flag | rotation).to_le_bytes();
                let fast = encode_fastpath_input(&event);
                assert_eq!(fast[3..5], expected, "fast-path {wheel_units}");
                let slow = encode_slowpath_input_body(&event);
                assert_eq!(slow[10..12], expected, "slow-path {wheel_units}");
            }
        }
    }

    #[test]
    fn a_fastpath_wheel_rotation_reads_back_as_signed_units() {
        let wheel_back_120 = [0x04, 0x09, 0x20, 0x88, 0x03, 0x0A, 0x00, 0x14, 0x00];
        assert_eq!(
            decode_fastpath_input(&wheel_back_120).unwrap(),
            [InputEvent::Mouse {
                flags: PTRFLAGS_WHEEL,
                wheel_units: -120,
                x: 10,
                y: 20,
            }]
        );
        let no_wheel_flag = [0x04, 0x09, 0x20, 0x88, 0x91, 0x0A, 0x00, 0x14, 0x00];
        assert_eq!(
            decode_fastpath_input(&no_wheel_flag).unwrap(),
            [InputEvent::Mouse {
                flags: 0x9188,
                wheel_units: 0,
                x: 10,
                y: 20,
            }]
        );
    }

    #[test]
    fn a_fastpath_input_pdu_over_15_events_reads_its_explicit_count() {
        let (header_without_count, length, count) = (0x00, 35, 16);
        let mut pdu = vec![header_without_count, length, count];
        for _ in 0..16 {
            pdu.extend_from_slice(&[0x01, 0x1E]);
        }
        let events = decode_fastpath_input(&pdu).unwrap();
        assert_eq!(events.len(), 16);
        assert!(events.iter().all(|e| *e
            == InputEvent::ScanCode {
                code: 0x1E,
                release: true,
                extended: false,
                extended1: false,
            }));
    }

    #[test]
    fn a_fastpath_input_pdu_the_decoder_cannot_read_is_a_typed_error() {
        let invalid = |pdu: &[u8]| match decode_fastpath_input(pdu) {
            Err(DecodeError::InvalidField { field, .. }) => field,
            other => panic!("{pdu:02X?} decoded as {other:?}"),
        };
        let one_scancode = [0x04, 0x04, 0x00, 0x1E];
        assert!(decode_fastpath_input(&one_scancode).is_ok());
        assert_eq!(invalid(&[0x07, 0x04, 0x00, 0x1E]), "fpInputHeader.action");
        assert_eq!(invalid(&[0x84, 0x04, 0x00, 0x1E]), "fpInputHeader.flags");
        assert_eq!(invalid(&[0x04, 0x05, 0x00, 0x1E]), "TS_FP_INPUT_PDU.length");
        assert_eq!(
            invalid(&[0x04, 0x05, 0x00, 0x1E, 0x00]),
            "TS_FP_INPUT_PDU.fpInputEvents"
        );
        let relative_mouse = [0x04, 0x07, 0xA0, 0x00, 0x00, 0x00, 0x00];
        assert_eq!(invalid(&relative_mouse), "TS_FP_INPUT_EVENT.eventCode");
        assert!(matches!(
            decode_fastpath_input(&[0x08, 0x04, 0x00, 0x1E]),
            Err(DecodeError::NotEnoughBytes { .. })
        ));
    }

    #[test]
    fn fastpath_scancode_press_and_release() {
        let pdu = encode_fastpath_input(&[
            InputEvent::ScanCode {
                code: 0x1E,
                release: false,
                extended: false,
                extended1: false,
            },
            InputEvent::ScanCode {
                code: 0x1E,
                release: true,
                extended: false,
                extended1: false,
            },
        ]);
        // header: action 0, numEvents 2 → 0x08; length 6; events: (0x00,0x1E), (0x01,0x1E).
        assert_eq!(pdu, vec![0x08, 0x06, 0x00, 0x1E, 0x01, 0x1E]);
    }

    #[test]
    fn fastpath_extended_scancode_sets_the_e0_flag() {
        let pdu = encode_fastpath_input(&[InputEvent::ScanCode {
            code: 0x4B, // Left arrow
            release: false,
            extended: true,
            extended1: false,
        }]);
        assert_eq!(pdu[2], 0x02); // eventCode 0, EXTENDED flag
        assert_eq!(pdu[3], 0x4B);
    }

    #[test]
    fn fastpath_sync_event_carries_toggles_in_the_header() {
        let pdu = encode_fastpath_input(&[InputEvent::Sync {
            toggle_flags: SYNC_NUM_LOCK | SYNC_CAPS_LOCK,
        }]);
        // eventCode 3 << 5 | 0x06.
        assert_eq!(pdu, vec![0x04, 0x03, 0x66]);
    }

    #[test]
    fn wheel_units_without_a_wheel_flag_stay_off_the_wire() {
        let pdu = encode_fastpath_input(&[InputEvent::Mouse {
            flags: PTRFLAGS_MOVE,
            wheel_units: 5,
            x: 10,
            y: 20,
        }]);
        assert_eq!(u16::from_le_bytes([pdu[3], pdu[4]]), PTRFLAGS_MOVE);
        assert_eq!(
            decode_fastpath_input(&pdu).unwrap(),
            [InputEvent::Mouse {
                flags: PTRFLAGS_MOVE,
                wheel_units: 0,
                x: 10,
                y: 20,
            }]
        );
    }

    #[test]
    fn fastpath_mouse_event_folds_wheel_units_into_the_flags() {
        let pdu = encode_fastpath_input(&[InputEvent::Mouse {
            flags: PTRFLAGS_WHEEL,
            wheel_units: -120,
            x: 10,
            y: 20,
        }]);
        assert_eq!(pdu[2], FP_EVENT_MOUSE << 5);
        let flags = u16::from_le_bytes([pdu[3], pdu[4]]);
        // WHEEL | WHEEL_NEGATIVE | (-120 truncated to a byte).
        assert_eq!(flags, PTRFLAGS_WHEEL | PTRFLAGS_WHEEL_NEGATIVE | 0x88);
        assert_eq!(u16::from_le_bytes([pdu[5], pdu[6]]), 10);
        assert_eq!(u16::from_le_bytes([pdu[7], pdu[8]]), 20);
    }

    #[test]
    fn fastpath_over_15_events_uses_the_explicit_count_byte() {
        let events = vec![
            InputEvent::ScanCode {
                code: 0x1E,
                release: false,
                extended: false,
                extended1: false,
            };
            16
        ];
        let pdu = encode_fastpath_input(&events);
        // numEvents field 0 → explicit byte after the length.
        assert_eq!(pdu[0], 0x00);
        assert_eq!(pdu[1] as usize, pdu.len());
        assert_eq!(pdu[2], 16);
        assert_eq!(pdu.len(), 3 + 16 * 2);
    }

    #[test]
    fn fastpath_long_pdu_uses_the_two_byte_length() {
        // 255 mouse events × 7 bytes ≈ 1788 bytes — over the 0x7F one-byte boundary.
        let events = vec![
            InputEvent::Mouse {
                flags: PTRFLAGS_MOVE,
                wheel_units: 0,
                x: 1,
                y: 2,
            };
            255
        ];
        let pdu = encode_fastpath_input(&events);
        assert_eq!(pdu[0], 0x00);
        assert!(pdu[1] & 0x80 != 0);
        let length = (usize::from(pdu[1] & 0x7F)) << 8 | usize::from(pdu[2]);
        assert_eq!(length, pdu.len());
        assert_eq!(pdu[3], 255);
        assert_eq!(pdu.len(), 4 + 255 * 7);
    }

    #[test]
    fn slowpath_body_layout() {
        let body = encode_slowpath_input_body(&[
            InputEvent::Sync {
                toggle_flags: SYNC_SCROLL_LOCK,
            },
            InputEvent::ScanCode {
                code: 0x10,
                release: true,
                extended: true,
                extended1: false,
            },
            InputEvent::Mouse {
                flags: PTRFLAGS_BUTTON1 | PTRFLAGS_DOWN,
                wheel_units: 0,
                x: 7,
                y: 9,
            },
        ]);
        // numEvents 3 + pad.
        assert_eq!(&body[..4], &[3, 0, 0, 0]);
        // Sync: time 0, type 0, pad, toggleFlags u32.
        assert_eq!(&body[4..16], &[0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0]);
        // ScanCode: time 0, type 4, flags RELEASE|EXTENDED, key 0x10, pad.
        assert_eq!(
            &body[16..28],
            &[0, 0, 0, 0, 4, 0, 0x00, 0x81, 0x10, 0, 0, 0]
        );
        // Mouse: time 0, type 0x8001, flags, x, y.
        assert_eq!(
            &body[28..40],
            &[0, 0, 0, 0, 0x01, 0x80, 0x00, 0x90, 7, 0, 9, 0]
        );
    }

    #[test]
    #[should_panic(expected = "1-255 events")]
    fn fastpath_rejects_an_empty_batch() {
        encode_fastpath_input(&[]);
    }

    #[test]
    #[should_panic(expected = "1-255 events, got 256")]
    fn fastpath_rejects_a_batch_past_its_count() {
        encode_fastpath_input(&vec![InputEvent::Sync { toggle_flags: 0 }; 256]);
    }

    #[test]
    #[should_panic(expected = "1-65535 events, got 0")]
    fn slowpath_rejects_an_empty_batch() {
        encode_slowpath_input_body(&[]);
    }

    #[test]
    #[should_panic(expected = "1-65535 events, got 65536")]
    fn slowpath_rejects_a_batch_past_its_count() {
        encode_slowpath_input_body(&vec![InputEvent::Sync { toggle_flags: 0 }; 65536]);
    }

    fn indicators(body: &[u8]) -> Result<KeyboardIndicators, crate::DecodeError> {
        KeyboardIndicators::decode(&mut crate::cursor::ReadCursor::new(body, "test"))
    }

    fn locks(k: KeyboardIndicators) -> [bool; 4] {
        [k.scroll_lock(), k.num_lock(), k.caps_lock(), k.kana_lock()]
    }

    #[test]
    fn each_indicator_bit_alone_lights_only_its_lock() {
        for (bit, want) in [
            (SYNC_SCROLL_LOCK, [true, false, false, false]),
            (SYNC_NUM_LOCK, [false, true, false, false]),
            (SYNC_CAPS_LOCK, [false, false, true, false]),
            (SYNC_KANA_LOCK, [false, false, false, true]),
        ] {
            let k = indicators(&[0, 0, bit, 0]).expect("a 4-byte body decodes");
            assert_eq!(k.led_flags, u16::from(bit));
            assert_eq!(locks(k), want, "ledFlags {bit:#06x}");
        }
    }

    #[test]
    fn indicator_bits_combine() {
        let k = indicators(&[0, 0, SYNC_NUM_LOCK | SYNC_CAPS_LOCK, 0]).unwrap();
        assert_eq!(locks(k), [false, true, true, false]);
        let k = indicators(&[0, 0, 0x0F, 0]).unwrap();
        assert_eq!(locks(k), [true; 4]);
        let k = indicators(&[0, 0, 0, 0]).unwrap();
        assert_eq!(locks(k), [false; 4]);
    }

    #[test]
    fn a_nonzero_unit_id_is_ignored() {
        // 2.2.8.2.1.1: the client SHOULD ignore unitId.
        let k = indicators(&[0x34, 0x12, SYNC_CAPS_LOCK, 0]).expect("unitId is not checked");
        assert_eq!(k, KeyboardIndicators { led_flags: 0x0004 });
    }

    #[test]
    fn undefined_led_bits_pass_through() {
        let k = indicators(&[0, 0, 0x01, 0x80]).unwrap();
        assert_eq!(k.led_flags, 0x8001);
        assert_eq!(locks(k), [true, false, false, false]);
    }

    #[test]
    fn a_truncated_indicators_body_is_a_typed_error() {
        assert!(indicators(&[0, 0, 4]).is_err());
        assert!(indicators(&[0]).is_err());
    }
}
