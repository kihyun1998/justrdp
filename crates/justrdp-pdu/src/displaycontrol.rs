//! Display Control virtual channel PDUs (MS-RDPEDISP) — client-initiated resize / monitor
//! layout, carried over the dynamic channel [`CHANNEL_NAME`]. The server speaks first with a
//! Caps PDU (its monitor-count and area limits); after that the **client** may send Monitor
//! Layout PDUs. The server never sends a Monitor Layout — a server-driven size change arrives
//! as Deactivation–Reactivation (or an EGFX reset), not on this channel (MS-RDPEDISP 1.3).
//!
//! [`DisplayControlPdu`] reads what a server sends and [`DisplayControlClientPdu`] what a client
//! sends; [`encode_caps`] writes the server's Caps PDU for a host's in-process test server
//! (ADR-0021 Amendment).

use crate::cursor::ReadCursor;
use crate::error::{DecodeError, EncodeError};

/// The dynamic channel name the server uses in its drdynvc Create Request.
pub const CHANNEL_NAME: &str = "Microsoft::Windows::RDS::DisplayControl";

/// `DISPLAYCONTROL_PDU_TYPE_CAPS` (server→client, MS-RDPEDISP 2.2.2.1).
pub const TYPE_CAPS: u32 = 0x0000_0005;
/// `DISPLAYCONTROL_PDU_TYPE_MONITOR_LAYOUT` (client→server, 2.2.2.2).
pub const TYPE_MONITOR_LAYOUT: u32 = 0x0000_0002;

/// `DISPLAYCONTROL_MONITOR_LAYOUT.Flags` — this monitor is the primary.
pub const MONITOR_PRIMARY: u32 = 0x0000_0001;

/// The smallest legal monitor width/height (MS-RDPEDISP 2.2.2.2.1).
pub const MIN_MONITOR_DIMENSION: u32 = 200;
/// The largest legal monitor width/height.
pub const MAX_MONITOR_DIMENSION: u32 = 8192;

/// The size of one `DISPLAYCONTROL_MONITOR_LAYOUT` entry on the wire (`MonitorLayoutSize`
/// MUST be 40 — 2.2.2.2).
const MONITOR_LAYOUT_SIZE: u32 = 40;

const MONITOR_LAYOUT_FIXED_SIZE: u32 = 16;

/// The server's Display Control capabilities (2.2.2.1). The total area of all monitors in a
/// Monitor Layout must not exceed `max_num_monitors × max_monitor_area_factor_a ×
/// max_monitor_area_factor_b` pixels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Caps {
    /// The maximum number of monitors the server supports.
    pub max_num_monitors: u32,
    /// First factor of the maximum total monitor area.
    pub max_monitor_area_factor_a: u32,
    /// Second factor of the maximum total monitor area.
    pub max_monitor_area_factor_b: u32,
}

impl Caps {
    /// The maximum total monitor area in pixels.
    ///
    /// The three factors are server-supplied `u32`s, so their product can reach
    /// `u32`³ ≈ 2^96 — well past `u64`. A hostile server advertising large factors
    /// must not overflow (a debug-build panic, or a silent release-build wrap) when
    /// the client validates a resize against this limit, so the product **saturates**
    /// at [`u64::MAX`]. Saturation is the right behaviour: an enormous advertised
    /// limit means "effectively unbounded", and the real per-monitor dimension caps
    /// (200–8192, MS-RDPEDISP 2.2.2.2.1) still gate the request.
    pub fn max_area(&self) -> u64 {
        u64::from(self.max_num_monitors)
            .saturating_mul(u64::from(self.max_monitor_area_factor_a))
            .saturating_mul(u64::from(self.max_monitor_area_factor_b))
    }
}

/// One server→client Display Control message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DisplayControlPdu {
    /// The server's limits; resize requests are valid only after this arrives.
    Caps(Caps),
    /// A type this client does not consume — well-formed-but-unknown, skipped upstream.
    Unknown {
        /// The header's `Type` field.
        pdu_type: u32,
    },
}

fn read_header(message: &[u8]) -> Result<(u32, ReadCursor<'_>), DecodeError> {
    let mut cur = ReadCursor::new(message, "DISPLAYCONTROL_HEADER");
    let pdu_type = cur.read_u32_le()?;
    let length = cur.read_u32_le()? as usize;
    if length < 8 || length > message.len() {
        return Err(DecodeError::InvalidField {
            field: "DISPLAYCONTROL_HEADER.Length",
            reason: "length does not cover the header or exceeds the message",
        });
    }
    Ok((
        pdu_type,
        ReadCursor::new(&message[8..length], "DISPLAYCONTROL_HEADER"),
    ))
}

impl DisplayControlPdu {
    /// Decode one complete (DVC-reassembled) Display Control message. Its body ends at the
    /// header's `Length`.
    pub fn decode(message: &[u8]) -> Result<Self, DecodeError> {
        let (pdu_type, mut cur) = read_header(message)?;
        match pdu_type {
            TYPE_CAPS => Ok(DisplayControlPdu::Caps(Caps {
                max_num_monitors: cur.read_u32_le()?,
                max_monitor_area_factor_a: cur.read_u32_le()?,
                max_monitor_area_factor_b: cur.read_u32_le()?,
            })),
            pdu_type => Ok(DisplayControlPdu::Unknown { pdu_type }),
        }
    }
}

/// One client→server Display Control message, for a host's test server (ADR-0021 Amendment).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DisplayControlClientPdu {
    /// A Monitor Layout PDU (2.2.2.2): the layout the client asks for. Every field is read
    /// verbatim; the range rules of 2.2.2.2.1 and the server's Caps limits are the reader's to
    /// apply.
    MonitorLayout(Vec<Monitor>),
    /// A type this decoder does not read.
    Unknown {
        /// The header's `Type` field.
        pdu_type: u32,
    },
}

impl DisplayControlClientPdu {
    /// Decode one complete (DVC-reassembled) Display Control message a client sent.
    ///
    /// Its body ends at the header's `Length`. A `MonitorLayoutSize` other than the 40 bytes
    /// 2.2.2.2 fixes is a typed error.
    pub fn decode(message: &[u8]) -> Result<Self, DecodeError> {
        let (pdu_type, mut cur) = read_header(message)?;
        if pdu_type != TYPE_MONITOR_LAYOUT {
            return Ok(Self::Unknown { pdu_type });
        }
        if cur.read_u32_le()? != MONITOR_LAYOUT_SIZE {
            return Err(DecodeError::InvalidField {
                field: "DISPLAYCONTROL_MONITOR_LAYOUT_PDU.MonitorLayoutSize",
                reason: "2.2.2.2 fixes it at 40",
            });
        }
        let count = cur.read_u32_le()? as usize;
        let mut monitors =
            Vec::with_capacity(count.min(cur.remaining() / MONITOR_LAYOUT_SIZE as usize));
        for _ in 0..count {
            monitors.push(Monitor {
                flags: cur.read_u32_le()?,
                left: cur.read_u32_le()? as i32,
                top: cur.read_u32_le()? as i32,
                width: cur.read_u32_le()?,
                height: cur.read_u32_le()?,
                physical_width: cur.read_u32_le()?,
                physical_height: cur.read_u32_le()?,
                orientation: cur.read_u32_le()?,
                desktop_scale_factor: cur.read_u32_le()?,
                device_scale_factor: cur.read_u32_le()?,
            });
        }
        Ok(Self::MonitorLayout(monitors))
    }
}

/// Encode the server's Caps PDU (server→client, 2.2.2.1).
pub fn encode_caps(caps: &Caps) -> Vec<u8> {
    let mut out = Vec::with_capacity(20);
    out.extend_from_slice(&TYPE_CAPS.to_le_bytes());
    out.extend_from_slice(&20u32.to_le_bytes());
    out.extend_from_slice(&caps.max_num_monitors.to_le_bytes());
    out.extend_from_slice(&caps.max_monitor_area_factor_a.to_le_bytes());
    out.extend_from_slice(&caps.max_monitor_area_factor_b.to_le_bytes());
    out
}

/// `DesktopScaleFactor` bounds (2.2.2.2.1): outside them the server ignores both scale factors.
pub const MIN_DESKTOP_SCALE_FACTOR: u32 = 100;
/// See [`MIN_DESKTOP_SCALE_FACTOR`].
pub const MAX_DESKTOP_SCALE_FACTOR: u32 = 500;

/// Whether the server reads `percent` as a `DesktopScaleFactor`: within
/// [`MIN_DESKTOP_SCALE_FACTOR`]–[`MAX_DESKTOP_SCALE_FACTOR`].
pub fn reads_desktop_scale_factor(percent: u32) -> bool {
    (MIN_DESKTOP_SCALE_FACTOR..=MAX_DESKTOP_SCALE_FACTOR).contains(&percent)
}

/// A monitor's `Orientation` (2.2.2.2.1): the four values the server does not ignore.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum Orientation {
    /// `ORIENTATION_LANDSCAPE` (0): not rotated.
    #[default]
    Landscape,
    /// `ORIENTATION_PORTRAIT` (90): rotated clockwise by 90 degrees.
    Portrait,
    /// `ORIENTATION_LANDSCAPE_FLIPPED` (180).
    LandscapeFlipped,
    /// `ORIENTATION_PORTRAIT_FLIPPED` (270).
    PortraitFlipped,
}

impl Orientation {
    /// The `Orientation` field value, in degrees.
    pub fn degrees(self) -> u32 {
        match self {
            Self::Landscape => 0,
            Self::Portrait => 90,
            Self::LandscapeFlipped => 180,
            Self::PortraitFlipped => 270,
        }
    }

    /// The orientation whose `Orientation` field value is `degrees`, or `None` for a value the
    /// server ignores.
    pub fn from_degrees(degrees: u32) -> Option<Self> {
        [
            Self::Landscape,
            Self::Portrait,
            Self::LandscapeFlipped,
            Self::PortraitFlipped,
        ]
        .into_iter()
        .find(|o| o.degrees() == degrees)
    }
}

/// A monitor's `DeviceScaleFactor` (2.2.2.2.1): the three values the server does not ignore.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum DeviceScaleFactor {
    /// 100 percent.
    #[default]
    Percent100,
    /// 140 percent.
    Percent140,
    /// 180 percent.
    Percent180,
}

impl DeviceScaleFactor {
    /// The `DeviceScaleFactor` field value, in percent.
    pub fn percent(self) -> u32 {
        match self {
            Self::Percent100 => 100,
            Self::Percent140 => 140,
            Self::Percent180 => 180,
        }
    }

    /// The factor whose `DeviceScaleFactor` field value is `percent`, or `None` for a value the
    /// server ignores.
    pub fn from_percent(percent: u32) -> Option<Self> {
        [Self::Percent100, Self::Percent140, Self::Percent180]
            .into_iter()
            .find(|f| f.percent() == percent)
    }
}

/// One `DISPLAYCONTROL_MONITOR_LAYOUT` entry (2.2.2.2.1). Every field reaches the wire
/// verbatim — range rules (even width, 200–8192 bounds, caps area) are the caller's policy,
/// enforced where the resize request is built.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Monitor {
    /// `Flags` ([`MONITOR_PRIMARY`]).
    pub flags: u32,
    /// X offset of the monitor in the session space.
    pub left: i32,
    /// Y offset of the monitor.
    pub top: i32,
    /// Monitor width in pixels (the spec requires an even value, 200–8192).
    pub width: u32,
    /// Monitor height in pixels (200–8192).
    pub height: u32,
    /// Physical width in millimetres (10–10000, ignored by the server otherwise).
    pub physical_width: u32,
    /// Physical height in millimetres.
    pub physical_height: u32,
    /// Orientation in degrees (0, 90, 180 or 270).
    pub orientation: u32,
    /// Desktop scale factor in percent (100–500).
    pub desktop_scale_factor: u32,
    /// Device scale factor in percent (100, 140 or 180).
    pub device_scale_factor: u32,
}

impl Monitor {
    /// A single primary monitor at the origin with neutral physical/scale metadata — the
    /// shape of a plain "resize the desktop" request.
    pub fn primary(width: u32, height: u32) -> Self {
        Self {
            flags: MONITOR_PRIMARY,
            left: 0,
            top: 0,
            width,
            height,
            physical_width: 0, // outside 10–10000: the server ignores it
            physical_height: 0,
            orientation: 0,
            desktop_scale_factor: 100,
            device_scale_factor: 100,
        }
    }
}

/// Encode a client→server Monitor Layout PDU (2.2.2.2) for `monitors`.
///
/// Refused with [`EncodeError::TooLong`] when `monitors` holds more than 107,374,181 entries,
/// the most whose PDU its 32-bit `Length` carries.
pub fn encode_monitor_layout(monitors: &[Monitor]) -> Result<Vec<u8>, EncodeError> {
    let (length, count) = monitor_layout_lengths(monitors.len())?;
    let mut out = Vec::with_capacity(length as usize);
    out.extend_from_slice(&TYPE_MONITOR_LAYOUT.to_le_bytes());
    out.extend_from_slice(&length.to_le_bytes());
    out.extend_from_slice(&MONITOR_LAYOUT_SIZE.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    for m in monitors {
        out.extend_from_slice(&m.flags.to_le_bytes());
        out.extend_from_slice(&m.left.to_le_bytes());
        out.extend_from_slice(&m.top.to_le_bytes());
        out.extend_from_slice(&m.width.to_le_bytes());
        out.extend_from_slice(&m.height.to_le_bytes());
        out.extend_from_slice(&m.physical_width.to_le_bytes());
        out.extend_from_slice(&m.physical_height.to_le_bytes());
        out.extend_from_slice(&m.orientation.to_le_bytes());
        out.extend_from_slice(&m.desktop_scale_factor.to_le_bytes());
        out.extend_from_slice(&m.device_scale_factor.to_le_bytes());
    }
    Ok(out)
}

const MAX_MONITOR_LAYOUT_COUNT: u32 = (u32::MAX - MONITOR_LAYOUT_FIXED_SIZE) / MONITOR_LAYOUT_SIZE;

fn monitor_layout_lengths(count: usize) -> Result<(u32, u32), EncodeError> {
    u32::try_from(count)
        .ok()
        .filter(|&count| count <= MAX_MONITOR_LAYOUT_COUNT)
        .map(|count| {
            (
                MONITOR_LAYOUT_FIXED_SIZE + count * MONITOR_LAYOUT_SIZE,
                count,
            )
        })
        .ok_or(EncodeError::TooLong {
            field: "DISPLAYCONTROL_MONITOR_LAYOUT_PDU.NumMonitors",
            len: count,
            max: MAX_MONITOR_LAYOUT_COUNT as usize,
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The wire values 2.2.2.2.1 gives each orientation and device scale factor.
    #[test]
    fn orientation_and_device_scale_carry_their_spec_values() {
        assert_eq!(
            [
                Orientation::Landscape,
                Orientation::Portrait,
                Orientation::LandscapeFlipped,
                Orientation::PortraitFlipped,
            ]
            .map(Orientation::degrees),
            [0, 90, 180, 270]
        );
        assert_eq!(
            [
                DeviceScaleFactor::Percent100,
                DeviceScaleFactor::Percent140,
                DeviceScaleFactor::Percent180,
            ]
            .map(DeviceScaleFactor::percent),
            [100, 140, 180]
        );
        assert_eq!(Orientation::default(), Orientation::Landscape);
        assert_eq!(DeviceScaleFactor::default(), DeviceScaleFactor::Percent100);
    }
    use proptest::prelude::*;

    proptest! {
        // ADR-0008 / issue #97 — the no-panic robustness property for a server-controlled PDU
        // parser, added with this module's fuzz target (#200). `DisplayControlPdu::decode` reads a
        // type/length header and then a server-declared *count* of monitor layout entries — the
        // arithmetic half of the untrusted-decode class (a count that multiplies into a size)
        // rather than the plain-length half. Malformed bytes must surface as a typed
        // `DecodeError`, never a panic / overflow / OOB. Reaching the end without unwinding IS the
        // assertion.
        #![proptest_config(ProptestConfig::with_cases(2048))]
        #[test]
        fn decode_never_panics_on_arbitrary_input(
            message in proptest::collection::vec(any::<u8>(), 0..=512),
        ) {
            let _ = DisplayControlPdu::decode(&message);
        }
    }

    fn arb_monitor() -> impl Strategy<Value = Monitor> {
        (any::<[u32; 8]>(), any::<i32>(), any::<i32>()).prop_map(|(v, left, top)| Monitor {
            flags: v[0],
            left,
            top,
            width: v[1],
            height: v[2],
            physical_width: v[3],
            physical_height: v[4],
            orientation: v[5],
            desktop_scale_factor: v[6],
            device_scale_factor: v[7],
        })
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(2048))]
        #[test]
        fn client_decode_never_panics_on_arbitrary_input(
            pdu_type in prop_oneof![4 => Just(TYPE_MONITOR_LAYOUT), 1 => any::<u32>()],
            length in prop_oneof![4 => Just(None), 1 => any::<u32>().prop_map(Some)],
            layout_size in prop_oneof![4 => Just(MONITOR_LAYOUT_SIZE), 1 => any::<u32>()],
            count in prop_oneof![4 => 0u32..4, 1 => any::<u32>()],
            tail in proptest::collection::vec(any::<u8>(), 0..=200),
        ) {
            let mut body = Vec::new();
            body.extend_from_slice(&layout_size.to_le_bytes());
            body.extend_from_slice(&count.to_le_bytes());
            body.extend_from_slice(&tail);
            let mut message = pdu_type.to_le_bytes().to_vec();
            let length = length.unwrap_or(8 + body.len() as u32);
            message.extend_from_slice(&length.to_le_bytes());
            message.extend_from_slice(&body);
            let _ = DisplayControlClientPdu::decode(&message);
            let _ = DisplayControlClientPdu::decode(&tail);
        }

        #[test]
        fn monitor_layout_round_trips(
            monitors in proptest::collection::vec(arb_monitor(), 0..=4),
        ) {
            let pdu = encode_monitor_layout(&monitors).unwrap();
            prop_assert_eq!(
                DisplayControlClientPdu::decode(&pdu).unwrap(),
                DisplayControlClientPdu::MonitorLayout(monitors)
            );
        }

        #[test]
        fn caps_round_trips(
            max_num_monitors in any::<u32>(),
            max_monitor_area_factor_a in any::<u32>(),
            max_monitor_area_factor_b in any::<u32>(),
        ) {
            let caps = Caps { max_num_monitors, max_monitor_area_factor_a, max_monitor_area_factor_b };
            prop_assert_eq!(DisplayControlPdu::decode(&encode_caps(&caps)).unwrap(), DisplayControlPdu::Caps(caps));
        }

        #[test]
        fn a_monitor_layout_whose_length_stops_short_of_its_monitors_is_refused(
            monitors in proptest::collection::vec(arb_monitor(), 1..=4),
            cut in any::<prop::sample::Index>(),
        ) {
            let mut pdu = encode_monitor_layout(&monitors).unwrap();
            let length = 8 + cut.index(pdu.len() - 8);
            pdu[4..8].copy_from_slice(&(length as u32).to_le_bytes());
            let refused = matches!(
                DisplayControlClientPdu::decode(&pdu),
                Err(DecodeError::NotEnoughBytes { .. })
            );
            prop_assert!(refused);
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(2048))]
        #[test]
        fn a_monitor_count_is_written_only_where_length_carries_it(
            count in prop_oneof![
                2 => 0usize..=4,
                2 => 107_374_170usize..=107_374_200,
                1 => any::<usize>(),
            ],
        ) {
            let lengths = monitor_layout_lengths(count);
            if count <= 107_374_181 {
                let length = 16 + 40 * count as u64;
                prop_assert_eq!(lengths, Ok((length as u32, count as u32)));
                prop_assert!(length <= u64::from(u32::MAX));
            } else {
                prop_assert_eq!(
                    lengths,
                    Err(EncodeError::TooLong {
                        field: "DISPLAYCONTROL_MONITOR_LAYOUT_PDU.NumMonitors",
                        len: count,
                        max: 107_374_181,
                    })
                );
            }
        }
    }

    #[test]
    fn a_monitor_layout_past_its_u32_length_is_refused() {
        assert_eq!(
            monitor_layout_lengths(107_374_181),
            Ok((4_294_967_256, 107_374_181))
        );
        for count in [107_374_182, usize::MAX] {
            assert_eq!(
                monitor_layout_lengths(count),
                Err(EncodeError::TooLong {
                    field: "DISPLAYCONTROL_MONITOR_LAYOUT_PDU.NumMonitors",
                    len: count,
                    max: 107_374_181,
                })
            );
        }
    }

    #[test]
    fn a_server_caps_whose_length_stops_short_of_its_fields_is_refused() {
        let mut pdu = encode_caps(&Caps {
            max_num_monitors: 16,
            max_monitor_area_factor_a: 8192,
            max_monitor_area_factor_b: 8192,
        });
        pdu[4..8].copy_from_slice(&8u32.to_le_bytes());
        assert!(matches!(
            DisplayControlPdu::decode(&pdu),
            Err(DecodeError::NotEnoughBytes { .. })
        ));
    }

    #[test]
    fn caps_wire_shape() {
        let caps = Caps {
            max_num_monitors: 1,
            max_monitor_area_factor_a: 3840,
            max_monitor_area_factor_b: 2160,
        };
        let mut expected = Vec::new();
        for v in [TYPE_CAPS, 20, 1, 3840, 2160] {
            expected.extend_from_slice(&v.to_le_bytes());
        }
        assert_eq!(encode_caps(&caps), expected);
    }

    #[test]
    fn a_monitor_layout_size_other_than_40_is_a_typed_error() {
        let mut pdu = encode_monitor_layout(&[Monitor::primary(1280, 1024)]).unwrap();
        pdu[8..12].copy_from_slice(&44u32.to_le_bytes());
        assert_eq!(
            DisplayControlClientPdu::decode(&pdu),
            Err(DecodeError::InvalidField {
                field: "DISPLAYCONTROL_MONITOR_LAYOUT_PDU.MonitorLayoutSize",
                reason: "2.2.2.2 fixes it at 40",
            })
        );
    }

    #[test]
    fn a_monitor_layout_counting_more_monitors_than_it_carries_is_a_typed_error() {
        let mut pdu = encode_monitor_layout(&[Monitor::primary(1280, 1024)]).unwrap();
        pdu[12..16].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(matches!(
            DisplayControlClientPdu::decode(&pdu),
            Err(DecodeError::NotEnoughBytes { .. })
        ));
    }

    #[test]
    fn a_client_message_of_another_type_is_surfaced_not_fatal() {
        assert_eq!(
            DisplayControlClientPdu::decode(&encode_caps(&Caps {
                max_num_monitors: 1,
                max_monitor_area_factor_a: 1,
                max_monitor_area_factor_b: 1,
            }))
            .unwrap(),
            DisplayControlClientPdu::Unknown {
                pdu_type: TYPE_CAPS
            }
        );
    }

    #[test]
    fn caps_pdu_decodes() {
        let mut pdu = Vec::new();
        pdu.extend_from_slice(&TYPE_CAPS.to_le_bytes());
        pdu.extend_from_slice(&20u32.to_le_bytes());
        for v in [1u32, 3840, 2160] {
            pdu.extend_from_slice(&v.to_le_bytes());
        }
        let DisplayControlPdu::Caps(caps) = DisplayControlPdu::decode(&pdu).unwrap() else {
            panic!("expected caps");
        };
        assert_eq!(caps.max_num_monitors, 1);
        assert_eq!(caps.max_area(), 3840 * 2160);
    }

    #[test]
    fn max_area_saturates_instead_of_overflowing() {
        // u32³ ≈ 2^96 overflows u64; a hostile server's caps must saturate, not
        // panic (debug) or wrap (release).
        let caps = Caps {
            max_num_monitors: u32::MAX,
            max_monitor_area_factor_a: u32::MAX,
            max_monitor_area_factor_b: u32::MAX,
        };
        assert_eq!(caps.max_area(), u64::MAX);
    }

    #[test]
    fn unknown_type_is_surfaced_not_fatal() {
        let mut pdu = Vec::new();
        pdu.extend_from_slice(&0x99u32.to_le_bytes());
        pdu.extend_from_slice(&8u32.to_le_bytes());
        assert_eq!(
            DisplayControlPdu::decode(&pdu).unwrap(),
            DisplayControlPdu::Unknown { pdu_type: 0x99 }
        );
    }

    #[test]
    fn bad_header_length_is_a_typed_error() {
        let mut pdu = Vec::new();
        pdu.extend_from_slice(&TYPE_CAPS.to_le_bytes());
        pdu.extend_from_slice(&200u32.to_le_bytes()); // longer than the message
        pdu.extend_from_slice(&[0; 12]);
        assert!(matches!(
            DisplayControlPdu::decode(&pdu).unwrap_err(),
            DecodeError::InvalidField { .. }
        ));
    }

    #[test]
    fn monitor_layout_wire_shape() {
        let pdu = encode_monitor_layout(&[Monitor::primary(1280, 1024)]).unwrap();
        assert_eq!(pdu.len(), 56); // 8 header + 8 + 40
        assert_eq!(&pdu[0..4], &TYPE_MONITOR_LAYOUT.to_le_bytes());
        assert_eq!(&pdu[4..8], &56u32.to_le_bytes());
        assert_eq!(&pdu[8..12], &40u32.to_le_bytes()); // MonitorLayoutSize
        assert_eq!(&pdu[12..16], &1u32.to_le_bytes()); // NumMonitors
        assert_eq!(&pdu[16..20], &MONITOR_PRIMARY.to_le_bytes());
        assert_eq!(&pdu[24..28], &0u32.to_le_bytes()); // top
        assert_eq!(&pdu[28..32], &1280u32.to_le_bytes());
        assert_eq!(&pdu[32..36], &1024u32.to_le_bytes());
        assert_eq!(&pdu[48..52], &100u32.to_le_bytes()); // desktop scale
    }
}
