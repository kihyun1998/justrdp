//! The host's **Monitor Layout** (`GLOSSARY.md`): the monitors the server is asked to see, one of
//! them primary. A single-monitor session has a layout of one.
//!
//! At the connect ([`crate::ConnectConfig::monitor_layout`]) the layout gives the Client Core
//! Data its desktop size, the **Virtual Desktop** that encloses every monitor, and its DPI tail,
//! the primary monitor's physical size, orientation and scale (`[MS-RDPBCGR]` 2.2.1.3.2). A layout
//! of more than one monitor also gives the Client Monitor Data and Client Monitor Extended Data
//! (2.2.1.3.6, 2.2.1.3.10). A layout whose primary is not at the origin is moved so it is, every
//! monitor by the same offset, as 2.2.1.3.6.1 requires and FreeRDP's
//! `gcc_write_client_monitor_data` does; a layout that cannot be given one meaning, or one of
//! several monitors whose Virtual Desktop the session's framebuffer could not hold, is refused
//! with a [`MonitorLayoutError`] before anything is sent.
//!
//! A resize ([`crate::SessionStateMachine::request_resize`]) sends every monitor in one Display
//! Control Monitor Layout PDU (`[MS-RDPEDISP]` 2.2.2.2). It moves a layout and refuses one with no
//! single meaning by the same rules, and refuses more than the connect does, each as a
//! [`crate::ResizeError`]: a monitor outside 200–8192 pixels a side, and monitors that overlap or
//! stand apart, which the server would ignore without an answer (3.1.5.2).
//!
//! The layout the server applied comes back as a [`ServerMonitorLayout`], where each monitor is in
//! the Virtual Desktop.

use crate::framebuffer::MAX_DESKTOP_DIM;
use justrdp_pdu::displaycontrol::{self, DeviceScaleFactor, Orientation};
use justrdp_pdu::gcc;

/// One monitor of a [`MonitorLayout`]: its rectangle, in the host's coordinates, and the
/// attributes the server scales and rotates it by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Monitor {
    /// The left edge. Any origin: the connect and a resize move the layout so the primary's
    /// top-left corner is (0, 0).
    pub left: i32,
    /// The top edge.
    pub top: i32,
    /// The width in pixels.
    pub width: u32,
    /// The height in pixels.
    pub height: u32,
    /// Whether this is the primary monitor; a layout has exactly one.
    pub primary: bool,
    /// The physical width in millimetres. The server ignores both dimensions when either is
    /// outside 10–10000, so 0 says "unknown".
    pub physical_width: u32,
    /// The physical height in millimetres.
    pub physical_height: u32,
    /// The orientation.
    pub orientation: Orientation,
    /// The desktop scale factor in percent, 100–500.
    pub desktop_scale_factor: u32,
    /// The device scale factor.
    pub device_scale_factor: DeviceScaleFactor,
}

impl Monitor {
    /// A monitor at (`left`, `top`) of `width` × `height` pixels, not primary, at 100 percent,
    /// not rotated, of unknown physical size.
    pub fn new(left: i32, top: i32, width: u32, height: u32) -> Self {
        Self {
            left,
            top,
            width,
            height,
            primary: false,
            physical_width: 0,
            physical_height: 0,
            orientation: Orientation::Landscape,
            desktop_scale_factor: displaycontrol::MIN_DESKTOP_SCALE_FACTOR,
            device_scale_factor: DeviceScaleFactor::Percent100,
        }
    }

    /// The same monitor, made the primary one.
    pub fn as_primary(self) -> Self {
        Self {
            primary: true,
            ..self
        }
    }

    /// The same monitor with these scale factors.
    pub fn with_scale(
        self,
        desktop_scale_factor: u32,
        device_scale_factor: DeviceScaleFactor,
    ) -> Self {
        Self {
            desktop_scale_factor,
            device_scale_factor,
            ..self
        }
    }

    /// The same monitor with this orientation.
    pub fn with_orientation(self, orientation: Orientation) -> Self {
        Self {
            orientation,
            ..self
        }
    }

    /// The same monitor with this physical size, in millimetres.
    pub fn with_physical_size(self, width: u32, height: u32) -> Self {
        Self {
            physical_width: width,
            physical_height: height,
            ..self
        }
    }

    fn dpi(&self) -> Option<gcc::DesktopDpi> {
        let neutral = self.attributes() == Monitor::new(0, 0, 0, 0).attributes();
        (!neutral).then(|| gcc::DesktopDpi {
            physical_width: self.physical_width,
            physical_height: self.physical_height,
            orientation: Some(gcc::DesktopOrientation {
                #[expect(
                    clippy::cast_possible_truncation,
                    reason = "an orientation is at most 270 degrees"
                )]
                degrees: self.orientation.degrees() as u16,
                scale: Some(gcc::DesktopScale {
                    desktop_scale_factor: self.desktop_scale_factor,
                    device_scale_factor: self.device_scale_factor.percent(),
                }),
            }),
        })
    }

    fn attributes(&self) -> gcc::MonitorAttributes {
        gcc::MonitorAttributes {
            physical_width: self.physical_width,
            physical_height: self.physical_height,
            orientation: self.orientation.degrees(),
            desktop_scale_factor: self.desktop_scale_factor,
            device_scale_factor: self.device_scale_factor.percent(),
        }
    }
}

/// The host's monitors, in the order the server is told them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MonitorLayout {
    /// The monitors, at most [`gcc::MAX_MONITORS`], exactly one of them primary.
    pub monitors: Vec<Monitor>,
}

impl MonitorLayout {
    /// A layout of `monitors`.
    pub fn new(monitors: Vec<Monitor>) -> Self {
        Self { monitors }
    }

    /// A layout of one primary monitor of `width` × `height` pixels at 100 percent, not
    /// rotated, of unknown physical size: the connect sends the Client Core Data with that
    /// desktop size, no DPI tail and no monitor block. A resize to it drops the scale a session
    /// was connected at, back to 100 percent.
    pub fn single(width: u32, height: u32) -> Self {
        Self::new(vec![Monitor::new(0, 0, width, height).as_primary()])
    }
}

/// One monitor of a [`ServerMonitorLayout`]: its rectangle in the Virtual Desktop, in the
/// coordinates of a [`crate::FrameUpdate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServerMonitor {
    /// The left edge.
    pub x: u16,
    /// The top edge.
    pub y: u16,
    /// The width in pixels, at least 1.
    pub width: u16,
    /// The height in pixels, at least 1.
    pub height: u16,
    /// Whether the server marks this monitor as the primary one.
    pub primary: bool,
}

/// The Monitor Layout the server applied: where each monitor's picture is in the Virtual Desktop.
/// It can differ from the [`MonitorLayout`] the host asked for. Every monitor lies inside the
/// Virtual Desktop.
///
/// It holds for the size of the Virtual Desktop it came with. A server need not send a new one when
/// that size changes, and one that does not fit is dropped; so a host that gets a
/// [`crate::FrameUpdate`] of a framebuffer of another size, with no new layout before it, has no
/// layout, and drops the last one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerMonitorLayout {
    /// The monitors, in the server's order; never empty.
    pub monitors: Vec<ServerMonitor>,
}

impl ServerMonitorLayout {
    pub(crate) fn place(
        source: &'static str,
        monitors: &[gcc::MonitorDef],
        desktop_size: (u16, u16),
    ) -> Option<Self> {
        let count = monitors.len();
        let left = monitors.iter().map(|m| m.left).min();
        let top = monitors.iter().map(|m| m.top).min();
        let (Some(left), Some(top)) = (left, top) else {
            tracing::debug!(
                target: "rdp_monitor_layout",
                source,
                "a Monitor Layout of no monitor, dropped"
            );
            return None;
        };
        let placed: Result<Vec<_>, _> = monitors
            .iter()
            .map(|m| {
                let across = span(m.left, m.right, left, desktop_size.0);
                let down = span(m.top, m.bottom, top, desktop_size.1);
                let (Some((x, width)), Some((y, height))) = (across, down) else {
                    return Err(m);
                };
                Ok(ServerMonitor {
                    x,
                    y,
                    width,
                    height,
                    primary: m.flags.contains(gcc::MonitorFlags::PRIMARY),
                })
            })
            .collect();
        match placed {
            Ok(monitors) => {
                tracing::debug!(
                    target: "rdp_monitor_layout",
                    source,
                    count,
                    first = ?&monitors[..count.min(gcc::MAX_MONITORS)],
                    "the server's Monitor Layout"
                );
                Some(Self { monitors })
            }
            Err(misfit) => {
                tracing::warn!(
                    target: "rdp_monitor_layout",
                    source,
                    count,
                    ?misfit,
                    left,
                    top,
                    ?desktop_size,
                    "a Monitor Layout that does not fit the Virtual Desktop, dropped"
                );
                None
            }
        }
    }
}

fn span(first: i32, last: i32, origin: i32, size: u16) -> Option<(u16, u16)> {
    let start = i64::from(first) - i64::from(origin);
    let end = i64::from(last) - i64::from(origin) + 1;
    let place = (u16::try_from(start).ok()?, u16::try_from(end - start).ok()?);
    (start < end && end <= i64::from(size)).then_some(place)
}

/// The smallest Virtual Desktop width and height a layout of more than one monitor may span
/// (`[MS-RDPBCGR]` 2.2.1.3.6).
pub const MIN_VIRTUAL_DESKTOP_DIM: u32 = 200;

/// Why a [`MonitorLayout`] cannot be sent: each is a layout the server would refuse, one with no
/// single meaning, or one of several monitors whose Virtual Desktop the session's framebuffer could
/// not hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MonitorLayoutError {
    /// No monitor is primary, or the layout is empty.
    NoPrimary,
    /// More than one monitor is primary.
    SeveralPrimaries,
    /// More than [`gcc::MAX_MONITORS`] monitors.
    TooManyMonitors {
        /// How many the layout holds.
        count: usize,
    },
    /// A monitor with no width or no height.
    EmptyMonitor {
        /// Its position in the layout.
        index: usize,
    },
    /// A desktop scale factor outside 100–500, which the server ignores along with the device
    /// factor (`[MS-RDPBCGR]` 2.2.1.3.2, 2.2.1.3.10.1).
    DesktopScaleFactor {
        /// The monitor's position in the layout.
        index: usize,
        /// The refused factor.
        value: u32,
    },
    /// The Virtual Desktop is wider or taller than `maximum`: [`MAX_DESKTOP_DIM`], the most the
    /// session's framebuffer holds. For one monitor at the connect it is 65535 instead, the most
    /// the Client Core Data carries, since a server clamps that size to its own maximum
    /// (`[MS-RDPBCGR]` 3.3.5.3.3).
    VirtualDesktopTooLarge {
        /// Its width.
        width: u64,
        /// Its height.
        height: u64,
        /// The most either may be.
        maximum: u32,
    },
    /// The Virtual Desktop of a layout of more than one monitor is narrower or shorter than
    /// [`MIN_VIRTUAL_DESKTOP_DIM`].
    VirtualDesktopTooSmall {
        /// Its width.
        width: u64,
        /// Its height.
        height: u64,
    },
}

impl core::fmt::Display for MonitorLayoutError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NoPrimary => write!(f, "no monitor is primary"),
            Self::SeveralPrimaries => write!(f, "more than one monitor is primary"),
            Self::TooManyMonitors { count } => write!(
                f,
                "{count} monitors, past the {} the Client Monitor Data carries",
                gcc::MAX_MONITORS
            ),
            Self::EmptyMonitor { index } => write!(f, "monitor {index} has no width or height"),
            Self::DesktopScaleFactor { index, value } => write!(
                f,
                "monitor {index}'s desktop scale factor {value}% is outside 100–500"
            ),
            Self::VirtualDesktopTooLarge {
                width,
                height,
                maximum,
            } => write!(
                f,
                "the Virtual Desktop is {width}x{height}, past {maximum} pixels a side"
            ),
            Self::VirtualDesktopTooSmall { width, height } => write!(
                f,
                "the Virtual Desktop is {width}x{height}, under {MIN_VIRTUAL_DESKTOP_DIM} pixels \
                 a side"
            ),
        }
    }
}

impl core::error::Error for MonitorLayoutError {}

/// Why a [`crate::SessionStateMachine::request_resize`] call was refused (the session itself is
/// unaffected — the host may retry).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResizeError {
    /// The drdynvc channel was not granted, the server has not created the Display Control
    /// channel, or its caps have not arrived yet (wait for
    /// [`crate::SessionOutput::DisplayControlReady`]).
    NotReady,
    /// The layout has no single meaning or is one the server would refuse, by the rules
    /// [`crate::ConnectConfig::monitor_layout`] is held to, its Virtual Desktop held to
    /// [`crate::framebuffer::MAX_DESKTOP_DIM`] a side.
    MonitorLayout(MonitorLayoutError),
    /// A monitor is outside the 200–8192 pixels a side `[MS-RDPEDISP]` 2.2.2.2.1 allows.
    MonitorSize {
        /// Its position in the layout.
        index: usize,
        /// Its width, rounded down to even.
        width: u32,
        /// Its height.
        height: u32,
    },
    /// Two monitors overlap once odd widths are rounded down, a layout the server ignores without
    /// an answer (`[MS-RDPEDISP]` 3.1.5.2).
    MonitorsOverlap {
        /// The position in the layout of one of them.
        first: usize,
        /// The position of the other, the later one.
        second: usize,
    },
    /// A monitor of several shares no edge with another, not even one pixel of it. The server
    /// ignores such a layout without an answer (`[MS-RDPEDISP]` 3.1.5.2). 3.1.5.2 also allows
    /// monitors that touch at a single point, which Windows Server 2019 ignores as well, so that
    /// is refused too.
    MonitorApart {
        /// Its position in the layout.
        index: usize,
    },
    /// Two monitors share an edge in the host's layout and no longer do once odd widths are
    /// rounded down, which leaves a gap the host did not ask for.
    RoundedApart {
        /// The position in the layout of one of them.
        first: usize,
        /// The position of the other, the later one.
        second: usize,
    },
    /// More monitors than the server's Display Control Caps take (`MaxNumMonitors`,
    /// `[MS-RDPEDISP]` 2.2.2.1).
    TooManyMonitors {
        /// How many the layout holds.
        count: usize,
        /// The most the server takes.
        maximum: u32,
    },
    /// The monitors' total area is past what the server's Display Control Caps allow
    /// (`[MS-RDPEDISP]` 2.2.2.1).
    AreaTooLarge {
        /// The total area, in pixels.
        area: u64,
        /// The most the server takes, in pixels.
        maximum: u64,
    },
}

impl core::fmt::Display for ResizeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            ResizeError::NotReady => {
                write!(f, "Display Control is not ready (no channel or caps yet)")
            }
            ResizeError::MonitorLayout(error) => write!(f, "the Monitor Layout: {error}"),
            ResizeError::MonitorSize {
                index,
                width,
                height,
            } => write!(
                f,
                "monitor {index} is {width}x{height}, outside 200–8192 pixels a side \
                 (MS-RDPEDISP 2.2.2.2.1)"
            ),
            ResizeError::MonitorsOverlap { first, second } => write!(
                f,
                "monitors {first} and {second} overlap (MS-RDPEDISP 3.1.5.2)"
            ),
            ResizeError::MonitorApart { index } => write!(
                f,
                "monitor {index} shares no edge with another (MS-RDPEDISP 3.1.5.2)"
            ),
            ResizeError::RoundedApart { first, second } => write!(
                f,
                "monitors {first} and {second} share no edge once their odd widths are rounded \
                 down to even (MS-RDPEDISP 2.2.2.2.1)"
            ),
            ResizeError::TooManyMonitors { count, maximum } => write!(
                f,
                "{count} monitors, past the {maximum} the server's Display Control caps allow"
            ),
            ResizeError::AreaTooLarge { area, maximum } => write!(
                f,
                "a total monitor area of {area} pixels, past the {maximum} the server's Display \
                 Control caps allow"
            ),
        }
    }
}

impl core::error::Error for ResizeError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ConnectLayout {
    pub(crate) desktop_size: (u16, u16),
    pub(crate) dpi: Option<gcc::DesktopDpi>,
    pub(crate) blocks: Option<(gcc::ClientMonitorData, gcc::ClientMonitorExtendedData)>,
}

pub(crate) struct ResizeLayout {
    pub(crate) width: u64,
    pub(crate) height: u64,
    pub(crate) monitors: Vec<displaycontrol::Monitor>,
}

impl MonitorLayout {
    pub(crate) fn check(&self) -> Result<(), MonitorLayoutError> {
        self.for_connect().map(drop)
    }

    pub(crate) fn for_connect(&self) -> Result<ConnectLayout, MonitorLayoutError> {
        let placed = self.place(self.connect_maximum())?;
        Ok(ConnectLayout {
            #[expect(
                clippy::cast_possible_truncation,
                reason = "place refuses a side past connect_maximum, at most 65535"
            )]
            desktop_size: (placed.width as u16, placed.height as u16),
            dpi: placed.primary.dpi(),
            blocks: (self.monitors.len() > 1).then(|| placed.blocks()),
        })
    }

    pub(crate) fn for_resize(
        &self,
        caps: displaycontrol::Caps,
    ) -> Result<ResizeLayout, ResizeError> {
        let even = self.with_even_widths();
        let range = displaycontrol::MIN_MONITOR_DIMENSION..=displaycontrol::MAX_MONITOR_DIMENSION;
        for (index, monitor) in even.monitors.iter().enumerate() {
            if !range.contains(&monitor.width) || !range.contains(&monitor.height) {
                return Err(ResizeError::MonitorSize {
                    index,
                    width: monitor.width,
                    height: monitor.height,
                });
            }
        }
        let placed = even
            .place(u32::from(MAX_DESKTOP_DIM))
            .map_err(ResizeError::MonitorLayout)?;
        if let Some((first, second)) = placed.overlapping() {
            return Err(ResizeError::MonitorsOverlap { first, second });
        }
        if let Some((first, second)) = self.parted_in(&placed) {
            return Err(ResizeError::RoundedApart { first, second });
        }
        if let Some(index) = placed.apart() {
            return Err(ResizeError::MonitorApart { index });
        }
        let count = self.monitors.len();
        if count as u64 > u64::from(caps.max_num_monitors) {
            return Err(ResizeError::TooManyMonitors {
                count,
                maximum: caps.max_num_monitors,
            });
        }
        let area = even
            .monitors
            .iter()
            .map(|m| u64::from(m.width) * u64::from(m.height))
            .sum();
        if area > caps.max_area() {
            return Err(ResizeError::AreaTooLarge {
                area,
                maximum: caps.max_area(),
            });
        }
        Ok(ResizeLayout {
            width: placed.width,
            height: placed.height,
            monitors: placed.display_control_monitors(),
        })
    }

    fn parted_in(&self, placed: &Placed<'_>) -> Option<(usize, usize)> {
        let given: Vec<Edges> = self
            .monitors
            .iter()
            .map(|m| Edges::relative_to(m, placed.primary))
            .collect();
        pairs(given.len()).find(|&(first, second)| {
            given[first].touches(&given[second])
                && !placed.edges[first].touches(&placed.edges[second])
        })
    }

    fn with_even_widths(&self) -> Self {
        let even = |m: &Monitor| Monitor {
            width: m.width & !1,
            ..*m
        };
        Self::new(self.monitors.iter().map(even).collect())
    }

    fn connect_maximum(&self) -> u32 {
        if self.monitors.len() > 1 {
            u32::from(MAX_DESKTOP_DIM)
        } else {
            u32::from(u16::MAX)
        }
    }

    fn place(&self, maximum: u32) -> Result<Placed<'_>, MonitorLayoutError> {
        let primary = self.validate()?;
        let edges: Vec<Edges> = self
            .monitors
            .iter()
            .map(|m| Edges::relative_to(m, primary))
            .collect();
        let x0 = edges.iter().map(|e| e.left).min().unwrap_or(0);
        let y0 = edges.iter().map(|e| e.top).min().unwrap_or(0);
        let x1 = edges.iter().map(|e| e.right).max().unwrap_or(0);
        let y1 = edges.iter().map(|e| e.bottom).max().unwrap_or(0);
        let (width, height) = ((x1 - x0) as u64, (y1 - y0) as u64);
        if width > u64::from(maximum) || height > u64::from(maximum) {
            return Err(MonitorLayoutError::VirtualDesktopTooLarge {
                width,
                height,
                maximum,
            });
        }
        let minimum = u64::from(MIN_VIRTUAL_DESKTOP_DIM);
        if self.monitors.len() > 1 && (width < minimum || height < minimum) {
            return Err(MonitorLayoutError::VirtualDesktopTooSmall { width, height });
        }
        Ok(Placed {
            monitors: &self.monitors,
            primary,
            edges,
            width,
            height,
        })
    }

    fn validate(&self) -> Result<&Monitor, MonitorLayoutError> {
        let monitors = &self.monitors;
        if monitors.len() > gcc::MAX_MONITORS {
            return Err(MonitorLayoutError::TooManyMonitors {
                count: monitors.len(),
            });
        }
        let mut primaries = monitors.iter().filter(|m| m.primary);
        let primary = primaries.next().ok_or(MonitorLayoutError::NoPrimary)?;
        if primaries.next().is_some() {
            return Err(MonitorLayoutError::SeveralPrimaries);
        }
        for (index, monitor) in monitors.iter().enumerate() {
            if monitor.width == 0 || monitor.height == 0 {
                return Err(MonitorLayoutError::EmptyMonitor { index });
            }
            if !displaycontrol::reads_desktop_scale_factor(monitor.desktop_scale_factor) {
                return Err(MonitorLayoutError::DesktopScaleFactor {
                    index,
                    value: monitor.desktop_scale_factor,
                });
            }
        }
        Ok(primary)
    }
}

#[derive(Debug, Clone, Copy)]
struct Edges {
    left: i64,
    top: i64,
    right: i64,
    bottom: i64,
}

impl Edges {
    fn relative_to(monitor: &Monitor, primary: &Monitor) -> Self {
        let left = i64::from(monitor.left) - i64::from(primary.left);
        let top = i64::from(monitor.top) - i64::from(primary.top);
        Self {
            left,
            top,
            right: left + i64::from(monitor.width),
            bottom: top + i64::from(monitor.height),
        }
    }

    fn overlaps(&self, other: &Self) -> bool {
        self.left < other.right
            && other.left < self.right
            && self.top < other.bottom
            && other.top < self.bottom
    }

    fn touches(&self, other: &Self) -> bool {
        let across = self.left < other.right && other.left < self.right;
        let down = self.top < other.bottom && other.top < self.bottom;
        let side_by_side = self.left == other.right || other.left == self.right;
        let stacked = self.top == other.bottom || other.top == self.bottom;
        (down && side_by_side) || (across && stacked)
    }
}

fn pairs(count: usize) -> impl Iterator<Item = (usize, usize)> {
    (0..count).flat_map(move |first| (first + 1..count).map(move |second| (first, second)))
}

struct Placed<'a> {
    monitors: &'a [Monitor],
    primary: &'a Monitor,
    edges: Vec<Edges>,
    width: u64,
    height: u64,
}

fn fit(edge: i64) -> i32 {
    i32::try_from(edge).expect("each edge is within 65,535 pixels of the primary")
}

impl Placed<'_> {
    fn overlapping(&self) -> Option<(usize, usize)> {
        pairs(self.edges.len())
            .find(|&(first, second)| self.edges[first].overlaps(&self.edges[second]))
    }

    fn apart(&self) -> Option<usize> {
        let edges = &self.edges;
        let alone = |index: &usize| !edges.iter().any(|other| edges[*index].touches(other));
        (0..edges.len()).find(|index| edges.len() > 1 && alone(index))
    }

    fn display_control_monitors(&self) -> Vec<displaycontrol::Monitor> {
        self.monitors
            .iter()
            .zip(&self.edges)
            .map(|(m, e)| {
                let attributes = m.attributes();
                displaycontrol::Monitor {
                    flags: if m.primary {
                        displaycontrol::MONITOR_PRIMARY
                    } else {
                        0
                    },
                    left: fit(e.left),
                    top: fit(e.top),
                    width: m.width,
                    height: m.height,
                    physical_width: attributes.physical_width,
                    physical_height: attributes.physical_height,
                    orientation: attributes.orientation,
                    desktop_scale_factor: attributes.desktop_scale_factor,
                    device_scale_factor: attributes.device_scale_factor,
                }
            })
            .collect()
    }

    fn blocks(&self) -> (gcc::ClientMonitorData, gcc::ClientMonitorExtendedData) {
        let monitors = self
            .monitors
            .iter()
            .zip(&self.edges)
            .map(|(m, e)| gcc::MonitorDef {
                left: fit(e.left),
                top: fit(e.top),
                right: fit(e.right - 1),
                bottom: fit(e.bottom - 1),
                flags: if m.primary {
                    gcc::MonitorFlags::PRIMARY
                } else {
                    gcc::MonitorFlags::empty()
                },
            })
            .collect();
        let attributes = self.monitors.iter().map(Monitor::attributes).collect();
        (
            gcc::ClientMonitorData { monitors },
            gcc::ClientMonitorExtendedData { attributes },
        )
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use proptest::prelude::*;

    const PRIMARY: gcc::MonitorFlags = gcc::MonitorFlags::PRIMARY;
    const OTHER: gcc::MonitorFlags = gcc::MonitorFlags::empty();

    pub(crate) const fn wire_monitor(
        [left, top, right, bottom]: [i32; 4],
        flags: gcc::MonitorFlags,
    ) -> gcc::MonitorDef {
        gcc::MonitorDef {
            left,
            top,
            right,
            bottom,
            flags,
        }
    }

    fn read(monitors: &[gcc::MonitorDef], desktop_size: (u16, u16)) -> Option<Vec<ServerMonitor>> {
        ServerMonitorLayout::place("test", monitors, desktop_size).map(|layout| layout.monitors)
    }

    pub(crate) fn at(x: u16, y: u16, width: u16, height: u16, primary: bool) -> ServerMonitor {
        ServerMonitor {
            x,
            y,
            width,
            height,
            primary,
        }
    }

    #[test]
    fn the_servers_layout_is_measured_from_the_virtual_desktops_corner() {
        assert_eq!(
            read(
                &[
                    wire_monitor([-800, 200, -1, 799], OTHER),
                    wire_monitor([0, 0, 1279, 1023], PRIMARY),
                ],
                (2080, 1024)
            ),
            Some(vec![
                at(0, 200, 800, 600, false),
                at(800, 0, 1280, 1024, true)
            ])
        );
        assert_eq!(
            read(
                &[
                    wire_monitor([0, 0, 1279, 799], PRIMARY),
                    wire_monitor([1280, 0, 2079, 799], OTHER),
                    wire_monitor([3000, 0, 3799, 799], OTHER),
                    wire_monitor([3800, 0, 4599, 799], OTHER),
                ],
                (4600, 800)
            ),
            Some(vec![
                at(0, 0, 1280, 800, true),
                at(1280, 0, 800, 800, false),
                at(3000, 0, 800, 800, false),
                at(3800, 0, 800, 800, false),
            ])
        );
    }

    #[test]
    fn a_monitor_above_the_primary_moves_the_primary_down() {
        assert_eq!(
            read(
                &[
                    wire_monitor([0, 0, 1279, 799], PRIMARY),
                    wire_monitor([100, -600, 1123, -1], OTHER),
                ],
                (1280, 1400)
            ),
            Some(vec![
                at(0, 600, 1280, 800, true),
                at(100, 0, 1024, 600, false)
            ])
        );
    }

    #[test]
    fn a_layout_with_a_monitor_outside_the_virtual_desktop_is_dropped() {
        let whole = wire_monitor([0, 0, 1279, 799], PRIMARY);
        assert_eq!(
            read(&[whole], (1280, 800)),
            Some(vec![at(0, 0, 1280, 800, true)])
        );
        for (what, monitors, desktop_size) in [
            ("one column too wide", vec![whole], (1279, 800)),
            ("one row too tall", vec![whole], (1280, 799)),
            (
                "no width",
                vec![whole, wire_monitor([5, 0, 4, 9], OTHER)],
                (1280, 800),
            ),
            (
                "no height",
                vec![whole, wire_monitor([0, 5, 9, 4], OTHER)],
                (1280, 800),
            ),
            (
                "the whole i32 range",
                vec![wire_monitor(
                    [i32::MIN, i32::MIN, i32::MAX, i32::MAX],
                    PRIMARY,
                )],
                (u16::MAX, u16::MAX),
            ),
            ("no monitor", vec![], (1280, 800)),
        ] {
            assert_eq!(read(&monitors, desktop_size), None, "{what}");
        }
        assert_eq!(
            read(&[whole, wire_monitor([5, 6, 5, 6], OTHER)], (1280, 800)),
            Some(vec![at(0, 0, 1280, 800, true), at(5, 6, 1, 1, false)]),
            "one pixel is a monitor"
        );
    }

    const SERVER_CHOSEN_COUNT: usize = 3_000;

    #[test]
    #[tracing_test::traced_test]
    fn a_record_of_a_layout_does_not_grow_with_the_servers_monitor_count() {
        let whole = [wire_monitor([0, 0, 1279, 799], PRIMARY); SERVER_CHOSEN_COUNT];
        assert!(read(&whole, (1280, 800)).is_some());
        assert_eq!(read(&whole, (1279, 800)), None);
        logs_assert(|lines: &[&str]| {
            let records: Vec<_> = lines
                .iter()
                .filter(|line| line.contains("rdp_monitor_layout:"))
                .collect();
            match records[..] {
                [taken, dropped]
                    if [taken, dropped]
                        .iter()
                        .all(|r| r.contains("count=3000") && r.len() < 2_000)
                        && taken.contains("DEBUG")
                        && dropped.contains("WARN")
                        && dropped.contains("right: 1279") =>
                {
                    Ok(())
                }
                _ => Err(format!(
                    "{} records of {:?} bytes",
                    records.len(),
                    records.iter().map(|r| r.len()).collect::<Vec<_>>()
                )),
            }
        });
    }

    #[test]
    #[tracing_test::traced_test]
    fn a_layout_of_no_monitor_leaves_a_record() {
        assert_eq!(read(&[], (1280, 800)), None);
        logs_assert(|lines: &[&str]| {
            match lines
                .iter()
                .filter(|line| line.contains("DEBUG") && line.contains("rdp_monitor_layout:"))
                .count()
            {
                1 => Ok(()),
                n => Err(format!("{n} records")),
            }
        });
    }

    proptest! {
        #[test]
        fn every_monitor_handed_to_the_host_lies_inside_the_virtual_desktop(
            corners in proptest::collection::vec(
                prop_oneof![any::<[i32; 4]>(), proptest::array::uniform4(-40i32..40)],
                0..=20,
            ),
            desktop_size in prop_oneof![any::<(u16, u16)>(), (1u16..80, 1u16..80)],
        ) {
            let monitors: Vec<_> = corners.iter().map(|c| wire_monitor(*c, OTHER)).collect();
            if let Some(read) = read(&monitors, desktop_size) {
                prop_assert_eq!(read.len(), monitors.len());
                for m in read {
                    prop_assert!(m.width > 0 && m.height > 0);
                    prop_assert!(u32::from(m.x) + u32::from(m.width) <= u32::from(desktop_size.0));
                    prop_assert!(u32::from(m.y) + u32::from(m.height) <= u32::from(desktop_size.1));
                }
            }
        }
    }
}
