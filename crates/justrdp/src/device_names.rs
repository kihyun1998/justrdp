/// Whether a server path with a component naming a reserved Windows device is refused beyond
/// what 3.2.5.2.3 requires. A component names one when, case ignored, after dropping everything
/// from its first `.` and then its trailing spaces, it is a name 3.2.5.2.3 lists (`CON`,
/// `AUX`, `COM1` and the others) or `COM¹`-`COM³` or `LPT¹`-`LPT³`. Whether such a name
/// opens a device is a property of what holds the files (a Windows file system does; a POSIX
/// one or an in-memory tree does not), which only the host knows, so there is no default. A
/// drive Create whose whole path is a name 3.2.5.2.3 lists is refused whatever this says, as
/// 3.2.5.2.3 requires.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceNames {
    /// Such a path is refused before the host sees it.
    Refuse,
    /// Such a path reaches the host like any other.
    Pass,
}

impl DeviceNames {
    pub(crate) fn refuses_any<'a>(self, components: impl IntoIterator<Item = &'a str>) -> bool {
        self == Self::Refuse && components.into_iter().any(names_device)
    }
}

pub(crate) fn is_device_path(components: &[String]) -> bool {
    matches!(components, [name] if SPEC_NAMES.iter().any(|r| r.eq_ignore_ascii_case(name)))
}

const SPEC_NAMES: [&str; 23] = [
    "CON", "PRN", "AUX", "NUL", "CLOCK$", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7",
    "COM8", "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

const SUPERSCRIPT_NAMES: [&str; 6] = ["COM¹", "COM²", "COM³", "LPT¹", "LPT²", "LPT³"];

/// Whether a path component names a reserved device, case ignored, after dropping everything
/// from its first `.` and then its trailing spaces.
fn names_device(component: &str) -> bool {
    let stem = component
        .split_once('.')
        .map_or(component, |(stem, _)| stem)
        .trim_end_matches(' ');
    SPEC_NAMES
        .iter()
        .chain(&SUPERSCRIPT_NAMES)
        .any(|r| r.eq_ignore_ascii_case(stem))
}
