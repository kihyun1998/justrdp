//! The device redirection channel (MS-RDPEFS) as a sans-IO helper the host drives: the
//! initialization sequence (1.3.1), the announcement of the host's drives, printers (MS-RDPEPC)
//! and serial and parallel ports (MS-RDPESP), and the requests the server sends, which reach the
//! host as [`DeviceRedirectionOutput::DriveRequest`], [`DeviceRedirectionOutput::PrinterRequest`]
//! and [`DeviceRedirectionOutput::PortRequest`] and are answered by `CompletionId`. The printer
//! settings the server has the client keep reach the host as
//! [`DeviceRedirectionOutput::PrinterSettings`], which nothing answers. The session never
//! interprets `rdpdr` bytes: the host requests the channel with [`channel_def`], feeds each
//! `SessionOutput::ChannelData` message on it to [`DeviceRedirection::process`], and passes
//! every [`DeviceRedirectionOutput::Send`] to `SessionStateMachine::send_channel`.
//!
//! This server starts the channel only when `rdpsnd` is requested too (`[MS-RDPEFS]` 2.1,
//! footnote 1), so a host that wants drives, printers or ports requests both. Nothing has to answer
//! `rdpsnd`.

use justrdp_pdu::{DecodeError, EncodeError};

use crate::device_names::{DeviceNames, is_device_path};
use crate::rdpexps;
use justrdp_pdu::gcc::{CHANNEL_OPTION_INITIALIZED, ChannelDef};
use std::collections::VecDeque;

use justrdp_pdu::rdpdr::{
    self as pdu, CAP_DRIVE_TYPE, CapabilitySet, CreateRequest, DOS_NAME_SIZE,
    DRIVE_CAPABILITY_VERSION_02, DeviceAnnounce, GENERAL_CAPABILITY_VERSION_02, GeneralCapability,
    IO_CODE1_ALWAYS_SET, IoBody, IoRequest, PrinterCacheData, RDPDR_CLIENT_DISPLAY_NAME_PDU,
    RDPDR_DTYP_FILESYSTEM, RDPDR_USER_LOGGEDON_PDU, RdpdrPdu, STATUS_ACCESS_DENIED,
    STATUS_CANCELLED, STATUS_INSUFFICIENT_RESOURCES, STATUS_INVALID_DEVICE_REQUEST,
    STATUS_INVALID_PARAMETER, STATUS_NO_MORE_FILES, STATUS_NO_SUCH_FILE, STATUS_NOT_A_DIRECTORY,
    STATUS_NOT_SUPPORTED, STATUS_OBJECT_NAME_INVALID, STATUS_SUCCESS, STATUS_TOO_MANY_OPENED_FILES,
    STATUS_UNSUCCESSFUL, SetInformation,
};
pub use justrdp_pdu::rdpdr::{BasicInformation, FileInformation, VolumeInformation, serial};

/// The `VersionMinor` values a client may send, highest first (2.2.2.3).
const CLIENT_VERSIONS: [u16; 5] = [0x000D, 0x000C, 0x000A, 0x0005, 0x0002];

/// The server version from which the client echoes the server's `ClientId` (3.2.5.1.3).
const ECHO_CLIENT_ID_FROM: u16 = 0x000C;

/// The client version from which a Write `Offset` of all ones appends (2.2.1.4.4).
const APPEND_FROM: u16 = 0x000D;

/// `MAXLONGLONG`, the furthest a file's data reaches (`[MS-FSA]` 2.1.5.3, 2.1.5.4).
const MAX_FILE_END: u64 = i64::MAX as u64;

/// The Client Network Data entry for the device redirection channel.
pub fn channel_def() -> ChannelDef {
    ChannelDef::new(pdu::CHANNEL_NAME, CHANNEL_OPTION_INITIALIZED)
        .expect("\"rdpdr\" is a valid channel name")
}

/// A drive the host redirects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Drive {
    /// The ID the server's requests for this drive name, unique among the host's devices.
    pub device_id: u32,
    /// The drive's name on the server, as in `\\tsclient\<name>`.
    pub name: String,
    /// Whether this drive refuses a path naming a reserved device beyond what 3.2.5.2.3
    /// requires: with [`DeviceNames::Refuse`], a Create's path, a rename's target, or the
    /// directory of a first Query Directory with such a component is `STATUS_ACCESS_DENIED`.
    /// A Create whose whole path is a name 3.2.5.2.3 lists is refused on every drive.
    pub device_names: DeviceNames,
}

/// A printer the host redirects.
///
/// The server makes a queue only where it has a driver of exactly this name, or where it uses
/// Easy Print for a printer that takes XPS. It accepts any other printer too, and then shows no
/// queue, so [`DeviceRedirectionOutput::PrinterAccepted`] does not tell that the printer appeared.
///
/// A job's bytes are that driver's output, or an XPS document where the server uses Easy Print
/// ([`PrinterRequest::Write`] says which). Of the drivers that come with Windows Server 2019,
/// `Microsoft Print To PDF` sends PDF, `MS Publisher Imagesetter` PostScript, `Microsoft XPS
/// Document Writer v4` an XPS file and `Generic / Text Only` plain text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Printer {
    /// The ID the server's requests for this printer name, unique among the host's devices.
    pub device_id: u32,
    /// The printer's name, from which the server names its queue. Windows Server 2019 accepts a
    /// name holding a `\`, as a network printer's does, and shows no queue for it.
    pub name: String,
    /// The driver the server prints with, by the name the server has it under.
    pub driver_name: String,
    /// Whether this is the user's default printer. One of the host's printers may be.
    pub default: bool,
    /// Whether the host takes this printer's jobs as XPS (Easy Print), which needs both channels
    /// [`DeviceRedirection::note_registered_channels`] names. A server that uses it makes the
    /// queue with its own Easy Print driver, whatever `driver_name` is, and says so with
    /// [`DeviceRedirectionOutput::PrinterUsesXps`]; one that does not ignores it. A host that cannot
    /// answer what [`crate::rdpexps`] reports must not set it: Windows 11 then makes no queue, even
    /// for a driver it has.
    pub takes_xps: bool,
    /// The settings the host kept for this printer from
    /// [`DeviceRedirectionOutput::PrinterSettings`], empty where it kept none. The server
    /// configures the queue with them (`[MS-RDPEPC]` 3.3.5.1.1). They are in the format of the
    /// driver the server printed with, so give them back only for the same one: `driver_name`, or
    /// the server's own Easy Print driver where [`DeviceRedirectionOutput::PrinterUsesXps`] came
    /// for the printer.
    pub settings: Vec<u8>,
}

/// Why [`DeviceRedirection::add_printer`] refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrinterError {
    /// The printer's name is empty or holds U+0000, which the server reads as its end.
    InvalidName(String),
    /// The driver's name is empty or holds U+0000, which the server reads as its end.
    InvalidDriverName(String),
    /// Another device the host redirects has this `device_id`.
    DuplicateId(u32),
    /// The host's printer with this `device_id` is already the default.
    SecondDefault(u32),
    /// [`MAX_PRINTERS`] are redirected already.
    TooMany,
    /// The printer takes XPS, and [`DeviceRedirection::note_registered_channels`] was not given
    /// both Easy Print channels.
    EasyPrintChannelsMissing,
    /// The announcement of the devices the host redirects, this one added, is longer than the
    /// `u32::MAX` bytes its message carries.
    Encode(EncodeError),
}

/// Why [`DeviceRedirection::new`] or [`DeviceRedirection::add_drive`] refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DriveError {
    /// A name is empty, not ASCII, holds a NUL or one of `< > " / \ |`, or has a `:` before
    /// its end (2.2.1.3).
    InvalidName(String),
    /// Another device the host redirects has this `device_id`.
    DuplicateId(u32),
    /// The computer name holds U+0000, which the server reads as its end.
    ComputerName,
    /// The announcement of the devices the host redirects, this one added, or the message
    /// holding the computer name, is longer than the `u32::MAX` bytes one message carries.
    Encode(EncodeError),
}

/// Which kind of port a [`Port`] is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortKind {
    /// A serial port.
    Serial,
    /// A parallel port.
    Parallel,
}

/// A serial or parallel port the host redirects (`[MS-RDPESP]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Port {
    /// The ID the server's requests for this port name, unique among the host's devices.
    pub device_id: u32,
    /// Which kind of port it is.
    pub kind: PortKind,
    /// The port's name on the server. Windows programs look for `COM` and a number, or `LPT` and
    /// a number.
    pub name: String,
}

/// Why [`DeviceRedirection::add_port`] refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PortError {
    /// The name is empty, longer than seven characters, not ASCII, holds a NUL or one of
    /// `< > " / \ |`, or has a `:` before its end (2.2.1.3).
    InvalidName(String),
    /// Another device the host redirects has this `device_id`.
    DuplicateId(u32),
    /// The devices were announced already, and a port is announced only with them.
    AlreadyAnnounced,
    /// The announcement of the devices the host redirects, this one added, is longer than the
    /// `u32::MAX` bytes its message carries.
    Encode(EncodeError),
}

/// Why [`DeviceRedirection::remove_drive`] or [`DeviceRedirection::remove_printer`] refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoveError {
    /// No drive the host holds has that `device_id`.
    UnknownDrive,
    /// No printer the host holds has that `device_id`.
    UnknownPrinter,
    /// The device is announced and the server did not advertise `RDPDR_DEVICE_REMOVE_PDUS`,
    /// so it cannot be removed; nothing changed.
    NotSupported,
}

/// A device the host redirects, and where its announcement stands.
#[derive(Debug, Clone)]
struct HeldDevice {
    announce: DeviceAnnounce,
    kind: DeviceKind,
    state: DeviceState,
    printer: Option<Printer>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DeviceKind {
    Drive { device_names: DeviceNames },
    Printer { port: u32, uses_xps: bool },
    Port,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DeviceState {
    /// Not announced yet: waiting for User Logged On.
    Unannounced,
    /// Announced, the server's answer not received. `removed`: the host removed it since, so
    /// an acceptance is answered with a removal.
    Waiting {
        removed: bool,
    },
    Accepted,
    Refused,
}

impl DeviceState {
    fn is_announced(self) -> bool {
        matches!(
            self,
            DeviceState::Waiting { removed: false } | DeviceState::Accepted | DeviceState::Refused
        )
    }
}

/// The most Device I/O Requests kept waiting for the host; one past it is answered with
/// `STATUS_INSUFFICIENT_RESOURCES`.
pub const MAX_PENDING_REQUESTS: usize = 100;

/// The most files, print jobs and ports kept open at once; a Create past it is answered with
/// `STATUS_TOO_MANY_OPENED_FILES`.
pub const MAX_OPEN_FILES: usize = 1024;

/// The most printers redirected at once: `PreferredDosName` holds `PRN` and four digits
/// (`[MS-RDPEPC]` 2.2.2.1, `[MS-RDPEFS]` 2.2.1.3).
pub const MAX_PRINTERS: u32 = 9999;

/// What processing one device redirection message produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeviceRedirectionOutput {
    /// A message to send on the device redirection channel.
    Send(Vec<u8>),
    /// The server accepted a drive: its requests may now arrive.
    DriveAccepted {
        /// The drive's `device_id`.
        device_id: u32,
    },
    /// The server refused a drive.
    DriveRefused {
        /// The drive's `device_id`.
        device_id: u32,
        /// The server's `ResultCode`, an NTSTATUS.
        status: u32,
    },
    /// The server accepted a printer: its jobs may now arrive. It accepts one whose driver it
    /// lacks too, and shows no queue for it.
    PrinterAccepted {
        /// The printer's `device_id`.
        device_id: u32,
    },
    /// The server prints to this printer through its Easy Print driver (`[MS-RDPEPC]` 2.2.2.2): it
    /// asks about the printer on the channels [`crate::rdpexps`] answers, and its jobs are XPS.
    PrinterUsesXps {
        /// The printer's `device_id`.
        device_id: u32,
    },
    /// The server changed the settings the host keeps for its printers (`[MS-RDPEPC]` 3.1.1.1).
    /// Nothing is answered.
    PrinterSettings(PrinterSettingsChange),
    /// The server accepted a port: its requests may now arrive.
    PortAccepted {
        /// The port's `device_id`.
        device_id: u32,
    },
    /// The server refused a port.
    PortRefused {
        /// The port's `device_id`.
        device_id: u32,
        /// The server's `ResultCode`, an NTSTATUS.
        status: u32,
    },
    /// The server refused a printer.
    PrinterRefused {
        /// The printer's `device_id`.
        device_id: u32,
        /// The server's `ResultCode`, an NTSTATUS.
        status: u32,
    },
    /// The server asks the host about a drive. The host answers with the `respond_*` method
    /// the request names, by `completion_id`, in any order. Several requests on one file may
    /// wait at once (`ENABLE_ASYNCIO` is advertised).
    DriveRequest {
        /// The ID the answer is paired by.
        completion_id: u32,
        /// The drive's `device_id`.
        device_id: u32,
        /// What the server asks.
        request: DriveRequest,
    },
    /// The server asks the host about a printer. The host answers with the `respond_*` method the
    /// request names, by `completion_id`, in any order. Several writes of one job may wait at
    /// once.
    PrinterRequest {
        /// The ID the answer is paired by.
        completion_id: u32,
        /// The printer's `device_id`.
        device_id: u32,
        /// What the server asks.
        request: PrinterRequest,
    },
    /// The server asks the host about a port. The host answers with the `respond_*` method the
    /// request names, by `completion_id`, in any order. Several requests on one opened port may
    /// wait at once: a program can wait for data or an event while it writes.
    PortRequest {
        /// The ID the answer is paired by.
        completion_id: u32,
        /// The port's `device_id`.
        device_id: u32,
        /// What the server asks.
        request: PortRequest,
    },
    /// A port the host opened is closed without its [`PortRequest::Close`], because the channel
    /// started over or ended. Requests about it that the host still owes are no longer awaited.
    PortAborted {
        /// The port's `device_id`.
        device_id: u32,
        /// The opened port's ID, from its [`PortRequest::Open`].
        file_id: u32,
    },
    /// A job the host opened ended without its [`PrinterRequest::Close`], so its data may be cut
    /// short: its printer was removed, or the channel started over or ended. Requests about it
    /// that the host still owes are no longer awaited.
    JobAborted {
        /// The printer's `device_id`.
        device_id: u32,
        /// The job's ID, from its [`PrinterRequest::Open`].
        job_id: u32,
    },
    /// A file the host opened is closed: the server closed it, or the channel started over or
    /// ended. Requests about it that the host still owes are no longer awaited.
    FileClosed {
        /// The drive's `device_id`.
        device_id: u32,
        /// The file's ID, from its [`DriveRequest::Open`].
        file_id: u32,
        /// Whether the host deletes the file now: its Open asked for `delete_on_close`, or the
        /// host last accepted a [`DriveRequest::Delete`] with `delete` set.
        delete: bool,
    },
    /// The server sent a message this side cannot read, so the channel is ended (3.1.5.2): every
    /// later message on it is ignored. The rest of the session goes on.
    Terminated(DecodeError),
}

/// What a Create asks the opened file to be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenKind {
    /// A file or a directory.
    Any,
    /// A directory (`FILE_DIRECTORY_FILE`); a file is answered `STATUS_NOT_A_DIRECTORY`.
    Directory,
    /// Not a directory (`FILE_NON_DIRECTORY_FILE`).
    File,
}

/// A Create's `CreateDisposition` (2.2.1.4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Disposition {
    /// Replace the file if it exists, create it if not.
    Supersede,
    /// Open the file; fail if it does not exist.
    Open,
    /// Create the file; fail if it exists.
    Create,
    /// Open the file, creating it if it does not exist.
    OpenIf,
    /// Overwrite the file; fail if it does not exist.
    Overwrite,
    /// Overwrite the file, creating it if it does not exist.
    OverwriteIf,
}

impl Disposition {
    fn from_wire(value: u32) -> Option<Self> {
        Some(match value {
            pdu::FILE_SUPERSEDE => Self::Supersede,
            pdu::FILE_OPEN => Self::Open,
            pdu::FILE_CREATE => Self::Create,
            pdu::FILE_OPEN_IF => Self::OpenIf,
            pdu::FILE_OVERWRITE => Self::Overwrite,
            pdu::FILE_OVERWRITE_IF => Self::OverwriteIf,
            _ => return None,
        })
    }

    /// A successful Create's `Information`, which 2.2.1.5.1 derives from the disposition.
    fn information(self) -> u8 {
        match self {
            Self::OpenIf => pdu::FILE_OPENED,
            Self::OverwriteIf => pdu::FILE_OVERWRITTEN,
            _ => pdu::FILE_SUPERSEDED,
        }
    }
}

/// What the server asks the host about a drive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DriveRequest {
    /// Open `path` as `file_id`. Answer with [`DeviceRedirection::respond_open`].
    Open {
        /// The ID later requests name the file by, chosen by the helper.
        file_id: u32,
        /// The path's components below the drive's root; empty for the root. None is empty,
        /// `.` or `..`, or holds a NUL, `/`, `\` or `:`.
        path: Vec<String>,
        /// Whether the file must be a directory, or must not.
        kind: OpenKind,
        /// What to do when the file exists or does not.
        disposition: Disposition,
        /// `DesiredAccess`, the access the server asks for.
        desired_access: u32,
        /// Whether the file is deleted when it closes (`FILE_DELETE_ON_CLOSE`).
        delete_on_close: bool,
    },
    /// Read at most `length` bytes of the open file `file_id` from `offset`. Answer with
    /// [`DeviceRedirection::respond_read`].
    Read {
        /// The file.
        file_id: u32,
        /// Where in the file to read from.
        offset: u64,
        /// The most bytes to read, as the server sized it: never zero, and `offset + length`
        /// never exceeds `i64::MAX`.
        length: u32,
    },
    /// Write `data` to the open file `file_id`. Answer with [`DeviceRedirection::respond_write`].
    Write {
        /// The file.
        file_id: u32,
        /// Where to write.
        offset: WriteOffset,
        /// The bytes to write, possibly none.
        data: Vec<u8>,
    },
    /// Set the size of the open file `file_id`. Answer with [`DeviceRedirection::respond_set`].
    SetEndOfFile {
        /// The file, never a directory.
        file_id: u32,
        /// The new size in bytes, at most `i64::MAX`.
        size: u64,
    },
    /// Set the allocation size of the open file `file_id`. Answer with
    /// [`DeviceRedirection::respond_set`].
    SetAllocationSize {
        /// The file, never a directory.
        file_id: u32,
        /// The new allocation size in bytes, at most `i64::MAX`.
        size: u64,
    },
    /// Set the times and attributes of the open file `file_id`, by `[MS-FSCC]` 2.4.7's
    /// meanings. Answer with [`DeviceRedirection::respond_set`].
    SetBasic {
        /// The file.
        file_id: u32,
        /// What to set.
        info: BasicInformation,
    },
    /// Move the open file `file_id` to `path`. Answer with [`DeviceRedirection::respond_set`].
    Rename {
        /// The file.
        file_id: u32,
        /// The new path's components below the drive's root, never empty, by the rules of
        /// [`DriveRequest::Open`]'s `path`.
        path: Vec<String>,
        /// Whether a file already at `path` is replaced.
        replace_if_exists: bool,
    },
    /// Mark the open file `file_id` to be deleted when it closes, or unmark it. Answer with
    /// [`DeviceRedirection::respond_set`]; the helper reports the outcome in
    /// [`DeviceRedirectionOutput::FileClosed`], and the host deletes then.
    Delete {
        /// The file.
        file_id: u32,
        /// Whether to delete it.
        delete: bool,
    },
    /// Describe the drive's volume. Answer with [`DeviceRedirection::respond_volume`].
    QueryVolume,
    /// Describe the open file `file_id`. Answer with [`DeviceRedirection::respond_information`].
    QueryInformation {
        /// The file.
        file_id: u32,
    },
    /// List the directory `path`, opened as `file_id`: every entry, which the helper matches
    /// against the server's pattern and hands out one at a time. Answer with
    /// [`DeviceRedirection::respond_listing`].
    ListDirectory {
        /// The directory, as opened.
        file_id: u32,
        /// The directory's components below the drive's root, by the rules of
        /// [`DriveRequest::Open`]'s `path`.
        path: Vec<String>,
    },
}

/// What the server asks the host about a printer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrinterRequest {
    /// Start a job as `job_id`. Answer with [`DeviceRedirection::respond_job`]. The server tries
    /// a job whose start is refused again.
    Open {
        /// The ID later requests name the job by, chosen by the helper.
        job_id: u32,
    },
    /// Append `data` to the job `job_id`: the writes of a job, in the order they arrive, are its
    /// data. Answer with [`DeviceRedirection::respond_write`].
    Write {
        /// The job.
        job_id: u32,
        /// The bytes, as the server's driver made them.
        data: Vec<u8>,
        /// Whether they are of an XPS document, the server having said
        /// [`DeviceRedirectionOutput::PrinterUsesXps`] of the printer; otherwise they are the output
        /// of the driver the printer was announced with. The server says so before a job's first
        /// data, which may be after the job is opened (`[MS-RDPEPC]` 3.3.5.1.2).
        xps: bool,
    },
    /// The job `job_id` is complete. Answer with [`DeviceRedirection::respond_job`]. Writes of
    /// the job that the host still owes are no longer awaited.
    Close {
        /// The job.
        job_id: u32,
    },
}

/// What the server asks the host about a port. The helper passes on what the server's program and
/// driver ask: what a request means is between them and the host's port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PortRequest {
    /// Open the port as `file_id`. Answer with [`DeviceRedirection::respond_port`]. The server
    /// also opens a port only to look at it, as when a program lists the ports. Whether a port that
    /// is open already opens again is the host's to say.
    Open {
        /// The ID later requests name this opening by, chosen by the helper.
        file_id: u32,
        /// `DesiredAccess`, the access the server asks for.
        desired_access: u32,
    },
    /// Read at most `length` bytes. Answer with [`DeviceRedirection::respond_read`], with fewer
    /// bytes or none where the port's timeouts say so.
    Read {
        /// The opened port.
        file_id: u32,
        /// The most bytes to read, as the server sized it, possibly zero.
        length: u32,
    },
    /// Write `data`. Answer with [`DeviceRedirection::respond_write`].
    Write {
        /// The opened port.
        file_id: u32,
        /// The bytes to write, possibly none.
        data: Vec<u8>,
    },
    /// Do what the control `code` asks. Answer with [`DeviceRedirection::respond_control`]. For a
    /// serial port, [`serial::SerialRequest::decode`] reads `code` and `input`.
    Control {
        /// The opened port.
        file_id: u32,
        /// `IoControlCode`.
        code: u32,
        /// `InputBuffer`.
        input: Vec<u8>,
        /// The most bytes the answer may hold, as the server sized it.
        output_length: u32,
    },
    /// Close the port. Answer with [`DeviceRedirection::respond_port`]. Every other request about
    /// `file_id` that the host still owes is no longer awaited.
    Close {
        /// The opened port.
        file_id: u32,
    },
}

/// A change to the settings the host keeps for its printers, one record for each printer name, to
/// give back as [`Printer::settings`] on a later connect to the same server.
///
/// The names are the server's, and a server can send any. A name the host knows is that of a printer
/// it announced on this connection, or one an `Added` or a `Renamed` brought since; a host changes
/// what it keeps for no other name.
///
/// `Updated`, `Deleted` and `Renamed` name a printer by its name alone. Of two printers announced
/// with one name and different drivers, each can therefore be announced with settings in the format
/// of the other's driver: by the host on a later connect, and by the helper when the server starts
/// the channel over.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrinterSettingsChange {
    /// A user of the server installed a queue of their own on a redirected printer's port. The
    /// host should store it, and must announce a printer of this name, driver and settings the next
    /// time it connects to the same server (`[MS-RDPEPC]` 3.2.5.1.3).
    Added {
        /// The `device_id` of the printer whose port the queue prints to, or `None` where the port
        /// is none of the host's printers.
        device_id: Option<u32>,
        /// The queue's name.
        name: String,
        /// The driver the settings are of.
        driver_name: String,
        /// The settings, in the driver's own format.
        settings: Vec<u8>,
    },
    /// The settings of a printer changed on the server. The host must store them in place of those
    /// it has, and announce the printer with them the next time (`[MS-RDPEPC]` 3.2.5.1.4).
    Updated {
        /// The printer's name.
        name: String,
        /// The settings, in the format of the driver the server prints with.
        settings: Vec<u8>,
    },
    /// The printer's queue was deleted on the server. The host must delete the settings it stored
    /// for it (`[MS-RDPEPC]` 3.2.5.1.5).
    Deleted {
        /// The printer's name.
        name: String,
    },
    /// A user renamed the printer on the server. The host must store its settings under the new
    /// name, and `[MS-RDPEPC]` 3.2.5.1.6 has it rename its local printer too.
    Renamed {
        /// The name before.
        name: String,
        /// The name after. The server can send an empty one, which no printer can be announced with:
        /// the helper keeps the name before, and so should the host.
        new_name: String,
    },
}

/// Where a [`DriveRequest::Write`] writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteOffset {
    /// At this offset; `offset + data.len()` never exceeds `i64::MAX`.
    At(u64),
    /// At the file's end. The host writes two waiting appends to one file in the order they
    /// arrived.
    Append,
}

/// What an opened file is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Opened {
    /// A file.
    File,
    /// A directory.
    Directory,
}

/// One entry of a directory listing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectoryEntry {
    /// The entry's name.
    pub name: String,
    /// The entry's times, size and attributes.
    pub info: FileInformation,
}

/// Why a `respond_*` method refused the host's answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RespondError {
    /// No request waits under that `completion_id`.
    NotRequested,
    /// The request under that `completion_id` asks for a different answer.
    WrongKind,
    /// The answer holds more bytes than the read or the control asked for, or counts more than the
    /// write carried.
    TooLong,
    /// The answer cannot be encoded: the bytes read or a control's output, a volume's label or file
    /// system name, or the name of a listed entry, make the response longer than the `u32::MAX`
    /// bytes its message carries. The request still waits.
    Encode(EncodeError),
}

/// A request waiting for the host, and what its answer needs.
#[derive(Debug, Clone)]
struct Pending {
    completion_id: u32,
    device_id: u32,
    file_id: u32,
    kind: PendingKind,
}

#[derive(Debug, Clone)]
enum PendingKind {
    Open {
        disposition: Disposition,
        delete_on_close: bool,
    },
    Read {
        length: u32,
    },
    Write {
        length: u32,
    },
    /// A Set Information request: its `Length`, and the delete mark an accepted answer sets.
    Set {
        length: u32,
        delete: Option<bool>,
    },
    Control {
        output_length: u32,
    },
    Volume {
        class: u32,
    },
    Information {
        class: u32,
    },
    Listing {
        class: u32,
        pattern: Vec<char>,
    },
    OpenHandle(HandleKind),
    CloseHandle(HandleKind),
}

impl PendingKind {
    fn write(data: &[u8]) -> Self {
        Self::Write {
            #[expect(
                clippy::cast_possible_truncation,
                reason = "the request's Length, read from 32 bits"
            )]
            length: data.len() as u32,
        }
    }

    /// The body of a failed response to the request this stands for: its response layout's
    /// fields zeroed, a Set Information's `Length` repeated (2.2.3.4.9).
    fn failed_body(&self) -> Vec<u8> {
        let major = match self {
            Self::Open { .. } | Self::OpenHandle(HandleKind::Port) => pdu::IRP_MJ_CREATE,
            Self::Read { .. } => pdu::IRP_MJ_READ,
            Self::Write { .. } => pdu::IRP_MJ_WRITE,
            Self::Set { length, .. } => return length.to_le_bytes().to_vec(),
            Self::Control { .. } => pdu::IRP_MJ_DEVICE_CONTROL,
            Self::Volume { .. } => pdu::IRP_MJ_QUERY_VOLUME_INFORMATION,
            Self::Information { .. } => pdu::IRP_MJ_QUERY_INFORMATION,
            Self::Listing { .. } => pdu::IRP_MJ_DIRECTORY_CONTROL,
            Self::OpenHandle(HandleKind::Job) => return PRINT_CREATE_FAILED.to_vec(),
            Self::CloseHandle(_) => pdu::IRP_MJ_CLOSE,
        };
        pdu::failure_body(major).to_vec()
    }
}

/// The body of a failed Printer Create Response, which has no `Information` (`[MS-RDPEPC]`
/// 2.2.2.10).
const PRINT_CREATE_FAILED: [u8; 4] = [0; 4];

/// A Port Create Response's `Information` (`[MS-RDPESP]` 3.2.5.1.7).
const PORT_CREATE_INFORMATION: u8 = 0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HandleKind {
    Job,
    Port,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Handle {
    device_id: u32,
    file_id: u32,
    kind: HandleKind,
}

/// A file the host opened.
#[derive(Debug, Clone)]
struct OpenFile {
    device_id: u32,
    file_id: u32,
    directory: bool,
    /// Whether the host deletes the file when it closes.
    delete: bool,
    /// The entries of the directory's current search not yet handed out.
    listing: VecDeque<DirectoryEntry>,
}

/// The client side of one device redirection channel.
#[derive(Debug, Clone)]
pub struct DeviceRedirection {
    client_name_message: Vec<u8>,
    devices: Vec<HeldDevice>,
    /// The `ClientId` used when the server's version is below 12, from the host's randomness.
    random_client_id: u32,
    /// The `VersionMinor` and `ClientId` sent in the Client Announce Reply.
    announced_as: Option<(u16, u32)>,
    /// Whether User Logged On arrived, so devices are announced as they are added.
    logged_on: bool,
    /// The `extendedPDU` of the server's General capability set, zero until it arrives.
    server_extended_pdu: u32,
    /// The devices removed on the wire since the last Server Announce, whose requests are failed.
    removed: Vec<(u32, DeviceKind)>,
    terminated: bool,
    /// Requests waiting for the host.
    pending: Vec<Pending>,
    /// Files the host opened and the server has not closed.
    files: Vec<OpenFile>,
    handles: Vec<Handle>,
    last_file_id: u32,
    /// Whether the host registered both Easy Print dynamic channels.
    easy_print_channels: bool,
}

impl DeviceRedirection {
    /// A helper redirecting `drives` under `computer_name`, waiting for the server's Server
    /// Announce. `random_client_id` is a fresh random value the host draws: it is the
    /// `ClientId` sent to a server older than version 12, which 3.2.5.1.3 requires to be random.
    ///
    /// Refused with [`DriveError::ComputerName`] when `computer_name` holds U+0000, with
    /// [`DriveError::Encode`] when it is longer than its message carries, and as
    /// [`DeviceRedirection::add_drive`] refuses for each drive.
    pub fn new(
        computer_name: impl Into<String>,
        drives: Vec<Drive>,
        random_client_id: u32,
    ) -> Result<Self, DriveError> {
        let computer_name = computer_name.into();
        if computer_name.contains('\0') {
            return Err(DriveError::ComputerName);
        }
        let client_name_message =
            pdu::encode_client_name(&computer_name).map_err(DriveError::Encode)?;
        let mut helper = Self {
            client_name_message,
            devices: Vec::with_capacity(drives.len()),
            random_client_id,
            announced_as: None,
            logged_on: false,
            server_extended_pdu: 0,
            removed: Vec::new(),
            terminated: false,
            pending: Vec::new(),
            files: Vec::new(),
            handles: Vec::new(),
            last_file_id: 0,
            easy_print_channels: false,
        };
        for drive in drives {
            helper.add_drive(drive)?;
        }
        Ok(helper)
    }

    /// Redirect one more drive. After User Logged On it is announced at once, alone
    /// (3.2.5.1.9); before it, with the others then. A `device_id` a removed drive used may be
    /// reused (2.2.3.2).
    pub fn add_drive(&mut self, drive: Drive) -> Result<Vec<DeviceRedirectionOutput>, DriveError> {
        if self.holds(drive.device_id) {
            return Err(DriveError::DuplicateId(drive.device_id));
        }
        let device_names = drive.device_names;
        let announce = drive_announce(drive)?;
        self.room_for(announce.device_data.len(), None)
            .map_err(DriveError::Encode)?;
        Ok(self.add_device(announce, DeviceKind::Drive { device_names }, None))
    }

    /// Redirect one more port. It is announced with the other devices the host holds when User
    /// Logged On arrives, and none is added after that until the server starts the channel over. A
    /// port cannot be removed: `[MS-RDPESP]` 2.2.2.1 leaves the message that would do it out.
    pub fn add_port(&mut self, port: Port) -> Result<(), PortError> {
        if self.holds(port.device_id) {
            return Err(PortError::DuplicateId(port.device_id));
        }
        let announce = port_announce(port)?;
        if self.logged_on {
            return Err(PortError::AlreadyAnnounced);
        }
        self.room_for(announce.device_data.len(), None)
            .map_err(PortError::Encode)?;
        self.add_device(announce, DeviceKind::Port, None);
        Ok(())
    }

    /// Tell the helper the session's host dynamic channel names, the list
    /// `SessionConfig::dynamic_channels` was given. A printer that takes XPS is refused until it
    /// holds both [`crate::rdpexps::CHANNEL_NAME`] and [`crate::rdpexps::TICKET_CHANNEL_NAME`],
    /// because a server that cannot open them makes no queue for the printer.
    pub fn note_registered_channels(&mut self, names: &[String]) {
        self.easy_print_channels = [rdpexps::CHANNEL_NAME, rdpexps::TICKET_CHANNEL_NAME]
            .iter()
            .all(|channel| names.iter().any(|name| name == channel));
    }

    /// Redirect one more printer, as [`DeviceRedirection::add_drive`] does a drive.
    pub fn add_printer(
        &mut self,
        printer: Printer,
    ) -> Result<Vec<DeviceRedirectionOutput>, PrinterError> {
        if self.holds(printer.device_id) {
            return Err(PrinterError::DuplicateId(printer.device_id));
        }
        if printer.takes_xps && !self.easy_print_channels {
            return Err(PrinterError::EasyPrintChannelsMissing);
        }
        let mut ports = Vec::new();
        for device in &self.devices {
            if let (DeviceKind::Printer { port, .. }, Some(held)) = (device.kind, &device.printer) {
                let removed = device.state == DeviceState::Waiting { removed: true };
                if printer.default && held.default && !removed {
                    return Err(PrinterError::SecondDefault(device.announce.device_id));
                }
                ports.push(port);
            }
        }
        ports.sort_unstable();
        let port = (1..=MAX_PRINTERS)
            .find(|&port| ports.get(port as usize - 1) != Some(&port))
            .ok_or(PrinterError::TooMany)?;
        let kind = DeviceKind::Printer {
            port,
            uses_xps: false,
        };
        let announce = printer_announce(&printer, port)?;
        self.room_for(announce.device_data.len(), None)
            .map_err(PrinterError::Encode)?;
        Ok(self.add_device(announce, kind, Some(printer)))
    }

    /// Stop redirecting the printer `device_id`, as [`DeviceRedirection::remove_drive`] does a
    /// drive. For one that takes XPS, the host then calls
    /// [`rdpexps::EasyPrint::printer_removed`], before it uses the `device_id` again.
    pub fn remove_printer(
        &mut self,
        device_id: u32,
    ) -> Result<Vec<DeviceRedirectionOutput>, RemoveError> {
        let at = self
            .position(device_id, |kind| matches!(kind, DeviceKind::Printer { .. }))
            .ok_or(RemoveError::UnknownPrinter)?;
        self.remove_device(at)
    }

    fn room_for(&self, data_len: usize, replaced: Option<usize>) -> Result<(), EncodeError> {
        let held = self
            .devices
            .iter()
            .enumerate()
            .filter(|&(at, _)| Some(at) != replaced)
            .map(|(_, device)| device.announce.device_data.len());
        pdu::device_list_fits(held.chain([data_len]))
    }

    fn holds(&self, device_id: u32) -> bool {
        self.devices
            .iter()
            .any(|d| d.announce.device_id == device_id)
    }

    fn add_device(
        &mut self,
        announce: DeviceAnnounce,
        kind: DeviceKind,
        printer: Option<Printer>,
    ) -> Vec<DeviceRedirectionOutput> {
        self.removed.retain(|&(id, _)| id != announce.device_id);
        let announce_now = self.logged_on && !self.terminated;
        let outputs = if announce_now {
            vec![DeviceRedirectionOutput::Send(
                pdu::encode_device_list_announce(std::slice::from_ref(&announce))
                    .expect("room_for found room for this device and every one held"),
            )]
        } else {
            Vec::new()
        };
        self.devices.push(HeldDevice {
            announce,
            kind,
            state: if announce_now {
                DeviceState::Waiting { removed: false }
            } else {
                DeviceState::Unannounced
            },
            printer,
        });
        outputs
    }

    /// Stop redirecting the drive `device_id`: what the host owes on it is answered
    /// `STATUS_CANCELLED`, and its files are closed for the host. An accepted drive is removed at
    /// once (2.2.3.2); one awaiting the server's answer, when the server accepts it. Removing an
    /// announced drive needs the server's `RDPDR_DEVICE_REMOVE_PDUS`; a drive never announced,
    /// or one the server refused, goes without it.
    pub fn remove_drive(
        &mut self,
        device_id: u32,
    ) -> Result<Vec<DeviceRedirectionOutput>, RemoveError> {
        let at = self
            .position(device_id, |kind| matches!(kind, DeviceKind::Drive { .. }))
            .ok_or(RemoveError::UnknownDrive)?;
        self.remove_device(at)
    }

    fn position(&self, device_id: u32, is_kind: impl Fn(&DeviceKind) -> bool) -> Option<usize> {
        self.devices.iter().position(|d| {
            d.announce.device_id == device_id
                && is_kind(&d.kind)
                && d.state != DeviceState::Waiting { removed: true }
        })
    }

    fn remove_device(&mut self, at: usize) -> Result<Vec<DeviceRedirectionOutput>, RemoveError> {
        let HeldDevice {
            ref announce,
            kind,
            state,
            ..
        } = self.devices[at];
        let device_id = announce.device_id;
        if state == DeviceState::Unannounced || self.terminated {
            self.devices.remove(at);
            return Ok(Vec::new());
        }
        if state != DeviceState::Refused
            && self.server_extended_pdu & pdu::RDPDR_DEVICE_REMOVE_PDUS == 0
        {
            return Err(RemoveError::NotSupported);
        }
        let mut outputs = self.cancel_pending(|p| p.device_id == device_id);
        let (closed, kept) = core::mem::take(&mut self.files)
            .into_iter()
            .partition(|f| f.device_id == device_id);
        self.files = kept;
        outputs.extend(
            closed
                .into_iter()
                .map(|f: OpenFile| DeviceRedirectionOutput::FileClosed {
                    device_id: f.device_id,
                    file_id: f.file_id,
                    delete: f.delete,
                }),
        );
        outputs.extend(self.abort_handles(|handle| handle.device_id == device_id));
        if state == (DeviceState::Waiting { removed: false }) {
            self.devices[at].state = DeviceState::Waiting { removed: true };
            return Ok(outputs);
        }
        self.devices.remove(at);
        self.removed.push((device_id, kind));
        if state == DeviceState::Accepted {
            outputs.push(DeviceRedirectionOutput::Send(
                pdu::encode_device_list_remove(&[device_id]).expect("one ID fits a message"),
            ));
        }
        Ok(outputs)
    }

    /// Process one whole message received on the device redirection channel.
    pub fn process(&mut self, message: &[u8]) -> Vec<DeviceRedirectionOutput> {
        if self.terminated {
            return Vec::new();
        }
        match RdpdrPdu::decode(message) {
            Ok(pdu) => self.handle(pdu),
            Err(error) => self.terminate(error),
        }
    }

    /// The answer to [`DriveRequest::Open`]: what the host opened, or the NTSTATUS it failed
    /// with.
    pub fn respond_open(
        &mut self,
        completion_id: u32,
        answer: Result<Opened, u32>,
    ) -> Result<Vec<u8>, RespondError> {
        let pending =
            self.take_pending(completion_id, |k| matches!(k, PendingKind::Open { .. }))?;
        let PendingKind::Open {
            disposition,
            delete_on_close,
        } = pending.kind
        else {
            unreachable!("take_pending matched an Open")
        };
        Ok(match answer {
            Ok(opened) => {
                self.files.push(OpenFile {
                    device_id: pending.device_id,
                    file_id: pending.file_id,
                    directory: opened == Opened::Directory,
                    delete: delete_on_close,
                    listing: VecDeque::new(),
                });
                let mut body = pending.file_id.to_le_bytes().to_vec();
                body.push(disposition.information());
                complete(&pending, STATUS_SUCCESS, &body)
            }
            Err(status) => complete(&pending, status, pdu::failure_body(pdu::IRP_MJ_CREATE)),
        })
    }

    /// The answer to [`DriveRequest::Read`] and [`PortRequest::Read`]: the bytes read, at most the
    /// `length` asked for and fewer at the file's end, or the NTSTATUS the host failed with.
    pub fn respond_read(
        &mut self,
        completion_id: u32,
        answer: Result<&[u8], u32>,
    ) -> Result<Vec<u8>, RespondError> {
        let at = self
            .pending
            .iter()
            .position(|p| p.completion_id == completion_id)
            .ok_or(RespondError::NotRequested)?;
        let PendingKind::Read { length } = self.pending[at].kind else {
            return Err(RespondError::WrongKind);
        };
        if let Ok(data) = answer
            && data.len() > length as usize
        {
            return Err(RespondError::TooLong);
        }
        let body = match answer {
            Ok(data) => pdu::length_prefixed(data, false).map_err(RespondError::Encode)?,
            Err(_) => pdu::failure_body(pdu::IRP_MJ_READ).to_vec(),
        };
        let pending = self.pending.remove(at);
        Ok(complete(
            &pending,
            answer.err().unwrap_or(STATUS_SUCCESS),
            &body,
        ))
    }

    /// The answer to [`DriveRequest::Write`], [`PrinterRequest::Write`] and [`PortRequest::Write`]:
    /// how many bytes were written, at most the data's length, or the NTSTATUS the host failed with.
    pub fn respond_write(
        &mut self,
        completion_id: u32,
        answer: Result<u32, u32>,
    ) -> Result<Vec<u8>, RespondError> {
        let at = self
            .pending
            .iter()
            .position(|p| p.completion_id == completion_id)
            .ok_or(RespondError::NotRequested)?;
        let PendingKind::Write { length } = self.pending[at].kind else {
            return Err(RespondError::WrongKind);
        };
        if answer.is_ok_and(|written| written > length) {
            return Err(RespondError::TooLong);
        }
        let pending = self.pending.remove(at);
        Ok(match answer {
            Ok(written) => {
                let mut body = written.to_le_bytes().to_vec();
                body.push(0);
                complete(&pending, STATUS_SUCCESS, &body)
            }
            Err(status) => complete(&pending, status, pdu::failure_body(pdu::IRP_MJ_WRITE)),
        })
    }

    /// The answer to [`PrinterRequest::Open`] and [`PrinterRequest::Close`]: done, or the NTSTATUS
    /// the host failed with. A job whose Close failed is over too.
    pub fn respond_job(
        &mut self,
        completion_id: u32,
        answer: Result<(), u32>,
    ) -> Result<Vec<u8>, RespondError> {
        self.respond_handle(completion_id, answer, HandleKind::Job)
    }

    /// The answer to [`PortRequest::Open`] and [`PortRequest::Close`]: done, or the NTSTATUS the
    /// host failed with. A port whose Close failed is closed too.
    pub fn respond_port(
        &mut self,
        completion_id: u32,
        answer: Result<(), u32>,
    ) -> Result<Vec<u8>, RespondError> {
        self.respond_handle(completion_id, answer, HandleKind::Port)
    }

    fn respond_handle(
        &mut self,
        completion_id: u32,
        answer: Result<(), u32>,
        kind: HandleKind,
    ) -> Result<Vec<u8>, RespondError> {
        let pending = self.take_pending(
            completion_id,
            |k| matches!(k, PendingKind::OpenHandle(of) | PendingKind::CloseHandle(of) if *of == kind),
        )?;
        Ok(match answer {
            Ok(()) if matches!(pending.kind, PendingKind::OpenHandle(_)) => {
                self.handles.push(Handle {
                    device_id: pending.device_id,
                    file_id: pending.file_id,
                    kind,
                });
                let mut body = pending.file_id.to_le_bytes().to_vec();
                if kind == HandleKind::Port {
                    body.push(PORT_CREATE_INFORMATION);
                }
                complete(&pending, STATUS_SUCCESS, &body)
            }
            Ok(()) => complete(&pending, STATUS_SUCCESS, &pending.kind.failed_body()),
            Err(status) => complete(&pending, status, &pending.kind.failed_body()),
        })
    }

    /// The answer to [`PortRequest::Control`]: `status`, the NTSTATUS the port gave, and
    /// `output`, at most the `output_length` asked for. For a serial port,
    /// [`serial::SerialAnswer::encode`] makes `output`.
    pub fn respond_control(
        &mut self,
        completion_id: u32,
        status: u32,
        output: &[u8],
    ) -> Result<Vec<u8>, RespondError> {
        let at = self.pending_at(completion_id, |k| matches!(k, PendingKind::Control { .. }))?;
        let PendingKind::Control { output_length } = self.pending[at].kind else {
            unreachable!("pending_at matched a Control")
        };
        if output.len() > output_length as usize {
            return Err(RespondError::TooLong);
        }
        let body = pdu::length_prefixed(output, false).map_err(RespondError::Encode)?;
        let pending = self.pending.remove(at);
        Ok(complete(&pending, status, &body))
    }

    /// The answer to [`DriveRequest::SetEndOfFile`], [`DriveRequest::SetAllocationSize`],
    /// [`DriveRequest::SetBasic`], [`DriveRequest::Rename`] and [`DriveRequest::Delete`]:
    /// done, or the NTSTATUS the host failed with.
    pub fn respond_set(
        &mut self,
        completion_id: u32,
        answer: Result<(), u32>,
    ) -> Result<Vec<u8>, RespondError> {
        let pending = self.take_pending(completion_id, |k| matches!(k, PendingKind::Set { .. }))?;
        let PendingKind::Set { length, delete } = pending.kind else {
            unreachable!("take_pending matched a Set")
        };
        let status = match answer {
            Ok(()) => {
                if let Some(delete) = delete
                    && let Some(file) = self.file_mut(pending.device_id, pending.file_id)
                {
                    file.delete = delete;
                }
                STATUS_SUCCESS
            }
            Err(status) => status,
        };
        Ok(complete(&pending, status, &length.to_le_bytes()))
    }

    /// The answer to [`DriveRequest::QueryVolume`]: the volume, or the NTSTATUS the host
    /// failed with.
    pub fn respond_volume(
        &mut self,
        completion_id: u32,
        answer: Result<&VolumeInformation, u32>,
    ) -> Result<Vec<u8>, RespondError> {
        let at = self.pending_at(completion_id, |k| matches!(k, PendingKind::Volume { .. }))?;
        let PendingKind::Volume { class } = self.pending[at].kind else {
            unreachable!("pending_at matched a Volume")
        };
        let body = match answer {
            Ok(volume) => pdu::encode_volume_information(class, volume)
                .map(|buffer| buffer.expect("only an implemented class is asked for"))
                .and_then(|buffer| pdu::length_prefixed(&buffer, true))
                .map_err(RespondError::Encode)?,
            Err(_) => pdu::failure_body(pdu::IRP_MJ_QUERY_VOLUME_INFORMATION).to_vec(),
        };
        let pending = self.pending.remove(at);
        Ok(complete(
            &pending,
            answer.err().unwrap_or(STATUS_SUCCESS),
            &body,
        ))
    }

    /// The answer to [`DriveRequest::QueryInformation`]: the file's information, or the
    /// NTSTATUS the host failed with.
    pub fn respond_information(
        &mut self,
        completion_id: u32,
        answer: Result<&FileInformation, u32>,
    ) -> Result<Vec<u8>, RespondError> {
        let pending = self.take_pending(completion_id, |k| {
            matches!(k, PendingKind::Information { .. })
        })?;
        let PendingKind::Information { class } = pending.kind else {
            unreachable!("take_pending matched an Information")
        };
        Ok(match answer {
            Ok(file) => {
                let buffer = pdu::encode_file_information(class, file)
                    .expect("only an implemented class is asked for");
                complete(
                    &pending,
                    STATUS_SUCCESS,
                    &pdu::length_prefixed(&buffer, false)
                        .expect("a file's information is at most 36 bytes"),
                )
            }
            Err(status) => complete(
                &pending,
                status,
                pdu::failure_body(pdu::IRP_MJ_QUERY_INFORMATION),
            ),
        })
    }

    /// The answer to [`DriveRequest::ListDirectory`]: every entry of the directory, or the
    /// NTSTATUS the host failed with. The helper keeps the entries the server's pattern matches
    /// and answers with the first; the server's later queries take the rest.
    pub fn respond_listing(
        &mut self,
        completion_id: u32,
        answer: Result<Vec<DirectoryEntry>, u32>,
    ) -> Result<Vec<u8>, RespondError> {
        let at = self.pending_at(completion_id, |k| matches!(k, PendingKind::Listing { .. }))?;
        let PendingKind::Listing { class, ref pattern } = self.pending[at].kind else {
            unreachable!("pending_at matched a Listing")
        };
        let matched = answer.map(|entries| {
            entries
                .into_iter()
                .filter(|entry| matches_pattern(pattern, &entry.name))
                .collect::<VecDeque<_>>()
        });
        for entry in matched.iter().flatten() {
            pdu::directory_entry_name_fits(&entry.name).map_err(RespondError::Encode)?;
        }
        let pending = self.pending.remove(at);
        let matched = match matched {
            Ok(matched) => matched,
            Err(status) => {
                return Ok(complete(
                    &pending,
                    status,
                    pdu::failure_body(pdu::IRP_MJ_DIRECTORY_CONTROL),
                ));
            }
        };
        let Some(file) = self.file_mut(pending.device_id, pending.file_id) else {
            return Ok(complete(
                &pending,
                STATUS_CANCELLED,
                pdu::failure_body(pdu::IRP_MJ_DIRECTORY_CONTROL),
            ));
        };
        file.listing = matched;
        Ok(next_entry(&pending, class, file, STATUS_NO_SUCH_FILE))
    }

    fn handle(&mut self, pdu: RdpdrPdu) -> Vec<DeviceRedirectionOutput> {
        use DeviceRedirectionOutput::Send;
        match pdu {
            // A later Server Announce starts the sequence over (3.2.5.1.2).
            RdpdrPdu::ServerAnnounce {
                version_minor,
                client_id,
            } => {
                let version = client_version(version_minor);
                let client_id = if version_minor >= ECHO_CLIENT_ID_FROM {
                    client_id
                } else {
                    self.random_client_id
                };
                let mut outputs = self.close_all();
                self.announced_as = Some((version, client_id));
                self.logged_on = false;
                self.server_extended_pdu = 0;
                self.removed.clear();
                self.devices
                    .retain(|d| d.state != DeviceState::Waiting { removed: true });
                for device in &mut self.devices {
                    device.state = DeviceState::Unannounced;
                    if let DeviceKind::Printer { uses_xps, .. } = &mut device.kind {
                        *uses_xps = false;
                    }
                }
                outputs.push(Send(pdu::encode_client_announce_reply(version, client_id)));
                outputs.push(Send(self.client_name_message.clone()));
                outputs
            }
            RdpdrPdu::ServerCapabilities(sets) => {
                let Some((version, _)) = self.announced_as else {
                    return out_of_sequence("Server Core Capability Request");
                };
                self.server_extended_pdu = sets
                    .iter()
                    .find_map(|set| match set {
                        CapabilitySet::General(general) => Some(general.extended_pdu),
                        CapabilitySet::Other { .. } => None,
                    })
                    .unwrap_or(0);
                vec![Send(
                    pdu::encode_client_capabilities(&client_capabilities(version))
                        .expect("client_capabilities builds four sets"),
                )]
            }
            RdpdrPdu::ClientIdConfirm { client_id, .. } => match self.announced_as {
                None => out_of_sequence("Server Client ID Confirm"),
                Some((_, sent)) if sent == client_id => Vec::new(),
                Some(_) => self.terminate(DecodeError::InvalidField {
                    field: "DR_CORE_CLIENT_ANNOUNCE_RSP.ClientId",
                    reason: "is not the ClientId of the Client Announce Reply",
                }),
            },
            RdpdrPdu::UserLoggedOn => {
                if self.announced_as.is_none() {
                    return out_of_sequence("Server User Logged On");
                }
                if self.logged_on {
                    return Vec::new();
                }
                self.logged_on = true;
                let mut announced = Vec::new();
                for device in &mut self.devices {
                    if device.state == DeviceState::Unannounced {
                        device.state = DeviceState::Waiting { removed: false };
                        announced.push(device.announce.clone());
                    }
                }
                if announced.is_empty() {
                    return Vec::new();
                }
                vec![Send(
                    pdu::encode_device_list_announce(&announced)
                        .expect("room_for found room for every device held"),
                )]
            }
            RdpdrPdu::DeviceAnnounceResponse {
                device_id,
                result_code,
            } => {
                let accepted = result_code == STATUS_SUCCESS;
                if let Some(at) = self.devices.iter().position(|d| {
                    d.announce.device_id == device_id
                        && d.state == DeviceState::Waiting { removed: true }
                }) {
                    let device = self.devices.remove(at);
                    self.removed.push((device_id, device.kind));
                    return if accepted {
                        vec![Send(
                            pdu::encode_device_list_remove(&[device_id])
                                .expect("one ID fits a message"),
                        )]
                    } else {
                        Vec::new()
                    };
                }
                let Some(device) = self.devices.iter_mut().find(|d| {
                    d.announce.device_id == device_id && d.state != DeviceState::Unannounced
                }) else {
                    tracing::warn!(target: "rdp_rdpdr", device_id, "Device Announce Response for no device");
                    return Vec::new();
                };
                device.state = if accepted {
                    DeviceState::Accepted
                } else {
                    DeviceState::Refused
                };
                vec![match device.kind {
                    DeviceKind::Drive { .. } if accepted => {
                        DeviceRedirectionOutput::DriveAccepted { device_id }
                    }
                    DeviceKind::Drive { .. } => DeviceRedirectionOutput::DriveRefused {
                        device_id,
                        status: result_code,
                    },
                    DeviceKind::Printer { .. } if accepted => {
                        DeviceRedirectionOutput::PrinterAccepted { device_id }
                    }
                    DeviceKind::Printer { .. } => DeviceRedirectionOutput::PrinterRefused {
                        device_id,
                        status: result_code,
                    },
                    DeviceKind::Port if accepted => {
                        DeviceRedirectionOutput::PortAccepted { device_id }
                    }
                    DeviceKind::Port => DeviceRedirectionOutput::PortRefused {
                        device_id,
                        status: result_code,
                    },
                }]
            }
            RdpdrPdu::IoRequest(request) => self.io_request(request),
            RdpdrPdu::PrinterUsesXps { printer_id } => {
                if let Some(HeldDevice {
                    kind: DeviceKind::Printer { uses_xps, .. },
                    printer:
                        Some(Printer {
                            takes_xps: true, ..
                        }),
                    ..
                }) = self.announced(printer_id)
                {
                    *uses_xps = true;
                    return vec![DeviceRedirectionOutput::PrinterUsesXps {
                        device_id: printer_id,
                    }];
                }
                tracing::warn!(
                    target: "rdp_rdpdr",
                    printer_id,
                    "Printer Set XPS Mode ignored: no announced printer that takes XPS has the ID"
                );
                Vec::new()
            }
            RdpdrPdu::PrinterCacheData(change) => {
                vec![DeviceRedirectionOutput::PrinterSettings(
                    self.settings_change(change),
                )]
            }
            RdpdrPdu::Unknown {
                component,
                packet_id,
            } => {
                tracing::warn!(target: "rdp_rdpdr", component, packet_id, "unknown rdpdr message");
                self.terminate(DecodeError::InvalidField {
                    field: "RDPDR_HEADER",
                    reason: "names a Component and PacketId this client does not handle",
                })
            }
        }
    }

    fn settings_change(&mut self, change: PrinterCacheData) -> PrinterSettingsChange {
        match change {
            PrinterCacheData::Add {
                port_dos_name,
                driver_name,
                printer_name,
                config,
            } => PrinterSettingsChange::Added {
                device_id: self.printer_on(&port_dos_name),
                name: printer_name,
                driver_name,
                settings: config,
            },
            PrinterCacheData::Update {
                printer_name,
                config,
            } => {
                self.change_printer(&printer_name, |p| p.settings.clone_from(&config));
                PrinterSettingsChange::Updated {
                    name: printer_name,
                    settings: config,
                }
            }
            PrinterCacheData::Delete { printer_name } => {
                self.change_printer(&printer_name, |p| p.settings.clear());
                PrinterSettingsChange::Deleted { name: printer_name }
            }
            PrinterCacheData::Rename { old_name, new_name } => {
                if !new_name.is_empty() {
                    self.change_printer(&old_name, |p| p.name.clone_from(&new_name));
                }
                PrinterSettingsChange::Renamed {
                    name: old_name,
                    new_name,
                }
            }
        }
    }

    fn change_printer(&mut self, name: &str, change: impl Fn(&mut Printer)) {
        for at in 0..self.devices.len() {
            let named = self.devices[at].printer.as_ref().filter(|p| p.name == name);
            let Some(mut printer) = named.cloned() else {
                continue;
            };
            change(&mut printer);
            let changed = printer_data(&printer).and_then(|data| {
                self.room_for(data.len(), Some(at))?;
                Ok(data)
            });
            match changed {
                Ok(data) => {
                    let device = &mut self.devices[at];
                    device.announce.device_data = data;
                    device.printer = Some(printer);
                }
                Err(error) => tracing::warn!(
                    target: "rdp_rdpdr",
                    device_id = printer.device_id,
                    %error,
                    "the server's change to a printer does not fit its announcement and is not kept"
                ),
            }
        }
    }

    fn printer_on(&self, port_dos_name: &[u8; DOS_NAME_SIZE]) -> Option<u32> {
        fn port(field: &[u8; DOS_NAME_SIZE]) -> &[u8] {
            field.split(|&b| b == 0).next().unwrap_or_default()
        }
        self.devices
            .iter()
            .find(|d| {
                d.printer.is_some()
                    && d.state.is_announced()
                    && port(&d.announce.preferred_dos_name) == port(port_dos_name)
            })
            .map(|d| d.announce.device_id)
    }

    /// The device `device_id` when the server may send requests for it: it was announced and not
    /// removed.
    fn announced(&mut self, device_id: u32) -> Option<&mut HeldDevice> {
        self.devices
            .iter_mut()
            .find(|d| d.announce.device_id == device_id && d.state.is_announced())
    }

    /// Handle a Device I/O Request. One for a device never announced is ignored (3.1.5.2); one
    /// for a device removed since its announcement is `STATUS_UNSUCCESSFUL`.
    fn io_request(&mut self, request: IoRequest) -> Vec<DeviceRedirectionOutput> {
        let removed = self.removed.iter().find(|r| r.0 == request.device_id);
        let removed_unanswered = || {
            self.devices.iter().find(|d| {
                d.announce.device_id == request.device_id
                    && d.state == DeviceState::Waiting { removed: true }
            })
        };
        if let Some(kind) = removed
            .map(|r| r.1)
            .or_else(|| removed_unanswered().map(|d| d.kind))
        {
            return refuse_on(kind, &request, STATUS_UNSUCCESSFUL);
        }
        let Some(kind) = self.announced(request.device_id).map(|d| d.kind) else {
            tracing::warn!(
                target: "rdp_rdpdr",
                device_id = request.device_id,
                "Device I/O Request for no device ignored"
            );
            return Vec::new();
        };
        let body = match &request.body {
            Ok(body) => body.clone(),
            Err(_) if request.major == pdu::IRP_MJ_DEVICE_CONTROL && kind != DeviceKind::Port => {
                return refuse_on(kind, &request, STATUS_NOT_SUPPORTED);
            }
            Err(error) => {
                tracing::warn!(target: "rdp_rdpdr", %error, major = request.major, "Device I/O Request refused");
                return refuse_on(kind, &request, STATUS_UNSUCCESSFUL);
            }
        };
        match kind {
            DeviceKind::Drive { device_names } => self.drive_request(&request, body, device_names),
            DeviceKind::Printer { .. } => self.printer_request(kind, &request, body),
            DeviceKind::Port => self.port_request(&request, body),
        }
    }

    /// A printer's request: a job's open, writes and close reach the host, and every other known
    /// one is `STATUS_NOT_SUPPORTED`. A Create's fields are ignored, and so is a Write's `Offset`
    /// (`[MS-RDPEPC]` 2.2.2.7, 2.2.2.9).
    fn printer_request(
        &mut self,
        kind: DeviceKind,
        request: &IoRequest,
        body: IoBody,
    ) -> Vec<DeviceRedirectionOutput> {
        let reject = |status| refuse_on(kind, request, status);
        let job = Handle {
            device_id: request.device_id,
            file_id: request.file_id,
            kind: HandleKind::Job,
        };
        match (request.major, body) {
            (pdu::IRP_MJ_CREATE, _) => {
                if self.open_count() >= MAX_OPEN_FILES {
                    tracing::warn!(target: "rdp_rdpdr", "print job refused: too many files open");
                    return reject(STATUS_TOO_MANY_OPENED_FILES);
                }
                self.open_job(request)
            }
            (pdu::IRP_MJ_WRITE | pdu::IRP_MJ_CLOSE, _) if !self.handles.contains(&job) => {
                reject(STATUS_UNSUCCESSFUL)
            }
            (pdu::IRP_MJ_WRITE, IoBody::Write { data, .. }) => self.ask_printer(
                request,
                job.file_id,
                PendingKind::write(&data),
                PrinterRequest::Write {
                    job_id: job.file_id,
                    data,
                    xps: matches!(kind, DeviceKind::Printer { uses_xps: true, .. }),
                },
            ),
            (pdu::IRP_MJ_CLOSE, _) if self.is_waiting(request.completion_id) => {
                reject(STATUS_UNSUCCESSFUL)
            }
            (pdu::IRP_MJ_CLOSE, _) => self.close_handle(request, job),
            (major, _) if pdu::is_known_major(major) => reject(STATUS_NOT_SUPPORTED),
            _ => reject(STATUS_UNSUCCESSFUL),
        }
    }

    /// A job's or a port's Close answers what the host still owes on it `STATUS_CANCELLED`
    /// (3.2.5.2.5, `[MS-RDPESP]` 3.2.5.1.3).
    fn close_handle(
        &mut self,
        request: &IoRequest,
        handle: Handle,
    ) -> Vec<DeviceRedirectionOutput> {
        self.handles.retain(|h| *h != handle);
        let Handle {
            device_id,
            file_id,
            kind,
        } = handle;
        let completion_id = request.completion_id;
        let mut outputs = self.cancel_pending(|p| p.device_id == device_id && p.file_id == file_id);
        self.pending.push(Pending {
            completion_id,
            device_id,
            file_id,
            kind: PendingKind::CloseHandle(kind),
        });
        outputs.push(match kind {
            HandleKind::Job => DeviceRedirectionOutput::PrinterRequest {
                completion_id,
                device_id,
                request: PrinterRequest::Close { job_id: file_id },
            },
            HandleKind::Port => DeviceRedirectionOutput::PortRequest {
                completion_id,
                device_id,
                request: PortRequest::Close { file_id },
            },
        });
        outputs
    }

    /// A port's request: each one `[MS-RDPESP]` names reaches the host, and every other known one is
    /// `STATUS_NOT_SUPPORTED`.
    fn port_request(&mut self, request: &IoRequest, body: IoBody) -> Vec<DeviceRedirectionOutput> {
        let reject = |status| refuse(request, status);
        let port = Handle {
            device_id: request.device_id,
            file_id: request.file_id,
            kind: HandleKind::Port,
        };
        match (request.major, body) {
            (pdu::IRP_MJ_CREATE, IoBody::Create(create)) => {
                if self.open_count() >= MAX_OPEN_FILES {
                    tracing::warn!(target: "rdp_rdpdr", "port open refused: too many files open");
                    return reject(STATUS_TOO_MANY_OPENED_FILES);
                }
                let file_id = self.new_file_id();
                self.ask_port(
                    request,
                    file_id,
                    PendingKind::OpenHandle(HandleKind::Port),
                    PortRequest::Open {
                        file_id,
                        desired_access: create.desired_access,
                    },
                )
            }
            (
                pdu::IRP_MJ_READ
                | pdu::IRP_MJ_WRITE
                | pdu::IRP_MJ_DEVICE_CONTROL
                | pdu::IRP_MJ_CLOSE,
                _,
            ) if !self.handles.contains(&port) => reject(STATUS_UNSUCCESSFUL),
            (pdu::IRP_MJ_READ, IoBody::Read { length, .. }) => self.ask_port(
                request,
                port.file_id,
                PendingKind::Read { length },
                PortRequest::Read {
                    file_id: port.file_id,
                    length,
                },
            ),
            (pdu::IRP_MJ_WRITE, IoBody::Write { data, .. }) => self.ask_port(
                request,
                port.file_id,
                PendingKind::write(&data),
                PortRequest::Write {
                    file_id: port.file_id,
                    data,
                },
            ),
            (
                pdu::IRP_MJ_DEVICE_CONTROL,
                IoBody::DeviceControl {
                    code,
                    input,
                    output_length,
                },
            ) => self.ask_port(
                request,
                port.file_id,
                PendingKind::Control { output_length },
                PortRequest::Control {
                    file_id: port.file_id,
                    code,
                    input,
                    output_length,
                },
            ),
            (pdu::IRP_MJ_CLOSE, _) if self.is_waiting(request.completion_id) => {
                reject(STATUS_UNSUCCESSFUL)
            }
            (pdu::IRP_MJ_CLOSE, _) => self.close_handle(request, port),
            (major, _) if pdu::is_known_major(major) => reject(STATUS_NOT_SUPPORTED),
            _ => reject(STATUS_UNSUCCESSFUL),
        }
    }

    fn abort_handles(&mut self, which: impl Fn(&Handle) -> bool) -> Vec<DeviceRedirectionOutput> {
        self.handles
            .extract_if(.., |handle| which(handle))
            .map(
                |Handle {
                     device_id,
                     file_id,
                     kind,
                 }| match kind {
                    HandleKind::Job => DeviceRedirectionOutput::JobAborted {
                        device_id,
                        job_id: file_id,
                    },
                    HandleKind::Port => DeviceRedirectionOutput::PortAborted { device_id, file_id },
                },
            )
            .collect()
    }

    fn open_count(&self) -> usize {
        let waiting = self
            .pending
            .iter()
            .filter(|p| {
                matches!(
                    p.kind,
                    PendingKind::Open { .. }
                        | PendingKind::OpenHandle(_)
                        | PendingKind::CloseHandle(_)
                )
            })
            .count();
        self.files.len() + self.handles.len() + waiting
    }

    fn is_waiting(&self, completion_id: u32) -> bool {
        self.pending
            .iter()
            .any(|p| p.completion_id == completion_id)
    }

    fn open_job(&mut self, request: &IoRequest) -> Vec<DeviceRedirectionOutput> {
        let job_id = self.new_file_id();
        self.ask_printer(
            request,
            job_id,
            PendingKind::OpenHandle(HandleKind::Job),
            PrinterRequest::Open { job_id },
        )
    }

    fn new_file_id(&mut self) -> u32 {
        let (files, handles) = (&self.files, &self.handles);
        let pending = &self.pending;
        next_id(&mut self.last_file_id, |id| {
            files.iter().any(|f| f.file_id == id)
                || handles.iter().any(|h| h.file_id == id)
                || pending.iter().any(|p| p.file_id == id)
        })
    }

    fn drive_request(
        &mut self,
        request: &IoRequest,
        body: IoBody,
        device_names: DeviceNames,
    ) -> Vec<DeviceRedirectionOutput> {
        let reject = |status| refuse(request, status);
        match (request.major, body) {
            (pdu::IRP_MJ_CREATE, IoBody::Create(create)) => {
                self.create(request, create, device_names)
            }
            (pdu::IRP_MJ_CLOSE, _) => self.close(request),
            (pdu::IRP_MJ_READ, IoBody::Read { length, offset }) => {
                self.read(request, length, offset)
            }
            (pdu::IRP_MJ_WRITE, IoBody::Write { offset, data }) => {
                self.write(request, offset, data)
            }
            (pdu::IRP_MJ_SET_INFORMATION, IoBody::SetInformation { length, info }) => {
                self.set_information(request, length, info, device_names)
            }
            (pdu::IRP_MJ_QUERY_VOLUME_INFORMATION, IoBody::QueryVolumeInformation { class }) => {
                if let Ok(None) =
                    pdu::encode_volume_information(class, &VolumeInformation::default())
                {
                    return reject(STATUS_NOT_SUPPORTED);
                }
                self.ask(
                    request,
                    request.file_id,
                    PendingKind::Volume { class },
                    DriveRequest::QueryVolume,
                )
            }
            (pdu::IRP_MJ_QUERY_INFORMATION, IoBody::QueryInformation { class }) => {
                if self.file_mut(request.device_id, request.file_id).is_none() {
                    return reject(STATUS_UNSUCCESSFUL);
                }
                if pdu::encode_file_information(class, &FileInformation::default()).is_none() {
                    return reject(STATUS_NOT_SUPPORTED);
                }
                let file_id = request.file_id;
                self.ask(
                    request,
                    file_id,
                    PendingKind::Information { class },
                    DriveRequest::QueryInformation { file_id },
                )
            }
            (
                pdu::IRP_MJ_DIRECTORY_CONTROL,
                IoBody::QueryDirectory {
                    class,
                    initial,
                    path,
                },
            ) => self.query_directory(request, class, initial, &path, device_names),
            (major, _) if pdu::is_known_major(major) => reject(STATUS_NOT_SUPPORTED),
            _ => reject(STATUS_UNSUCCESSFUL),
        }
    }

    /// A Create: the path checked against the drive's wire rules, then handed to the host under
    /// a new `file_id`.
    fn create(
        &mut self,
        request: &IoRequest,
        create: CreateRequest,
        device_names: DeviceNames,
    ) -> Vec<DeviceRedirectionOutput> {
        let path = match drive_path(&create.path) {
            Ok(path) => path,
            Err(status) => return refuse(request, status),
        };
        if is_device_path(&path) || device_names.refuses_any(path.iter().map(String::as_str)) {
            return refuse(request, STATUS_ACCESS_DENIED);
        }
        let Some(disposition) = Disposition::from_wire(create.create_disposition) else {
            return refuse(request, STATUS_INVALID_PARAMETER);
        };
        if self.open_count() >= MAX_OPEN_FILES {
            tracing::warn!(target: "rdp_rdpdr", "Create refused: too many files open");
            return refuse(request, STATUS_TOO_MANY_OPENED_FILES);
        }
        let kind = if create.create_options & pdu::FILE_DIRECTORY_FILE != 0 {
            OpenKind::Directory
        } else if create.create_options & pdu::FILE_NON_DIRECTORY_FILE != 0 {
            OpenKind::File
        } else {
            OpenKind::Any
        };
        let file_id = self.new_file_id();
        let delete_on_close = create.create_options & pdu::FILE_DELETE_ON_CLOSE != 0;
        let open = DriveRequest::Open {
            file_id,
            path,
            kind,
            disposition,
            desired_access: create.desired_access,
            delete_on_close,
        };
        self.ask(
            request,
            file_id,
            PendingKind::Open {
                disposition,
                delete_on_close,
            },
            open,
        )
    }

    /// A Close: the file is forgotten, requests the host still owes about it are answered
    /// `STATUS_CANCELLED` (3.2.5.2.5), and the host is told.
    fn close(&mut self, request: &IoRequest) -> Vec<DeviceRedirectionOutput> {
        let Some(at) = self
            .files
            .iter()
            .position(|f| f.device_id == request.device_id && f.file_id == request.file_id)
        else {
            return refuse(request, STATUS_UNSUCCESSFUL);
        };
        let file = self.files.remove(at);
        let mut outputs =
            self.cancel_pending(|p| p.device_id == file.device_id && p.file_id == file.file_id);
        outputs.push(DeviceRedirectionOutput::FileClosed {
            device_id: file.device_id,
            file_id: file.file_id,
            delete: file.delete,
        });
        outputs.push(DeviceRedirectionOutput::Send(pdu::encode_io_completion(
            request.device_id,
            request.completion_id,
            STATUS_SUCCESS,
            pdu::failure_body(pdu::IRP_MJ_CLOSE),
        )));
        outputs
    }

    /// A Read: handed to the host, except what `[MS-FSA]` 2.1.5.3 answers before the file's data
    /// is reached, and a read of a directory or of a file not open.
    fn read(
        &mut self,
        request: &IoRequest,
        length: u32,
        offset: u64,
    ) -> Vec<DeviceRedirectionOutput> {
        let Some(file) = self.file_mut(request.device_id, request.file_id) else {
            return refuse(request, STATUS_UNSUCCESSFUL);
        };
        if file.directory {
            return refuse(request, STATUS_INVALID_DEVICE_REQUEST);
        }
        if offset
            .checked_add(u64::from(length))
            .is_none_or(|end| end > MAX_FILE_END)
        {
            return refuse(request, STATUS_INVALID_PARAMETER);
        }
        if length == 0 {
            return vec![DeviceRedirectionOutput::Send(pdu::encode_io_completion(
                request.device_id,
                request.completion_id,
                STATUS_SUCCESS,
                &0u32.to_le_bytes(),
            ))];
        }
        let file_id = request.file_id;
        self.ask(
            request,
            file_id,
            PendingKind::Read { length },
            DriveRequest::Read {
                file_id,
                offset,
                length,
            },
        )
    }

    /// A Write: handed to the host, except a write to a directory or a file not open, and a
    /// range past `MAXLONGLONG` (`[MS-FSA]` 2.1.5.4). A zero-length write still reaches the host,
    /// which refuses it first on a read-only drive.
    fn write(
        &mut self,
        request: &IoRequest,
        offset: u64,
        data: Vec<u8>,
    ) -> Vec<DeviceRedirectionOutput> {
        let appends = self
            .announced_as
            .is_some_and(|(version, _)| version >= APPEND_FROM);
        let Some(file) = self.file_mut(request.device_id, request.file_id) else {
            return refuse(request, STATUS_UNSUCCESSFUL);
        };
        if file.directory {
            return refuse(request, STATUS_INVALID_DEVICE_REQUEST);
        }
        let offset = if appends && offset == u64::MAX {
            WriteOffset::Append
        } else {
            if offset
                .checked_add(data.len() as u64)
                .is_none_or(|end| end > MAX_FILE_END)
            {
                return refuse(request, STATUS_INVALID_PARAMETER);
            }
            WriteOffset::At(offset)
        };
        let file_id = request.file_id;
        self.ask(
            request,
            file_id,
            PendingKind::write(&data),
            DriveRequest::Write {
                file_id,
                offset,
                data,
            },
        )
    }

    /// A Set Information: each class 2.2.3.3.9 names reaches the host as its own request, a
    /// rename target checked against the wire first. Every response repeats the request's
    /// `Length` (2.2.3.4.9).
    fn set_information(
        &mut self,
        request: &IoRequest,
        length: u32,
        info: SetInformation,
        device_names: DeviceNames,
    ) -> Vec<DeviceRedirectionOutput> {
        let reject = |status| refuse(request, status);
        let Some(file) = self.file_mut(request.device_id, request.file_id) else {
            return reject(STATUS_UNSUCCESSFUL);
        };
        let (directory, file_id) = (file.directory, request.file_id);
        let mut delete = None;
        let drive_request = match info {
            SetInformation::EndOfFile(size) | SetInformation::Allocation(size)
                if directory || size > MAX_FILE_END =>
            {
                return reject(STATUS_INVALID_PARAMETER);
            }
            SetInformation::EndOfFile(size) => DriveRequest::SetEndOfFile { file_id, size },
            SetInformation::Allocation(size) => DriveRequest::SetAllocationSize { file_id, size },
            SetInformation::Basic(info) => DriveRequest::SetBasic { file_id, info },
            SetInformation::Disposition { delete_pending } => {
                delete = Some(delete_pending);
                DriveRequest::Delete {
                    file_id,
                    delete: delete_pending,
                }
            }
            SetInformation::Rename {
                replace_if_exists,
                root_directory,
                path,
            } => {
                if root_directory != 0 {
                    return reject(STATUS_INVALID_PARAMETER);
                }
                let path = match drive_path(&path) {
                    Ok(path) if !path.is_empty() => path,
                    Ok(_) => return reject(STATUS_OBJECT_NAME_INVALID),
                    Err(status) => return reject(status),
                };
                if device_names.refuses_any(path.iter().map(String::as_str)) {
                    return reject(STATUS_ACCESS_DENIED);
                }
                DriveRequest::Rename {
                    file_id,
                    path,
                    replace_if_exists,
                }
            }
            SetInformation::Other { .. } => return reject(STATUS_NOT_SUPPORTED),
        };
        self.ask(
            request,
            file_id,
            PendingKind::Set { length, delete },
            drive_request,
        )
    }

    /// A Query Directory: a first query asks the host for the directory's entries, and a later
    /// one takes the next entry that matched (2.2.3.3.10).
    fn query_directory(
        &mut self,
        request: &IoRequest,
        class: u32,
        initial: bool,
        path: &[u16],
        device_names: DeviceNames,
    ) -> Vec<DeviceRedirectionOutput> {
        let Some(file) = self.file_mut(request.device_id, request.file_id) else {
            return refuse(request, STATUS_UNSUCCESSFUL);
        };
        if !file.directory {
            return refuse(request, STATUS_NOT_A_DIRECTORY);
        }
        if let Ok(None) = pdu::encode_directory_entry(class, "", &FileInformation::default()) {
            return refuse(request, STATUS_NOT_SUPPORTED);
        }
        if !initial {
            let pending = Pending {
                completion_id: request.completion_id,
                device_id: request.device_id,
                file_id: request.file_id,
                kind: PendingKind::Listing {
                    class,
                    pattern: Vec::new(),
                },
            };
            return vec![DeviceRedirectionOutput::Send(next_entry(
                &pending,
                class,
                file,
                STATUS_NO_MORE_FILES,
            ))];
        }
        file.listing.clear();
        let mut path = match drive_path(path) {
            Ok(path) => path,
            Err(status) => return refuse(request, status),
        };
        let pattern = path.pop().unwrap_or_else(|| "*".to_string());
        if device_names.refuses_any(path.iter().map(String::as_str)) {
            return refuse(request, STATUS_ACCESS_DENIED);
        }
        let file_id = request.file_id;
        self.ask(
            request,
            file_id,
            PendingKind::Listing {
                class,
                pattern: pattern.chars().collect(),
            },
            DriveRequest::ListDirectory { file_id, path },
        )
    }

    /// Hand `drive_request` to the host, or refuse it when [`MAX_PENDING_REQUESTS`] already
    /// wait or its `CompletionId` is already waiting.
    fn ask(
        &mut self,
        request: &IoRequest,
        file_id: u32,
        kind: PendingKind,
        drive_request: DriveRequest,
    ) -> Vec<DeviceRedirectionOutput> {
        let output = DeviceRedirectionOutput::DriveRequest {
            completion_id: request.completion_id,
            device_id: request.device_id,
            request: drive_request,
        };
        self.wait(request, file_id, kind, output)
    }

    fn ask_printer(
        &mut self,
        request: &IoRequest,
        file_id: u32,
        kind: PendingKind,
        printer_request: PrinterRequest,
    ) -> Vec<DeviceRedirectionOutput> {
        let output = DeviceRedirectionOutput::PrinterRequest {
            completion_id: request.completion_id,
            device_id: request.device_id,
            request: printer_request,
        };
        self.wait(request, file_id, kind, output)
    }

    fn ask_port(
        &mut self,
        request: &IoRequest,
        file_id: u32,
        kind: PendingKind,
        port_request: PortRequest,
    ) -> Vec<DeviceRedirectionOutput> {
        let output = DeviceRedirectionOutput::PortRequest {
            completion_id: request.completion_id,
            device_id: request.device_id,
            request: port_request,
        };
        self.wait(request, file_id, kind, output)
    }

    fn wait(
        &mut self,
        request: &IoRequest,
        file_id: u32,
        kind: PendingKind,
        output: DeviceRedirectionOutput,
    ) -> Vec<DeviceRedirectionOutput> {
        let status = if self.pending.len() >= MAX_PENDING_REQUESTS {
            tracing::warn!(target: "rdp_rdpdr", "Device I/O Request refused: too many waiting");
            STATUS_INSUFFICIENT_RESOURCES
        } else if self.is_waiting(request.completion_id) {
            STATUS_UNSUCCESSFUL
        } else {
            STATUS_SUCCESS
        };
        if status != STATUS_SUCCESS {
            return vec![DeviceRedirectionOutput::Send(pdu::encode_io_completion(
                request.device_id,
                request.completion_id,
                status,
                &kind.failed_body(),
            ))];
        }
        self.pending.push(Pending {
            completion_id: request.completion_id,
            device_id: request.device_id,
            file_id,
            kind,
        });
        vec![output]
    }

    fn take_pending(
        &mut self,
        completion_id: u32,
        fits: impl FnOnce(&PendingKind) -> bool,
    ) -> Result<Pending, RespondError> {
        let at = self.pending_at(completion_id, fits)?;
        Ok(self.pending.remove(at))
    }

    fn pending_at(
        &self,
        completion_id: u32,
        fits: impl FnOnce(&PendingKind) -> bool,
    ) -> Result<usize, RespondError> {
        let at = self
            .pending
            .iter()
            .position(|p| p.completion_id == completion_id)
            .ok_or(RespondError::NotRequested)?;
        if !fits(&self.pending[at].kind) {
            return Err(RespondError::WrongKind);
        }
        Ok(at)
    }

    /// Answer every waiting request `which` selects with `STATUS_CANCELLED`.
    fn cancel_pending(&mut self, which: impl Fn(&Pending) -> bool) -> Vec<DeviceRedirectionOutput> {
        let (cancelled, kept) = core::mem::take(&mut self.pending)
            .into_iter()
            .partition(|p| which(p));
        self.pending = kept;
        cancelled
            .iter()
            .map(|p: &Pending| {
                DeviceRedirectionOutput::Send(complete(p, STATUS_CANCELLED, &p.kind.failed_body()))
            })
            .collect()
    }

    /// Forget every file, job, open port and waiting request, telling the host of each but the
    /// requests.
    fn close_all(&mut self) -> Vec<DeviceRedirectionOutput> {
        self.pending.clear();
        let mut outputs: Vec<_> = self
            .files
            .drain(..)
            .map(|f| DeviceRedirectionOutput::FileClosed {
                device_id: f.device_id,
                file_id: f.file_id,
                delete: f.delete,
            })
            .collect();
        outputs.extend(self.abort_handles(|_| true));
        outputs
    }

    fn file_mut(&mut self, device_id: u32, file_id: u32) -> Option<&mut OpenFile> {
        self.files
            .iter_mut()
            .find(|f| f.device_id == device_id && f.file_id == file_id)
    }

    fn terminate(&mut self, error: DecodeError) -> Vec<DeviceRedirectionOutput> {
        tracing::warn!(target: "rdp_rdpdr", %error, "device redirection channel ended");
        self.terminated = true;
        let mut outputs = self.close_all();
        outputs.push(DeviceRedirectionOutput::Terminated(error));
        outputs
    }
}

/// A Device I/O Response to the request `pending` stands for.
fn complete(pending: &Pending, status: u32, body: &[u8]) -> Vec<u8> {
    pdu::encode_io_completion(pending.device_id, pending.completion_id, status, body)
}

fn refuse(request: &IoRequest, status: u32) -> Vec<DeviceRedirectionOutput> {
    refuse_with(request, status, &refused_body(request, false))
}

fn refuse_on(kind: DeviceKind, request: &IoRequest, status: u32) -> Vec<DeviceRedirectionOutput> {
    let printer = matches!(kind, DeviceKind::Printer { .. });
    refuse_with(request, status, &refused_body(request, printer))
}

fn refused_body(request: &IoRequest, printer: bool) -> Vec<u8> {
    match (&request.body, request.major) {
        (Ok(IoBody::SetInformation { length, .. }), _) => length.to_le_bytes().to_vec(),
        (_, pdu::IRP_MJ_CREATE) if printer => PRINT_CREATE_FAILED.to_vec(),
        (_, major) => pdu::failure_body(major).to_vec(),
    }
}

fn refuse_with(request: &IoRequest, status: u32, body: &[u8]) -> Vec<DeviceRedirectionOutput> {
    tracing::debug!(
        target: "rdp_rdpdr",
        major = request.major,
        minor = request.minor,
        status,
        "Device I/O Request refused"
    );
    vec![DeviceRedirectionOutput::Send(pdu::encode_io_completion(
        request.device_id,
        request.completion_id,
        status,
        body,
    ))]
}

/// The Query Directory response carrying `file`'s next matched entry, or `none_left` when
/// there is none.
fn next_entry(pending: &Pending, class: u32, file: &mut OpenFile, none_left: u32) -> Vec<u8> {
    match file.listing.pop_front() {
        Some(entry) => {
            let buffer = pdu::encode_directory_entry(class, &entry.name, &entry.info)
                .expect("respond_listing refuses a name no entry carries")
                .expect("only an implemented class is asked for");
            let body = pdu::length_prefixed(&buffer, true)
                .expect("respond_listing refuses a name no entry carries");
            complete(pending, STATUS_SUCCESS, &body)
        }
        None => {
            let body = pdu::length_prefixed(&[], true).expect("an empty buffer fits a message");
            complete(pending, none_left, &body)
        }
    }
}

/// The next nonzero id after `last` that `in_use` does not claim.
fn next_id(last: &mut u32, in_use: impl Fn(u32) -> bool) -> u32 {
    loop {
        *last = last.wrapping_add(1);
        if *last != 0 && !in_use(*last) {
            return *last;
        }
    }
}

/// A server path's components below the drive's root, or the NTSTATUS refusing it. A path
/// that is not UTF-16, holds a NUL, or has a component that is `.` or `..` or holds `/` or `:`
/// cannot stay inside the drive and is `STATUS_OBJECT_NAME_INVALID`.
fn drive_path(units: &[u16]) -> Result<Vec<String>, u32> {
    let path = String::from_utf16(units).map_err(|_| STATUS_OBJECT_NAME_INVALID)?;
    let components: Vec<String> = path
        .split('\\')
        .filter(|c| !c.is_empty())
        .map(str::to_string)
        .collect();
    let escapes = |c: &String| c == "." || c == ".." || c.contains(['\0', '/', ':']);
    if components.iter().any(escapes) {
        return Err(STATUS_OBJECT_NAME_INVALID);
    }
    Ok(components)
}

/// Whether `name` matches `pattern` as a Windows file system does (`[MS-FSA]` 2.1.4.4),
/// ignoring case: `*` any run of characters, `?` any one, and the DOS wildcards `<` (any run
/// up to the name's last `.`), `>` (any one, or none at a `.` or the end) and `"` (a `.`, or
/// none at the end).
fn matches_pattern(pattern: &[char], name: &str) -> bool {
    let name: Vec<char> = name.chars().flat_map(char::to_lowercase).collect();
    let pattern: Vec<char> = pattern.iter().flat_map(|c| c.to_lowercase()).collect();
    let last_dot = name.iter().rposition(|&c| c == '.');
    // reachable[j]: the pattern so far can end having consumed `name[..j]`.
    let mut reachable = vec![false; name.len() + 1];
    reachable[0] = true;
    for &p in &pattern {
        let Some(first) = reachable.iter().position(|&r| r) else {
            return false;
        };
        let mut next = vec![false; name.len() + 1];
        // `*` and `<` reach every position from the first reachable one on, so each is one
        // pass over the name rather than one per reachable position.
        if p == '*' {
            next[first..].fill(true);
            reachable = next;
            continue;
        }
        if p == '<' {
            let stop = last_dot.unwrap_or(name.len());
            if first <= stop {
                next[first..=stop].fill(true);
            }
            for j in stop + 1..=name.len() {
                next[j] |= reachable[j];
            }
            reachable = next;
            continue;
        }
        for j in first..=name.len() {
            if !reachable[j] {
                continue;
            }
            match p {
                '?' => {
                    if j < name.len() {
                        next[j + 1] = true;
                    }
                }
                '>' => {
                    if j < name.len() && name[j] != '.' {
                        next[j + 1] = true;
                    } else {
                        next[j] = true;
                    }
                }
                '"' => {
                    if j < name.len() && name[j] == '.' {
                        next[j + 1] = true;
                    } else if j == name.len() {
                        next[j] = true;
                    }
                }
                c => {
                    if j < name.len() && name[j] == c {
                        next[j + 1] = true;
                    }
                }
            }
        }
        reachable = next;
    }
    reachable[name.len()]
}

/// A message that arrived before the Server Announce it depends on, skipped (3.1.5.2 allows
/// ending the channel instead).
fn out_of_sequence(what: &'static str) -> Vec<DeviceRedirectionOutput> {
    tracing::warn!(target: "rdp_rdpdr", what, "rdpdr message before Server Announce skipped");
    Vec::new()
}

/// The highest client version not above the server's.
fn client_version(server: u16) -> u16 {
    CLIENT_VERSIONS
        .into_iter()
        .find(|&v| v <= server)
        .unwrap_or(CLIENT_VERSIONS[CLIENT_VERSIONS.len() - 1])
}

/// The General, Printer, Port and Drive capability sets this client supports (2.2.2.8).
fn client_capabilities(version: u16) -> [CapabilitySet; 4] {
    [
        CapabilitySet::General(GeneralCapability {
            version: GENERAL_CAPABILITY_VERSION_02,
            os_type: 0,
            os_version: 0,
            protocol_minor: version,
            io_code1: IO_CODE1_ALWAYS_SET,
            extended_pdu: pdu::RDPDR_DEVICE_REMOVE_PDUS
                | RDPDR_CLIENT_DISPLAY_NAME_PDU
                | RDPDR_USER_LOGGEDON_PDU,
            extra_flags1: pdu::ENABLE_ASYNCIO,
            special_type_device_cap: 0,
        }),
        CapabilitySet::Other {
            kind: pdu::CAP_PRINTER_TYPE,
            version: pdu::PRINT_CAPABILITY_VERSION_01,
        },
        CapabilitySet::Other {
            kind: pdu::CAP_PORT_TYPE,
            version: pdu::PORT_CAPABILITY_VERSION_01,
        },
        CapabilitySet::Other {
            kind: CAP_DRIVE_TYPE,
            version: DRIVE_CAPABILITY_VERSION_02,
        },
    ]
}

/// Whether `PreferredDosName` may hold `name`'s characters (2.2.1.3), whatever its length.
fn is_dos_name(name: &str) -> bool {
    let last = name.len().saturating_sub(1);
    !name.is_empty()
        && name.bytes().enumerate().all(|(at, b)| {
            b.is_ascii() && b != 0 && !b"<>\"/\\|".contains(&b) && (b != b':' || at == last)
        })
}

/// A drive's announcement: its name cut to fit `PreferredDosName`, and in full as
/// NUL-terminated ASCII in `DeviceData`, which the server reads as 8-bit characters.
fn drive_announce(drive: Drive) -> Result<DeviceAnnounce, DriveError> {
    if !is_dos_name(&drive.name) {
        return Err(DriveError::InvalidName(drive.name));
    }
    let name = &drive.name;
    let mut preferred_dos_name = [0; DOS_NAME_SIZE];
    let fits = name.len().min(DOS_NAME_SIZE - 1);
    preferred_dos_name[..fits].copy_from_slice(&name.as_bytes()[..fits]);
    let device_data = name.bytes().chain([0]).collect();
    Ok(DeviceAnnounce {
        device_type: RDPDR_DTYP_FILESYSTEM,
        device_id: drive.device_id,
        preferred_dos_name,
        device_data,
    })
}

/// A port's announcement: its name whole in `PreferredDosName`, and no `DeviceData`
/// (`[MS-RDPESP]` 2.2.2.1).
fn port_announce(port: Port) -> Result<DeviceAnnounce, PortError> {
    if !is_dos_name(&port.name) || port.name.len() >= DOS_NAME_SIZE {
        return Err(PortError::InvalidName(port.name));
    }
    let mut preferred_dos_name = [0; DOS_NAME_SIZE];
    preferred_dos_name[..port.name.len()].copy_from_slice(port.name.as_bytes());
    Ok(DeviceAnnounce {
        device_type: match port.kind {
            PortKind::Serial => pdu::RDPDR_DTYP_SERIAL,
            PortKind::Parallel => pdu::RDPDR_DTYP_PARALLEL,
        },
        device_id: port.device_id,
        preferred_dos_name,
        device_data: Vec::new(),
    })
}

/// A printer's announcement on the port `PRN<port>` (`[MS-RDPEPC]` 2.2.2.1).
fn printer_announce(printer: &Printer, port: u32) -> Result<DeviceAnnounce, PrinterError> {
    let valid = |name: &str| !name.is_empty() && !name.contains('\0');
    if !valid(&printer.name) {
        return Err(PrinterError::InvalidName(printer.name.clone()));
    }
    if !valid(&printer.driver_name) {
        return Err(PrinterError::InvalidDriverName(printer.driver_name.clone()));
    }
    let mut preferred_dos_name = [0; DOS_NAME_SIZE];
    let port = format!("PRN{port}");
    preferred_dos_name[..port.len()].copy_from_slice(port.as_bytes());
    Ok(DeviceAnnounce {
        device_type: pdu::RDPDR_DTYP_PRINT,
        device_id: printer.device_id,
        preferred_dos_name,
        device_data: printer_data(printer).map_err(PrinterError::Encode)?,
    })
}

fn printer_data(printer: &Printer) -> Result<Vec<u8>, EncodeError> {
    let mut flags = 0;
    if printer.default {
        flags |= pdu::RDPDR_PRINTER_ANNOUNCE_FLAG_DEFAULTPRINTER;
    }
    if printer.takes_xps {
        flags |= pdu::RDPDR_PRINTER_ANNOUNCE_FLAG_XPSFORMAT;
    }
    pdu::encode_printer_data(
        flags,
        &printer.driver_name,
        &printer.name,
        &printer.settings,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use justrdp_pdu::rdpdr::{IRP_MJ_CREATE, IRP_MJ_READ, STATUS_INVALID_DEVICE_REQUEST};

    fn server_announce(version_minor: u16, client_id: u32) -> Vec<u8> {
        let mut m = vec![0x72, 0x44, 0x6e, 0x49, 0x01, 0x00];
        m.extend_from_slice(&version_minor.to_le_bytes());
        m.extend_from_slice(&client_id.to_le_bytes());
        m
    }

    fn client_id_confirm(client_id: u32) -> Vec<u8> {
        let mut m = vec![0x72, 0x44, 0x43, 0x43, 0x01, 0x00, 0x0d, 0x00];
        m.extend_from_slice(&client_id.to_le_bytes());
        m
    }

    const SERVER_CAPABILITIES: [u8; 16] = [
        0x72, 0x44, 0x50, 0x53, 0x01, 0x00, 0x00, 0x00, 0x04, 0x00, 0x08, 0x00, 0x02, 0x00, 0x00,
        0x00,
    ];
    const USER_LOGGED_ON: [u8; 4] = [0x72, 0x44, 0x4c, 0x55];

    fn device_reply(device_id: u32, status: u32) -> Vec<u8> {
        let mut m = vec![0x72, 0x44, 0x72, 0x64];
        m.extend_from_slice(&device_id.to_le_bytes());
        m.extend_from_slice(&status.to_le_bytes());
        m
    }

    fn io_request(device_id: u32, completion_id: u32, major: u32) -> Vec<u8> {
        let mut m = vec![0x72, 0x44, 0x52, 0x49];
        for field in [device_id, 0, completion_id, major, 0] {
            m.extend_from_slice(&field.to_le_bytes());
        }
        m
    }

    fn sent(outputs: &[DeviceRedirectionOutput]) -> Vec<&[u8]> {
        outputs
            .iter()
            .filter_map(|o| match o {
                DeviceRedirectionOutput::Send(m) => Some(m.as_slice()),
                _ => None,
            })
            .collect()
    }

    fn drive(device_id: u32, name: &str) -> Drive {
        Drive {
            device_id,
            name: name.to_string(),
            device_names: DeviceNames::Refuse,
        }
    }

    fn helper() -> DeviceRedirection {
        DeviceRedirection::new("host", vec![drive(1, "justrdp")], 0xABCD).unwrap()
    }

    /// Through User Logged On, the sequence the VM runs.
    fn ready() -> DeviceRedirection {
        logged_on(helper())
    }

    fn logged_on(mut h: DeviceRedirection) -> DeviceRedirection {
        h.process(&server_announce(0x0d, 7));
        h.process(&SERVER_CAPABILITIES);
        h.process(&client_id_confirm(7));
        h.process(&USER_LOGGED_ON);
        h
    }

    #[test]
    fn the_channel_is_requested_initialized() {
        let def = channel_def();
        assert_eq!(def.name_str(), "rdpdr");
        assert_eq!(def.options, CHANNEL_OPTION_INITIALIZED);
    }

    /// Each Server Announce is answered with the Client Announce Reply and the Client Name, the
    /// reply echoing a version-12-or-later server's ClientId.
    #[test]
    fn server_announce_is_answered_with_reply_and_name() {
        let mut h = helper();
        for client_id in [7, 8] {
            let outputs = h.process(&server_announce(0x0d, client_id));
            assert_eq!(
                sent(&outputs),
                vec![
                    pdu::encode_client_announce_reply(0x0d, client_id).as_slice(),
                    pdu::encode_client_name("host").unwrap().as_slice(),
                ]
            );
        }
    }

    /// Below version 12 the ClientId is the host's random value, and the version never exceeds
    /// the server's.
    #[test]
    fn an_older_server_gets_the_random_client_id_and_its_own_version() {
        let outputs = helper().process(&server_announce(0x0a, 7));
        assert_eq!(
            sent(&outputs)[0],
            pdu::encode_client_announce_reply(0x0a, 0xABCD)
        );
        assert_eq!(client_version(0x0e), 0x0d);
        assert_eq!(client_version(0x0b), 0x0a);
        assert_eq!(client_version(0x01), 0x02);
    }

    /// The capability response carries General (always-set ioCode1, no security bits, no async
    /// I/O, User Logged On), Printer version 1, Port version 1 and Drive version 2, and nothing else.
    #[test]
    fn capabilities_are_answered_with_general_printer_port_and_drive() {
        let mut h = helper();
        h.process(&server_announce(0x0c, 7));
        let outputs = h.process(&SERVER_CAPABILITIES);
        assert_eq!(
            sent(&outputs),
            vec![
                pdu::encode_client_capabilities(&client_capabilities(0x0c))
                    .unwrap()
                    .as_slice()
            ]
        );
        let [CapabilitySet::General(general), _, _, drive] = client_capabilities(0x0c) else {
            unreachable!()
        };
        assert_eq!(general.io_code1, 0x3FFF);
        assert_eq!(
            general.extra_flags1,
            pdu::ENABLE_ASYNCIO,
            "requests are paired by CompletionId, so overlapping ones are allowed"
        );
        assert_eq!(
            general.extended_pdu & RDPDR_USER_LOGGEDON_PDU,
            RDPDR_USER_LOGGEDON_PDU
        );
        assert_eq!(
            general.extended_pdu & pdu::RDPDR_DEVICE_REMOVE_PDUS,
            pdu::RDPDR_DEVICE_REMOVE_PDUS,
            "removing a drive is implemented, so it is advertised"
        );
        assert_eq!(general.protocol_minor, 0x0c);
        assert_eq!(
            drive,
            CapabilitySet::Other {
                kind: CAP_DRIVE_TYPE,
                version: 2
            }
        );
    }

    /// Drives are announced once, on User Logged On, and the server's answer to each is
    /// surfaced.
    #[test]
    fn drives_are_announced_after_logon_and_their_answers_surfaced() {
        let mut h = helper();
        h.process(&server_announce(0x0d, 7));
        h.process(&SERVER_CAPABILITIES);
        assert!(h.process(&client_id_confirm(7)).is_empty());
        let announce = h.process(&USER_LOGGED_ON);
        assert_eq!(
            sent(&announce),
            vec![
                pdu::encode_device_list_announce(&[drive_announce(drive(1, "justrdp")).unwrap()])
                    .unwrap()
                    .as_slice()
            ]
        );
        assert!(h.process(&USER_LOGGED_ON).is_empty());
        assert_eq!(
            h.process(&device_reply(1, STATUS_SUCCESS)),
            vec![DeviceRedirectionOutput::DriveAccepted { device_id: 1 }]
        );
        assert_eq!(
            h.process(&device_reply(1, STATUS_UNSUCCESSFUL)),
            vec![DeviceRedirectionOutput::DriveRefused {
                device_id: 1,
                status: STATUS_UNSUCCESSFUL
            }]
        );
        assert!(h.process(&device_reply(9, STATUS_SUCCESS)).is_empty());
    }

    /// A drive's name is cut to seven ASCII characters for `PreferredDosName` and sent in full
    /// in `DeviceData`.
    #[test]
    fn a_drive_name_fills_both_fields() {
        let announce = drive_announce(drive(3, "projects")).unwrap();
        assert_eq!(&announce.preferred_dos_name, b"project\0");
        assert_eq!(announce.device_data, b"projects\0");
        assert_eq!(announce.device_type, RDPDR_DTYP_FILESYSTEM);
    }

    #[test]
    fn a_computer_name_holding_u0000_is_refused() {
        assert!(DeviceRedirection::new("a.b", vec![drive(1, "justrdp")], 0).is_ok());
        for name in ["a\0b", "\0", "ab\0"] {
            assert_eq!(
                DeviceRedirection::new(name, vec![drive(1, "justrdp")], 0).err(),
                Some(DriveError::ComputerName),
                "{name:?}"
            );
        }
    }

    #[test]
    fn invalid_drives_are_refused() {
        for name in ["", "a/b", "a|b", "a:b", "caf\u{e9}", "a\0"] {
            assert_eq!(
                DeviceRedirection::new("host", vec![drive(1, name)], 0).err(),
                Some(DriveError::InvalidName(name.to_string())),
                "{name:?}"
            );
        }
        assert!(DeviceRedirection::new("host", vec![drive(1, "c:")], 0).is_ok());
        assert_eq!(
            DeviceRedirection::new("host", vec![drive(1, "a"), drive(1, "b")], 0).err(),
            Some(DriveError::DuplicateId(1))
        );
    }

    /// Every I/O request is refused with its body's fields zeroed: not supported for a known
    /// major function, unsuccessful for an unknown one; one for no announced device is ignored.
    /// A known major function not implemented yet is `STATUS_NOT_SUPPORTED`, an unknown one
    /// `STATUS_UNSUCCESSFUL`, each with its body's fields zeroed; a request for no announced
    /// device is ignored.
    #[test]
    fn unimplemented_requests_are_refused() {
        let mut h = ready();
        assert_eq!(
            sent(&h.process(&io_request(1, 6, pdu::IRP_MJ_LOCK_CONTROL))),
            vec![pdu::encode_io_completion(1, 6, STATUS_NOT_SUPPORTED, &[0; 5]).as_slice()]
        );
        assert_eq!(
            sent(&h.process(&io_request(1, 7, 0x0000_0001))),
            vec![pdu::encode_io_completion(1, 7, STATUS_UNSUCCESSFUL, &[]).as_slice()]
        );
        assert!(h.process(&io_request(2, 8, IRP_MJ_CREATE)).is_empty());
    }

    /// A request whose header reads but whose body does not is refused, and the channel goes
    /// on.
    #[test]
    fn a_request_with_a_malformed_body_is_refused() {
        let mut h = ready();
        assert_eq!(
            sent(&h.process(&io_request(1, 5, IRP_MJ_CREATE))),
            vec![pdu::encode_io_completion(1, 5, STATUS_UNSUCCESSFUL, &[0; 5]).as_slice()]
        );
        assert!(!h.terminated);
    }

    fn utf16(path: &str) -> Vec<u8> {
        path.encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect()
    }

    fn header(file_id: u32, completion_id: u32, major: u32, minor: u32) -> Vec<u8> {
        let mut m = vec![0x72, 0x44, 0x52, 0x49];
        for field in [1, file_id, completion_id, major, minor] {
            m.extend_from_slice(&field.to_le_bytes());
        }
        m
    }

    fn to_device(device_id: u8, mut request: Vec<u8>) -> Vec<u8> {
        request[4] = device_id;
        request
    }

    fn answer_from(device_id: u8, completion_id: u8, status: u32, body: &[u8]) -> Vec<u8> {
        let mut m = vec![0x72, 0x44, 0x43, 0x49, device_id, 0, 0, 0];
        m.extend_from_slice(&[completion_id, 0, 0, 0]);
        m.extend_from_slice(&status.to_le_bytes());
        m.extend_from_slice(body);
        m
    }

    fn create(completion_id: u32, disposition: u32, options: u32, path: &str) -> Vec<u8> {
        let mut m = header(0, completion_id, IRP_MJ_CREATE, 0);
        let path = utf16(path);
        for field in [0x0012_0089u32, 0, 0, 0x80, 7, disposition, options] {
            m.extend_from_slice(&field.to_le_bytes());
        }
        m.extend_from_slice(&(path.len() as u32).to_le_bytes());
        m.extend_from_slice(&path);
        m
    }

    fn close(completion_id: u32, file_id: u32) -> Vec<u8> {
        let mut m = header(file_id, completion_id, pdu::IRP_MJ_CLOSE, 0);
        m.extend_from_slice(&[0; 32]);
        m
    }

    fn query(completion_id: u32, file_id: u32, major: u32, class: u32) -> Vec<u8> {
        let mut m = header(file_id, completion_id, major, 0);
        m.extend_from_slice(&class.to_le_bytes());
        m.extend_from_slice(&0u32.to_le_bytes());
        m.extend_from_slice(&[0; 24]);
        m
    }

    fn query_directory(
        completion_id: u32,
        file_id: u32,
        class: u32,
        path: Option<&str>,
    ) -> Vec<u8> {
        let mut m = header(
            file_id,
            completion_id,
            pdu::IRP_MJ_DIRECTORY_CONTROL,
            pdu::IRP_MN_QUERY_DIRECTORY,
        );
        let path = path.map(utf16);
        m.extend_from_slice(&class.to_le_bytes());
        m.push(u8::from(path.is_some()));
        let path = path.unwrap_or_default();
        m.extend_from_slice(&(path.len() as u32).to_le_bytes());
        m.extend_from_slice(&[0; 23]);
        m.extend_from_slice(&path);
        m
    }

    fn asked(outputs: &[DeviceRedirectionOutput]) -> &DriveRequest {
        match outputs {
            [DeviceRedirectionOutput::DriveRequest { request, .. }] => request,
            other => panic!("expected one drive request, got {other:?}"),
        }
    }

    /// Open `path` as a directory and answer that it is one, returning its `file_id`.
    fn open_directory(h: &mut DeviceRedirection, completion_id: u32, path: &str) -> u32 {
        let outputs = h.process(&create(completion_id, pdu::FILE_OPEN, 1, path));
        let DriveRequest::Open { file_id, .. } = *asked(&outputs) else {
            panic!("expected an Open");
        };
        h.respond_open(completion_id, Ok(Opened::Directory))
            .unwrap();
        file_id
    }

    fn file(name: &str, size: u64, directory: bool) -> DirectoryEntry {
        DirectoryEntry {
            name: name.to_string(),
            info: FileInformation {
                end_of_file: size,
                attributes: if directory {
                    pdu::FILE_ATTRIBUTE_DIRECTORY
                } else {
                    0x20
                },
                ..FileInformation::default()
            },
        }
    }

    fn read(completion_id: u32, file_id: u32, offset: u64, length: u32) -> Vec<u8> {
        let mut m = header(file_id, completion_id, IRP_MJ_READ, 0);
        m.extend_from_slice(&length.to_le_bytes());
        m.extend_from_slice(&offset.to_le_bytes());
        m.extend_from_slice(&[0; 20]);
        m
    }

    /// Open `path` as a file and answer that it is one, returning its `file_id`.
    fn open_file(h: &mut DeviceRedirection, completion_id: u32, path: &str) -> u32 {
        let outputs = h.process(&create(completion_id, pdu::FILE_OPEN, 0x40, path));
        let DriveRequest::Open { file_id, .. } = *asked(&outputs) else {
            panic!("expected an Open");
        };
        h.respond_open(completion_id, Ok(Opened::File)).unwrap();
        file_id
    }

    /// A Read reaches the host with its offset and length; the answer goes back as `Length`
    /// and the bytes, a short one included, and a failure with `Length` zero.
    #[test]
    fn a_read_is_answered_by_the_host() {
        let mut h = ready();
        let file = open_file(&mut h, 1, "\\a.txt");
        let outputs = h.process(&read(2, file, 0x1_0000_0000, 8));
        assert_eq!(
            asked(&outputs),
            &DriveRequest::Read {
                file_id: file,
                offset: 0x1_0000_0000,
                length: 8
            }
        );
        let mut body = 3u32.to_le_bytes().to_vec();
        body.extend_from_slice(b"abc");
        assert_eq!(
            h.respond_read(2, Ok(b"abc")),
            Ok(pdu::encode_io_completion(1, 2, STATUS_SUCCESS, &body))
        );
        h.process(&read(3, file, 0, 8));
        assert_eq!(
            h.respond_read(3, Err(STATUS_ACCESS_DENIED)),
            Ok(pdu::encode_io_completion(
                1,
                3,
                STATUS_ACCESS_DENIED,
                &[0; 4]
            ))
        );
        h.process(&read(4, file, 0, 8));
        assert_eq!(
            h.respond_read(4, Ok(b"")),
            Ok(pdu::encode_io_completion(1, 4, STATUS_SUCCESS, &[0; 4]))
        );
        assert_eq!(
            h.respond_information(3, Ok(&FileInformation::default())),
            Err(RespondError::NotRequested)
        );
    }

    /// An answer longer than the read asked for is refused and the read keeps waiting.
    #[test]
    fn an_answer_longer_than_the_read_is_refused() {
        let mut h = ready();
        let file = open_file(&mut h, 1, "\\a.txt");
        h.process(&read(2, file, 0, 4));
        assert_eq!(h.respond_read(2, Ok(b"abcde")), Err(RespondError::TooLong));
        let mut body = 4u32.to_le_bytes().to_vec();
        body.extend_from_slice(b"abcd");
        assert_eq!(
            h.respond_read(2, Ok(b"abcd")),
            Ok(pdu::encode_io_completion(1, 2, STATUS_SUCCESS, &body))
        );
    }

    /// Reads the host cannot answer differently are answered without it (`[MS-FSA]` 2.1.5.3):
    /// nothing asked, a range past `MAXLONGLONG`, a directory, a file never opened.
    #[test]
    fn a_read_the_helper_can_answer_skips_the_host() {
        let mut h = ready();
        let file = open_file(&mut h, 1, "\\a.txt");
        let dir = open_directory(&mut h, 2, "\\d");
        let answered = |h: &mut DeviceRedirection, m: &[u8], status: u32| {
            let outputs = h.process(m);
            assert_eq!(outputs.len(), 1, "{outputs:?}");
            assert_eq!(
                sent(&outputs),
                vec![pdu::encode_io_completion(1, 9, status, &[0; 4]).as_slice()]
            );
        };
        answered(&mut h, &read(9, file, 5, 0), STATUS_SUCCESS);
        answered(
            &mut h,
            &read(9, file, i64::MAX as u64, 1),
            STATUS_INVALID_PARAMETER,
        );
        answered(
            &mut h,
            &read(9, file, u64::MAX, 0),
            STATUS_INVALID_PARAMETER,
        );
        answered(
            &mut h,
            &read(9, file, u64::MAX, 1),
            STATUS_INVALID_PARAMETER,
        );
        answered(&mut h, &read(9, dir, 0, 1), STATUS_INVALID_DEVICE_REQUEST);
        answered(&mut h, &read(9, 999, 0, 1), STATUS_UNSUCCESSFUL);
        let outputs = h.process(&read(9, file, i64::MAX as u64 - 1, 1));
        assert!(matches!(asked(&outputs), DriveRequest::Read { .. }));
    }

    /// A Close cancels a read the host still owes.
    #[test]
    fn a_close_cancels_a_waiting_read() {
        let mut h = ready();
        let file = open_file(&mut h, 1, "\\a.txt");
        h.process(&read(2, file, 0, 4));
        assert_eq!(
            sent(&h.process(&close(3, file)))[0],
            pdu::encode_io_completion(1, 2, STATUS_CANCELLED, &[0; 4])
        );
        assert_eq!(
            h.respond_read(2, Ok(b"ab")),
            Err(RespondError::NotRequested)
        );
    }

    fn write(completion_id: u32, file_id: u32, offset: u64, data: &[u8]) -> Vec<u8> {
        let mut m = header(file_id, completion_id, pdu::IRP_MJ_WRITE, 0);
        m.extend_from_slice(&(data.len() as u32).to_le_bytes());
        m.extend_from_slice(&offset.to_le_bytes());
        m.extend_from_slice(&[0; 20]);
        m.extend_from_slice(data);
        m
    }

    fn set_info(completion_id: u32, file_id: u32, class: u32, buffer: &[u8]) -> Vec<u8> {
        let mut m = header(file_id, completion_id, pdu::IRP_MJ_SET_INFORMATION, 0);
        m.extend_from_slice(&class.to_le_bytes());
        m.extend_from_slice(&(buffer.len() as u32).to_le_bytes());
        m.extend_from_slice(&[0; 24]);
        m.extend_from_slice(buffer);
        m
    }

    fn rename_buffer(root_directory: u8, path: &str) -> Vec<u8> {
        let name: Vec<u8> = path.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let mut b = vec![1, root_directory];
        b.extend_from_slice(&(name.len() as u32).to_le_bytes());
        b.extend_from_slice(&name);
        b
    }

    /// A Write reaches the host with its offset and data; the answer is the count written and a
    /// padding byte, and a count above what was sent is refused.
    #[test]
    fn a_write_is_answered_by_the_host() {
        let mut h = ready();
        let file = open_file(&mut h, 1, "\\a.txt");
        let outputs = h.process(&write(2, file, 5, b"abc"));
        assert_eq!(
            asked(&outputs),
            &DriveRequest::Write {
                file_id: file,
                offset: WriteOffset::At(5),
                data: b"abc".to_vec()
            }
        );
        assert_eq!(h.respond_write(2, Ok(4)), Err(RespondError::TooLong));
        assert_eq!(
            h.respond_write(2, Ok(3)),
            Ok(pdu::encode_io_completion(
                1,
                2,
                STATUS_SUCCESS,
                &[3, 0, 0, 0, 0]
            ))
        );
        h.process(&write(3, file, 0, b"x"));
        assert_eq!(
            h.respond_write(3, Err(pdu::STATUS_MEDIA_WRITE_PROTECTED)),
            Ok(pdu::encode_io_completion(
                1,
                3,
                pdu::STATUS_MEDIA_WRITE_PROTECTED,
                &[0; 5]
            ))
        );
        // A zero-length write still reaches the host: a read-only drive refuses it first
        // (`[MS-FSA]` 2.1.5.4).
        let outputs = h.process(&write(4, file, 0, b""));
        assert!(matches!(asked(&outputs), DriveRequest::Write { data, .. } if data.is_empty()));
    }

    /// An `Offset` of all ones appends when this client announced version 13 or later
    /// (2.2.1.4.4), and is an offset past `MAXLONGLONG` below it.
    #[test]
    fn all_ones_appends_from_version_13() {
        let mut h = ready();
        let file = open_file(&mut h, 1, "\\a.txt");
        let outputs = h.process(&write(2, file, u64::MAX, b"z"));
        assert!(matches!(
            asked(&outputs),
            DriveRequest::Write {
                offset: WriteOffset::Append,
                ..
            }
        ));

        let mut h = helper();
        h.process(&server_announce(0x0c, 7));
        h.process(&SERVER_CAPABILITIES);
        h.process(&client_id_confirm(7));
        h.process(&USER_LOGGED_ON);
        let file = open_file(&mut h, 1, "\\a.txt");
        assert_eq!(
            sent(&h.process(&write(2, file, u64::MAX, b"z"))),
            vec![pdu::encode_io_completion(1, 2, STATUS_INVALID_PARAMETER, &[0; 5]).as_slice()]
        );
    }

    /// Writes answered without the host: a directory, a file not open, and a range past
    /// `MAXLONGLONG` (`[MS-FSA]` 2.1.5.4).
    #[test]
    fn a_write_the_helper_can_answer_skips_the_host() {
        let mut h = ready();
        let file = open_file(&mut h, 1, "\\a.txt");
        let dir = open_directory(&mut h, 2, "\\d");
        for (m, status) in [
            (write(9, dir, 0, b"x"), STATUS_INVALID_DEVICE_REQUEST),
            (write(9, 999, 0, b"x"), STATUS_UNSUCCESSFUL),
            (
                write(9, file, i64::MAX as u64, b"x"),
                STATUS_INVALID_PARAMETER,
            ),
        ] {
            assert_eq!(
                sent(&h.process(&m)),
                vec![pdu::encode_io_completion(1, 9, status, &[0; 5]).as_slice()]
            );
        }
        let outputs = h.process(&write(9, file, i64::MAX as u64 - 1, b"x"));
        assert!(matches!(asked(&outputs), DriveRequest::Write { .. }));
    }

    /// Each class 2.2.3.3.9 names reaches the host as its own request, answered with
    /// `respond_set`; the response repeats the request's `Length`, a failed one included.
    #[test]
    fn set_information_reaches_the_host() {
        let mut h = ready();
        let file = open_file(&mut h, 1, "\\a.txt");
        let cases: Vec<(Vec<u8>, DriveRequest)> = vec![
            (
                set_info(
                    2,
                    file,
                    pdu::FILE_END_OF_FILE_INFORMATION,
                    &7u64.to_le_bytes(),
                ),
                DriveRequest::SetEndOfFile {
                    file_id: file,
                    size: 7,
                },
            ),
            (
                set_info(
                    2,
                    file,
                    pdu::FILE_ALLOCATION_INFORMATION,
                    &9u64.to_le_bytes(),
                ),
                DriveRequest::SetAllocationSize {
                    file_id: file,
                    size: 9,
                },
            ),
            (
                set_info(2, file, pdu::FILE_DISPOSITION_INFORMATION, &[]),
                DriveRequest::Delete {
                    file_id: file,
                    delete: true,
                },
            ),
            (
                set_info(
                    2,
                    file,
                    pdu::FILE_RENAME_INFORMATION,
                    &rename_buffer(0, "\\sub\\b.txt"),
                ),
                DriveRequest::Rename {
                    file_id: file,
                    path: vec!["sub".to_string(), "b.txt".to_string()],
                    replace_if_exists: true,
                },
            ),
        ];
        for (m, expected) in cases {
            let length = u32::from_le_bytes(m[28..32].try_into().unwrap());
            assert_eq!(asked(&h.process(&m)), &expected);
            assert_eq!(
                h.respond_set(2, Ok(())),
                Ok(pdu::encode_io_completion(
                    1,
                    2,
                    STATUS_SUCCESS,
                    &length.to_le_bytes()
                ))
            );
        }
        let mut basic = Vec::new();
        for time in [0i64, -1, 3, 0] {
            basic.extend_from_slice(&time.to_le_bytes());
        }
        basic.extend_from_slice(&0x21u32.to_le_bytes());
        let outputs = h.process(&set_info(3, file, pdu::FILE_BASIC_INFORMATION, &basic));
        assert_eq!(
            asked(&outputs),
            &DriveRequest::SetBasic {
                file_id: file,
                info: pdu::BasicInformation {
                    creation_time: 0,
                    last_access_time: -1,
                    last_write_time: 3,
                    change_time: 0,
                    attributes: 0x21,
                }
            }
        );
        assert_eq!(h.respond_write(3, Ok(0)), Err(RespondError::WrongKind));
        assert_eq!(
            h.respond_set(3, Err(pdu::STATUS_MEDIA_WRITE_PROTECTED)),
            Ok(pdu::encode_io_completion(
                1,
                3,
                pdu::STATUS_MEDIA_WRITE_PROTECTED,
                &36u32.to_le_bytes()
            ))
        );
    }

    /// A rename target that escapes the drive, names its root, or gives a `RootDirectory` is
    /// refused without reaching the host, the response repeating `Length`.
    #[test]
    fn a_rename_escaping_the_drive_is_refused() {
        let mut h = ready();
        let file = open_file(&mut h, 1, "\\a.txt");
        for (root, path, status) in [
            (0, "\\..\\b.txt", STATUS_OBJECT_NAME_INVALID),
            (0, "\\sub\\..\\..\\b.txt", STATUS_OBJECT_NAME_INVALID),
            (0, "C:\\b.txt", STATUS_OBJECT_NAME_INVALID),
            (0, "\\b\0.txt", STATUS_OBJECT_NAME_INVALID),
            (0, "\\sub/..\\b.txt", STATUS_OBJECT_NAME_INVALID),
            (0, "\\", STATUS_OBJECT_NAME_INVALID),
            (1, "\\b.txt", STATUS_INVALID_PARAMETER),
        ] {
            let buffer = rename_buffer(root, path);
            assert_eq!(
                h.process(&set_info(4, file, pdu::FILE_RENAME_INFORMATION, &buffer)),
                vec![DeviceRedirectionOutput::Send(pdu::encode_io_completion(
                    1,
                    4,
                    status,
                    &(buffer.len() as u32).to_le_bytes()
                ))],
                "{path:?}"
            );
        }
    }

    #[test]
    fn a_rename_to_a_reserved_device_name_is_refused() {
        let mut h = ready();
        let file = open_file(&mut h, 1, "\\a.txt");
        for path in ["\\COM1", "\\folder\\nul.tar.gz", "\\lpt1 ", "\\aux\\b.txt"] {
            let buffer = rename_buffer(0, path);
            assert_eq!(
                h.process(&set_info(4, file, pdu::FILE_RENAME_INFORMATION, &buffer)),
                vec![DeviceRedirectionOutput::Send(pdu::encode_io_completion(
                    1,
                    4,
                    STATUS_ACCESS_DENIED,
                    &(buffer.len() as u32).to_le_bytes()
                ))],
                "{path:?}"
            );
        }
    }

    /// Set Information the helper answers itself still repeats `Length`: an unknown class, a
    /// file not open, a size past `MAXLONGLONG`, and a size on a directory.
    #[test]
    fn set_information_the_helper_refuses_repeats_the_length() {
        let mut h = ready();
        let file = open_file(&mut h, 1, "\\a.txt");
        let dir = open_directory(&mut h, 2, "\\d");
        let eof = |size: u64| size.to_le_bytes();
        for (m, status, length) in [
            (
                set_info(5, file, 0x22, &[1, 2, 3]),
                STATUS_NOT_SUPPORTED,
                3u32,
            ),
            (
                set_info(5, 999, pdu::FILE_DISPOSITION_INFORMATION, &[1]),
                STATUS_UNSUCCESSFUL,
                1,
            ),
            (
                set_info(5, file, pdu::FILE_END_OF_FILE_INFORMATION, &eof(1 << 63)),
                STATUS_INVALID_PARAMETER,
                8,
            ),
            (
                set_info(5, file, pdu::FILE_ALLOCATION_INFORMATION, &eof(1 << 63)),
                STATUS_INVALID_PARAMETER,
                8,
            ),
            (
                set_info(5, dir, pdu::FILE_END_OF_FILE_INFORMATION, &eof(1)),
                STATUS_INVALID_PARAMETER,
                8,
            ),
        ] {
            assert_eq!(
                sent(&h.process(&m)),
                vec![pdu::encode_io_completion(1, 5, status, &length.to_le_bytes()).as_slice()]
            );
        }
    }

    /// A Set Information the host still owes is cancelled by a Close, repeating its `Length`.
    #[test]
    fn a_close_cancels_a_waiting_set_information_with_its_length() {
        let mut h = ready();
        let file = open_file(&mut h, 1, "\\a.txt");
        h.process(&set_info(
            2,
            file,
            pdu::FILE_END_OF_FILE_INFORMATION,
            &7u64.to_le_bytes(),
        ));
        assert_eq!(
            sent(&h.process(&close(3, file)))[0],
            pdu::encode_io_completion(1, 2, STATUS_CANCELLED, &8u32.to_le_bytes())
        );
    }

    /// A delete the host accepted, or a Create asking for one, happens when the file closes:
    /// `FileClosed` says so. One cancelled or refused does not.
    #[test]
    fn a_delete_happens_when_the_file_closes() {
        let closed = |outputs: Vec<DeviceRedirectionOutput>| {
            outputs.into_iter().find_map(|o| match o {
                DeviceRedirectionOutput::FileClosed { delete, .. } => Some(delete),
                _ => None,
            })
        };
        let disposition = |pending: u8| [pending];
        let mut h = ready();
        let file = open_file(&mut h, 1, "\\a.txt");
        h.process(&set_info(
            2,
            file,
            pdu::FILE_DISPOSITION_INFORMATION,
            &disposition(1),
        ));
        h.respond_set(2, Ok(())).unwrap();
        assert_eq!(closed(h.process(&close(3, file))), Some(true));

        let file = open_file(&mut h, 4, "\\a.txt");
        h.process(&set_info(
            5,
            file,
            pdu::FILE_DISPOSITION_INFORMATION,
            &disposition(1),
        ));
        h.respond_set(5, Ok(())).unwrap();
        h.process(&set_info(
            6,
            file,
            pdu::FILE_DISPOSITION_INFORMATION,
            &disposition(0),
        ));
        h.respond_set(6, Ok(())).unwrap();
        assert_eq!(closed(h.process(&close(7, file))), Some(false));

        let file = open_file(&mut h, 8, "\\a.txt");
        h.process(&set_info(
            9,
            file,
            pdu::FILE_DISPOSITION_INFORMATION,
            &disposition(1),
        ));
        h.respond_set(9, Err(pdu::STATUS_CANNOT_DELETE)).unwrap();
        assert_eq!(closed(h.process(&close(10, file))), Some(false));

        // FILE_DELETE_ON_CLOSE on the Create.
        let outputs = h.process(&create(11, pdu::FILE_OPEN, 0x1040, "\\a.txt"));
        let DriveRequest::Open {
            delete_on_close, ..
        } = *asked(&outputs)
        else {
            panic!("expected an Open");
        };
        assert!(delete_on_close);
        h.respond_open(11, Ok(Opened::File)).unwrap();
        assert_eq!(closed(h.process(&server_announce(0x0d, 9))), Some(true));
    }

    /// A Server Core Capability Request whose General set carries `extended_pdu`: the client's
    /// layout under the server's `PacketId`.
    fn server_capabilities(extended_pdu: u32) -> Vec<u8> {
        let mut m = pdu::encode_client_capabilities(&[CapabilitySet::General(GeneralCapability {
            version: GENERAL_CAPABILITY_VERSION_02,
            os_type: 0,
            os_version: 0,
            protocol_minor: 0x0d,
            io_code1: 0xFFFF,
            extended_pdu,
            extra_flags1: 0,
            special_type_device_cap: 2,
        })])
        .unwrap();
        m[2..4].copy_from_slice(&pdu::PAKID_CORE_SERVER_CAPABILITY.to_le_bytes());
        m
    }

    /// Through the drive's acceptance, the server allowing removals (`extendedPDU` 7, as the
    /// VM sends it).
    fn accepted_with_removal() -> DeviceRedirection {
        let mut h = helper();
        h.process(&server_announce(0x0d, 7));
        h.process(&server_capabilities(7));
        h.process(&client_id_confirm(7));
        h.process(&USER_LOGGED_ON);
        h.process(&device_reply(1, STATUS_SUCCESS));
        h
    }

    fn announce(id: u32, name: &str) -> Vec<u8> {
        pdu::encode_device_list_announce(&[drive_announce(drive(id, name)).unwrap()]).unwrap()
    }

    /// A drive added after User Logged On is announced alone, at once (3.2.5.1.9), and its
    /// requests are then served.
    #[test]
    fn a_drive_added_after_logon_is_announced_alone() {
        let mut h = ready();
        assert_eq!(
            h.add_drive(drive(2, "late")),
            Ok(vec![DeviceRedirectionOutput::Send(announce(2, "late"))])
        );
        assert_eq!(
            h.process(&device_reply(2, STATUS_SUCCESS)),
            vec![DeviceRedirectionOutput::DriveAccepted { device_id: 2 }]
        );
        let outputs = h.process(&io_request(2, 5, IRP_MJ_CREATE));
        assert_eq!(
            outputs.len(),
            1,
            "a request for the added drive is answered"
        );

        // A helper that started with no drives still announces one added after logon.
        let mut h = DeviceRedirection::new("host", Vec::new(), 0).unwrap();
        h.process(&server_announce(0x0d, 7));
        h.process(&SERVER_CAPABILITIES);
        h.process(&client_id_confirm(7));
        assert!(h.process(&USER_LOGGED_ON).is_empty());
        assert_eq!(
            h.add_drive(drive(4, "first")),
            Ok(vec![DeviceRedirectionOutput::Send(announce(4, "first"))])
        );
    }

    /// A drive added before User Logged On is announced with the others then.
    #[test]
    fn a_drive_added_before_logon_waits_for_it() {
        let mut h = helper();
        h.process(&server_announce(0x0d, 7));
        h.process(&SERVER_CAPABILITIES);
        h.process(&client_id_confirm(7));
        assert_eq!(h.add_drive(drive(2, "late")), Ok(Vec::new()));
        assert_eq!(
            sent(&h.process(&USER_LOGGED_ON)),
            vec![
                pdu::encode_device_list_announce(&[
                    drive_announce(drive(1, "justrdp")).unwrap(),
                    drive_announce(drive(2, "late")).unwrap(),
                ])
                .unwrap()
                .as_slice()
            ]
        );
    }

    /// An added drive is held to `new`'s rules, and its `device_id` must be free.
    #[test]
    fn an_invalid_added_drive_is_refused() {
        let mut h = ready();
        assert_eq!(
            h.add_drive(drive(2, "a/b")),
            Err(DriveError::InvalidName("a/b".to_string()))
        );
        assert_eq!(
            h.add_drive(drive(1, "again")),
            Err(DriveError::DuplicateId(1))
        );
    }

    /// Each device takes 20 bytes and its data of the 0xFFFF_FFF7 the list has after the
    /// message's header and count. A drive's data is its name and a NUL.
    #[test]
    fn a_device_is_refused_when_one_announcement_cannot_carry_every_device_held() {
        const LIST: usize = 0xFFFF_FFF7;
        let refused = |len| {
            Err(EncodeError::TooLong {
                field: "DR_CORE_DEVICELIST_ANNOUNCE_REQ.DeviceList",
                len,
                max: LIST,
            })
        };
        let none = DeviceRedirection::new("host", Vec::new(), 7).unwrap();
        assert_eq!(none.room_for(LIST - 20, None), Ok(()));
        assert_eq!(none.room_for(LIST - 19, None), refused(LIST + 1));

        let two = DeviceRedirection::new("host", vec![drive(1, "abc"), drive(2, "d")], 7).unwrap();
        let held = 20 + 4 + 20 + 2;
        assert_eq!(two.room_for(LIST - held - 20, None), Ok(()));
        assert_eq!(two.room_for(LIST - held - 19, None), refused(LIST + 1));
        let others = 20 + 2;
        assert_eq!(two.room_for(LIST - others - 20, Some(0)), Ok(()));
        assert_eq!(two.room_for(LIST - others - 19, Some(0)), refused(LIST + 1));
    }

    /// Removing an accepted drive cancels what the host owes on it, closes its files for the
    /// host, then removes it; its requests are ignored after, and its ID can be reused.
    #[test]
    fn removing_an_accepted_drive_cancels_then_removes_it() {
        let mut h = accepted_with_removal();
        let file = open_file(&mut h, 1, "\\a.txt");
        h.process(&query(
            2,
            file,
            pdu::IRP_MJ_QUERY_INFORMATION,
            pdu::FILE_BASIC_INFORMATION,
        ));
        assert_eq!(
            h.remove_drive(1),
            Ok(vec![
                DeviceRedirectionOutput::Send(pdu::encode_io_completion(
                    1,
                    2,
                    STATUS_CANCELLED,
                    &[0; 4]
                )),
                DeviceRedirectionOutput::FileClosed {
                    device_id: 1,
                    file_id: file,
                    delete: false
                },
                DeviceRedirectionOutput::Send(pdu::encode_device_list_remove(&[1]).unwrap()),
            ])
        );
        // A request crossing the removal is failed, not left unanswered, a Set Information
        // repeating its `Length`.
        assert_eq!(
            sent(&h.process(&io_request(1, 3, IRP_MJ_CREATE))),
            vec![pdu::encode_io_completion(1, 3, STATUS_UNSUCCESSFUL, &[0; 5]).as_slice()]
        );
        assert_eq!(
            sent(&h.process(&set_info(4, file, pdu::FILE_DISPOSITION_INFORMATION, &[1]))),
            vec![
                pdu::encode_io_completion(1, 4, STATUS_UNSUCCESSFUL, &1u32.to_le_bytes())
                    .as_slice()
            ]
        );
        assert_eq!(h.remove_drive(1), Err(RemoveError::UnknownDrive));
        assert_eq!(
            h.add_drive(drive(1, "again")),
            Ok(vec![DeviceRedirectionOutput::Send(announce(1, "again"))])
        );
        assert!(
            matches!(
                asked(&h.process(&create(5, pdu::FILE_OPEN, 0, "\\a"))),
                DriveRequest::Open { .. }
            ),
            "a reused ID is served again"
        );
    }

    /// Without the server's `RDPDR_DEVICE_REMOVE_PDUS` an announced drive cannot be removed, and
    /// nothing changes; a drive the server refused, or one never announced, goes without it.
    #[test]
    fn without_the_server_bit_remove_reports_it_cannot() {
        let mut h = ready();
        h.process(&device_reply(1, STATUS_SUCCESS));
        assert_eq!(h.remove_drive(1), Err(RemoveError::NotSupported));
        assert_eq!(
            h.process(&io_request(1, 5, IRP_MJ_CREATE)).len(),
            1,
            "the drive stays"
        );

        h.add_drive(drive(2, "late")).unwrap();
        h.process(&device_reply(2, STATUS_UNSUCCESSFUL));
        assert_eq!(h.remove_drive(2), Ok(Vec::new()));

        let mut h = helper();
        h.add_drive(drive(3, "early")).unwrap();
        assert_eq!(h.remove_drive(3), Ok(Vec::new()));
        assert_eq!(h.remove_drive(9), Err(RemoveError::UnknownDrive));
    }

    /// A drive removed before the server answered its announcement is removed when the server
    /// accepts it, and forgotten when it refuses; neither answer reaches the host. Its requests
    /// are failed from the removal on.
    #[test]
    fn a_drive_removed_before_its_answer_is_removed_on_acceptance() {
        let mut h = accepted_with_removal();
        h.add_drive(drive(2, "late")).unwrap();
        assert_eq!(h.remove_drive(2), Ok(Vec::new()));
        assert_eq!(
            h.process(&io_request(2, 4, IRP_MJ_CREATE)),
            vec![DeviceRedirectionOutput::Send(pdu::encode_io_completion(
                2,
                4,
                STATUS_UNSUCCESSFUL,
                &[0; 5]
            ))]
        );
        assert_eq!(h.remove_drive(2), Err(RemoveError::UnknownDrive));
        assert_eq!(h.add_drive(drive(2, "x")), Err(DriveError::DuplicateId(2)));
        assert_eq!(
            h.process(&device_reply(2, STATUS_SUCCESS)),
            vec![DeviceRedirectionOutput::Send(
                pdu::encode_device_list_remove(&[2]).unwrap()
            )]
        );
        assert_eq!(
            sent(&h.process(&io_request(2, 5, IRP_MJ_CREATE))),
            vec![pdu::encode_io_completion(2, 5, STATUS_UNSUCCESSFUL, &[0; 5]).as_slice()]
        );

        h.add_drive(drive(3, "late")).unwrap();
        h.remove_drive(3).unwrap();
        assert!(h.process(&device_reply(3, STATUS_UNSUCCESSFUL)).is_empty());
        assert_eq!(h.add_drive(drive(3, "x")).map(|o| o.len()), Ok(1));
    }

    /// A new Server Announce re-announces the drives the host holds now: an added one
    /// included, a removed one not.
    #[test]
    fn starting_over_announces_the_current_drives() {
        let mut h = accepted_with_removal();
        h.add_drive(drive(2, "late")).unwrap();
        h.process(&device_reply(2, STATUS_SUCCESS));
        h.remove_drive(1).unwrap();
        // Removed while its announcement waits for an answer that never comes.
        h.add_drive(drive(3, "gone")).unwrap();
        h.remove_drive(3).unwrap();
        h.process(&server_announce(0x0d, 9));
        h.process(&client_id_confirm(9));
        assert_eq!(
            sent(&h.process(&USER_LOGGED_ON)),
            vec![announce(2, "late").as_slice()]
        );
        assert!(
            h.process(&io_request(1, 8, IRP_MJ_CREATE)).is_empty(),
            "a drive removed before starting over is one this server never saw"
        );
        // This server sent no capabilities: the last server's permission does not carry over.
        h.process(&device_reply(2, STATUS_SUCCESS));
        assert_eq!(h.remove_drive(2), Err(RemoveError::NotSupported));
    }

    /// A Create reaches the host as an Open under a new file ID, with the path split below the
    /// drive's root; the answer carries that ID and the `Information` its disposition implies.
    #[test]
    fn a_create_is_opened_by_the_host() {
        let mut h = ready();
        let outputs = h.process(&create(5, pdu::FILE_OPEN_IF, 0x40, "\\docs\\a.txt"));
        let DriveRequest::Open {
            file_id,
            path,
            kind,
            disposition,
            desired_access,
            delete_on_close,
        } = asked(&outputs).clone()
        else {
            panic!("expected an Open");
        };
        assert_eq!(path, ["docs", "a.txt"]);
        assert!(!delete_on_close);
        assert_eq!(kind, OpenKind::File);
        assert_eq!(disposition, Disposition::OpenIf);
        assert_eq!(desired_access, 0x0012_0089);
        let mut body = file_id.to_le_bytes().to_vec();
        body.push(pdu::FILE_OPENED);
        assert_eq!(
            h.respond_open(5, Ok(Opened::File)),
            Ok(pdu::encode_io_completion(1, 5, STATUS_SUCCESS, &body))
        );
        assert_eq!(
            h.respond_open(5, Ok(Opened::File)),
            Err(RespondError::NotRequested)
        );
        let outputs = h.process(&create(6, pdu::FILE_OPEN, 1, ""));
        assert!(matches!(
            asked(&outputs),
            DriveRequest::Open { path, kind: OpenKind::Directory, file_id: next, .. }
                if path.is_empty() && *next != file_id
        ));
        assert_eq!(
            h.respond_open(6, Err(pdu::STATUS_NO_SUCH_FILE)),
            Ok(pdu::encode_io_completion(
                1,
                6,
                pdu::STATUS_NO_SUCH_FILE,
                &[0; 5]
            ))
        );
    }

    /// A path that would leave the drive never reaches the host.
    #[test]
    fn a_path_escaping_the_drive_is_refused() {
        let mut h = ready();
        for (at, path) in [
            "\\..\\secret",
            "\\a\\..\\..\\b",
            "\\.\\a",
            "C:\\Windows",
            "\\a/..\\b",
            "\\a\0b",
        ]
        .into_iter()
        .enumerate()
        {
            let id = 10 + at as u32;
            assert_eq!(
                sent(&h.process(&create(id, pdu::FILE_OPEN, 0, path))),
                vec![
                    pdu::encode_io_completion(1, id, STATUS_OBJECT_NAME_INVALID, &[0; 5])
                        .as_slice()
                ],
                "{path:?}"
            );
        }
        let mut lone_surrogate = header(0, 20, IRP_MJ_CREATE, 0);
        for field in [0u32, 0, 0, 0, 0, pdu::FILE_OPEN, 0, 4] {
            lone_surrogate.extend_from_slice(&field.to_le_bytes());
        }
        lone_surrogate.extend_from_slice(&[0x00, 0xD8, 0, 0]);
        assert_eq!(
            sent(&h.process(&lone_surrogate)),
            vec![pdu::encode_io_completion(1, 20, STATUS_OBJECT_NAME_INVALID, &[0; 5]).as_slice()]
        );
        assert!(h.pending.is_empty());
    }

    #[test]
    fn a_reserved_device_name_is_denied() {
        let mut h = ready();
        for (id, path) in [
            (1, "CON"),
            (2, "\\lpt9"),
            (3, "\\Clock$"),
            (4, "\\dir\\con"),
            (5, "\\folder\\COM1"),
            (6, "\\COM1.txt"),
            (7, "\\folder\\nul.tar.gz"),
            (8, "\\CON "),
            (9, "\\aux\\a.txt"),
            (12, "\\folder\\COM¹"),
            (13, "\\lpt³.txt"),
        ] {
            assert_eq!(
                sent(&h.process(&create(id, pdu::FILE_OPEN, 0, path))),
                vec![pdu::encode_io_completion(1, id, STATUS_ACCESS_DENIED, &[0; 5]).as_slice()],
                "{path:?}"
            );
        }
        assert!(h.pending.is_empty());
        for (id, path) in [(10, "\\CONSOLE.txt"), (11, "\\com10")] {
            assert!(
                matches!(
                    asked(&h.process(&create(id, pdu::FILE_OPEN, 0, path))),
                    DriveRequest::Open { .. }
                ),
                "{path:?}"
            );
        }
    }

    #[test]
    fn an_unknown_disposition_is_invalid() {
        let mut h = ready();
        assert_eq!(
            sent(&h.process(&create(5, 9, 0, "\\a"))),
            vec![pdu::encode_io_completion(1, 5, STATUS_INVALID_PARAMETER, &[0; 5]).as_slice()]
        );
    }

    /// Volume and file information reach the host; an unimplemented class is refused without
    /// it, and so is a query for a file never opened.
    #[test]
    fn information_is_asked_of_the_host() {
        let mut h = ready();
        let root = open_directory(&mut h, 1, "");
        let class = pdu::FILE_FS_VOLUME_INFORMATION;
        let outputs = h.process(&query(2, root, pdu::IRP_MJ_QUERY_VOLUME_INFORMATION, class));
        assert_eq!(asked(&outputs), &DriveRequest::QueryVolume);
        let volume = VolumeInformation {
            label: "justrdp".to_string(),
            ..VolumeInformation::default()
        };
        let buffer = pdu::encode_volume_information(class, &volume)
            .unwrap()
            .unwrap();
        assert_eq!(
            h.respond_volume(2, Ok(&volume)),
            Ok(pdu::encode_io_completion(
                1,
                2,
                STATUS_SUCCESS,
                &pdu::length_prefixed(&buffer, true).unwrap()
            ))
        );
        assert_eq!(
            sent(&h.process(&query(3, root, pdu::IRP_MJ_QUERY_VOLUME_INFORMATION, 2))),
            vec![pdu::encode_io_completion(1, 3, STATUS_NOT_SUPPORTED, &[0; 4]).as_slice()]
        );

        let class = pdu::FILE_BASIC_INFORMATION;
        let outputs = h.process(&query(4, root, pdu::IRP_MJ_QUERY_INFORMATION, class));
        assert_eq!(
            asked(&outputs),
            &DriveRequest::QueryInformation { file_id: root }
        );
        let info = file("x", 0, true).info;
        let buffer = pdu::encode_file_information(class, &info).unwrap();
        assert_eq!(
            h.respond_information(4, Ok(&info)),
            Ok(pdu::encode_io_completion(
                1,
                4,
                STATUS_SUCCESS,
                &pdu::length_prefixed(&buffer, false).unwrap()
            ))
        );
        assert_eq!(
            sent(&h.process(&query(5, root, pdu::IRP_MJ_QUERY_INFORMATION, 99))),
            vec![pdu::encode_io_completion(1, 5, STATUS_NOT_SUPPORTED, &[0; 4]).as_slice()]
        );
        assert_eq!(
            sent(&h.process(&query(6, 999, pdu::IRP_MJ_QUERY_INFORMATION, class))),
            vec![pdu::encode_io_completion(1, 6, STATUS_UNSUCCESSFUL, &[0; 4]).as_slice()]
        );
    }

    /// A first Query Directory asks the host for the directory's entries; those the pattern
    /// matches come out one per query, then `STATUS_NO_MORE_FILES`.
    #[test]
    fn a_directory_is_listed_one_entry_at_a_time() {
        let mut h = ready();
        let dir = open_directory(&mut h, 1, "\\sub");
        let class = pdu::FILE_BOTH_DIRECTORY_INFORMATION;
        let outputs = h.process(&query_directory(2, dir, class, Some("\\sub\\*.txt")));
        assert_eq!(
            asked(&outputs),
            &DriveRequest::ListDirectory {
                file_id: dir,
                path: vec!["sub".to_string()]
            }
        );
        let entries = vec![
            file("a.txt", 3, false),
            file("b.bin", 4, false),
            file("C.TXT", 5, false),
        ];
        let entry = |e: &DirectoryEntry| {
            pdu::encode_io_completion(
                1,
                0,
                STATUS_SUCCESS,
                &pdu::length_prefixed(
                    &pdu::encode_directory_entry(class, &e.name, &e.info)
                        .unwrap()
                        .unwrap(),
                    true,
                )
                .unwrap(),
            )
        };
        let with_id = |mut m: Vec<u8>, id: u32| {
            m[8..12].copy_from_slice(&id.to_le_bytes());
            m
        };
        assert_eq!(
            h.respond_listing(2, Ok(entries.clone())),
            Ok(with_id(entry(&entries[0]), 2))
        );
        assert_eq!(
            sent(&h.process(&query_directory(3, dir, class, None))),
            vec![with_id(entry(&entries[2]), 3).as_slice()]
        );
        assert_eq!(
            sent(&h.process(&query_directory(4, dir, class, None))),
            vec![pdu::encode_io_completion(1, 4, STATUS_NO_MORE_FILES, &[0; 5]).as_slice()]
        );
        h.process(&query_directory(5, dir, class, Some("\\sub\\nothing")));
        assert_eq!(
            h.respond_listing(5, Ok(entries)),
            Ok(pdu::encode_io_completion(
                1,
                5,
                pdu::STATUS_NO_SUCH_FILE,
                &[0; 5]
            ))
        );
    }

    #[test]
    fn a_drive_passing_device_names_hands_them_to_the_host() {
        let passing = Drive {
            device_names: DeviceNames::Pass,
            ..drive(1, "justrdp")
        };
        let mut h = logged_on(DeviceRedirection::new("host", vec![passing], 0xABCD).unwrap());
        for (id, path, expected) in [
            (1, "\\aux.c", vec!["aux.c"]),
            (2, "\\folder\\COM1", vec!["folder", "COM1"]),
        ] {
            match asked(&h.process(&create(id, pdu::FILE_OPEN, 0, path))) {
                DriveRequest::Open { path: asked, .. } => assert_eq!(asked, &expected, "{path:?}"),
                other => panic!("expected an Open, got {other:?}"),
            }
        }
        for (id, path) in [(7, "\\COM1"), (8, "NUL"), (9, "\\con"), (10, "\\Clock$")] {
            assert_eq!(
                sent(&h.process(&create(id, pdu::FILE_OPEN, 0, path))),
                vec![pdu::encode_io_completion(1, id, STATUS_ACCESS_DENIED, &[0; 5]).as_slice()],
                "{path:?}"
            );
        }
        for (id, path) in [(11, "\\COM1.txt"), (12, "\\COM¹")] {
            match asked(&h.process(&create(id, pdu::FILE_OPEN, 0, path))) {
                DriveRequest::Open { path: asked, .. } => {
                    assert_eq!(asked, &[&path[1..]], "{path:?}")
                }
                other => panic!("expected an Open, got {other:?}"),
            }
        }
        let file = open_file(&mut h, 3, "\\a.txt");
        let buffer = rename_buffer(0, "\\CON");
        match asked(&h.process(&set_info(4, file, pdu::FILE_RENAME_INFORMATION, &buffer))) {
            DriveRequest::Rename { path, .. } => assert_eq!(path, &["CON"]),
            other => panic!("expected a Rename, got {other:?}"),
        }
        let root = open_directory(&mut h, 5, "\\b");
        let class = pdu::FILE_BOTH_DIRECTORY_INFORMATION;
        match asked(&h.process(&query_directory(6, root, class, Some("\\COM1\\*")))) {
            DriveRequest::ListDirectory { path, .. } => assert_eq!(path, &["COM1"]),
            other => panic!("expected a ListDirectory, got {other:?}"),
        }
    }

    #[test]
    fn whether_device_names_are_refused_is_each_drives_choice() {
        let mut h = ready();
        h.add_drive(Drive {
            device_names: DeviceNames::Pass,
            ..drive(2, "posix")
        })
        .unwrap();
        assert_eq!(
            sent(&h.process(&create(1, pdu::FILE_OPEN, 0, "\\aux.c"))),
            vec![pdu::encode_io_completion(1, 1, STATUS_ACCESS_DENIED, &[0; 5]).as_slice()]
        );
        let mut on_second = create(2, pdu::FILE_OPEN, 0, "\\aux.c");
        on_second[4..8].copy_from_slice(&2u32.to_le_bytes());
        match &h.process(&on_second)[..] {
            [
                DeviceRedirectionOutput::DriveRequest {
                    device_id: 2,
                    request: DriveRequest::Open { path, .. },
                    ..
                },
            ] => assert_eq!(path, &["aux.c"]),
            other => panic!("expected an Open on drive 2, got {other:?}"),
        }
    }

    #[test]
    fn a_listing_below_a_reserved_device_name_is_denied() {
        let mut h = ready();
        let root = open_directory(&mut h, 1, "\\b");
        let class = pdu::FILE_BOTH_DIRECTORY_INFORMATION;
        for (id, path) in [(2, "\\b\\COM1\\*"), (3, "\\nul.txt\\x\\*")] {
            assert_eq!(
                sent(&h.process(&query_directory(id, root, class, Some(path)))),
                vec![pdu::encode_io_completion(1, id, STATUS_ACCESS_DENIED, &[0; 5]).as_slice()],
                "{path:?}"
            );
        }
        assert!(h.pending.is_empty());
        assert!(matches!(
            asked(&h.process(&query_directory(4, root, class, Some("\\b\\aux.*")))),
            DriveRequest::ListDirectory { .. }
        ));
    }

    /// A Query Directory on a file, with an unimplemented class, or a change notification is
    /// refused without the host.
    #[test]
    fn a_directory_query_the_host_cannot_answer_is_refused() {
        let mut h = ready();
        h.process(&create(1, pdu::FILE_OPEN, 0, "\\a.txt"));
        h.respond_open(1, Ok(Opened::File)).unwrap();
        let DriveRequest::Open { file_id, .. } =
            *asked(&h.process(&create(2, pdu::FILE_OPEN, 0, "\\b")))
        else {
            panic!("expected an Open");
        };
        h.respond_open(2, Ok(Opened::Directory)).unwrap();
        let file_id_a = h.files[0].file_id;
        assert_eq!(
            sent(&h.process(&query_directory(3, file_id_a, 1, Some("\\a.txt\\*")))),
            vec![pdu::encode_io_completion(1, 3, STATUS_NOT_A_DIRECTORY, &[0; 5]).as_slice()]
        );
        assert_eq!(
            sent(&h.process(&query_directory(4, file_id, 0x3F, Some("\\b\\*")))),
            vec![pdu::encode_io_completion(1, 4, STATUS_NOT_SUPPORTED, &[0; 5]).as_slice()]
        );
        let mut notify = header(
            file_id,
            5,
            pdu::IRP_MJ_DIRECTORY_CONTROL,
            pdu::IRP_MN_NOTIFY_CHANGE_DIRECTORY,
        );
        notify.extend_from_slice(&[0; 32]);
        assert_eq!(
            sent(&h.process(&notify)),
            vec![pdu::encode_io_completion(1, 5, STATUS_NOT_SUPPORTED, &[0; 5]).as_slice()]
        );
    }

    /// Answers pair by `CompletionId` in any order; one of the wrong kind is refused and the
    /// request keeps waiting.
    #[test]
    fn answers_pair_by_completion_id_in_any_order() {
        let mut h = ready();
        h.process(&create(1, pdu::FILE_OPEN, 0, "\\a"));
        h.process(&create(2, pdu::FILE_OPEN, 0, "\\b"));
        assert_eq!(
            h.respond_volume(2, Err(STATUS_UNSUCCESSFUL)),
            Err(RespondError::WrongKind)
        );
        assert!(h.respond_open(2, Ok(Opened::File)).is_ok());
        assert!(h.respond_open(1, Ok(Opened::File)).is_ok());
        assert_eq!(h.files.len(), 2);
    }

    /// Requests past the bound are refused and the session goes on; so is a `CompletionId`
    /// already waiting.
    #[test]
    fn waiting_requests_are_bounded() {
        let mut h = ready();
        for id in 0..MAX_PENDING_REQUESTS as u32 {
            assert!(matches!(
                asked(&h.process(&create(id, pdu::FILE_OPEN, 0, "\\a"))),
                DriveRequest::Open { .. }
            ));
        }
        let over = MAX_PENDING_REQUESTS as u32;
        assert_eq!(
            sent(&h.process(&create(over, pdu::FILE_OPEN, 0, "\\a"))),
            vec![
                pdu::encode_io_completion(1, over, STATUS_INSUFFICIENT_RESOURCES, &[0; 5])
                    .as_slice()
            ]
        );
        h.respond_open(0, Ok(Opened::File)).unwrap();
        assert_eq!(
            sent(&h.process(&create(1, pdu::FILE_OPEN, 0, "\\a"))),
            vec![pdu::encode_io_completion(1, 1, STATUS_UNSUCCESSFUL, &[0; 5]).as_slice()]
        );
        assert!(matches!(
            asked(&h.process(&create(over, pdu::FILE_OPEN, 0, "\\a"))),
            DriveRequest::Open { .. }
        ));
    }

    /// Open files are bounded too: a Create past the bound is refused without the host.
    #[test]
    fn open_files_are_bounded() {
        let mut h = ready();
        for id in 0..MAX_OPEN_FILES as u32 {
            h.process(&create(id, pdu::FILE_OPEN, 0, "\\a"));
            h.respond_open(id, Ok(Opened::File)).unwrap();
        }
        assert_eq!(
            sent(&h.process(&create(9999, pdu::FILE_OPEN, 0, "\\a"))),
            vec![
                pdu::encode_io_completion(1, 9999, STATUS_TOO_MANY_OPENED_FILES, &[0; 5])
                    .as_slice()
            ]
        );
    }

    /// A Close forgets the file, cancels what the host still owes about it, and tells the host.
    #[test]
    fn a_close_cancels_what_is_owed_and_tells_the_host() {
        let mut h = ready();
        let dir = open_directory(&mut h, 1, "\\d");
        h.process(&query(
            2,
            dir,
            pdu::IRP_MJ_QUERY_INFORMATION,
            pdu::FILE_BASIC_INFORMATION,
        ));
        let outputs = h.process(&close(3, dir));
        assert_eq!(
            outputs,
            vec![
                DeviceRedirectionOutput::Send(pdu::encode_io_completion(
                    1,
                    2,
                    STATUS_CANCELLED,
                    &[0; 4]
                )),
                DeviceRedirectionOutput::FileClosed {
                    device_id: 1,
                    file_id: dir,
                    delete: false
                },
                DeviceRedirectionOutput::Send(pdu::encode_io_completion(
                    1,
                    3,
                    STATUS_SUCCESS,
                    &[0; 4]
                )),
            ]
        );
        assert_eq!(
            h.respond_information(2, Ok(&FileInformation::default())),
            Err(RespondError::NotRequested)
        );
        assert_eq!(
            sent(&h.process(&close(4, dir))),
            vec![pdu::encode_io_completion(1, 4, STATUS_UNSUCCESSFUL, &[0; 4]).as_slice()]
        );
    }

    /// A new Server Announce, like the channel ending, closes every file for the host.
    #[test]
    fn starting_over_closes_every_file() {
        let mut h = ready();
        let dir = open_directory(&mut h, 1, "\\d");
        let outputs = h.process(&server_announce(0x0d, 9));
        assert_eq!(
            outputs[0],
            DeviceRedirectionOutput::FileClosed {
                device_id: 1,
                file_id: dir,
                delete: false
            }
        );
        assert!(h.files.is_empty());

        let mut h = ready();
        let dir = open_directory(&mut h, 1, "\\d");
        let outputs = h.process(&[0x72, 0x44, 0x99, 0x99]);
        assert_eq!(
            outputs[0],
            DeviceRedirectionOutput::FileClosed {
                device_id: 1,
                file_id: dir,
                delete: false
            }
        );
    }

    #[test]
    fn patterns_match_as_windows_does() {
        let m =
            |pattern: &str, name: &str| matches_pattern(&pattern.chars().collect::<Vec<_>>(), name);
        assert!(m("*", "anything.txt"));
        assert!(m("*", ""));
        assert!(m("*.txt", "Notes.TXT"));
        assert!(!m("*.txt", "notes.txt.bak"));
        assert!(m("a?c", "abc"));
        assert!(!m("a?c", "ac"));
        assert!(m("exact", "EXACT"));
        assert!(!m("exact", "exactly"));
        // DOS_STAR stops at the name's last dot; DOS_QM and DOS_DOT may match nothing there.
        assert!(m("<.txt", "a.b.txt"));
        assert!(!m("<.txt", "a.b.txt.bak"));
        assert!(m("<", "no-dot"));
        assert!(m("ab>>", "ab"));
        assert!(m("a>\"txt", "a.txt"));
        assert!(m("a\"", "a"));
    }

    /// A server-sized pattern costs one pass per character, not one per reachable position.
    #[test]
    fn a_long_pattern_is_matched_in_linear_passes() {
        let pattern: Vec<char> = "*<".repeat(200_000).chars().collect();
        let name = "x".repeat(255);
        let start = std::time::Instant::now();
        assert!(matches_pattern(&pattern, &name));
        assert!(start.elapsed() < std::time::Duration::from_secs(2));
    }

    /// Before the drives are announced no device exists, so a request is ignored.
    #[test]
    fn io_requests_before_the_announce_are_ignored() {
        let mut h = helper();
        h.process(&server_announce(0x0d, 7));
        assert!(h.process(&io_request(1, 5, IRP_MJ_CREATE)).is_empty());
    }

    /// A message that does not decode, or an unknown one, ends the channel; later messages,
    /// even a new Server Announce, are ignored.
    #[test]
    fn an_unreadable_message_ends_the_channel() {
        let mut h = ready();
        let outputs = h.process(&[0x72, 0x44, 0x52]);
        assert!(matches!(
            outputs.as_slice(),
            [DeviceRedirectionOutput::Terminated(_)]
        ));
        assert!(h.process(&io_request(1, 5, IRP_MJ_CREATE)).is_empty());
        assert!(h.process(&server_announce(0x0d, 7)).is_empty());

        let mut h = ready();
        assert!(matches!(
            h.process(&[0x72, 0x44, 0x99, 0x99]).as_slice(),
            [DeviceRedirectionOutput::Terminated(_)]
        ));
    }

    /// A confirm for another ClientId ends the channel (3.2.5.1.6).
    #[test]
    fn a_confirm_for_another_client_id_ends_the_channel() {
        let mut h = helper();
        h.process(&server_announce(0x0d, 7));
        assert!(matches!(
            h.process(&client_id_confirm(8)).as_slice(),
            [DeviceRedirectionOutput::Terminated(_)]
        ));
    }

    /// Messages that depend on Server Announce are skipped before it.
    #[test]
    fn messages_before_server_announce_are_skipped() {
        let mut h = helper();
        assert!(h.process(&SERVER_CAPABILITIES).is_empty());
        assert!(h.process(&client_id_confirm(7)).is_empty());
        assert!(h.process(&USER_LOGGED_ON).is_empty());
        assert_eq!(sent(&h.process(&server_announce(0x0d, 7))).len(), 2);
    }

    /// A second Server Announce starts over: the drives are announced again after the next
    /// logon (3.2.5.1.2).
    #[test]
    fn a_second_server_announce_starts_over() {
        let mut h = ready();
        h.process(&server_announce(0x0d, 9));
        assert!(h.process(&io_request(1, 5, IRP_MJ_CREATE)).is_empty());
        h.process(&SERVER_CAPABILITIES);
        h.process(&client_id_confirm(9));
        assert_eq!(sent(&h.process(&USER_LOGGED_ON)).len(), 1);
    }

    fn printer(device_id: u32, name: &str) -> Printer {
        Printer {
            device_id,
            name: name.to_string(),
            driver_name: "D".to_string(),
            default: false,
            takes_xps: false,
            settings: Vec::new(),
        }
    }

    fn takes_xps(device_id: u32) -> Printer {
        Printer {
            takes_xps: true,
            ..printer(device_id, "p")
        }
    }

    fn easy_print_channels() -> Vec<String> {
        ["AUDIO_INPUT", "TSVCTKT", "XPSRD"]
            .map(String::from)
            .to_vec()
    }

    fn using_xps(printer_id: u8) -> [u8; 12] {
        [
            0x52, 0x50, 0x43, 0x55, printer_id, 0, 0, 0, 0xf8, 0x5b, 0xfa, 0x7f,
        ]
    }

    /// A Client Device List Announce of printers whose driver is `D`: each `DeviceId`, port,
    /// `Flags` and name, with no settings.
    fn printers_announced(printers: &[(u8, &[u8; 8], u8, &str)]) -> Vec<u8> {
        let printers: Vec<_> = printers
            .iter()
            .map(|&(id, port, flags, name)| (id, port, flags, name, &[][..]))
            .collect();
        printers_announced_with(&printers)
    }

    type AnnouncedPrinter<'a> = (u8, &'a [u8; 8], u8, &'a str, &'a [u8]);

    /// The same, each with its settings, laid out by hand from `[MS-RDPEPC]` 2.2.2.1.
    fn printers_announced_with(printers: &[AnnouncedPrinter]) -> Vec<u8> {
        let mut m = vec![0x72, 0x44, 0x41, 0x44, printers.len() as u8, 0, 0, 0];
        for &(id, port, flags, name, settings) in printers {
            let name = utf16(name);
            m.extend_from_slice(&[4, 0, 0, 0, id, 0, 0, 0]);
            m.extend_from_slice(port);
            let data_len = 24 + 4 + name.len() + settings.len();
            m.extend_from_slice(&[data_len as u8, 0, 0, 0]);
            m.extend_from_slice(&[flags, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0]);
            m.extend_from_slice(&[name.len() as u8, 0, 0, 0, settings.len() as u8, 0, 0, 0]);
            m.extend_from_slice(&[b'D', 0, 0, 0]);
            m.extend_from_slice(&name);
            m.extend_from_slice(settings);
        }
        m
    }

    fn logged_on_without_devices() -> DeviceRedirection {
        let mut h = DeviceRedirection::new("host", Vec::new(), 0).unwrap();
        h.process(&server_announce(0x0d, 7));
        h.process(&server_capabilities(7));
        h.process(&client_id_confirm(7));
        h.process(&USER_LOGGED_ON);
        h
    }

    #[test]
    fn printers_are_announced_and_their_answers_surfaced() {
        let mut h = DeviceRedirection::new("host", Vec::new(), 0).unwrap();
        assert_eq!(h.add_printer(printer(3, "Office")), Ok(Vec::new()));
        assert_eq!(
            h.add_printer(Printer {
                default: true,
                ..printer(4, "홈")
            }),
            Ok(Vec::new())
        );
        h.process(&server_announce(0x0d, 7));
        h.process(&client_id_confirm(7));
        assert_eq!(
            sent(&h.process(&USER_LOGGED_ON)),
            vec![
                printers_announced(&[
                    (3, b"PRN1\0\0\0\0", 0, "Office"),
                    (4, b"PRN2\0\0\0\0", 2, "홈"),
                ])
                .as_slice()
            ]
        );
        assert_eq!(
            h.process(&device_reply(3, STATUS_SUCCESS)),
            vec![DeviceRedirectionOutput::PrinterAccepted { device_id: 3 }]
        );
        assert_eq!(
            h.process(&device_reply(4, STATUS_NOT_SUPPORTED)),
            vec![DeviceRedirectionOutput::PrinterRefused {
                device_id: 4,
                status: STATUS_NOT_SUPPORTED
            }]
        );
        assert_eq!(
            h.add_printer(printer(5, "late")),
            Ok(vec![DeviceRedirectionOutput::Send(printers_announced(&[
                (5, b"PRN3\0\0\0\0", 0, "late")
            ]))])
        );
    }

    /// `[MS-RDPEPC]` 2.2.2.1: `RDPDR_PRINTER_ANNOUNCE_FLAG_XPSFORMAT` is 0x10, beside the
    /// default printer's 0x02.
    #[test]
    fn a_printer_that_takes_xps_is_announced_so() {
        let mut h = logged_on_without_devices();
        h.note_registered_channels(&easy_print_channels());
        assert_eq!(
            h.add_printer(takes_xps(3)),
            Ok(vec![DeviceRedirectionOutput::Send(printers_announced(&[
                (3, b"PRN1\0\0\0\0", 0x10, "p")
            ]))])
        );
        assert_eq!(
            h.add_printer(Printer {
                default: true,
                ..takes_xps(4)
            }),
            Ok(vec![DeviceRedirectionOutput::Send(printers_announced(&[
                (4, b"PRN2\0\0\0\0", 0x12, "p")
            ]))])
        );
    }

    #[test]
    fn a_printer_that_takes_xps_needs_both_easy_print_channels() {
        let mut h = logged_on_without_devices();
        assert_eq!(
            h.add_printer(takes_xps(3)),
            Err(PrinterError::EasyPrintChannelsMissing)
        );
        for only in ["XPSRD", "TSVCTKT"] {
            h.note_registered_channels(&[only.to_string()]);
            assert_eq!(
                h.add_printer(takes_xps(3)),
                Err(PrinterError::EasyPrintChannelsMissing),
                "{only} alone"
            );
        }
        assert_eq!(h.add_printer(printer(3, "p")).map(|o| o.len()), Ok(1));
        h.note_registered_channels(&easy_print_channels());
        assert_eq!(h.add_printer(takes_xps(4)).map(|o| o.len()), Ok(1));
    }

    /// `[MS-RDPEPC]` 3.2.5.1.2: the server sends Printer Set XPS Mode only for a printer announced
    /// with `RDPDR_PRINTER_ANNOUNCE_FLAG_XPSFORMAT`.
    #[test]
    fn printer_set_xps_mode_reaches_the_host_for_a_printer_that_takes_xps() {
        let mut h = DeviceRedirection::new("host", Vec::new(), 0).unwrap();
        h.note_registered_channels(&easy_print_channels());
        h.add_printer(takes_xps(3)).unwrap();
        h.add_printer(printer(4, "q")).unwrap();
        h.process(&server_announce(0x0d, 7));
        h.process(&server_capabilities(7));
        h.process(&client_id_confirm(7));
        assert_eq!(h.process(&using_xps(3)), Vec::new(), "not announced yet");
        h.process(&USER_LOGGED_ON);
        assert_eq!(
            h.process(&using_xps(3)),
            vec![DeviceRedirectionOutput::PrinterUsesXps { device_id: 3 }],
            "announced, its answer not received"
        );
        h.process(&device_reply(3, STATUS_SUCCESS));
        assert_eq!(
            h.process(&using_xps(3)),
            vec![DeviceRedirectionOutput::PrinterUsesXps { device_id: 3 }]
        );
        assert_eq!(h.process(&using_xps(4)), Vec::new(), "does not take XPS");
        assert_eq!(h.process(&using_xps(5)), Vec::new(), "no such printer");
        h.remove_printer(3).unwrap();
        assert_eq!(h.process(&using_xps(3)), Vec::new(), "removed");
        assert_eq!(h.add_printer(printer(6, "r")).map(|o| o.len()), Ok(1));
    }

    #[test]
    fn invalid_printers_are_refused() {
        let mut h = ready();
        for name in ["", "a\0b"] {
            assert_eq!(
                h.add_printer(printer(2, name)),
                Err(PrinterError::InvalidName(name.to_string()))
            );
            assert_eq!(
                h.add_printer(Printer {
                    driver_name: name.to_string(),
                    ..printer(2, "p")
                }),
                Err(PrinterError::InvalidDriverName(name.to_string()))
            );
        }
        assert_eq!(
            h.add_printer(printer(1, "p")),
            Err(PrinterError::DuplicateId(1)),
            "a drive has the ID"
        );
        assert_eq!(h.add_printer(printer(2, "p")).map(|o| o.len()), Ok(1));
        assert_eq!(
            h.add_printer(printer(2, "q")),
            Err(PrinterError::DuplicateId(2))
        );
        assert_eq!(h.add_drive(drive(2, "d")), Err(DriveError::DuplicateId(2)));
    }

    /// `[MS-RDPEPC]` 2.2.2.1: one printer at most is the default. A removed one no longer is.
    #[test]
    fn a_second_default_printer_is_refused() {
        let default = |device_id| Printer {
            default: true,
            ..printer(device_id, "p")
        };
        let mut h = logged_on_without_devices();
        h.add_printer(printer(1, "p")).unwrap();
        h.add_printer(default(2)).unwrap();
        assert_eq!(
            h.add_printer(default(3)),
            Err(PrinterError::SecondDefault(2))
        );
        assert_eq!(h.add_printer(printer(3, "p")).map(|o| o.len()), Ok(1));
        h.remove_printer(2).unwrap();
        assert_eq!(
            h.add_printer(default(4)),
            Ok(vec![DeviceRedirectionOutput::Send(printers_announced(&[
                (4, b"PRN4\0\0\0\0", 2, "p")
            ]))]),
            "the server still holds the port of the one being removed"
        );
    }

    /// `PreferredDosName` is `PRN` and digits, NUL-terminated in 8 bytes, so 4 digits at most;
    /// a removed printer's number is taken again.
    #[test]
    fn printers_take_free_port_numbers_up_to_four_digits() {
        let mut h = DeviceRedirection::new("host", Vec::new(), 0).unwrap();
        for id in 1..=MAX_PRINTERS {
            h.add_printer(printer(id, "p")).unwrap();
        }
        assert_eq!(
            h.add_printer(printer(10_000, "p")),
            Err(PrinterError::TooMany)
        );
        h.remove_printer(1234).unwrap();
        h.add_printer(printer(10_000, "p")).unwrap();
        h.process(&server_announce(0x0d, 7));
        let announced = h.process(&USER_LOGGED_ON);
        let announced = sent(&announced)[0];
        let ports: Vec<&[u8]> = announced[8..]
            .chunks(20 + 24 + 4 + 4)
            .map(|device| &device[8..16])
            .collect();
        assert_eq!(ports.len(), 9999);
        assert_eq!(ports[0], b"PRN1\0\0\0\0");
        assert_eq!(ports[9997], b"PRN9999\0");
        assert_eq!(ports[9998], b"PRN1234\0");
    }

    fn with_a_printer() -> DeviceRedirection {
        let mut h = logged_on_without_devices();
        h.add_printer(printer(2, "p")).unwrap();
        h.process(&device_reply(2, STATUS_SUCCESS));
        h
    }

    /// `[MS-RDPEPC]` 4.1.7, its `CompletionId` set.
    fn print_create(completion_id: u8) -> Vec<u8> {
        let mut m = vec![0x72, 0x44, 0x52, 0x49, 2, 0, 0, 0, 0, 0, 0, 0];
        m.extend_from_slice(&[completion_id, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        m.extend_from_slice(&[0x9f, 0x01, 0x12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        m.extend_from_slice(&[3, 0, 0, 0, 1, 0, 0, 0, 0x40, 0, 0, 0, 0, 0, 0, 0]);
        m
    }

    /// `[MS-RDPEPC]` 4.1.9's layout, with its `Offset` and data.
    fn print_write(completion_id: u8, job_id: u32, offset: u64, data: &[u8]) -> Vec<u8> {
        to_device(2, write(completion_id.into(), job_id, offset, data))
    }

    /// `[MS-RDPEPC]` 4.1.8.
    fn print_close(completion_id: u8, job_id: u32) -> Vec<u8> {
        to_device(2, close(completion_id.into(), job_id))
    }

    /// A response from printer 2, laid out as `[MS-RDPEPC]` 4.1.10-12.
    fn printed(completion_id: u8, status: u32, body: &[u8]) -> Vec<u8> {
        answer_from(2, completion_id, status, body)
    }

    fn print_request(completion_id: u32, request: PrinterRequest) -> Vec<DeviceRedirectionOutput> {
        vec![DeviceRedirectionOutput::PrinterRequest {
            completion_id,
            device_id: 2,
            request,
        }]
    }

    fn open_job(h: &mut DeviceRedirection, completion_id: u8) -> u32 {
        let outputs = h.process(&print_create(completion_id));
        let [
            DeviceRedirectionOutput::PrinterRequest {
                request: PrinterRequest::Open { job_id },
                ..
            },
        ] = outputs[..]
        else {
            panic!("the host is asked to open a job, got {outputs:?}");
        };
        h.respond_job(completion_id.into(), Ok(())).unwrap();
        job_id
    }

    fn open_job_on(h: &mut DeviceRedirection, device_id: u8) -> u32 {
        let mut create = print_create(0);
        create[4] = device_id;
        let outputs = h.process(&create);
        let [
            DeviceRedirectionOutput::PrinterRequest {
                request: PrinterRequest::Open { job_id },
                ..
            },
        ] = outputs[..]
        else {
            panic!("the host is asked to open a job, got {outputs:?}");
        };
        h.respond_job(0, Ok(())).unwrap();
        job_id
    }

    fn is_written_as_xps(h: &mut DeviceRedirection, device_id: u8, job_id: u32) -> bool {
        let mut write = print_write(1, job_id, 0, b"x");
        write[4] = device_id;
        let outputs = h.process(&write);
        let [
            DeviceRedirectionOutput::PrinterRequest {
                request: PrinterRequest::Write { xps, .. },
                ..
            },
        ] = outputs[..]
        else {
            panic!("the host is asked to write, got {outputs:?}");
        };
        h.respond_write(1, Ok(1)).unwrap();
        xps
    }

    fn prints_xps(h: &mut DeviceRedirection, device_id: u8) -> bool {
        let job_id = open_job_on(h, device_id);
        is_written_as_xps(h, device_id, job_id)
    }

    /// `[MS-RDPEPC]` 3.2.5.1.2: a printer's data is XPS from the server's Printer Set XPS Mode on,
    /// and only then, whether or not the printer takes XPS.
    #[test]
    fn a_job_is_xps_once_the_server_uses_xps_for_its_printer() {
        let mut h = with_a_printer();
        h.note_registered_channels(&easy_print_channels());
        h.add_printer(takes_xps(3)).unwrap();
        h.add_printer(takes_xps(4)).unwrap();
        assert!(!prints_xps(&mut h, 3), "the server has not said so");
        h.process(&using_xps(3));
        assert!(prints_xps(&mut h, 3));
        assert!(!prints_xps(&mut h, 4), "another printer");
        h.process(&device_reply(3, STATUS_SUCCESS));
        assert!(
            prints_xps(&mut h, 3),
            "said before the printer was accepted"
        );
        h.process(&using_xps(2));
        assert!(!prints_xps(&mut h, 2), "does not take XPS");

        h.process(&server_announce(0x0d, 7));
        h.process(&server_capabilities(7));
        h.process(&client_id_confirm(7));
        h.process(&USER_LOGGED_ON);
        assert!(!prints_xps(&mut h, 3), "the channel started over");
        h.process(&using_xps(3));
        assert!(prints_xps(&mut h, 3));
    }

    /// `[MS-RDPEPC]` 3.3.5.1.2: the server sends Printer Set XPS Mode before the data, not before the
    /// Create.
    #[test]
    fn an_open_job_becomes_xps_when_the_server_says_so_before_its_data() {
        let mut h = with_a_printer();
        h.note_registered_channels(&easy_print_channels());
        h.add_printer(takes_xps(3)).unwrap();
        let job_id = open_job_on(&mut h, 3);
        h.process(&using_xps(3));
        assert!(is_written_as_xps(&mut h, 3, job_id));
    }

    #[test]
    fn a_print_job_reaches_the_host_in_order() {
        let mut h = with_a_printer();
        let outputs = h.process(&print_create(0));
        let [
            DeviceRedirectionOutput::PrinterRequest {
                completion_id: 0,
                device_id: 2,
                request: PrinterRequest::Open { job_id },
            },
        ] = outputs[..]
        else {
            panic!("the host is asked to open a job, got {outputs:?}");
        };
        assert_ne!(job_id, 0);
        assert_eq!(
            h.respond_job(0, Ok(())),
            Ok(printed(0, STATUS_SUCCESS, &job_id.to_le_bytes()))
        );
        for (completion_id, offset, data) in [
            (0, 0, b"%PDF-".as_slice()),
            (1, u64::MAX, b"\0\xff".as_slice()),
            (2, i64::MAX as u64, b"".as_slice()),
        ] {
            assert_eq!(
                h.process(&print_write(completion_id, job_id, offset, data)),
                print_request(
                    completion_id.into(),
                    PrinterRequest::Write {
                        job_id,
                        data: data.to_vec(),
                        xps: false,
                    }
                )
            );
        }
        assert_eq!(
            h.respond_write(1, Ok(2)),
            Ok(printed(1, STATUS_SUCCESS, &[2, 0, 0, 0, 0]))
        );
        assert_eq!(h.respond_write(0, Ok(6)), Err(RespondError::TooLong));
        assert_eq!(
            h.respond_write(0, Ok(4)),
            Ok(printed(0, STATUS_SUCCESS, &[4, 0, 0, 0, 0]))
        );
        assert_eq!(
            h.respond_write(2, Err(STATUS_UNSUCCESSFUL)),
            Ok(printed(2, STATUS_UNSUCCESSFUL, &[0; 5]))
        );
        assert_eq!(
            h.process(&print_close(0, job_id)),
            print_request(0, PrinterRequest::Close { job_id })
        );
        assert_eq!(
            h.respond_job(0, Ok(())),
            Ok(printed(0, STATUS_SUCCESS, &[0; 4]))
        );
        for request in [print_write(3, job_id, 0, b"x"), print_close(3, job_id)] {
            let body = if request[16] == 4 { 5 } else { 4 };
            assert_eq!(
                sent(&h.process(&request)),
                vec![printed(3, STATUS_UNSUCCESSFUL, &vec![0; body]).as_slice()],
                "the job is over"
            );
        }
    }

    #[test]
    fn a_refused_open_starts_no_job() {
        let mut h = with_a_printer();
        let outputs = h.process(&print_create(1));
        let [
            DeviceRedirectionOutput::PrinterRequest {
                request: PrinterRequest::Open { job_id },
                ..
            },
        ] = outputs[..]
        else {
            panic!("the host is asked to open a job, got {outputs:?}");
        };
        assert_eq!(
            h.respond_job(1, Err(STATUS_ACCESS_DENIED)),
            Ok(printed(1, STATUS_ACCESS_DENIED, &[0; 4]))
        );
        assert_eq!(h.respond_job(1, Ok(())), Err(RespondError::NotRequested));
        assert_eq!(
            sent(&h.process(&print_write(2, job_id, 0, b"x"))),
            vec![printed(2, STATUS_UNSUCCESSFUL, &[0; 5]).as_slice()]
        );
        assert_eq!(
            h.remove_printer(2).unwrap().len(),
            1,
            "only the removal: no job to abort"
        );
    }

    #[test]
    fn removing_a_printer_ends_its_open_job() {
        let mut h = with_a_printer();
        let job_id = open_job(&mut h, 0);
        h.process(&print_write(1, job_id, 0, b"half"));
        h.process(&print_create(3));
        assert_eq!(
            h.remove_printer(2),
            Ok(vec![
                DeviceRedirectionOutput::Send(printed(1, STATUS_CANCELLED, &[0; 5])),
                DeviceRedirectionOutput::Send(printed(3, STATUS_CANCELLED, &[0; 4])),
                DeviceRedirectionOutput::JobAborted {
                    device_id: 2,
                    job_id
                },
                DeviceRedirectionOutput::Send(pdu::encode_device_list_remove(&[2]).unwrap()),
            ])
        );
        assert_eq!(h.respond_write(1, Ok(4)), Err(RespondError::NotRequested));
        assert_eq!(h.respond_job(3, Ok(())), Err(RespondError::NotRequested));
        assert_eq!(
            sent(&h.process(&print_write(4, job_id, 0, b"x"))),
            vec![printed(4, STATUS_UNSUCCESSFUL, &[0; 5]).as_slice()]
        );
        assert_eq!(
            sent(&h.process(&print_create(5))),
            vec![printed(5, STATUS_UNSUCCESSFUL, &[0; 4]).as_slice()]
        );
        assert_eq!(h.remove_printer(2), Err(RemoveError::UnknownPrinter));
    }

    #[test]
    fn removing_a_printer_ends_a_job_opened_before_the_server_answered() {
        let mut h = logged_on_without_devices();
        h.add_printer(printer(2, "p")).unwrap();
        let job_id = open_job(&mut h, 0);
        h.process(&print_write(1, job_id, 0, b"half"));
        assert_eq!(
            h.remove_printer(2),
            Ok(vec![
                DeviceRedirectionOutput::Send(printed(1, STATUS_CANCELLED, &[0; 5])),
                DeviceRedirectionOutput::JobAborted {
                    device_id: 2,
                    job_id
                },
            ])
        );
        let late_write = vec![DeviceRedirectionOutput::Send(printed(
            3,
            STATUS_UNSUCCESSFUL,
            &[0; 5],
        ))];
        assert_eq!(h.process(&print_write(3, job_id, 0, b"x")), late_write);
        h.add_printer(printer(3, "q")).unwrap();
        let mut other = print_create(4);
        other[4] = 3;
        assert!(matches!(
            h.process(&other)[..],
            [DeviceRedirectionOutput::PrinterRequest { device_id: 3, .. }]
        ));
        assert_eq!(
            h.process(&device_reply(2, STATUS_SUCCESS)),
            vec![DeviceRedirectionOutput::Send(
                pdu::encode_device_list_remove(&[2]).unwrap()
            )]
        );
        h.add_printer(printer(2, "again")).unwrap();
        assert_eq!(
            h.process(&print_write(3, job_id, 0, b"x")),
            late_write,
            "the old job is not the new printer's"
        );
    }

    #[test]
    fn removing_a_refused_printer_ends_its_open_job() {
        let mut h = logged_on_without_devices();
        h.add_printer(printer(2, "p")).unwrap();
        let job_id = open_job(&mut h, 0);
        h.process(&device_reply(2, STATUS_UNSUCCESSFUL));
        assert_eq!(
            h.remove_printer(2),
            Ok(vec![DeviceRedirectionOutput::JobAborted {
                device_id: 2,
                job_id
            }])
        );
        let late_close = vec![DeviceRedirectionOutput::Send(printed(
            3,
            STATUS_UNSUCCESSFUL,
            &[0; 4],
        ))];
        assert_eq!(h.process(&print_close(3, job_id)), late_close);

        h.add_printer(printer(2, "p")).unwrap();
        h.remove_printer(2).unwrap();
        assert!(h.process(&device_reply(2, STATUS_UNSUCCESSFUL)).is_empty());
        assert_eq!(h.process(&print_close(3, job_id)), late_close);
    }

    #[test]
    fn removing_a_drive_closes_a_file_opened_before_the_server_answered() {
        let mut h = logged_on_without_devices();
        h.add_drive(drive(1, "d")).unwrap();
        let file_id = open_file(&mut h, 1, "\\a.txt");
        assert_eq!(
            h.remove_drive(1),
            Ok(vec![DeviceRedirectionOutput::FileClosed {
                device_id: 1,
                file_id,
                delete: false
            }])
        );
    }

    #[test]
    fn a_drive_and_a_printer_are_removed_apart() {
        let mut h = accepted_with_removal();
        h.add_printer(printer(2, "p")).unwrap();
        h.process(&device_reply(2, STATUS_SUCCESS));
        let file = open_file(&mut h, 1, "\\a.txt");
        let job_id = open_job(&mut h, 0);
        assert_ne!(file, job_id, "IDs are shared by files and jobs");
        assert_eq!(h.remove_printer(1), Err(RemoveError::UnknownPrinter));
        assert_eq!(h.remove_drive(2), Err(RemoveError::UnknownDrive));
        assert_eq!(
            sent(&h.process(&print_write(1, file, 0, b"x"))),
            vec![printed(1, STATUS_UNSUCCESSFUL, &[0; 5]).as_slice()],
            "a drive's file is no job"
        );
        h.remove_drive(1).unwrap();
        assert_eq!(
            h.process(&print_write(1, job_id, 0, b"x")),
            print_request(
                1,
                PrinterRequest::Write {
                    job_id,
                    data: b"x".to_vec(),
                    xps: false,
                }
            )
        );
    }

    #[test]
    fn a_job_id_in_use_is_not_given_again() {
        let mut h = with_a_printer();
        let first = open_job(&mut h, 0);
        h.process(&print_create(1));
        h.last_file_id = u32::MAX;
        assert_eq!((first, open_job(&mut h, 2)), (1, 3));
    }

    #[test]
    fn jobs_of_two_printers_are_kept_apart() {
        let mut h = with_a_printer();
        let job_id = open_job(&mut h, 0);
        h.add_printer(printer(3, "q")).unwrap();
        h.process(&device_reply(3, STATUS_SUCCESS));
        let mut other = print_write(1, job_id, 0, b"x");
        other[4] = 3;
        assert_eq!(
            sent(&h.process(&other)),
            vec![pdu::encode_io_completion(3, 1, STATUS_UNSUCCESSFUL, &[0; 5]).as_slice()]
        );
        h.process(&print_write(1, job_id, 0, b"x"));
        assert_eq!(
            h.remove_printer(3),
            Ok(vec![DeviceRedirectionOutput::Send(
                pdu::encode_device_list_remove(&[3]).unwrap()
            )])
        );
        assert_eq!(h.respond_write(1, Ok(1)).map(|_| ()), Ok(()));
    }

    #[test]
    fn a_print_close_cancels_the_writes_still_owed() {
        let mut h = with_a_printer();
        let job_id = open_job(&mut h, 0);
        let other = open_job(&mut h, 0);
        h.process(&print_write(1, job_id, 0, b"a"));
        h.process(&print_write(2, other, 0, b"b"));
        let mut expected = vec![DeviceRedirectionOutput::Send(printed(
            1,
            STATUS_CANCELLED,
            &[0; 5],
        ))];
        expected.extend(print_request(3, PrinterRequest::Close { job_id }));
        assert_eq!(h.process(&print_close(3, job_id)), expected);
        assert_eq!(
            h.remove_printer(2).unwrap(),
            vec![
                DeviceRedirectionOutput::Send(printed(2, STATUS_CANCELLED, &[0; 5])),
                DeviceRedirectionOutput::Send(printed(3, STATUS_CANCELLED, &[0; 4])),
                DeviceRedirectionOutput::JobAborted {
                    device_id: 2,
                    job_id: other
                },
                DeviceRedirectionOutput::Send(pdu::encode_device_list_remove(&[2]).unwrap()),
            ]
        );
    }

    #[test]
    fn a_print_close_is_never_turned_away_for_waiting_requests() {
        let mut h = with_a_printer();
        let job_id = open_job(&mut h, 0);
        for completion_id in 0..MAX_PENDING_REQUESTS as u8 {
            assert_eq!(h.process(&print_create(completion_id)).len(), 1);
        }
        assert_eq!(
            sent(&h.process(&print_write(200, job_id, 0, b"x"))),
            vec![printed(200, STATUS_INSUFFICIENT_RESOURCES, &[0; 5]).as_slice()]
        );
        assert_eq!(
            sent(&h.process(&print_close(5, job_id))),
            vec![printed(5, STATUS_UNSUCCESSFUL, &[0; 4]).as_slice()]
        );
        assert_eq!(
            h.process(&print_close(201, job_id)),
            print_request(201, PrinterRequest::Close { job_id })
        );
    }

    #[test]
    fn open_jobs_are_bounded_with_files() {
        let mut h = with_a_printer();
        let first = open_job(&mut h, 0);
        for _ in 2..MAX_OPEN_FILES {
            open_job(&mut h, 0);
        }
        let refused = printed(1, STATUS_TOO_MANY_OPENED_FILES, &[0; 4]);
        h.process(&print_create(0));
        assert_eq!(sent(&h.process(&print_create(1))), vec![refused.as_slice()]);
        h.respond_job(0, Ok(())).unwrap();
        assert_eq!(sent(&h.process(&print_create(1))), vec![refused.as_slice()]);
        h.process(&print_close(2, first));
        assert_eq!(sent(&h.process(&print_create(1))), vec![refused.as_slice()]);
        h.respond_job(2, Ok(())).unwrap();
        open_job(&mut h, 1);
    }

    #[test]
    fn starting_over_or_ending_the_channel_aborts_open_jobs() {
        for end in [server_announce(0x0d, 9), vec![0x72, 0x44, 0x99, 0x99]] {
            let mut h = with_a_printer();
            let job_id = open_job(&mut h, 0);
            let aborted = DeviceRedirectionOutput::JobAborted {
                device_id: 2,
                job_id,
            };
            assert_eq!(h.process(&end)[0], aborted);
        }
    }

    #[test]
    fn a_request_no_job_makes_is_refused() {
        let mut h = with_a_printer();
        let job_id = open_job(&mut h, 0);
        let refusal = |h: &mut DeviceRedirection, request: &[u8]| {
            let outputs = h.process(request);
            assert_eq!(outputs.len(), 1);
            sent(&outputs)[0].to_vec()
        };
        for (major, body) in [
            (pdu::IRP_MJ_READ, 4),
            (pdu::IRP_MJ_QUERY_INFORMATION, 4),
            (pdu::IRP_MJ_DEVICE_CONTROL, 4),
            (pdu::IRP_MJ_LOCK_CONTROL, 5),
        ] {
            let mut request = print_close(1, job_id);
            request[16] = major as u8;
            assert_eq!(
                refusal(&mut h, &request),
                printed(1, STATUS_NOT_SUPPORTED, &vec![0; body]),
                "major {major}"
            );
        }
        let mut set = set_info(1, job_id, pdu::FILE_DISPOSITION_INFORMATION, &[1]);
        set[4] = 2;
        assert_eq!(
            refusal(&mut h, &set),
            printed(1, STATUS_NOT_SUPPORTED, &[1, 0, 0, 0]),
            "2.2.3.4.9 repeats the Length"
        );
        let mut unknown = print_close(1, job_id);
        unknown[16] = 1;
        assert_eq!(
            refusal(&mut h, &unknown),
            printed(1, STATUS_UNSUCCESSFUL, &[])
        );
        let mut write = print_write(1, job_id, 0, b"abc");
        write.pop();
        assert_eq!(
            refusal(&mut h, &write),
            printed(1, STATUS_UNSUCCESSFUL, &[0; 5]),
            "Length past the message"
        );
        assert_eq!(
            refusal(&mut h, &print_create(1)[..40]),
            printed(1, STATUS_UNSUCCESSFUL, &[0; 4])
        );
        assert_eq!(h.process(&print_write(1, job_id, 0, b"abc")).len(), 1);
    }

    fn settings_change(change: PrinterSettingsChange) -> Vec<DeviceRedirectionOutput> {
        vec![DeviceRedirectionOutput::PrinterSettings(change)]
    }

    /// A Printer Cachedata message of `event`: `port`, the length of each of `fields`, then the fields
    /// (`[MS-RDPEPC]` 2.2.2.3-6).
    fn cachedata(event: u8, port: &[u8], fields: &[&[u8]]) -> Vec<u8> {
        let mut m = vec![0x52, 0x50, 0x43, 0x50, event, 0, 0, 0];
        m.extend_from_slice(port);
        for field in fields {
            m.extend_from_slice(&[field.len() as u8, 0, 0, 0]);
        }
        m.extend(fields.concat());
        m
    }

    fn update(name: &str, settings: &[u8]) -> Vec<u8> {
        cachedata(2, &[], &[&utf16(name), settings])
    }

    fn delete(name: &str) -> Vec<u8> {
        cachedata(3, &[], &[&utf16(name)])
    }

    fn rename(old: &str, new: &str) -> Vec<u8> {
        cachedata(4, &[], &[&utf16(old), &utf16(new)])
    }

    /// A queue of the driver `d` with one byte of settings.
    fn add(port: &[u8; 8], name: &str) -> Vec<u8> {
        cachedata(1, port, &[&[], &utf16("d"), &utf16(name), &[9]])
    }

    #[test]
    fn changed_settings_reach_the_host_by_the_printers_name() {
        let mut h = with_a_printer();
        assert_eq!(
            h.process(&update("p", &[9, 0, 7])),
            settings_change(PrinterSettingsChange::Updated {
                name: "p".to_string(),
                settings: vec![9, 0, 7],
            })
        );
        assert_eq!(
            h.process(&rename("p", "q")),
            settings_change(PrinterSettingsChange::Renamed {
                name: "p".to_string(),
                new_name: "q".to_string(),
            })
        );
        assert_eq!(
            h.process(&delete("q")),
            settings_change(PrinterSettingsChange::Deleted {
                name: "q".to_string(),
            })
        );
    }

    /// `[MS-RDPEPC]` 3.2.5.1.3: `PortDosName` is the redirected port the queue was installed on.
    #[test]
    fn a_queue_installed_on_a_printers_port_names_that_printer() {
        let mut h = logged_on_without_devices();
        h.add_drive(drive(4, "PRN5")).unwrap();
        for device_id in 5..=8 {
            h.add_printer(printer(device_id, "p")).unwrap();
        }
        h.remove_printer(8).unwrap();
        for (port, device_id) in [
            (b"PRN1\0\0\0\0", Some(5)),
            (b"PRN2\0\0:\0", Some(6)),
            (b"PRN3\0:\0\0", Some(7)),
            (b"PRN4\0\0\0\0", None),
            (b"PRN5\0\0\0\0", None),
            (b"PRN\0\0\0\0\0", None),
            (b"COM2\0\0:\0", None),
        ] {
            assert_eq!(
                h.process(&add(port, "mine")),
                settings_change(PrinterSettingsChange::Added {
                    device_id,
                    name: "mine".to_string(),
                    driver_name: "d".to_string(),
                    settings: vec![9],
                }),
                "{port:?}"
            );
        }
    }

    #[test]
    fn a_printer_is_announced_with_the_settings_the_host_kept() {
        let mut h = logged_on_without_devices();
        let expected = printers_announced_with(&[(3, b"PRN1\0\0\0\0", 0, "p", &[9, 0, 7])]);
        assert_eq!(
            h.add_printer(Printer {
                settings: vec![9, 0, 7],
                ..printer(3, "p")
            }),
            Ok(vec![DeviceRedirectionOutput::Send(expected)])
        );
    }

    fn announced_again(h: &mut DeviceRedirection) -> Vec<DeviceRedirectionOutput> {
        h.process(&server_announce(0x0d, 8));
        h.process(&USER_LOGGED_ON)
    }

    /// A later Server Announce starts the sequence over (`[MS-RDPEFS]` 3.2.5.1.2), so the printers
    /// are redirected again, which `[MS-RDPEPC]` 3.2.5.1.4 to 3.2.5.1.6 want done with what the
    /// server last changed.
    #[test]
    fn printers_announced_again_carry_what_the_server_changed() {
        let mut h = logged_on_without_devices();
        for (device_id, name) in [(3, "p"), (4, "q"), (5, "r"), (6, "s")] {
            h.add_printer(Printer {
                settings: vec![1],
                ..printer(device_id, name)
            })
            .unwrap();
        }
        h.process(&update("p", &[9, 0, 7]));
        h.process(&delete("q"));
        h.process(&rename("r", "new"));
        h.process(&update("new", &[]));
        h.process(&update("nobody", &[5]));

        assert_eq!(
            sent(&announced_again(&mut h)),
            [printers_announced_with(&[
                (3, b"PRN1\0\0\0\0", 0, "p", &[9, 0, 7]),
                (4, b"PRN2\0\0\0\0", 0, "q", &[]),
                (5, b"PRN3\0\0\0\0", 0, "new", &[]),
                (6, b"PRN4\0\0\0\0", 0, "s", &[1]),
            ])]
        );
    }

    /// `[MS-RDPEPC]` 2.2.2.1: the server cannot be told an empty name.
    #[test]
    fn a_printer_renamed_to_nothing_keeps_its_name() {
        let mut h = with_a_printer();
        h.process(&rename("p", ""));
        h.process(&update("p", &[9]));
        let again = announced_again(&mut h);
        let expected = printers_announced_with(&[(2, b"PRN1\0\0\0\0", 0, "p", &[9])]);
        assert_eq!(again, vec![DeviceRedirectionOutput::Send(expected)]);
    }

    #[test]
    fn a_change_reaches_a_printer_with_the_name_of_a_removed_one() {
        let mut h = with_a_printer();
        h.process(&server_capabilities(7));
        h.add_printer(printer(3, "q")).unwrap();
        h.remove_printer(3).unwrap();
        h.add_printer(printer(4, "q")).unwrap();
        h.process(&update("q", &[9]));
        let again = announced_again(&mut h);
        let sent = sent(&again)[0];
        assert_eq!(sent.last(), Some(&9), "{sent:?}");
    }

    /// `[MS-RDPEPC]` 2.2.2.4: the settings are longer than the message.
    #[test]
    fn a_settings_change_the_helper_cannot_read_ends_the_channel() {
        let mut h = with_a_printer();
        let whole = update("p", &[9, 0, 7]);
        assert!(matches!(
            h.process(&whole[..whole.len() - 1])[..],
            [DeviceRedirectionOutput::Terminated(_)]
        ));
        assert_eq!(h.process(&whole), Vec::new());
    }

    #[test]
    fn printer_messages_leave_the_channel_up() {
        let mut h = with_a_printer();
        let using_xps = [0x52, 0x50, 0x43, 0x55, 2, 0, 0, 0, 0, 0, 0, 0];
        h.process(&update("p", &[9]));
        assert_eq!(h.process(&using_xps), Vec::new());
        open_job(&mut h, 0);
        assert!(matches!(
            h.process(&[0x52, 0x50, 0x99, 0x99])[..],
            [.., DeviceRedirectionOutput::Terminated(_)]
        ));
    }

    /// `[MS-RDPEFS]` 3.2.5.1.8: the client lists what it can support, so the Printer and Port
    /// capability sets (2.2.2.7.2, 2.2.2.7.3) go out before the host redirects a printer or a port.
    #[test]
    fn the_printer_and_port_capability_sets_are_sent_without_either() {
        let mut h = helper();
        h.process(&server_announce(0x0d, 7));
        let outputs = h.process(&SERVER_CAPABILITIES);
        let sets = sent(&outputs)[0];
        assert_eq!(sets[4], 4, "numCapabilities");
        assert_eq!(&sets[52..60], &[2, 0, 8, 0, 1, 0, 0, 0]);
        assert_eq!(&sets[60..68], &[3, 0, 8, 0, 1, 0, 0, 0]);
        assert_eq!(&sets[68..], &[4, 0, 8, 0, 2, 0, 0, 0]);
    }

    fn port(device_id: u32, kind: PortKind, name: &str) -> Port {
        Port {
            device_id,
            kind,
            name: name.to_string(),
        }
    }

    /// Port 1 is COM1 and port 2 is LPT1, both accepted, beside drive 9.
    fn with_ports() -> DeviceRedirection {
        let mut h = DeviceRedirection::new("host", vec![drive(9, "d")], 0).unwrap();
        h.add_port(port(1, PortKind::Serial, "COM1")).unwrap();
        h.add_port(port(2, PortKind::Parallel, "LPT1")).unwrap();
        let mut h = logged_on(h);
        for device_id in [1, 2, 9] {
            h.process(&device_reply(device_id, STATUS_SUCCESS));
        }
        h
    }

    /// `[MS-RDPESP]` 4.2.
    fn port_create(device_id: u8, completion_id: u8) -> Vec<u8> {
        let mut m = header(0, completion_id.into(), IRP_MJ_CREATE, 0);
        m.extend_from_slice(&[0x80, 0, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        m.extend_from_slice(&[7, 0, 0, 0, 1, 0, 0, 0, 0x60, 0, 0, 0, 0, 0, 0, 0]);
        to_device(device_id, m)
    }

    /// `[MS-RDPESP]` 4.4's close request.
    fn port_close(device_id: u8, file_id: u32, completion_id: u8) -> Vec<u8> {
        to_device(device_id, close(completion_id.into(), file_id))
    }

    fn port_request(
        device_id: u32,
        completion_id: u32,
        request: PortRequest,
    ) -> Vec<DeviceRedirectionOutput> {
        vec![DeviceRedirectionOutput::PortRequest {
            completion_id,
            device_id,
            request,
        }]
    }

    fn open_port(h: &mut DeviceRedirection, device_id: u8) -> u32 {
        let outputs = h.process(&port_create(device_id, 0));
        let [
            DeviceRedirectionOutput::PortRequest {
                request: PortRequest::Open { file_id, .. },
                ..
            },
        ] = outputs[..]
        else {
            panic!("not one Open: {outputs:?}");
        };
        h.respond_port(0, Ok(())).unwrap();
        file_id
    }

    #[test]
    fn a_port_is_opened_and_closed_by_the_host() {
        let mut h = with_ports();
        let outputs = h.process(&port_create(1, 1));
        assert_eq!(
            outputs,
            port_request(
                1,
                1,
                PortRequest::Open {
                    file_id: 1,
                    desired_access: 0x0010_0080
                }
            )
        );
        assert_eq!(h.respond_job(1, Ok(())), Err(RespondError::WrongKind));
        assert_eq!(
            h.respond_port(1, Ok(())),
            Ok(answer_from(1, 1, STATUS_SUCCESS, &[1, 0, 0, 0, 0])),
            "4.3: FileId, and an Information of 0 whatever the disposition"
        );
        assert_eq!(
            h.process(&port_close(1, 1, 2)),
            port_request(1, 2, PortRequest::Close { file_id: 1 })
        );
        assert_eq!(
            h.respond_port(2, Ok(())),
            Ok(answer_from(1, 2, STATUS_SUCCESS, &[0; 4]))
        );
        assert_eq!(
            sent(&h.process(&port_close(1, 1, 3))),
            vec![answer_from(1, 3, STATUS_UNSUCCESSFUL, &[0; 4]).as_slice()],
            "a port closed already"
        );
        assert_eq!(h.respond_port(2, Ok(())), Err(RespondError::NotRequested));
    }

    /// `[MS-RDPESP]` 4.4's read request, with an `Offset` 3.2.5.1.4 says to ignore.
    fn port_read(device_id: u8, file_id: u32, completion_id: u8, length: u32) -> Vec<u8> {
        to_device(
            device_id,
            read(completion_id.into(), file_id, u64::MAX, length),
        )
    }

    /// `[MS-RDPESP]` 4.4's write request, with an `Offset` 3.2.5.1.5 says to ignore.
    fn port_write(device_id: u8, file_id: u32, completion_id: u8, data: &[u8]) -> Vec<u8> {
        to_device(
            device_id,
            write(completion_id.into(), file_id, u64::MAX, data),
        )
    }

    fn port_control(
        device_id: u8,
        file_id: u32,
        completion_id: u8,
        code: u32,
        input: &[u8],
        output_length: u32,
    ) -> Vec<u8> {
        let mut m = header(file_id, completion_id.into(), pdu::IRP_MJ_DEVICE_CONTROL, 0);
        for field in [output_length, input.len() as u32, code] {
            m.extend_from_slice(&field.to_le_bytes());
        }
        m.extend_from_slice(&[0; 20]);
        m.extend_from_slice(input);
        to_device(device_id, m)
    }

    #[test]
    fn a_ports_reads_and_writes_are_answered_by_the_host() {
        let mut h = with_ports();
        let file_id = open_port(&mut h, 1);
        for length in [0x208, 0] {
            assert_eq!(
                h.process(&port_read(1, file_id, 1, length)),
                port_request(1, 1, PortRequest::Read { file_id, length })
            );
            assert_eq!(
                h.respond_read(1, Ok(&[0; 0x209])),
                Err(RespondError::TooLong)
            );
            assert_eq!(
                h.respond_read(1, Ok(b"")),
                Ok(answer_from(1, 1, STATUS_SUCCESS, &[0; 4]))
            );
        }
        h.process(&port_read(1, file_id, 2, 8));
        assert_eq!(
            h.respond_control(2, STATUS_SUCCESS, b""),
            Err(RespondError::WrongKind)
        );
        assert_eq!(
            h.respond_read(2, Ok(b"abc")),
            Ok(answer_from(1, 2, STATUS_SUCCESS, b"\x03\0\0\0abc"))
        );
        for data in [&b"AT\r"[..], b""] {
            assert_eq!(
                h.process(&port_write(1, file_id, 3, data)),
                port_request(
                    1,
                    3,
                    PortRequest::Write {
                        file_id,
                        data: data.to_vec()
                    }
                )
            );
            let written = data.len() as u8;
            assert_eq!(
                h.respond_write(3, Ok(data.len() as u32)),
                Ok(answer_from(1, 3, STATUS_SUCCESS, &[written, 0, 0, 0, 0]))
            );
        }
        h.process(&port_write(1, file_id, 4, b"abc"));
        assert_eq!(h.respond_write(4, Ok(4)), Err(RespondError::TooLong));
        assert_eq!(
            h.respond_write(4, Err(STATUS_CANCELLED)),
            Ok(answer_from(1, 4, STATUS_CANCELLED, &[0; 5]))
        );
    }

    #[test]
    fn a_ports_control_reaches_the_host_raw_and_is_answered_with_bytes_and_a_status() {
        let mut h = with_ports();
        let serial = open_port(&mut h, 1);
        assert_eq!(
            h.process(&port_control(1, serial, 0, 0x001B_0050, &[], 4)),
            port_request(
                1,
                0,
                PortRequest::Control {
                    file_id: serial,
                    code: 0x001B_0050,
                    input: Vec::new(),
                    output_length: 4,
                }
            )
        );
        assert_eq!(
            h.respond_control(0, STATUS_SUCCESS, &[0; 5]),
            Err(RespondError::TooLong)
        );
        assert_eq!(
            h.respond_control(0, STATUS_SUCCESS, &[0x80, 0x25, 0, 0]),
            Ok(answer_from(
                1,
                0,
                STATUS_SUCCESS,
                &[4, 0, 0, 0, 0x80, 0x25, 0, 0]
            )),
            "4.4"
        );
        let parallel = open_port(&mut h, 2);
        assert_eq!(
            h.process(&port_control(2, parallel, 7, 0x0016_0004, &[1, 2], 1)),
            port_request(
                2,
                7,
                PortRequest::Control {
                    file_id: parallel,
                    code: 0x0016_0004,
                    input: vec![1, 2],
                    output_length: 1,
                }
            )
        );
        assert_eq!(
            h.respond_control(7, 0x8000_0005, &[9]),
            Ok(answer_from(2, 7, 0x8000_0005, &[1, 0, 0, 0, 9])),
            "STATUS_BUFFER_OVERFLOW is a warning, whose bytes count"
        );
        h.process(&port_control(1, serial, 8, 0x001B_0068, &[], 4));
        assert_eq!(h.respond_read(8, Ok(b"")), Err(RespondError::WrongKind));
        assert_eq!(h.respond_port(8, Ok(())), Err(RespondError::WrongKind));
        assert_eq!(
            h.respond_control(8, STATUS_NOT_SUPPORTED, &[]),
            Ok(answer_from(1, 8, STATUS_NOT_SUPPORTED, &[0; 4]))
        );
    }

    #[test]
    fn a_request_no_port_answers_is_refused() {
        let mut h = with_ports();
        let file_id = open_port(&mut h, 1);
        for request in [
            port_read(1, file_id + 1, 1, 8),
            port_read(2, file_id, 1, 8),
            port_control(1, file_id + 1, 1, 0x001B_0050, &[], 4),
            port_close(2, file_id, 1),
        ] {
            assert_eq!(
                sent(&h.process(&request)),
                [answer_from(request[4], 1, STATUS_UNSUCCESSFUL, &[0; 4])],
                "a port that is not open"
            );
        }
        assert_eq!(
            sent(&h.process(&port_write(2, file_id, 1, b"x"))),
            [answer_from(2, 1, STATUS_UNSUCCESSFUL, &[0; 5])]
        );
        for (major, status, body) in [
            (pdu::IRP_MJ_QUERY_INFORMATION, STATUS_NOT_SUPPORTED, 4),
            (pdu::IRP_MJ_LOCK_CONTROL, STATUS_NOT_SUPPORTED, 5),
            (1, STATUS_UNSUCCESSFUL, 0),
        ] {
            let mut request = header(file_id, 1, major, 0);
            request.extend_from_slice(&[0; 32]);
            assert_eq!(
                sent(&h.process(&request)),
                [answer_from(1, 1, status, &vec![0; body])],
                "major {major}"
            );
        }
        let mut short = port_control(1, file_id, 1, 0x001B_0004, &[0; 4], 0);
        short.pop();
        assert_eq!(
            sent(&h.process(&short)),
            [answer_from(1, 1, STATUS_UNSUCCESSFUL, &[0; 4])],
            "InputBufferLength past the message"
        );
        assert_eq!(h.process(&port_read(1, file_id, 1, 8)).len(), 1);
    }

    /// A drive or a printer does no device control, so what the request holds does not matter.
    #[test]
    fn a_device_control_a_drive_or_printer_gets_is_not_supported_however_short() {
        let mut h = with_a_printer();
        h.add_drive(drive(9, "d")).unwrap();
        for device_id in [2, 9] {
            for length in [24, 56, 59] {
                let mut request = port_control(device_id, 1, 1, 0x0009_0000, &[0; 4], 0);
                request.truncate(length);
                assert_eq!(
                    sent(&h.process(&request)),
                    [answer_from(device_id, 1, STATUS_NOT_SUPPORTED, &[0; 4])],
                    "device {device_id}, {length} bytes"
                );
            }
        }
    }

    #[test]
    fn open_ports_are_bounded_with_files_and_jobs() {
        let mut h = with_ports();
        let first = open_port(&mut h, 1);
        for _ in 2..MAX_OPEN_FILES {
            open_port(&mut h, 2);
        }
        let refused = [answer_from(1, 1, STATUS_TOO_MANY_OPENED_FILES, &[0; 5])];
        h.process(&port_create(1, 0));
        assert_eq!(sent(&h.process(&port_create(1, 1))), refused);
        h.respond_port(0, Ok(())).unwrap();
        assert_eq!(sent(&h.process(&port_create(1, 1))), refused);
        h.process(&port_close(1, first, 2));
        assert_eq!(sent(&h.process(&port_create(1, 1))), refused);
        h.respond_port(2, Ok(())).unwrap();
        open_port(&mut h, 1);
    }

    #[test]
    fn a_ports_close_is_never_turned_away_for_waiting_requests() {
        let mut h = with_ports();
        let file_id = open_port(&mut h, 1);
        for completion_id in 0..MAX_PENDING_REQUESTS as u8 {
            assert_eq!(h.process(&port_create(2, completion_id)).len(), 1);
        }
        assert_eq!(
            sent(&h.process(&port_control(1, file_id, 200, 0x001B_0050, &[], 4))),
            [answer_from(1, 200, STATUS_INSUFFICIENT_RESOURCES, &[0; 4])]
        );
        assert_eq!(
            sent(&h.process(&port_close(1, file_id, 5))),
            [answer_from(1, 5, STATUS_UNSUCCESSFUL, &[0; 4])],
            "CompletionId 5 waits already"
        );
        assert_eq!(
            h.process(&port_close(1, file_id, 201)),
            port_request(1, 201, PortRequest::Close { file_id })
        );
    }

    #[test]
    fn an_open_ports_id_is_not_given_again() {
        let mut h = with_ports();
        let file_id = open_port(&mut h, 1);
        h.last_file_id = file_id - 1;
        assert_ne!(open_port(&mut h, 2), file_id);
    }

    #[test]
    fn a_ports_close_cancels_what_is_owed_on_it_alone() {
        let mut h = with_ports();
        let (file_id, again) = (open_port(&mut h, 1), open_port(&mut h, 1));
        h.process(&port_control(1, file_id, 1, 0x001B_0048, &[], 4));
        h.process(&port_read(1, file_id, 2, 8));
        h.process(&port_write(1, file_id, 3, b"abc"));
        h.process(&port_read(1, again, 4, 8));
        let outputs = h.process(&port_close(1, file_id, 5));
        assert_eq!(
            sent(&outputs),
            [
                answer_from(1, 1, STATUS_CANCELLED, &[0; 4]),
                answer_from(1, 2, STATUS_CANCELLED, &[0; 4]),
                answer_from(1, 3, STATUS_CANCELLED, &[0; 5]),
            ]
        );
        assert_eq!(
            outputs[3..],
            port_request(1, 5, PortRequest::Close { file_id })
        );
        assert_eq!(h.respond_read(2, Ok(b"")), Err(RespondError::NotRequested));
        assert!(h.respond_read(4, Ok(b"x")).is_ok());
    }

    #[test]
    fn a_port_the_host_does_not_open_is_not_open() {
        let mut h = with_ports();
        h.process(&port_create(1, 4));
        assert_eq!(
            h.respond_port(4, Err(STATUS_ACCESS_DENIED)),
            Ok(answer_from(1, 4, STATUS_ACCESS_DENIED, &[0; 5]))
        );
        assert_eq!(
            sent(&h.process(&port_close(1, 1, 5))),
            vec![answer_from(1, 5, STATUS_UNSUCCESSFUL, &[0; 4]).as_slice()]
        );
        let file_id = open_port(&mut h, 1);
        h.process(&port_close(1, file_id, 6));
        assert_eq!(
            h.respond_port(6, Err(STATUS_ACCESS_DENIED)),
            Ok(answer_from(1, 6, STATUS_ACCESS_DENIED, &[0; 4]))
        );
        assert_eq!(
            h.process(&server_announce(0x0d, 9)).len(),
            2,
            "a port whose close failed is closed, so none is aborted"
        );
    }

    #[test]
    fn starting_over_or_ending_the_channel_aborts_open_ports() {
        for end in [server_announce(0x0d, 9), vec![0x72, 0x44, 0x99, 0x99]] {
            let mut h = with_ports();
            let file_id = open_port(&mut h, 2);
            assert_eq!(
                h.process(&end)[0],
                DeviceRedirectionOutput::PortAborted {
                    device_id: 2,
                    file_id
                }
            );
        }
    }

    #[test]
    fn invalid_ports_are_refused() {
        let mut h = helper();
        for name in [
            "",
            "COM12345",
            "CO/M1",
            "C:M1",
            "caf\u{e9}",
            "COM1\0",
            "a|b",
        ] {
            assert_eq!(
                h.add_port(port(2, PortKind::Serial, name)),
                Err(PortError::InvalidName(name.to_string())),
                "{name:?}"
            );
        }
        for (device_id, name) in [(2, "COM1234"), (3, "COM1:")] {
            assert_eq!(h.add_port(port(device_id, PortKind::Serial, name)), Ok(()));
        }
        for device_id in [1, 2] {
            assert_eq!(
                h.add_port(port(device_id, PortKind::Parallel, "LPT1")),
                Err(PortError::DuplicateId(device_id))
            );
        }
    }

    #[test]
    fn a_port_is_added_only_before_the_devices_are_announced() {
        let mut h = ready();
        let late = port(2, PortKind::Serial, "COM1");
        assert_eq!(h.add_port(late.clone()), Err(PortError::AlreadyAnnounced));
        h.process(&server_announce(0x0d, 8));
        assert_eq!(h.add_port(late), Ok(()));
        let outputs = h.process(&USER_LOGGED_ON);
        assert_eq!(sent(&outputs)[0][4], 2, "DeviceCount");
        h.process(&[0x72, 0x44, 0x99, 0x99]);
        assert_eq!(
            h.add_port(port(3, PortKind::Serial, "COM2")),
            Err(PortError::AlreadyAnnounced),
            "an ended channel announces nothing"
        );
    }

    /// `[MS-RDPESP]` 4.1: the COM2 of its first example and the LPT1 of its second.
    #[test]
    fn ports_are_announced_with_the_other_devices_and_their_answers_surfaced() {
        let mut h = helper();
        assert_eq!(h.add_port(port(3, PortKind::Serial, "COM2")), Ok(()));
        h.process(&server_announce(0x0d, 7));
        h.process(&SERVER_CAPABILITIES);
        assert_eq!(h.add_port(port(2, PortKind::Parallel, "LPT1")), Ok(()));
        let mut expected = vec![0x72, 0x44, 0x41, 0x44, 3, 0, 0, 0];
        expected.extend_from_slice(&[8, 0, 0, 0, 1, 0, 0, 0]);
        expected.extend_from_slice(b"justrdp\0\x08\0\0\0justrdp\0");
        expected.extend_from_slice(&[1, 0, 0, 0, 3, 0, 0, 0]);
        expected.extend_from_slice(b"COM2\0\0\0\0\0\0\0\0");
        expected.extend_from_slice(&[2, 0, 0, 0, 2, 0, 0, 0]);
        expected.extend_from_slice(b"LPT1\0\0\0\0\0\0\0\0");
        assert_eq!(sent(&h.process(&USER_LOGGED_ON)), vec![expected.as_slice()]);
        assert_eq!(
            h.process(&device_reply(3, STATUS_SUCCESS)),
            vec![DeviceRedirectionOutput::PortAccepted { device_id: 3 }]
        );
        assert_eq!(
            h.process(&device_reply(2, STATUS_ACCESS_DENIED)),
            vec![DeviceRedirectionOutput::PortRefused {
                device_id: 2,
                status: STATUS_ACCESS_DENIED
            }]
        );
    }

    #[test]
    fn no_drives_announce_nothing() {
        let mut h = DeviceRedirection::new("host", Vec::new(), 0).unwrap();
        h.process(&server_announce(0x0d, 7));
        assert!(h.process(&USER_LOGGED_ON).is_empty());
    }
}
