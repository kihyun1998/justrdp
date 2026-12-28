//! Device redirection virtual channel PDUs (MS-RDPEFS), and the printer ones MS-RDPEPC adds,
//! carried over the static channel [`CHANNEL_NAME`]. MS-RDPESP adds no message for the serial and
//! parallel ports; the buffers of its serial controls are in [`serial`]. Every PDU is one whole
//! channel message starting with an `RDPDR_HEADER` (2.2.1.1). The initialization sequence (1.3.1) is Server Announce, then Client Announce
//! Reply and Client Name, answered by Server Core Capability Request and Server Client ID
//! Confirm, then Client Core Capability Response and, after User Logged On, Client Device List
//! Announce.

pub mod serial;

use crate::cursor::{ReadCursor, put_utf16_nul, read_utf16_fixed};
use crate::error::{DecodeError, EncodeError, length_up_to, u16_length, u32_length};

/// The static channel name (2.1).
pub const CHANNEL_NAME: &str = "rdpdr";

/// `RDPDR_CTYP_CORE`: the component of every PDU but the printer ones (2.2.1.1).
pub const RDPDR_CTYP_CORE: u16 = 0x4472;
/// `RDPDR_CTYP_PRN`: the component of the printer messages the server sends (2.2.1.1).
pub const RDPDR_CTYP_PRN: u16 = 0x5052;

/// `PAKID_CORE_SERVER_ANNOUNCE` (2.2.2.2).
pub const PAKID_CORE_SERVER_ANNOUNCE: u16 = 0x496E;
/// `PAKID_CORE_CLIENTID_CONFIRM`: Client Announce Reply (2.2.2.3) and Server Client ID
/// Confirm (2.2.2.6).
pub const PAKID_CORE_CLIENTID_CONFIRM: u16 = 0x4343;
/// `PAKID_CORE_CLIENT_NAME` (2.2.2.4).
pub const PAKID_CORE_CLIENT_NAME: u16 = 0x434E;
/// `PAKID_CORE_DEVICELIST_ANNOUNCE` (2.2.2.9).
pub const PAKID_CORE_DEVICELIST_ANNOUNCE: u16 = 0x4441;
/// `PAKID_CORE_DEVICELIST_REMOVE`: Client Drive Device List Remove (2.2.3.2).
pub const PAKID_CORE_DEVICELIST_REMOVE: u16 = 0x444D;
/// `PAKID_CORE_DEVICE_REPLY`: Server Device Announce Response (2.2.2.1).
pub const PAKID_CORE_DEVICE_REPLY: u16 = 0x6472;
/// `PAKID_CORE_DEVICE_IOREQUEST` (2.2.1.4).
pub const PAKID_CORE_DEVICE_IOREQUEST: u16 = 0x4952;
/// `PAKID_CORE_DEVICE_IOCOMPLETION` (2.2.1.5).
pub const PAKID_CORE_DEVICE_IOCOMPLETION: u16 = 0x4943;
/// `PAKID_CORE_SERVER_CAPABILITY` (2.2.2.7).
pub const PAKID_CORE_SERVER_CAPABILITY: u16 = 0x5350;
/// `PAKID_CORE_CLIENT_CAPABILITY` (2.2.2.8).
pub const PAKID_CORE_CLIENT_CAPABILITY: u16 = 0x4350;
/// `PAKID_CORE_USER_LOGGEDON` (2.2.2.5).
pub const PAKID_CORE_USER_LOGGEDON: u16 = 0x554C;
/// `PAKID_PRN_CACHE_DATA`: a printer's settings for the client to keep (`[MS-RDPEPC]`
/// 2.2.2.3-6).
pub const PAKID_PRN_CACHE_DATA: u16 = 0x5043;
/// `RDPDR_ADD_PRINTER_EVENT` (`[MS-RDPEPC]` 2.2.1.1).
pub const RDPDR_ADD_PRINTER_EVENT: u32 = 0x0000_0001;
/// `RDPDR_UPDATE_PRINTER_EVENT` (`[MS-RDPEPC]` 2.2.1.1).
pub const RDPDR_UPDATE_PRINTER_EVENT: u32 = 0x0000_0002;
/// `RDPDR_DELETE_PRINTER_EVENT` (`[MS-RDPEPC]` 2.2.1.1).
pub const RDPDR_DELETE_PRINTER_EVENT: u32 = 0x0000_0003;
/// `RDPDR_RENAME_PRINTER_EVENT` (`[MS-RDPEPC]` 2.2.1.1).
pub const RDPDR_RENAME_PRINTER_EVENT: u32 = 0x0000_0004;
/// `PAKID_PRN_USING_XPS`: Server Printer Set XPS Mode (`[MS-RDPEPC]` 2.2.2.2).
pub const PAKID_PRN_USING_XPS: u16 = 0x5543;

/// `CAP_GENERAL_TYPE` (2.2.1.2).
pub const CAP_GENERAL_TYPE: u16 = 0x0001;
/// `CAP_PRINTER_TYPE` (2.2.1.2).
pub const CAP_PRINTER_TYPE: u16 = 0x0002;
/// `CAP_PORT_TYPE` (2.2.1.2).
pub const CAP_PORT_TYPE: u16 = 0x0003;
/// `CAP_DRIVE_TYPE` (2.2.1.2).
pub const CAP_DRIVE_TYPE: u16 = 0x0004;
/// `GENERAL_CAPABILITY_VERSION_02`: the General set carries `SpecialTypeDeviceCap` (2.2.1.2).
pub const GENERAL_CAPABILITY_VERSION_02: u32 = 0x0000_0002;
/// `PRINT_CAPABILITY_VERSION_01` (2.2.1.2).
pub const PRINT_CAPABILITY_VERSION_01: u32 = 0x0000_0001;
/// `PORT_CAPABILITY_VERSION_01` (2.2.1.2).
pub const PORT_CAPABILITY_VERSION_01: u32 = 0x0000_0001;
/// `DRIVE_CAPABILITY_VERSION_02`: a drive's full name may travel in `DeviceData` (2.2.1.2).
pub const DRIVE_CAPABILITY_VERSION_02: u32 = 0x0000_0002;

/// `ioCode1` bits 0x1 through 0x2000, which 2.2.2.7.1 marks "Unused, always set".
pub const IO_CODE1_ALWAYS_SET: u32 = 0x0000_3FFF;
/// `extendedPDU`: the client may send Client Drive Device List Remove (2.2.2.7.1).
pub const RDPDR_DEVICE_REMOVE_PDUS: u32 = 0x0000_0001;
/// `extendedPDU`: `RDPDR_CLIENT_DISPLAY_NAME_PDU`, "Unused, always set" (2.2.2.7.1).
pub const RDPDR_CLIENT_DISPLAY_NAME_PDU: u32 = 0x0000_0002;
/// `extendedPDU`: the server may send User Logged On (2.2.2.7.1).
pub const RDPDR_USER_LOGGEDON_PDU: u32 = 0x0000_0004;
/// `extraFlags1`: the server may send several reads or writes on one file at once (2.2.2.7.1).
pub const ENABLE_ASYNCIO: u32 = 0x0000_0001;

/// `RDPDR_DTYP_SERIAL` (2.2.1.3).
pub const RDPDR_DTYP_SERIAL: u32 = 0x0000_0001;
/// `RDPDR_DTYP_PARALLEL` (2.2.1.3).
pub const RDPDR_DTYP_PARALLEL: u32 = 0x0000_0002;
/// `RDPDR_DTYP_PRINT` (2.2.1.3).
pub const RDPDR_DTYP_PRINT: u32 = 0x0000_0004;
/// `RDPDR_DTYP_FILESYSTEM` (2.2.1.3).
pub const RDPDR_DTYP_FILESYSTEM: u32 = 0x0000_0008;

/// `RDPDR_PRINTER_ANNOUNCE_FLAG_DEFAULTPRINTER`: the client's default printer, set on one
/// printer at most (`[MS-RDPEPC]` 2.2.2.1).
pub const RDPDR_PRINTER_ANNOUNCE_FLAG_DEFAULTPRINTER: u32 = 0x0000_0002;
/// `RDPDR_PRINTER_ANNOUNCE_FLAG_XPSFORMAT`: the client takes this printer's jobs as XPS
/// (`[MS-RDPEPC]` 2.2.2.1).
pub const RDPDR_PRINTER_ANNOUNCE_FLAG_XPSFORMAT: u32 = 0x0000_0010;

/// `IRP_MJ_CREATE` (2.2.1.4).
pub const IRP_MJ_CREATE: u32 = 0x0000_0000;
/// `IRP_MJ_CLOSE` (2.2.1.4).
pub const IRP_MJ_CLOSE: u32 = 0x0000_0002;
/// `IRP_MJ_READ` (2.2.1.4).
pub const IRP_MJ_READ: u32 = 0x0000_0003;
/// `IRP_MJ_WRITE` (2.2.1.4).
pub const IRP_MJ_WRITE: u32 = 0x0000_0004;
/// `IRP_MJ_QUERY_INFORMATION` (2.2.1.4).
pub const IRP_MJ_QUERY_INFORMATION: u32 = 0x0000_0005;
/// `IRP_MJ_SET_INFORMATION` (2.2.1.4).
pub const IRP_MJ_SET_INFORMATION: u32 = 0x0000_0006;
/// `IRP_MJ_QUERY_VOLUME_INFORMATION` (2.2.1.4).
pub const IRP_MJ_QUERY_VOLUME_INFORMATION: u32 = 0x0000_000A;
/// `IRP_MJ_SET_VOLUME_INFORMATION` (2.2.1.4).
pub const IRP_MJ_SET_VOLUME_INFORMATION: u32 = 0x0000_000B;
/// `IRP_MJ_DIRECTORY_CONTROL` (2.2.1.4).
pub const IRP_MJ_DIRECTORY_CONTROL: u32 = 0x0000_000C;
/// `IRP_MJ_DEVICE_CONTROL` (2.2.1.4).
pub const IRP_MJ_DEVICE_CONTROL: u32 = 0x0000_000E;
/// `IRP_MJ_LOCK_CONTROL` (2.2.1.4).
pub const IRP_MJ_LOCK_CONTROL: u32 = 0x0000_0011;
/// `IRP_MN_QUERY_DIRECTORY`, a Directory Control's minor function (2.2.1.4).
pub const IRP_MN_QUERY_DIRECTORY: u32 = 0x0000_0001;
/// `IRP_MN_NOTIFY_CHANGE_DIRECTORY`, a Directory Control's minor function (2.2.1.4).
pub const IRP_MN_NOTIFY_CHANGE_DIRECTORY: u32 = 0x0000_0002;

/// `CreateOptions`: the file opened must be a directory.
pub const FILE_DIRECTORY_FILE: u32 = 0x0000_0001;
/// `CreateOptions`: the file opened must not be a directory.
pub const FILE_NON_DIRECTORY_FILE: u32 = 0x0000_0040;
/// `CreateOptions`: the file is deleted when it is closed.
pub const FILE_DELETE_ON_CLOSE: u32 = 0x0000_1000;

/// `CreateDisposition` `FILE_SUPERSEDE`.
pub const FILE_SUPERSEDE: u32 = 0x0000_0000;
/// `CreateDisposition` `FILE_OPEN`.
pub const FILE_OPEN: u32 = 0x0000_0001;
/// `CreateDisposition` `FILE_CREATE`.
pub const FILE_CREATE: u32 = 0x0000_0002;
/// `CreateDisposition` `FILE_OPEN_IF`.
pub const FILE_OPEN_IF: u32 = 0x0000_0003;
/// `CreateDisposition` `FILE_OVERWRITE`.
pub const FILE_OVERWRITE: u32 = 0x0000_0004;
/// `CreateDisposition` `FILE_OVERWRITE_IF`.
pub const FILE_OVERWRITE_IF: u32 = 0x0000_0005;

/// A Create response's `Information` `FILE_SUPERSEDED` (2.2.1.5.1).
pub const FILE_SUPERSEDED: u8 = 0x00;
/// A Create response's `Information` `FILE_OPENED` (2.2.1.5.1).
pub const FILE_OPENED: u8 = 0x01;
/// A Create response's `Information` `FILE_OVERWRITTEN` (2.2.1.5.1).
pub const FILE_OVERWRITTEN: u8 = 0x03;

/// `FileAttributes`: a directory (`[MS-FSCC]` 2.6).
pub const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;

/// `FileFullDirectoryInformation` (`[MS-FSCC]` 2.4.15).
pub const FILE_FULL_DIRECTORY_INFORMATION: u32 = 2;
/// `FileBothDirectoryInformation` (`[MS-FSCC]` 2.4.8).
pub const FILE_BOTH_DIRECTORY_INFORMATION: u32 = 3;
/// `FileBasicInformation` (`[MS-FSCC]` 2.4.7).
pub const FILE_BASIC_INFORMATION: u32 = 4;
/// `FileStandardInformation` (`[MS-FSCC]` 2.4.47).
pub const FILE_STANDARD_INFORMATION: u32 = 5;
/// `FileAttributeTagInformation` (`[MS-FSCC]` 2.4.6).
pub const FILE_ATTRIBUTE_TAG_INFORMATION: u32 = 0x23;
/// `FileRenameInformation` (`[MS-FSCC]` 2.4.42).
pub const FILE_RENAME_INFORMATION: u32 = 0x0A;
/// `FileDispositionInformation` (`[MS-FSCC]` 2.4.11).
pub const FILE_DISPOSITION_INFORMATION: u32 = 0x0D;
/// `FileAllocationInformation` (`[MS-FSCC]` 2.4.4).
pub const FILE_ALLOCATION_INFORMATION: u32 = 0x13;
/// `FileEndOfFileInformation` (`[MS-FSCC]` 2.4.14).
pub const FILE_END_OF_FILE_INFORMATION: u32 = 0x14;
/// `FileFsVolumeInformation` (`[MS-FSCC]` 2.5.9).
pub const FILE_FS_VOLUME_INFORMATION: u32 = 1;
/// `FileFsAttributeInformation` (`[MS-FSCC]` 2.5.1).
pub const FILE_FS_ATTRIBUTE_INFORMATION: u32 = 5;
/// `FileFsFullSizeInformation` (`[MS-FSCC]` 2.5.4).
pub const FILE_FS_FULL_SIZE_INFORMATION: u32 = 7;

/// `STATUS_SUCCESS`.
pub const STATUS_SUCCESS: u32 = 0x0000_0000;
/// `STATUS_UNSUCCESSFUL`.
pub const STATUS_UNSUCCESSFUL: u32 = 0xC000_0001;
/// `STATUS_NOT_SUPPORTED`.
pub const STATUS_NOT_SUPPORTED: u32 = 0xC000_00BB;
/// `STATUS_NO_MORE_FILES`: a later Query Directory found nothing more (2.2.3.3.10).
pub const STATUS_NO_MORE_FILES: u32 = 0x8000_0006;
/// `STATUS_NO_SUCH_FILE`: a first Query Directory found nothing (2.2.3.3.10).
pub const STATUS_NO_SUCH_FILE: u32 = 0xC000_000F;
/// `STATUS_INVALID_PARAMETER`.
pub const STATUS_INVALID_PARAMETER: u32 = 0xC000_000D;
/// `STATUS_MEDIA_WRITE_PROTECTED`: the drive is read-only.
pub const STATUS_MEDIA_WRITE_PROTECTED: u32 = 0xC000_00A2;
/// `STATUS_CANNOT_DELETE`.
pub const STATUS_CANNOT_DELETE: u32 = 0xC000_0121;
/// `STATUS_INVALID_DEVICE_REQUEST`.
pub const STATUS_INVALID_DEVICE_REQUEST: u32 = 0xC000_0010;
/// `STATUS_ACCESS_DENIED`.
pub const STATUS_ACCESS_DENIED: u32 = 0xC000_0022;
/// `STATUS_OBJECT_NAME_INVALID`.
pub const STATUS_OBJECT_NAME_INVALID: u32 = 0xC000_0033;
/// `STATUS_INSUFFICIENT_RESOURCES`.
pub const STATUS_INSUFFICIENT_RESOURCES: u32 = 0xC000_009A;
/// `STATUS_NOT_A_DIRECTORY`.
pub const STATUS_NOT_A_DIRECTORY: u32 = 0xC000_0103;
/// `STATUS_TOO_MANY_OPENED_FILES`.
pub const STATUS_TOO_MANY_OPENED_FILES: u32 = 0xC000_011F;
/// `STATUS_CANCELLED`.
pub const STATUS_CANCELLED: u32 = 0xC000_0120;

/// The `PreferredDosName` field's size, NUL included (2.2.1.3).
pub const DOS_NAME_SIZE: usize = 8;

/// The General capability set (2.2.2.7.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GeneralCapability {
    /// The capability set's version: 1, or [`GENERAL_CAPABILITY_VERSION_02`], which adds
    /// `special_type_device_cap`.
    pub version: u32,
    /// `osType`, which the receiver ignores.
    pub os_type: u32,
    /// `osVersion`, which the receiver ignores.
    pub os_version: u32,
    /// `protocolMinorVersion`.
    pub protocol_minor: u16,
    /// `ioCode1`: the I/O requests allowed.
    pub io_code1: u32,
    /// `extendedPDU`.
    pub extended_pdu: u32,
    /// `extraFlags1`.
    pub extra_flags1: u32,
    /// `SpecialTypeDeviceCap`: devices announced before logon (version 2 only).
    pub special_type_device_cap: u32,
}

/// One capability set of a Core Capability Request or Response (2.2.1.2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapabilitySet {
    /// The General capability set.
    General(GeneralCapability),
    /// A set carrying only its header: printer, port, drive or smartcard (2.2.2.7.2-5).
    Other {
        /// `CapabilityType`.
        kind: u16,
        /// The set's version.
        version: u32,
    },
}

/// A Device I/O Request (2.2.1.4): its header, and the body its `major` and `minor` define.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IoRequest {
    /// The device the request is for.
    pub device_id: u32,
    /// The file the request is for, after a Create.
    pub file_id: u32,
    /// The ID its completion must carry.
    pub completion_id: u32,
    /// `MajorFunction`.
    pub major: u32,
    /// `MinorFunction`.
    pub minor: u32,
    /// The request's body, or why it does not decode.
    pub body: Result<IoBody, DecodeError>,
}

/// The body of a Device I/O Request a drive, a printer or a port answers (2.2.1.4, 2.2.3.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IoBody {
    /// Device Create Request (2.2.1.4.1).
    Create(CreateRequest),
    /// Device Read Request (2.2.1.4.3).
    Read {
        /// `Length`: the most bytes to read.
        length: u32,
        /// `Offset`: where in the file to read from.
        offset: u64,
    },
    /// Device Write Request (2.2.1.4.4).
    Write {
        /// `Offset`: where in the file to write; all ones asks a client of version 0x0D or
        /// later to append.
        offset: u64,
        /// `WriteData`.
        data: Vec<u8>,
    },
    /// Set Information Request (2.2.3.3.9).
    SetInformation {
        /// `Length`, which the response repeats (2.2.3.4.9).
        length: u32,
        /// `SetBuffer`, decoded by its `FsInformationClass`.
        info: SetInformation,
    },
    /// Query Volume Information Request (2.2.3.3.6).
    QueryVolumeInformation {
        /// `FsInformationClass`.
        class: u32,
    },
    /// Query Information Request (2.2.3.3.8).
    QueryInformation {
        /// `FsInformationClass`.
        class: u32,
    },
    /// Query Directory Request (2.2.3.3.10).
    QueryDirectory {
        /// `FsInformationClass`.
        class: u32,
        /// `InitialQuery`: whether `path` starts a new search.
        initial: bool,
        /// The search path, its terminating NUL removed; empty when not `initial`, since
        /// 2.2.3.3.10 says to ignore it then.
        path: Vec<u16>,
    },
    /// Device Control Request (2.2.1.4.5).
    DeviceControl {
        /// `IoControlCode`.
        code: u32,
        /// `InputBuffer`.
        input: Vec<u8>,
        /// `OutputBufferLength`: the most bytes the response's `OutputBuffer` holds.
        output_length: u32,
    },
    /// Any other request, whose body this decoder does not read.
    Other,
}

/// What a Set Information Request sets, by the classes 2.2.3.3.9 names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SetInformation {
    /// `FileBasicInformation` (`[MS-FSCC]` 2.4.7).
    Basic(BasicInformation),
    /// `FileEndOfFileInformation` (`[MS-FSCC]` 2.4.14): the new size in bytes.
    EndOfFile(u64),
    /// `FileAllocationInformation` (`[MS-FSCC]` 2.4.4): the new allocation size in bytes.
    Allocation(u64),
    /// `FileDispositionInformation` (`[MS-FSCC]` 2.4.11); an empty buffer means
    /// `DeletePending` (2.2.3.3.9).
    Disposition {
        /// Whether the file is deleted when it is closed.
        delete_pending: bool,
    },
    /// `RDP_FILE_RENAME_INFORMATION` (2.2.3.3.9.1).
    Rename {
        /// `ReplaceIfExists`.
        replace_if_exists: bool,
        /// `RootDirectory`, which MUST be zero.
        root_directory: u8,
        /// `FileName`, UTF-16 with any terminating NUL removed.
        path: Vec<u16>,
    },
    /// Any other class, whose buffer this decoder does not read.
    Other {
        /// `FsInformationClass`.
        class: u32,
    },
}

/// `FILE_BASIC_INFORMATION` as a Set Information Request carries it (`[MS-FSCC]` 2.4.7): a
/// time of 0 leaves it unchanged, -1 stops its automatic updates and -2 resumes them, and
/// attributes of 0 leave them unchanged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BasicInformation {
    /// `CreationTime`.
    pub creation_time: i64,
    /// `LastAccessTime`.
    pub last_access_time: i64,
    /// `LastWriteTime`.
    pub last_write_time: i64,
    /// `ChangeTime`.
    pub change_time: i64,
    /// `FileAttributes`.
    pub attributes: u32,
}

/// A Device Create Request's fields (2.2.1.4.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateRequest {
    /// `DesiredAccess`.
    pub desired_access: u32,
    /// `FileAttributes`.
    pub file_attributes: u32,
    /// `SharedAccess`.
    pub shared_access: u32,
    /// `CreateDisposition`.
    pub create_disposition: u32,
    /// `CreateOptions`.
    pub create_options: u32,
    /// `Path`, UTF-16 with its terminating NUL removed.
    pub path: Vec<u16>,
}

/// A device in a Client Device List Announce (2.2.1.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceAnnounce {
    /// `DeviceType`.
    pub device_type: u32,
    /// `DeviceId`, unique among the devices announced.
    pub device_id: u32,
    /// `PreferredDosName`: ASCII, NUL-terminated.
    pub preferred_dos_name: [u8; DOS_NAME_SIZE],
    /// `DeviceData`.
    pub device_data: Vec<u8>,
}

/// A change to the printer settings the client keeps, one record for each printer name
/// (`[MS-RDPEPC]` 3.1.1.1). `config` is `CachedPrinterConfigData`, whose format is the driver's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrinterCacheData {
    /// Add Printer Cachedata (`[MS-RDPEPC]` 2.2.2.3).
    Add {
        /// `PortDosName`: the client's port, NUL-terminated where it is shorter than the field.
        port_dos_name: [u8; DOS_NAME_SIZE],
        /// `DriverName`.
        driver_name: String,
        /// `PrinterName`.
        printer_name: String,
        /// `CachedPrinterConfigData`.
        config: Vec<u8>,
    },
    /// Update Printer Cachedata (`[MS-RDPEPC]` 2.2.2.4).
    Update {
        /// `PrinterName`.
        printer_name: String,
        /// `CachedPrinterConfigData`.
        config: Vec<u8>,
    },
    /// Delete Printer Cachedata (`[MS-RDPEPC]` 2.2.2.5).
    Delete {
        /// `PrinterName`.
        printer_name: String,
    },
    /// Rename Printer Cachedata (`[MS-RDPEPC]` 2.2.2.6).
    Rename {
        /// `OldPrinterName`.
        old_name: String,
        /// `NewPrinterName`.
        new_name: String,
    },
}

/// A device redirection message the server sends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RdpdrPdu {
    /// Server Announce Request (2.2.2.2).
    ServerAnnounce {
        /// The server's `VersionMinor`.
        version_minor: u16,
        /// The `ClientId` the server offers.
        client_id: u32,
    },
    /// Server Client ID Confirm (2.2.2.6).
    ClientIdConfirm {
        /// The server's `VersionMinor`.
        version_minor: u16,
        /// The `ClientId` of the Client Announce Reply.
        client_id: u32,
    },
    /// Server Core Capability Request (2.2.2.7).
    ServerCapabilities(Vec<CapabilitySet>),
    /// Server User Logged On (2.2.2.5).
    UserLoggedOn,
    /// Server Device Announce Response (2.2.2.1).
    DeviceAnnounceResponse {
        /// The device announced.
        device_id: u32,
        /// `ResultCode`, an NTSTATUS.
        result_code: u32,
    },
    /// Device I/O Request (2.2.1.4).
    IoRequest(IoRequest),
    /// Server Printer Set XPS Mode (`[MS-RDPEPC]` 2.2.2.2), whose `Flags` is ignored.
    PrinterUsesXps {
        /// `PrinterId`: the device ID the printer was announced with.
        printer_id: u32,
    },
    /// A change to the printer settings the client keeps (`[MS-RDPEPC]` 2.2.2.3-6).
    PrinterCacheData(PrinterCacheData),
    /// A message this decoder does not handle.
    Unknown {
        /// `Component`.
        component: u16,
        /// `PacketId`.
        packet_id: u16,
    },
}

impl RdpdrPdu {
    /// Decode one complete device redirection message the server sent.
    pub fn decode(message: &[u8]) -> Result<Self, DecodeError> {
        let mut cur = ReadCursor::new(message, "RDPDR_HEADER");
        let component = cur.read_u16_le()?;
        let packet_id = cur.read_u16_le()?;
        if component == RDPDR_CTYP_PRN && packet_id == PAKID_PRN_CACHE_DATA {
            return decode_cache_data(&message[4..]).map(RdpdrPdu::PrinterCacheData);
        }
        if component == RDPDR_CTYP_PRN && packet_id == PAKID_PRN_USING_XPS {
            return Ok(RdpdrPdu::PrinterUsesXps {
                printer_id: cur.read_u32_le()?,
            });
        }
        if component != RDPDR_CTYP_CORE {
            return Ok(RdpdrPdu::Unknown {
                component,
                packet_id,
            });
        }
        match packet_id {
            PAKID_CORE_SERVER_ANNOUNCE | PAKID_CORE_CLIENTID_CONFIRM => {
                let mut cur = ReadCursor::new(&message[4..], "DR_CORE_SERVER_ANNOUNCE_REQ");
                let _version_major = cur.read_u16_le()?;
                let version_minor = cur.read_u16_le()?;
                let client_id = cur.read_u32_le()?;
                Ok(if packet_id == PAKID_CORE_SERVER_ANNOUNCE {
                    RdpdrPdu::ServerAnnounce {
                        version_minor,
                        client_id,
                    }
                } else {
                    RdpdrPdu::ClientIdConfirm {
                        version_minor,
                        client_id,
                    }
                })
            }
            PAKID_CORE_SERVER_CAPABILITY => decode_capabilities(&message[4..]),
            PAKID_CORE_USER_LOGGEDON => Ok(RdpdrPdu::UserLoggedOn),
            PAKID_CORE_DEVICE_REPLY => {
                let mut cur = ReadCursor::new(&message[4..], "DR_CORE_DEVICE_ANNOUNCE_RSP");
                Ok(RdpdrPdu::DeviceAnnounceResponse {
                    device_id: cur.read_u32_le()?,
                    result_code: cur.read_u32_le()?,
                })
            }
            PAKID_CORE_DEVICE_IOREQUEST => {
                let mut cur = ReadCursor::new(&message[4..], "DR_DEVICE_IOREQUEST");
                let device_id = cur.read_u32_le()?;
                let file_id = cur.read_u32_le()?;
                let completion_id = cur.read_u32_le()?;
                let major = cur.read_u32_le()?;
                let minor = cur.read_u32_le()?;
                Ok(RdpdrPdu::IoRequest(IoRequest {
                    device_id,
                    file_id,
                    completion_id,
                    major,
                    minor,
                    body: decode_io_body(major, minor, &message[24..]),
                }))
            }
            packet_id => Ok(RdpdrPdu::Unknown {
                component,
                packet_id,
            }),
        }
    }
}

fn decode_cache_data(body: &[u8]) -> Result<PrinterCacheData, DecodeError> {
    let mut cur = ReadCursor::new(body, "PAKID_PRN_CACHE_DATA");
    match cur.read_u32_le()? {
        RDPDR_ADD_PRINTER_EVENT => {
            let mut port_dos_name = [0; DOS_NAME_SIZE];
            port_dos_name.copy_from_slice(cur.read_slice(DOS_NAME_SIZE)?);
            let pnp_name_len = cur.read_u32_le()? as usize;
            let driver_name_len = cur.read_u32_le()? as usize;
            let printer_name_len = cur.read_u32_le()? as usize;
            let config_len = cur.read_u32_le()? as usize;
            let _pnp_name = cur.read_slice(pnp_name_len)?;
            Ok(PrinterCacheData::Add {
                port_dos_name,
                driver_name: read_utf16_fixed(&mut cur, driver_name_len)?,
                printer_name: read_utf16_fixed(&mut cur, printer_name_len)?,
                config: cur.read_slice(config_len)?.to_vec(),
            })
        }
        RDPDR_UPDATE_PRINTER_EVENT => {
            let printer_name_len = cur.read_u32_le()? as usize;
            let config_len = cur.read_u32_le()? as usize;
            Ok(PrinterCacheData::Update {
                printer_name: read_utf16_fixed(&mut cur, printer_name_len)?,
                config: cur.read_slice(config_len)?.to_vec(),
            })
        }
        RDPDR_DELETE_PRINTER_EVENT => {
            let printer_name_len = cur.read_u32_le()? as usize;
            Ok(PrinterCacheData::Delete {
                printer_name: read_utf16_fixed(&mut cur, printer_name_len)?,
            })
        }
        RDPDR_RENAME_PRINTER_EVENT => {
            let old_name_len = cur.read_u32_le()? as usize;
            let new_name_len = cur.read_u32_le()? as usize;
            Ok(PrinterCacheData::Rename {
                old_name: read_utf16_fixed(&mut cur, old_name_len)?,
                new_name: read_utf16_fixed(&mut cur, new_name_len)?,
            })
        }
        _ => Err(DecodeError::InvalidField {
            field: "SERVER_PRINTER_CACHE_EVENT.cachedata",
            reason: "is none of the four events",
        }),
    }
}

/// The capability sets after a Core Capability header (2.2.2.7). Each set is read to its
/// declared `CapabilityLength`, so fields a later version appends are skipped.
fn decode_capabilities(body: &[u8]) -> Result<RdpdrPdu, DecodeError> {
    let mut cur = ReadCursor::new(body, "DR_CORE_CAPABILITY_REQ");
    let count = cur.read_u16_le()?;
    let _padding = cur.read_u16_le()?;
    let mut sets = Vec::new();
    for _ in 0..count {
        let kind = cur.read_u16_le()?;
        let length = cur.read_u16_le()? as usize;
        let version = cur.read_u32_le()?;
        let Some(rest) = length.checked_sub(8) else {
            return Err(DecodeError::InvalidField {
                field: "CAPABILITY_HEADER.CapabilityLength",
                reason: "shorter than the header it includes",
            });
        };
        let data = cur.read_slice(rest)?;
        sets.push(if kind == CAP_GENERAL_TYPE {
            CapabilitySet::General(decode_general(version, data)?)
        } else {
            CapabilitySet::Other { kind, version }
        });
    }
    Ok(RdpdrPdu::ServerCapabilities(sets))
}

fn decode_io_body(major: u32, minor: u32, body: &[u8]) -> Result<IoBody, DecodeError> {
    match (major, minor) {
        (IRP_MJ_CREATE, _) => {
            let mut cur = ReadCursor::new(body, "DR_CREATE_REQ");
            let desired_access = cur.read_u32_le()?;
            let _allocation_size = cur.read_slice(8)?;
            let file_attributes = cur.read_u32_le()?;
            let shared_access = cur.read_u32_le()?;
            let create_disposition = cur.read_u32_le()?;
            let create_options = cur.read_u32_le()?;
            let path_length = cur.read_u32_le()? as usize;
            let path = utf16_path(cur.read_slice(path_length)?, "DR_CREATE_REQ.Path")?;
            Ok(IoBody::Create(CreateRequest {
                desired_access,
                file_attributes,
                shared_access,
                create_disposition,
                create_options,
                path,
            }))
        }
        (IRP_MJ_READ, _) => {
            let mut cur = ReadCursor::new(body, "DR_READ_REQ");
            let length = cur.read_u32_le()?;
            let offset = cur.read_u64_le()?;
            Ok(IoBody::Read { length, offset })
        }
        (IRP_MJ_WRITE, _) => {
            let mut cur = ReadCursor::new(body, "DR_WRITE_REQ");
            let length = cur.read_u32_le()? as usize;
            let offset = cur.read_u64_le()?;
            let _padding = cur.read_slice(20)?;
            let data = cur.read_slice(length)?.to_vec();
            Ok(IoBody::Write { offset, data })
        }
        (IRP_MJ_SET_INFORMATION, _) => {
            let mut cur = ReadCursor::new(body, "DR_DRIVE_SET_INFORMATION_REQ");
            let class = cur.read_u32_le()?;
            let length = cur.read_u32_le()?;
            let _padding = cur.read_slice(24)?;
            let buffer = cur.read_slice(length as usize)?;
            Ok(IoBody::SetInformation {
                length,
                info: decode_set_information(class, buffer)?,
            })
        }
        (IRP_MJ_QUERY_VOLUME_INFORMATION, _) => Ok(IoBody::QueryVolumeInformation {
            class: ReadCursor::new(body, "DR_DRIVE_QUERY_VOLUME_INFORMATION_REQ").read_u32_le()?,
        }),
        (IRP_MJ_QUERY_INFORMATION, _) => Ok(IoBody::QueryInformation {
            class: ReadCursor::new(body, "DR_DRIVE_QUERY_INFORMATION_REQ").read_u32_le()?,
        }),
        (IRP_MJ_DIRECTORY_CONTROL, IRP_MN_QUERY_DIRECTORY) => {
            let mut cur = ReadCursor::new(body, "DR_DRIVE_QUERY_DIRECTORY_REQ");
            let class = cur.read_u32_le()?;
            let initial = cur.read_u8()? != 0;
            let path_length = cur.read_u32_le()? as usize;
            let _padding = cur.read_slice(23)?;
            let path = if initial {
                utf16_path(
                    cur.read_slice(path_length)?,
                    "DR_DRIVE_QUERY_DIRECTORY_REQ.Path",
                )?
            } else {
                Vec::new()
            };
            Ok(IoBody::QueryDirectory {
                class,
                initial,
                path,
            })
        }
        (IRP_MJ_DEVICE_CONTROL, _) => {
            let mut cur = ReadCursor::new(body, "DR_CONTROL_REQ");
            let output_length = cur.read_u32_le()?;
            let input_length = cur.read_u32_le()? as usize;
            let code = cur.read_u32_le()?;
            let _padding = cur.read_slice(20)?;
            let input = cur.read_slice(input_length)?.to_vec();
            Ok(IoBody::DeviceControl {
                code,
                input,
                output_length,
            })
        }
        _ => Ok(IoBody::Other),
    }
}

/// A Set Information Request's `SetBuffer`, read by its class.
fn decode_set_information(class: u32, buffer: &[u8]) -> Result<SetInformation, DecodeError> {
    let mut cur = ReadCursor::new(buffer, "DR_DRIVE_SET_INFORMATION_REQ.SetBuffer");
    Ok(match class {
        FILE_BASIC_INFORMATION => {
            let mut times = [0i64; 4];
            for time in &mut times {
                *time = cur.read_u64_le()? as i64;
            }
            SetInformation::Basic(BasicInformation {
                creation_time: times[0],
                last_access_time: times[1],
                last_write_time: times[2],
                change_time: times[3],
                attributes: cur.read_u32_le()?,
            })
        }
        FILE_END_OF_FILE_INFORMATION => SetInformation::EndOfFile(cur.read_u64_le()?),
        FILE_ALLOCATION_INFORMATION => SetInformation::Allocation(cur.read_u64_le()?),
        FILE_DISPOSITION_INFORMATION => SetInformation::Disposition {
            delete_pending: buffer.first().is_none_or(|&b| b != 0),
        },
        FILE_RENAME_INFORMATION => {
            let replace_if_exists = cur.read_u8()? != 0;
            let root_directory = cur.read_u8()?;
            let name_length = cur.read_u32_le()? as usize;
            let path = utf16_path(
                cur.read_slice(name_length)?,
                "RDP_FILE_RENAME_INFORMATION.FileName",
            )?;
            SetInformation::Rename {
                replace_if_exists,
                root_directory,
                path,
            }
        }
        class => SetInformation::Other { class },
    })
}

/// A NUL-terminated UTF-16 path, its trailing NULs removed.
fn utf16_path(bytes: &[u8], field: &'static str) -> Result<Vec<u16>, DecodeError> {
    let (pairs, []) = bytes.as_chunks::<2>() else {
        return Err(DecodeError::InvalidField {
            field,
            reason: "an odd number of bytes is not UTF-16",
        });
    };
    let mut units: Vec<u16> = pairs.iter().map(|&pair| u16::from_le_bytes(pair)).collect();
    while units.last() == Some(&0) {
        units.pop();
    }
    Ok(units)
}

fn decode_general(version: u32, data: &[u8]) -> Result<GeneralCapability, DecodeError> {
    let mut cur = ReadCursor::new(data, "GENERAL_CAPS_SET");
    let os_type = cur.read_u32_le()?;
    let os_version = cur.read_u32_le()?;
    let _protocol_major = cur.read_u16_le()?;
    let protocol_minor = cur.read_u16_le()?;
    let io_code1 = cur.read_u32_le()?;
    let _io_code2 = cur.read_u32_le()?;
    let extended_pdu = cur.read_u32_le()?;
    let extra_flags1 = cur.read_u32_le()?;
    let _extra_flags2 = cur.read_u32_le()?;
    let special_type_device_cap = if version >= GENERAL_CAPABILITY_VERSION_02 {
        cur.read_u32_le()?
    } else {
        0
    };
    Ok(GeneralCapability {
        version,
        os_type,
        os_version,
        protocol_minor,
        io_code1,
        extended_pdu,
        extra_flags1,
        special_type_device_cap,
    })
}

/// The most bytes a message holds: each travels as one message of its static channel, whose
/// `CHANNEL_PDU_HEADER.length` counts all of it.
const MESSAGE_MAX: usize = u32::MAX as usize;
const HEADER_SIZE: usize = 4;
/// The size of a Device I/O Response's header (2.2.1.5), `RDPDR_HEADER` included.
const IO_COMPLETION_SIZE: usize = HEADER_SIZE + 12;

fn with_header(packet_id: u16, body_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + body_len);
    out.extend_from_slice(&RDPDR_CTYP_CORE.to_le_bytes());
    out.extend_from_slice(&packet_id.to_le_bytes());
    out
}

/// A Client Announce Reply (2.2.2.3).
pub fn encode_client_announce_reply(version_minor: u16, client_id: u32) -> Vec<u8> {
    let mut out = with_header(PAKID_CORE_CLIENTID_CONFIRM, 8);
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&version_minor.to_le_bytes());
    out.extend_from_slice(&client_id.to_le_bytes());
    out
}

/// A Client Name Request carrying `name` as NUL-terminated UTF-16 (2.2.2.4).
///
/// Refused with [`EncodeError::InvalidField`] when `name` holds U+0000, which the server reads
/// as its end, and with [`EncodeError::TooLong`] when the message is longer than the `u32::MAX`
/// bytes its static channel carries.
pub fn encode_client_name(name: &str) -> Result<Vec<u8>, EncodeError> {
    let mut out = with_header(PAKID_CORE_CLIENT_NAME, 12 + name.len() * 2 + 2);
    out.extend_from_slice(&1u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    let len_at = out.len();
    out.extend_from_slice(&[0u8; 4]);
    let len = put_utf16_nul(&mut out, "DR_CORE_CLIENT_NAME_REQ.ComputerName", name)? + 2;
    out[len_at..len_at + 4].copy_from_slice(&computer_name_length(len)?.to_le_bytes());
    Ok(out)
}

fn computer_name_length(len: usize) -> Result<u32, EncodeError> {
    length_up_to(
        "DR_CORE_CLIENT_NAME_REQ.ComputerNameLen",
        len,
        MESSAGE_MAX - HEADER_SIZE - 12,
    )
}

/// A Client Core Capability Response (2.2.2.8).
///
/// Refused with [`EncodeError::TooLong`] when `sets` holds more than the 65535 its
/// `numCapabilities` carries.
pub fn encode_client_capabilities(sets: &[CapabilitySet]) -> Result<Vec<u8>, EncodeError> {
    let count = u16_length("DR_CORE_CAPABILITY_RSP.numCapabilities", sets.len())?;
    let mut out = with_header(PAKID_CORE_CLIENT_CAPABILITY, 4 + sets.len() * 44);
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    for set in sets {
        match set {
            CapabilitySet::General(general) => {
                let v2 = general.version >= GENERAL_CAPABILITY_VERSION_02;
                let length: u16 = if v2 { 44 } else { 40 };
                out.extend_from_slice(&CAP_GENERAL_TYPE.to_le_bytes());
                out.extend_from_slice(&length.to_le_bytes());
                out.extend_from_slice(&general.version.to_le_bytes());
                out.extend_from_slice(&general.os_type.to_le_bytes());
                out.extend_from_slice(&general.os_version.to_le_bytes());
                out.extend_from_slice(&1u16.to_le_bytes());
                out.extend_from_slice(&general.protocol_minor.to_le_bytes());
                out.extend_from_slice(&general.io_code1.to_le_bytes());
                out.extend_from_slice(&0u32.to_le_bytes());
                out.extend_from_slice(&general.extended_pdu.to_le_bytes());
                out.extend_from_slice(&general.extra_flags1.to_le_bytes());
                out.extend_from_slice(&0u32.to_le_bytes());
                if v2 {
                    out.extend_from_slice(&general.special_type_device_cap.to_le_bytes());
                }
            }
            CapabilitySet::Other { kind, version } => {
                out.extend_from_slice(&kind.to_le_bytes());
                out.extend_from_slice(&8u16.to_le_bytes());
                out.extend_from_slice(&version.to_le_bytes());
            }
        }
    }
    Ok(out)
}

/// A Client Drive Device List Remove (2.2.3.2) for `device_ids`.
///
/// Refused with [`EncodeError::TooLong`] past the 1,073,741,821 IDs one static channel message
/// carries.
pub fn encode_device_list_remove(device_ids: &[u32]) -> Result<Vec<u8>, EncodeError> {
    let count = removed_device_count(device_ids.len())?;
    let mut out = with_header(PAKID_CORE_DEVICELIST_REMOVE, 4 + 4 * device_ids.len());
    out.extend_from_slice(&count.to_le_bytes());
    for id in device_ids {
        out.extend_from_slice(&id.to_le_bytes());
    }
    Ok(out)
}

fn removed_device_count(count: usize) -> Result<u32, EncodeError> {
    length_up_to(
        "DR_DEVICELIST_REMOVE.DeviceCount",
        count,
        (MESSAGE_MAX - HEADER_SIZE - 4) / 4,
    )
}

/// A Client Device List Announce Request (2.2.2.9). The devices follow each other with no
/// padding.
///
/// Refused as [`device_list_fits`] refuses the devices' data.
pub fn encode_device_list_announce(devices: &[DeviceAnnounce]) -> Result<Vec<u8>, EncodeError> {
    let list = device_list_length(devices.iter().map(|d| d.device_data.len()))?;
    let count = u32_length("DR_CORE_DEVICELIST_ANNOUNCE_REQ.DeviceCount", devices.len())?;
    let mut out = with_header(PAKID_CORE_DEVICELIST_ANNOUNCE, 4 + list as usize);
    out.extend_from_slice(&count.to_le_bytes());
    for device in devices {
        out.extend_from_slice(&device.device_type.to_le_bytes());
        out.extend_from_slice(&device.device_id.to_le_bytes());
        out.extend_from_slice(&device.preferred_dos_name);
        let data_length = u32_length("DEVICE_ANNOUNCE.DeviceDataLength", device.device_data.len())?;
        out.extend_from_slice(&data_length.to_le_bytes());
        out.extend_from_slice(&device.device_data);
    }
    Ok(out)
}

/// Whether one Client Device List Announce Request carries devices whose `DeviceData` have these
/// lengths.
///
/// Refused with [`EncodeError::TooLong`] when the message is longer than the `u32::MAX` bytes its
/// static channel carries.
pub fn device_list_fits(data_lens: impl IntoIterator<Item = usize>) -> Result<(), EncodeError> {
    device_list_length(data_lens).map(drop)
}

fn device_list_length(data_lens: impl IntoIterator<Item = usize>) -> Result<u32, EncodeError> {
    let list = data_lens.into_iter().fold(0usize, |sum, len| {
        sum.saturating_add(len).saturating_add(20)
    });
    length_up_to(
        "DR_CORE_DEVICELIST_ANNOUNCE_REQ.DeviceList",
        list,
        MESSAGE_MAX - HEADER_SIZE - 4,
    )
}

/// A printer's `DeviceData` (`[MS-RDPEPC]` 2.2.2.1): its `flags`, and its names as
/// NUL-terminated UTF-16, with no `PnPName`. `config` is its `CachedPrinterConfigData`, empty
/// where the client keeps none.
///
/// Refused with [`EncodeError::InvalidField`] when a name holds U+0000, which the server reads
/// as its end, and with [`EncodeError::TooLong`] when a name or `config` is longer than its
/// length field carries.
pub fn encode_printer_data(
    flags: u32,
    driver_name: &str,
    printer_name: &str,
    config: &[u8],
) -> Result<Vec<u8>, EncodeError> {
    let config_len = u32_length(
        "DR_PRN_DEVICE_ANNOUNCE.CachedPrinterConfigData",
        config.len(),
    )?;
    let mut out =
        Vec::with_capacity(24 + 2 * (driver_name.len() + printer_name.len() + 2) + config.len());
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&[0; 8]);
    let lengths_at = out.len();
    out.extend_from_slice(&[0; 12]);
    for (at, field, name) in [
        (0, "DR_PRN_DEVICE_ANNOUNCE.DriverName", driver_name),
        (4, "DR_PRN_DEVICE_ANNOUNCE.PrinterName", printer_name),
    ] {
        let length = u32_length(field, put_utf16_nul(&mut out, field, name)? + 2)?;
        out[lengths_at + at..][..4].copy_from_slice(&length.to_le_bytes());
    }
    out[lengths_at + 8..][..4].copy_from_slice(&config_len.to_le_bytes());
    out.extend_from_slice(config);
    Ok(out)
}

/// A Device I/O Response (2.2.1.5): the completion header, then `body`, the fields the
/// request's major function answers with.
pub fn encode_io_completion(
    device_id: u32,
    completion_id: u32,
    io_status: u32,
    body: &[u8],
) -> Vec<u8> {
    let mut out = with_header(PAKID_CORE_DEVICE_IOCOMPLETION, 12 + body.len());
    out.extend_from_slice(&device_id.to_le_bytes());
    out.extend_from_slice(&completion_id.to_le_bytes());
    out.extend_from_slice(&io_status.to_le_bytes());
    out.extend_from_slice(body);
    out
}

/// The zero-filled fields a failed response to `major` carries after its completion header
/// (2.2.1.5.1-5, 2.2.3.4): a Create's `FileId` and `Information`, a Close's or Lock's
/// padding, a Write's or Directory Control's `Length` and padding, and every other known
/// response's `Length`. An unknown major function answers with the header alone.
pub fn failure_body(major: u32) -> &'static [u8] {
    match major {
        IRP_MJ_CREATE | IRP_MJ_WRITE | IRP_MJ_LOCK_CONTROL | IRP_MJ_DIRECTORY_CONTROL => &[0; 5],
        IRP_MJ_CLOSE
        | IRP_MJ_READ
        | IRP_MJ_QUERY_INFORMATION
        | IRP_MJ_SET_INFORMATION
        | IRP_MJ_QUERY_VOLUME_INFORMATION
        | IRP_MJ_SET_VOLUME_INFORMATION
        | IRP_MJ_DEVICE_CONTROL => &[0; 4],
        _ => &[],
    }
}

/// Whether `major` is a major function 2.2.1.4 defines.
pub fn is_known_major(major: u32) -> bool {
    !failure_body(major).is_empty()
}

/// A file's times, size and attributes as `[MS-FSCC]` structures carry them. Times are
/// `FILETIME`s: 100-nanosecond intervals since 1601-01-01 UTC.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FileInformation {
    /// `CreationTime`.
    pub creation_time: u64,
    /// `LastAccessTime`.
    pub last_access_time: u64,
    /// `LastWriteTime`.
    pub last_write_time: u64,
    /// `ChangeTime`.
    pub change_time: u64,
    /// `EndOfFile`: the size in bytes.
    pub end_of_file: u64,
    /// `AllocationSize`.
    pub allocation_size: u64,
    /// `FileAttributes` (`[MS-FSCC]` 2.6).
    pub attributes: u32,
}

impl FileInformation {
    /// Whether the attributes name a directory.
    pub fn is_directory(&self) -> bool {
        self.attributes & FILE_ATTRIBUTE_DIRECTORY != 0
    }
}

/// A volume's label, sizes and file system as `[MS-FSCC]` 2.5 structures carry them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VolumeInformation {
    /// `VolumeLabel`.
    pub label: String,
    /// `VolumeSerialNumber`.
    pub serial_number: u32,
    /// `VolumeCreationTime`, a `FILETIME`.
    pub creation_time: u64,
    /// `TotalAllocationUnits`.
    pub total_units: u64,
    /// `AvailableAllocationUnits`.
    pub available_units: u64,
    /// `SectorsPerAllocationUnit`.
    pub sectors_per_unit: u32,
    /// `BytesPerSector`.
    pub bytes_per_sector: u32,
    /// `FileSystemName`, such as `NTFS`.
    pub file_system: String,
    /// `FileSystemAttributes`.
    pub file_system_attributes: u32,
    /// `MaximumComponentNameLength`: at least 1 and at most 255 (`[MS-FSCC]` 2.5.1).
    pub max_component_length: u32,
}

fn utf16_bytes(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// A Query Information buffer of `class` for `file` (2.2.3.3.8): `FileBasicInformation` or
/// `FileStandardInformation`, the two WS2019 asks for, and `None` for any other. `FileBasicInformation` and `FileStandardInformation` omit the
/// trailing `Reserved` field, as 2.2.3.3.8 requires.
pub fn encode_file_information(class: u32, file: &FileInformation) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    match class {
        FILE_BASIC_INFORMATION => {
            for time in [
                file.creation_time,
                file.last_access_time,
                file.last_write_time,
                file.change_time,
            ] {
                out.extend_from_slice(&time.to_le_bytes());
            }
            out.extend_from_slice(&file.attributes.to_le_bytes());
        }
        FILE_STANDARD_INFORMATION => {
            out.extend_from_slice(&file.allocation_size.to_le_bytes());
            out.extend_from_slice(&file.end_of_file.to_le_bytes());
            out.extend_from_slice(&1u32.to_le_bytes());
            out.push(0);
            out.push(u8::from(file.is_directory()));
        }
        FILE_ATTRIBUTE_TAG_INFORMATION => {
            out.extend_from_slice(&file.attributes.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
        }
        _ => return None,
    }
    Some(out)
}

/// A Query Volume Information buffer of `class` (2.2.3.3.6): `FileFsVolumeInformation`,
/// `FileFsAttributeInformation` or `FileFsFullSizeInformation`, the three WS2019 asks for, and
/// `None` for any other. `FileFsVolumeInformation` omits its `Reserved` byte, as
/// 2.2.3.3.6 requires, and its label length counts the terminating NUL.
///
/// Refused with [`EncodeError::TooLong`] when the label or the file system's name is longer than
/// its length field carries.
pub fn encode_volume_information(
    class: u32,
    volume: &VolumeInformation,
) -> Result<Option<Vec<u8>>, EncodeError> {
    let mut out = Vec::new();
    match class {
        FILE_FS_VOLUME_INFORMATION => {
            let mut label = utf16_bytes(&volume.label);
            label.extend_from_slice(&[0, 0]);
            out.extend_from_slice(&volume.creation_time.to_le_bytes());
            out.extend_from_slice(&volume.serial_number.to_le_bytes());
            let label_length =
                u32_length("FileFsVolumeInformation.VolumeLabelLength", label.len())?;
            out.extend_from_slice(&label_length.to_le_bytes());
            out.push(0);
            out.extend_from_slice(&label);
        }
        FILE_FS_FULL_SIZE_INFORMATION => {
            out.extend_from_slice(&volume.total_units.to_le_bytes());
            out.extend_from_slice(&volume.available_units.to_le_bytes());
            out.extend_from_slice(&volume.available_units.to_le_bytes());
            out.extend_from_slice(&volume.sectors_per_unit.to_le_bytes());
            out.extend_from_slice(&volume.bytes_per_sector.to_le_bytes());
        }
        FILE_FS_ATTRIBUTE_INFORMATION => {
            let name = utf16_bytes(&volume.file_system);
            out.extend_from_slice(&volume.file_system_attributes.to_le_bytes());
            out.extend_from_slice(&volume.max_component_length.to_le_bytes());
            let name_length = u32_length(
                "FileFsAttributeInformation.FileSystemNameLength",
                name.len(),
            )?;
            out.extend_from_slice(&name_length.to_le_bytes());
            out.extend_from_slice(&name);
        }
        _ => return Ok(None),
    }
    Ok(Some(out))
}

/// One Query Directory entry of `class` for the file `name` (2.2.3.3.10), alone in its
/// buffer so `NextEntryOffset` is zero: `FileFullDirectoryInformation` or
/// `FileBothDirectoryInformation`, the two WS2019 asks for, and `None` for any other. `FileBothDirectoryInformation` omits its `Reserved` byte, as 2.2.3.3.10
/// requires, and its short name is empty.
///
/// Refused as [`directory_entry_name_fits`] refuses `name`.
pub fn encode_directory_entry(
    class: u32,
    name: &str,
    file: &FileInformation,
) -> Result<Option<Vec<u8>>, EncodeError> {
    if !matches!(
        class,
        FILE_FULL_DIRECTORY_INFORMATION | FILE_BOTH_DIRECTORY_INFORMATION
    ) {
        return Ok(None);
    }
    let name = utf16_bytes(name);
    let name_length = file_name_length(name.len())?;
    let mut out = Vec::new();
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    for time in [
        file.creation_time,
        file.last_access_time,
        file.last_write_time,
        file.change_time,
    ] {
        out.extend_from_slice(&time.to_le_bytes());
    }
    out.extend_from_slice(&file.end_of_file.to_le_bytes());
    out.extend_from_slice(&file.allocation_size.to_le_bytes());
    out.extend_from_slice(&file.attributes.to_le_bytes());
    out.extend_from_slice(&name_length.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    if class == FILE_BOTH_DIRECTORY_INFORMATION {
        out.push(0);
        out.extend_from_slice(&[0; 24]);
    }
    out.extend_from_slice(&name);
    Ok(Some(out))
}

/// Whether a Query Directory response carries an entry named `name`, whichever class
/// [`encode_directory_entry`] writes.
///
/// Refused with [`EncodeError::TooLong`] when the message is longer than the `u32::MAX` bytes its
/// static channel carries.
pub fn directory_entry_name_fits(name: &str) -> Result<(), EncodeError> {
    file_name_length(2 * name.encode_utf16().count()).map(drop)
}

/// The size of a `FileBothDirectoryInformation` as 2.2.3.3.10 has it, its `FileName` aside: the
/// larger of the two classes [`encode_directory_entry`] writes.
const DIRECTORY_ENTRY_SIZE: usize = 93;

fn file_name_length(len: usize) -> Result<u32, EncodeError> {
    length_up_to(
        "FileNameLength",
        len,
        QUERY_BUFFER_MAX - DIRECTORY_ENTRY_SIZE,
    )
}

/// The most bytes of buffer a query response carries behind its header and `Length`.
const QUERY_BUFFER_MAX: usize = MESSAGE_MAX - IO_COMPLETION_SIZE - 4;

/// A query response's body: `Length`, the buffer, and for a Query Volume Information or
/// Query Directory response with an empty buffer the optional padding byte FreeRDP sends.
///
/// Refused with [`EncodeError::TooLong`] when the response is longer than the `u32::MAX` bytes its
/// static channel carries.
pub fn length_prefixed(buffer: &[u8], pad_when_empty: bool) -> Result<Vec<u8>, EncodeError> {
    let length = query_buffer_length(buffer.len())?;
    let mut out = Vec::with_capacity(5 + buffer.len());
    out.extend_from_slice(&length.to_le_bytes());
    out.extend_from_slice(buffer);
    if pad_when_empty && buffer.is_empty() {
        out.push(0);
    }
    Ok(out)
}

fn query_buffer_length(len: usize) -> Result<u32, EncodeError> {
    length_up_to("DR_DEVICE_IOCOMPLETION Length", len, QUERY_BUFFER_MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `[MS-RDPEFS]` 4.3.
    const SERVER_ANNOUNCE: [u8; 12] = [
        0x72, 0x44, 0x6e, 0x49, 0x01, 0x00, 0x0c, 0x00, 0x01, 0x00, 0x00, 0x00,
    ];

    #[test]
    fn the_spec_server_announce_decodes() {
        assert_eq!(
            RdpdrPdu::decode(&SERVER_ANNOUNCE),
            Ok(RdpdrPdu::ServerAnnounce {
                version_minor: 0x0c,
                client_id: 1
            })
        );
    }

    #[test]
    fn the_spec_client_announce_reply_encodes() {
        assert_eq!(
            encode_client_announce_reply(0x0c, 1),
            [
                0x72, 0x44, 0x43, 0x43, 0x01, 0x00, 0x0c, 0x00, 0x01, 0x00, 0x00, 0x00
            ]
        );
    }

    #[test]
    fn the_spec_client_name_encodes() {
        let expected: Vec<u8> = [
            0x72, 0x44, 0x4e, 0x43, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1e, 0x00,
            0x00, 0x00, 0x54, 0x00, 0x53, 0x00, 0x44, 0x00, 0x45, 0x00, 0x56, 0x00, 0x2d, 0x00,
            0x53, 0x00, 0x45, 0x00, 0x4c, 0x00, 0x46, 0x00, 0x48, 0x00, 0x4f, 0x00, 0x53, 0x00,
            0x54, 0x00, 0x00, 0x00,
        ]
        .to_vec();
        assert_eq!(encode_client_name("TSDEV-SELFHOST"), Ok(expected));
    }

    #[test]
    fn a_client_name_holding_u0000_is_refused() {
        for name in ["a\0b", "\0", "ab\0"] {
            assert_eq!(
                encode_client_name(name),
                Err(EncodeError::InvalidField {
                    field: "DR_CORE_CLIENT_NAME_REQ.ComputerName",
                    reason: "holds U+0000, which the decoder reads as the string's end",
                }),
                "{name:?}"
            );
        }
    }

    /// `[MS-RDPEFS]` 4.9. Its hex holds `osVersion` 0x00060000, where the annotation says zero.
    const SPEC_CAPABILITIES_BODY: [u8; 80] = [
        0x05, 0x00, 0x00, 0x00, 0x01, 0x00, 0x2c, 0x00, 0x02, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x06, 0x00, 0x01, 0x00, 0x0c, 0x00, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02,
        0x00, 0x00, 0x00, 0x02, 0x00, 0x08, 0x00, 0x01, 0x00, 0x00, 0x00, 0x03, 0x00, 0x08, 0x00,
        0x01, 0x00, 0x00, 0x00, 0x04, 0x00, 0x08, 0x00, 0x02, 0x00, 0x00, 0x00, 0x05, 0x00, 0x08,
        0x00, 0x01, 0x00, 0x00, 0x00,
    ];

    fn spec_capability_sets() -> Vec<CapabilitySet> {
        vec![
            CapabilitySet::General(GeneralCapability {
                version: GENERAL_CAPABILITY_VERSION_02,
                os_type: 2,
                os_version: 0x0006_0000,
                protocol_minor: 0x0c,
                io_code1: 0xffff,
                extended_pdu: 7,
                extra_flags1: 0,
                special_type_device_cap: 2,
            }),
            CapabilitySet::Other {
                kind: 2,
                version: 1,
            },
            CapabilitySet::Other {
                kind: 3,
                version: 1,
            },
            CapabilitySet::Other {
                kind: CAP_DRIVE_TYPE,
                version: DRIVE_CAPABILITY_VERSION_02,
            },
            CapabilitySet::Other {
                kind: 5,
                version: 1,
            },
        ]
    }

    #[test]
    fn the_spec_client_capabilities_encode() {
        let mut expected = vec![0x72, 0x44, 0x50, 0x43];
        expected.extend_from_slice(&SPEC_CAPABILITIES_BODY);
        assert_eq!(
            encode_client_capabilities(&spec_capability_sets()),
            Ok(expected)
        );
    }

    #[test]
    fn client_capabilities_refuse_more_than_65535_sets() {
        let sets = |n| {
            vec![
                CapabilitySet::Other {
                    kind: CAP_DRIVE_TYPE,
                    version: 1,
                };
                n
            ]
        };
        let message = encode_client_capabilities(&sets(0xFFFF)).unwrap();
        assert_eq!(&message[4..6], &[0xFF, 0xFF], "numCapabilities");
        assert_eq!(message.len(), 4 + 4 + 0xFFFF * 8);
        assert_eq!(
            encode_client_capabilities(&sets(0x1_0000)),
            Err(EncodeError::TooLong {
                field: "DR_CORE_CAPABILITY_RSP.numCapabilities",
                len: 0x1_0000,
                max: 0xFFFF,
            })
        );
    }

    /// The same sets under the server's packet ID decode to what they were built from.
    #[test]
    fn server_capabilities_decode() {
        let mut message = vec![0x72, 0x44, 0x50, 0x53];
        message.extend_from_slice(&SPEC_CAPABILITIES_BODY);
        assert_eq!(
            RdpdrPdu::decode(&message),
            Ok(RdpdrPdu::ServerCapabilities(spec_capability_sets()))
        );
    }

    /// A General set from a later version, longer than this decoder reads, is read to its
    /// declared length and the sets after it still decode.
    #[test]
    fn a_longer_capability_set_is_skipped_to_its_length() {
        let mut message = vec![0x72, 0x44, 0x50, 0x53, 0x02, 0x00, 0x00, 0x00];
        message.extend_from_slice(&[0x01, 0x00, 0x30, 0x00, 0x02, 0x00, 0x00, 0x00]);
        message.extend_from_slice(&[0; 40]);
        message.extend_from_slice(&[0x04, 0x00, 0x08, 0x00, 0x02, 0x00, 0x00, 0x00]);
        let Ok(RdpdrPdu::ServerCapabilities(sets)) = RdpdrPdu::decode(&message) else {
            panic!("the capabilities decode");
        };
        assert_eq!(
            sets[1],
            CapabilitySet::Other {
                kind: CAP_DRIVE_TYPE,
                version: 2
            }
        );
    }

    #[test]
    fn a_capability_length_below_its_header_is_an_error() {
        let message = [
            0x72, 0x44, 0x50, 0x53, 0x01, 0x00, 0x00, 0x00, 0x04, 0x00, 0x07, 0x00, 0x02, 0x00,
            0x00, 0x00,
        ];
        assert!(RdpdrPdu::decode(&message).is_err());
    }

    /// `[MS-RDPEPC]` 4.1.1: two printers and a parallel port, byte for byte.
    #[test]
    fn the_spec_printer_announce_encodes() {
        let printer = |id: u32, flags: u32, name: &str| DeviceAnnounce {
            device_type: RDPDR_DTYP_PRINT,
            device_id: id,
            preferred_dos_name: [b'P', b'R', b'N', b'0' + id as u8, 0, 0, 0, 0],
            device_data: encode_printer_data(flags, name, name, &[]).unwrap(),
        };
        let lpt1 = DeviceAnnounce {
            device_type: 2,
            device_id: 2,
            preferred_dos_name: *b"LPT1\0\0\0\0",
            device_data: Vec::new(),
        };
        let mut expected = vec![0x72, 0x44, 0x41, 0x44, 3, 0, 0, 0];
        expected.extend_from_slice(&[4, 0, 0, 0, 4, 0, 0, 0]);
        expected.extend_from_slice(b"PRN4\0\0\0\0");
        expected.extend_from_slice(&[0x50, 0, 0, 0, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        expected.extend_from_slice(&[0x1c, 0, 0, 0, 0x1c, 0, 0, 0, 0, 0, 0, 0]);
        expected.extend_from_slice(b"A\0p\0o\0l\0l\0o\0 \0P\0-\x001\x002\x000\x000\0\0\0");
        expected.extend_from_slice(b"A\0p\0o\0l\0l\0o\0 \0P\0-\x001\x002\x000\x000\0\0\0");
        expected.extend_from_slice(&[4, 0, 0, 0, 3, 0, 0, 0]);
        expected.extend_from_slice(b"PRN3\0\0\0\0");
        expected.extend_from_slice(&[0x74, 0, 0, 0, 0x12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        expected.extend_from_slice(&[0x2e, 0, 0, 0, 0x2e, 0, 0, 0, 0, 0, 0, 0]);
        for _ in 0..2 {
            expected.extend_from_slice(
                b"C\0a\0n\0o\0n\0 \0B\0u\0b\0b\0l\0e\0-\0J\0e\0t\0 \0B\0J\0-\x003\x000\0\0\0",
            );
        }
        expected.extend_from_slice(&[2, 0, 0, 0, 2, 0, 0, 0]);
        expected.extend_from_slice(b"LPT1\0\0\0\0\0\0\0\0");
        assert_eq!(expected.len(), 0x108, "the length the example gives");
        assert_eq!(
            encode_device_list_announce(&[
                printer(4, 0x10, "Apollo P-1200"),
                printer(3, 0x12, "Canon Bubble-Jet BJ-30"),
                lpt1,
            ]),
            Ok(expected)
        );
    }

    /// `[MS-RDPEPC]` 2.2.2.1: `CachedFieldsLen` and, after the names, `CachedPrinterConfigData`.
    #[test]
    fn a_printer_is_announced_with_the_settings_kept_for_it() {
        assert_eq!(
            encode_printer_data(2, "dr", "p", &[9, 0, 7]).unwrap(),
            [
                &[2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0][..],
                &[6, 0, 0, 0, 4, 0, 0, 0, 3, 0, 0, 0],
                b"d\0r\0\0\0p\0\0\0",
                &[9, 0, 7],
            ]
            .concat()
        );
    }

    #[test]
    fn a_printer_or_driver_name_holding_u0000_is_refused() {
        for (driver, name, field) in [
            ("a\0b", "p", "DR_PRN_DEVICE_ANNOUNCE.DriverName"),
            ("d", "\0", "DR_PRN_DEVICE_ANNOUNCE.PrinterName"),
        ] {
            assert_eq!(
                encode_printer_data(0, driver, name, &[]),
                Err(EncodeError::InvalidField {
                    field,
                    reason: "holds U+0000, which the decoder reads as the string's end",
                })
            );
        }
    }

    /// `[MS-RDPEFS]` 4.11.
    #[test]
    fn the_spec_device_list_remove_encodes() {
        assert_eq!(
            encode_device_list_remove(&[1]).unwrap(),
            [
                0x72, 0x44, 0x4d, 0x44, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00
            ]
        );
    }

    #[test]
    fn the_spec_device_list_announce_encodes() {
        let drive = |id: u32, letter: u8| DeviceAnnounce {
            device_type: RDPDR_DTYP_FILESYSTEM,
            device_id: id,
            preferred_dos_name: [letter, b':', 0, 0, 0, 0, 0, 0],
            device_data: Vec::new(),
        };
        let expected: Vec<u8> = [
            0x72, 0x44, 0x41, 0x44, 0x03, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x03, 0x00,
            0x00, 0x00, 0x45, 0x3a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x08, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x44, 0x3a, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
            0x43, 0x3a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ]
        .to_vec();
        assert_eq!(
            encode_device_list_announce(&[drive(3, b'E'), drive(2, b'D'), drive(1, b'C')]),
            Ok(expected)
        );
    }

    #[test]
    fn user_logged_on_and_device_reply_decode() {
        assert_eq!(
            RdpdrPdu::decode(&[0x72, 0x44, 0x4c, 0x55]),
            Ok(RdpdrPdu::UserLoggedOn)
        );
        assert_eq!(
            RdpdrPdu::decode(&[
                0x72, 0x44, 0x72, 0x64, 0x07, 0x00, 0x00, 0x00, 0xbb, 0x00, 0x00, 0xc0
            ]),
            Ok(RdpdrPdu::DeviceAnnounceResponse {
                device_id: 7,
                result_code: STATUS_NOT_SUPPORTED
            })
        );
    }

    #[test]
    fn an_io_request_header_decodes_and_its_completion_encodes() {
        let request = [
            0x72, 0x44, 0x52, 0x49, 0x01, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x03, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xaa,
        ];
        assert_eq!(
            RdpdrPdu::decode(&request),
            Ok(RdpdrPdu::IoRequest(IoRequest {
                device_id: 1,
                file_id: 2,
                completion_id: 3,
                major: IRP_MJ_CREATE,
                minor: 0,
                body: Err(DecodeError::NotEnoughBytes {
                    context: "DR_CREATE_REQ",
                    needed: 4,
                    got: 1,
                }),
            }))
        );
        assert_eq!(
            encode_io_completion(1, 3, STATUS_NOT_SUPPORTED, failure_body(IRP_MJ_CREATE)),
            [
                0x72, 0x44, 0x43, 0x49, 0x01, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0xbb, 0x00,
                0x00, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00
            ]
        );
    }

    /// A Device Control Request of `header`'s fields and then `input`.
    fn device_control(code: u32, output_length: u32, input_length: u32, input: &[u8]) -> Vec<u8> {
        let mut message = io_header(IRP_MJ_DEVICE_CONTROL, 0);
        for field in [output_length, input_length, code] {
            message.extend_from_slice(&field.to_le_bytes());
        }
        message.extend_from_slice(&[0xEE; 20]);
        message.extend_from_slice(input);
        message
    }

    #[test]
    fn a_device_control_request_decodes_to_its_code_and_buffers() {
        let body = |message: &[u8]| match RdpdrPdu::decode(message) {
            Ok(RdpdrPdu::IoRequest(request)) => request.body,
            other => panic!("not an I/O request: {other:?}"),
        };
        assert_eq!(
            body(&device_control(
                0x001B_0004,
                0,
                4,
                &[0x80, 0x25, 0, 0, 0xAA]
            )),
            Ok(IoBody::DeviceControl {
                code: 0x001B_0004,
                input: vec![0x80, 0x25, 0, 0],
                output_length: 0,
            }),
            "bytes after InputBufferLength are not the input"
        );
        assert_eq!(
            body(&device_control(0x001B_0050, 4, 0, &[])),
            Ok(IoBody::DeviceControl {
                code: 0x001B_0050,
                input: Vec::new(),
                output_length: 4,
            })
        );
        assert_eq!(
            body(&device_control(0x001B_0004, 0, 4, &[0x80, 0x25, 0])),
            Err(DecodeError::NotEnoughBytes {
                context: "DR_CONTROL_REQ",
                needed: 4,
                got: 3,
            })
        );
    }

    #[test]
    fn failure_bodies_follow_each_response_layout() {
        let lengths: Vec<_> = [
            IRP_MJ_CREATE,
            IRP_MJ_CLOSE,
            IRP_MJ_READ,
            IRP_MJ_WRITE,
            IRP_MJ_LOCK_CONTROL,
            IRP_MJ_DIRECTORY_CONTROL,
            0x0000_0001,
        ]
        .iter()
        .map(|&major| failure_body(major).len())
        .collect();
        assert_eq!(lengths, [5, 4, 4, 5, 5, 5, 0]);
        assert!(!is_known_major(0x0000_0001));
    }

    /// `[MS-RDPEPC]` 4.1.2. A packet or component `[MS-RDPEPC]` does not define is not a printer
    /// message.
    #[test]
    fn printer_messages_are_recognised_and_a_short_message_is_an_error() {
        let using_xps = [
            0x52, 0x50, 0x43, 0x55, 0x01, 0x00, 0x00, 0x00, 0xf8, 0x5b, 0xfa, 0x7f,
        ];
        assert_eq!(
            RdpdrPdu::decode(&using_xps),
            Ok(RdpdrPdu::PrinterUsesXps { printer_id: 1 })
        );
        assert_eq!(
            RdpdrPdu::decode(&using_xps[..8]),
            Ok(RdpdrPdu::PrinterUsesXps { printer_id: 1 }),
            "Flags is ignored, so its absence is too"
        );
        assert!(RdpdrPdu::decode(&using_xps[..7]).is_err());
        for (component, packet_id) in [(0x5052u16, 0x4952u16), (0x5053, 0x5043), (0x5053, 0x5543)] {
            let header = [component.to_le_bytes(), packet_id.to_le_bytes()].concat();
            assert_eq!(
                RdpdrPdu::decode(&header),
                Ok(RdpdrPdu::Unknown {
                    component,
                    packet_id
                })
            );
        }
        assert!(RdpdrPdu::decode(&[0x72, 0x44, 0x6e]).is_err());
        assert!(RdpdrPdu::decode(&SERVER_ANNOUNCE[..11]).is_err());
    }

    const BROTHER: &[u8] =
        b"B\0r\0o\0t\0h\0e\0r\0 \0D\0C\0P\0-\x001\x000\x000\x000\0 \0U\0S\0B\0\0\0";

    fn cache_data(message: &[u8]) -> PrinterCacheData {
        match RdpdrPdu::decode(message) {
            Ok(RdpdrPdu::PrinterCacheData(change)) => change,
            other => panic!("not a Printer Cachedata message: {other:?}"),
        }
    }

    /// `[MS-RDPEPC]` 4.1.3.
    #[test]
    fn the_spec_add_printer_cachedata_decodes() {
        let mut message = vec![
            0x52, 0x50, 0x43, 0x50, 1, 0, 0, 0, 0x43, 0x4f, 0x4d, 0x32, 0, 0, 0x3a, 0, 0, 0, 0, 0,
            0x2a, 0, 0, 0, 0x2a, 0, 0, 0, 0, 0, 0, 0,
        ];
        message.extend_from_slice(BROTHER);
        message.extend_from_slice(BROTHER);
        assert_eq!(message.len(), 116, "the length the example gives");
        assert_eq!(
            cache_data(&message),
            PrinterCacheData::Add {
                port_dos_name: *b"COM2\0\0:\0",
                driver_name: "Brother DCP-1000 USB".to_string(),
                printer_name: "Brother DCP-1000 USB".to_string(),
                config: Vec::new(),
            }
        );
    }

    /// `[MS-RDPEPC]` 2.2.2.3: the four variable fields in the order of their lengths, `PnPName`
    /// ignored.
    #[test]
    fn an_add_printer_cachedata_with_every_field_decodes() {
        let message = [
            &[0x52, 0x50, 0x43, 0x50, 1, 0, 0, 0][..],
            b"PRN12345",
            &[4, 0, 0, 0, 6, 0, 0, 0, 8, 0, 0, 0, 3, 0, 0, 0],
            b"x\0\0\0d\0r\0\0\0p\0r\0n\0\0\0",
            &[9, 0, 7],
        ]
        .concat();
        assert_eq!(
            cache_data(&message),
            PrinterCacheData::Add {
                port_dos_name: *b"PRN12345",
                driver_name: "dr".to_string(),
                printer_name: "prn".to_string(),
                config: vec![9, 0, 7],
            }
        );
    }

    /// `[MS-RDPEPC]` 4.1.4, its settings cut to the first 17 of the bytes the example shows.
    #[test]
    fn the_spec_update_printer_cachedata_decodes() {
        let config = [
            0x48, 0, 0, 0, 0, 0, 0, 0, 0x94, 0x20, 0, 0, 0, 0, 0, 0, 0x37,
        ];
        let message = [
            &[
                0x52, 0x50, 0x43, 0x50, 2, 0, 0, 0, 0x2a, 0, 0, 0, 17, 0, 0, 0,
            ][..],
            BROTHER,
            &config,
        ]
        .concat();
        assert_eq!(
            cache_data(&message),
            PrinterCacheData::Update {
                printer_name: "Brother DCP-1000 USB".to_string(),
                config: config.to_vec(),
            }
        );
    }

    /// `[MS-RDPEPC]` 4.1.5.
    #[test]
    fn the_spec_delete_printer_cachedata_decodes() {
        let message = [
            &[0x52, 0x50, 0x43, 0x50, 3, 0, 0, 0, 0x2a, 0, 0, 0][..],
            BROTHER,
        ]
        .concat();
        assert_eq!(message.len(), 54, "the length the example gives");
        assert_eq!(
            cache_data(&message),
            PrinterCacheData::Delete {
                printer_name: "Brother DCP-1000 USB".to_string(),
            }
        );
    }

    /// `[MS-RDPEPC]` 4.1.6.
    #[test]
    fn the_spec_rename_printer_cachedata_decodes() {
        let message = [
            &[
                0x52, 0x50, 0x43, 0x50, 4, 0, 0, 0, 0x2a, 0, 0, 0, 0x3e, 0, 0, 0,
            ][..],
            BROTHER,
            &BROTHER[..40],
            b" \0(\0r\0e\0n\0a\0m\0e\0d\0)\0\0\0",
        ]
        .concat();
        assert_eq!(message.len(), 120, "the length the example gives");
        assert_eq!(
            cache_data(&message),
            PrinterCacheData::Rename {
                old_name: "Brother DCP-1000 USB".to_string(),
                new_name: "Brother DCP-1000 USB (renamed)".to_string(),
            }
        );
    }

    #[test]
    fn a_printer_cachedata_whose_lengths_do_not_fit_is_an_error() {
        const ADD: &[u8] = b"\x01\0\0\0PRN1\0\0\0\0\x02\0\0\0\x04\0\0\0\x04\0\0\0\x01\0\0\0\
            \0\0d\0\0\0p\0\0\0\x09";
        const UPDATE: &[u8] = b"\x02\0\0\0\x04\0\0\0\x01\0\0\0p\0\0\0\x09";
        const DELETE: &[u8] = b"\x03\0\0\0\x04\0\0\0p\0\0\0";
        const RENAME: &[u8] = b"\x04\0\0\0\x04\0\0\0\x04\0\0\0p\0\0\0q\0\0\0";
        for (body, lengths_at) in [
            (ADD, &[12, 16, 20, 24][..]),
            (UPDATE, &[4, 8]),
            (DELETE, &[4]),
            (RENAME, &[4, 8]),
        ] {
            let whole = [&[0x52, 0x50, 0x43, 0x50], body].concat();
            cache_data(&whole);
            cache_data(&[&whole[..], &[0xff]].concat());
            for cut in 4..whole.len() {
                assert!(
                    RdpdrPdu::decode(&whole[..cut]).is_err(),
                    "{cut} of {whole:?}"
                );
            }
            for &at in lengths_at {
                let mut longer = whole.clone();
                longer[4 + at..][..4].copy_from_slice(&u32::MAX.to_le_bytes());
                assert!(RdpdrPdu::decode(&longer).is_err(), "the length at {at}");
            }
        }
    }

    /// `[MS-RDPEPC]` 2.2.1.1.
    #[test]
    fn a_printer_cache_event_the_specification_does_not_have_is_an_error() {
        for event in [0u8, 5] {
            assert_eq!(
                RdpdrPdu::decode(&[0x52, 0x50, 0x43, 0x50, event, 0, 0, 0, 0, 0, 0, 0]),
                Err(DecodeError::InvalidField {
                    field: "SERVER_PRINTER_CACHE_EVENT.cachedata",
                    reason: "is none of the four events",
                })
            );
        }
    }

    fn utf16z(text: &str) -> Vec<u8> {
        text.encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect()
    }

    fn io_header(major: u32, minor: u32) -> Vec<u8> {
        let mut m = vec![0x72, 0x44, 0x52, 0x49];
        for field in [1u32, 2, 3, major, minor] {
            m.extend_from_slice(&field.to_le_bytes());
        }
        m
    }

    #[test]
    fn a_create_request_body_decodes() {
        let mut m = io_header(IRP_MJ_CREATE, 0);
        let path = utf16z("\\dir\\a.txt");
        for field in [
            0x0012_0089u32,
            0,
            0,
            0x80,
            7,
            FILE_OPEN_IF,
            FILE_NON_DIRECTORY_FILE,
        ] {
            m.extend_from_slice(&field.to_le_bytes());
        }
        m.extend_from_slice(&(path.len() as u32).to_le_bytes());
        m.extend_from_slice(&path);
        let Ok(RdpdrPdu::IoRequest(request)) = RdpdrPdu::decode(&m) else {
            panic!("the request decodes");
        };
        assert_eq!(
            request.body,
            Ok(IoBody::Create(CreateRequest {
                desired_access: 0x0012_0089,
                file_attributes: 0x80,
                shared_access: 7,
                create_disposition: FILE_OPEN_IF,
                create_options: FILE_NON_DIRECTORY_FILE,
                path: "\\dir\\a.txt".encode_utf16().collect(),
            }))
        );
    }

    /// 2.2.1.4.4: `Length`, `Offset`, 20 bytes of `Padding`, then `Length` bytes of data.
    #[test]
    fn a_write_request_body_decodes() {
        let write = |data: &[u8], declared: u32| {
            let mut m = io_header(IRP_MJ_WRITE, 0);
            m.extend_from_slice(&declared.to_le_bytes());
            m.extend_from_slice(&u64::MAX.to_le_bytes());
            m.extend_from_slice(&[0xAA; 20]);
            m.extend_from_slice(data);
            let Ok(RdpdrPdu::IoRequest(request)) = RdpdrPdu::decode(&m) else {
                panic!("the header decodes");
            };
            request.body
        };
        assert_eq!(
            write(b"abc", 3),
            Ok(IoBody::Write {
                offset: u64::MAX,
                data: b"abc".to_vec(),
            })
        );
        assert!(write(b"ab", 3).is_err(), "Length past the message");
    }

    fn set_information(class: u32, buffer: &[u8]) -> Result<IoBody, DecodeError> {
        let mut m = io_header(IRP_MJ_SET_INFORMATION, 0);
        m.extend_from_slice(&class.to_le_bytes());
        m.extend_from_slice(&(buffer.len() as u32).to_le_bytes());
        m.extend_from_slice(&[0xAA; 24]);
        m.extend_from_slice(buffer);
        let Ok(RdpdrPdu::IoRequest(request)) = RdpdrPdu::decode(&m) else {
            panic!("the header decodes");
        };
        request.body
    }

    /// 2.2.3.3.9: the five classes it names decode; `Length` is kept for the response.
    #[test]
    fn set_information_bodies_decode() {
        let body = |length: u32, info: SetInformation| Ok(IoBody::SetInformation { length, info });
        assert_eq!(
            set_information(0x14, &7u64.to_le_bytes()),
            body(8, SetInformation::EndOfFile(7))
        );
        assert_eq!(
            set_information(0x13, &9u64.to_le_bytes()),
            body(8, SetInformation::Allocation(9))
        );
        // An empty buffer implies DeletePending (2.2.3.3.9).
        assert_eq!(
            set_information(0x0D, &[]),
            body(
                0,
                SetInformation::Disposition {
                    delete_pending: true
                }
            )
        );
        assert_eq!(
            set_information(0x0D, &[0]),
            body(
                1,
                SetInformation::Disposition {
                    delete_pending: false
                }
            )
        );
        let name: Vec<u8> = "\\b.txt"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        let mut rename = vec![1, 0];
        rename.extend_from_slice(&(name.len() as u32).to_le_bytes());
        rename.extend_from_slice(&name);
        assert_eq!(
            set_information(0x0A, &rename),
            body(
                rename.len() as u32,
                SetInformation::Rename {
                    replace_if_exists: true,
                    root_directory: 0,
                    path: "\\b.txt".encode_utf16().collect(),
                }
            )
        );
        let mut basic = Vec::new();
        for time in [1i64, 0, -1, -2] {
            basic.extend_from_slice(&time.to_le_bytes());
        }
        basic.extend_from_slice(&0x20u32.to_le_bytes());
        assert_eq!(
            set_information(0x04, &basic),
            body(
                36,
                SetInformation::Basic(BasicInformation {
                    creation_time: 1,
                    last_access_time: 0,
                    last_write_time: -1,
                    change_time: -2,
                    attributes: 0x20,
                })
            )
        );
        assert_eq!(
            set_information(0x22, &[1, 2]),
            body(2, SetInformation::Other { class: 0x22 })
        );
        assert!(
            set_information(0x14, &[0; 7]).is_err(),
            "a short end of file"
        );
        let mut long_name = vec![0, 0];
        long_name.extend_from_slice(&100u32.to_le_bytes());
        assert!(
            set_information(0x0A, &long_name).is_err(),
            "FileNameLength past the buffer"
        );
    }

    /// 2.2.1.4.3: `Length`, then `Offset`, then 20 bytes of `Padding` that MUST be ignored, so
    /// a body without it still decodes.
    #[test]
    fn a_read_request_body_decodes() {
        let read = |padding: usize| {
            let mut m = io_header(IRP_MJ_READ, 0);
            m.extend_from_slice(&0x0001_0000u32.to_le_bytes());
            m.extend_from_slice(&0x1_0000_0002u64.to_le_bytes());
            m.extend_from_slice(&vec![0xAA; padding]);
            RdpdrPdu::decode(&m)
        };
        for padding in [20, 0] {
            let Ok(RdpdrPdu::IoRequest(request)) = read(padding) else {
                panic!("the request decodes");
            };
            assert_eq!(
                request.body,
                Ok(IoBody::Read {
                    length: 0x0001_0000,
                    offset: 0x1_0000_0002,
                })
            );
        }
        let mut short = io_header(IRP_MJ_READ, 0);
        short.extend_from_slice(&[0; 11]);
        let Ok(RdpdrPdu::IoRequest(request)) = RdpdrPdu::decode(&short) else {
            panic!("the header decodes");
        };
        assert!(request.body.is_err());
    }

    /// 2.2.3.3.10: `PathLength` sits unaligned after the one-byte `InitialQuery`, and the path
    /// of a later query is ignored.
    #[test]
    fn a_query_directory_body_decodes() {
        let query = |initial: u8| {
            let mut m = io_header(IRP_MJ_DIRECTORY_CONTROL, IRP_MN_QUERY_DIRECTORY);
            let path = utf16z("\\*");
            m.extend_from_slice(&FILE_BOTH_DIRECTORY_INFORMATION.to_le_bytes());
            m.push(initial);
            m.extend_from_slice(&(path.len() as u32).to_le_bytes());
            m.extend_from_slice(&[0; 23]);
            m.extend_from_slice(&path);
            match RdpdrPdu::decode(&m) {
                Ok(RdpdrPdu::IoRequest(request)) => request.body,
                other => panic!("expected a request, got {other:?}"),
            }
        };
        assert_eq!(
            query(1),
            Ok(IoBody::QueryDirectory {
                class: FILE_BOTH_DIRECTORY_INFORMATION,
                initial: true,
                path: "\\*".encode_utf16().collect(),
            })
        );
        assert_eq!(
            query(0),
            Ok(IoBody::QueryDirectory {
                class: FILE_BOTH_DIRECTORY_INFORMATION,
                initial: false,
                path: Vec::new(),
            })
        );
    }

    #[test]
    fn an_odd_length_path_is_malformed() {
        let mut m = io_header(IRP_MJ_CREATE, 0);
        for field in [0u32, 0, 0, 0, 0, FILE_OPEN, 0, 3] {
            m.extend_from_slice(&field.to_le_bytes());
        }
        m.extend_from_slice(&[b'a', 0, 0]);
        let Ok(RdpdrPdu::IoRequest(request)) = RdpdrPdu::decode(&m) else {
            panic!("the header decodes");
        };
        assert!(request.body.is_err());
    }

    fn sample_file() -> FileInformation {
        FileInformation {
            creation_time: 1,
            last_access_time: 2,
            last_write_time: 3,
            change_time: 4,
            end_of_file: 5,
            allocation_size: 8,
            attributes: FILE_ATTRIBUTE_DIRECTORY,
        }
    }

    /// The sizes 2.2.3.3.8 gives once the `Reserved` fields are dropped: Basic 36, Standard
    /// 22.
    #[test]
    fn file_information_has_the_rdpdr_layouts() {
        let file = sample_file();
        let basic = encode_file_information(FILE_BASIC_INFORMATION, &file).unwrap();
        assert_eq!(basic.len(), 36);
        assert_eq!(&basic[24..32], &4u64.to_le_bytes());
        assert_eq!(&basic[32..36], &FILE_ATTRIBUTE_DIRECTORY.to_le_bytes());
        let standard = encode_file_information(FILE_STANDARD_INFORMATION, &file).unwrap();
        assert_eq!(standard.len(), 22);
        assert_eq!(&standard[0..8], &8u64.to_le_bytes());
        assert_eq!(&standard[8..16], &5u64.to_le_bytes());
        assert_eq!(standard[21], 1, "Directory");
        let tag = encode_file_information(0x23, &file).unwrap();
        let mut expected = FILE_ATTRIBUTE_DIRECTORY.to_le_bytes().to_vec();
        expected.extend_from_slice(&[0; 4]);
        assert_eq!(tag, expected, "FileAttributes, then no ReparseTag");
        assert_eq!(encode_file_information(0x22, &file), None);
    }

    /// `FileFsVolumeInformation` has 17 bytes before its label, which counts its NUL.
    #[test]
    fn volume_information_has_the_rdpdr_layouts() {
        let volume = VolumeInformation {
            label: "ab".to_string(),
            serial_number: 0x1234,
            file_system: "NTFS".to_string(),
            max_component_length: 255,
            ..VolumeInformation::default()
        };
        let encode = |class| encode_volume_information(class, &volume).unwrap();
        let v = encode(FILE_FS_VOLUME_INFORMATION).unwrap();
        assert_eq!(v.len(), 17 + 6);
        assert_eq!(&v[12..16], &6u32.to_le_bytes());
        assert_eq!(&v[17..], &[b'a', 0, b'b', 0, 0, 0]);
        let a = encode(FILE_FS_ATTRIBUTE_INFORMATION).unwrap();
        assert_eq!(&a[4..8], &255u32.to_le_bytes());
        assert_eq!(&a[8..12], &8u32.to_le_bytes());
        assert_eq!(a.len(), 12 + 8);
        assert_eq!(encode(FILE_FS_FULL_SIZE_INFORMATION).unwrap().len(), 32);
        for unmeasured in [3, 4] {
            assert_eq!(encode(unmeasured), None);
        }
    }

    /// Each directory class puts the name where its layout does: 68, and 93 with the
    /// `Reserved` byte dropped as 2.2.3.3.10 requires; no NUL, and `NextEntryOffset` zero.
    #[test]
    fn directory_entries_have_the_rdpdr_layouts() {
        let file = sample_file();
        let encode = |class| encode_directory_entry(class, "ab", &file).unwrap();
        for (class, at) in [
            (FILE_FULL_DIRECTORY_INFORMATION, 68),
            (FILE_BOTH_DIRECTORY_INFORMATION, 93),
        ] {
            let entry = encode(class).unwrap();
            assert_eq!(entry.len(), at + 4, "class {class}");
            assert_eq!(&entry[at..], &[b'a', 0, b'b', 0], "class {class}");
            assert_eq!(&entry[0..4], &[0; 4]);
            assert_eq!(&entry[60..64], &4u32.to_le_bytes(), "class {class}");
        }
        let both = encode(FILE_BOTH_DIRECTORY_INFORMATION).unwrap();
        assert_eq!(&both[40..48], &5u64.to_le_bytes(), "EndOfFile");
        assert_eq!(&both[56..60], &FILE_ATTRIBUTE_DIRECTORY.to_le_bytes());
        for unmeasured in [1, 12] {
            assert_eq!(encode(unmeasured), None);
        }
    }

    #[test]
    fn an_empty_query_buffer_is_padded() {
        assert_eq!(length_prefixed(&[], true).unwrap(), [0, 0, 0, 0, 0]);
        assert_eq!(length_prefixed(&[], false).unwrap(), [0, 0, 0, 0]);
        assert_eq!(length_prefixed(&[9], true).unwrap(), [1, 0, 0, 0, 9]);
    }

    fn too_long<T>(field: &'static str, len: usize, max: usize) -> Result<T, EncodeError> {
        Err(EncodeError::TooLong { field, len, max })
    }

    #[test]
    fn a_computer_name_past_what_one_channel_message_carries_is_refused() {
        // RDPDR_HEADER 4, UnicodeFlag 4, CodePage 4, ComputerNameLen 4.
        let most = 0xFFFF_FFFF - 16;
        assert_eq!(computer_name_length(most), Ok(0xFFFF_FFEF));
        assert_eq!(
            computer_name_length(most + 1),
            too_long("DR_CORE_CLIENT_NAME_REQ.ComputerNameLen", most + 1, most)
        );
    }

    #[test]
    fn a_device_list_past_what_one_channel_message_carries_is_refused() {
        // RDPDR_HEADER 4, DeviceCount 4, then 20 for each device before its data.
        let list = 0xFFFF_FFFF - 8;
        let refused = |len| too_long("DR_CORE_DEVICELIST_ANNOUNCE_REQ.DeviceList", len, list);
        assert_eq!(device_list_fits([]), Ok(()));
        assert_eq!(device_list_fits([list - 20]), Ok(()));
        assert_eq!(device_list_fits([list - 19]), refused(list + 1));
        assert_eq!(device_list_fits([list - 40, 0]), Ok(()));
        assert_eq!(device_list_fits([1, list - 40]), refused(list + 1));
        assert_eq!(device_list_fits([usize::MAX, 1]), refused(usize::MAX));
    }

    #[test]
    fn a_device_removal_past_what_one_channel_message_carries_is_refused() {
        // RDPDR_HEADER 4, DeviceCount 4, then 4 for each ID.
        let most = 1_073_741_821;
        assert_eq!(removed_device_count(most), Ok(1_073_741_821));
        assert_eq!(
            removed_device_count(most + 1),
            too_long("DR_DEVICELIST_REMOVE.DeviceCount", most + 1, most)
        );
    }

    #[test]
    fn a_query_answer_past_what_one_channel_message_carries_is_refused() {
        // RDPDR_HEADER 4, DeviceId 4, CompletionId 4, IoStatus 4, Length 4.
        let buffer = 0xFFFF_FFFF - 20;
        assert_eq!(query_buffer_length(buffer), Ok(0xFFFF_FFEB));
        assert_eq!(
            query_buffer_length(buffer + 1),
            too_long("DR_DEVICE_IOCOMPLETION Length", buffer + 1, buffer)
        );
        // The larger directory class holds 93 bytes before the name.
        let name = buffer - 93;
        assert_eq!(file_name_length(name), Ok(0xFFFF_FF8E));
        assert_eq!(
            file_name_length(name + 1),
            too_long("FileNameLength", name + 1, name)
        );
        assert_eq!(directory_entry_name_fits("ab"), Ok(()));
    }

    proptest::proptest! {
        #[test]
        fn decode_never_panics_on_arbitrary_input(bytes in proptest::collection::vec(0u8.., 0..256)) {
            let _ = RdpdrPdu::decode(&bytes);
        }

        #[test]
        fn a_device_control_request_never_panics_and_yields_the_input_it_declares(
            function in 0u32..48,
            output_length in 0u32..,
            input_length in proptest::prop_oneof![8 => 0u32..40, 1 => 0u32..],
            tail in proptest::collection::vec(0u8.., 0..40),
        ) {
            let code = 0x001B_0000 | function << 2;
            let message = device_control(code, output_length, input_length, &tail);
            let Ok(RdpdrPdu::IoRequest(IoRequest { body, .. })) = RdpdrPdu::decode(&message) else {
                panic!("the header decodes");
            };
            let fits = input_length as usize <= tail.len();
            proptest::prop_assert_eq!(body.is_ok(), fits);
            if fits {
                let input = tail[..input_length as usize].to_vec();
                let _ = serial::SerialRequest::decode(code, &input);
                proptest::prop_assert_eq!(
                    body,
                    Ok(IoBody::DeviceControl { code, input, output_length })
                );
            }
        }

        #[test]
        fn a_printer_cachedata_message_never_panics_and_yields_no_more_than_it_holds(
            event in proptest::prop_oneof![8 => 1u32..=4, 1 => 0u32..],
            lengths in proptest::collection::vec(
                proptest::prop_oneof![8 => 0u32..24, 1 => 0u32..],
                4,
            ),
            tail in proptest::collection::vec(0u8.., 0..96),
        ) {
            let mut message = vec![0x52, 0x50, 0x43, 0x50];
            message.extend_from_slice(&event.to_le_bytes());
            let count = match event {
                RDPDR_ADD_PRINTER_EVENT => {
                    message.extend_from_slice(b"PRN1\0\0\0\0");
                    4
                }
                RDPDR_DELETE_PRINTER_EVENT => 1,
                _ => 2,
            };
            for length in &lengths[..count] {
                message.extend_from_slice(&length.to_le_bytes());
            }
            message.extend_from_slice(&tail);
            let fits = lengths[..count].iter().map(|&l| u64::from(l)).sum::<u64>() <= tail.len() as u64;
            let known = (1..=4).contains(&event);
            let decoded = RdpdrPdu::decode(&message);
            proptest::prop_assert_eq!(decoded.is_ok(), fits && known);
            if let Ok(RdpdrPdu::PrinterCacheData(
                PrinterCacheData::Add { config, .. } | PrinterCacheData::Update { config, .. },
            )) = decoded
            {
                proptest::prop_assert_eq!(config.len(), lengths[count - 1] as usize);
            }
        }
    }
}
