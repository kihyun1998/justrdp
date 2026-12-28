//! The serial port controls a Device Control Request carries (`[MS-RDPESP]` 2.2.2.6): the
//! `IOCTL_SERIAL_*` codes, and the layouts their buffers have in the Windows Driver Kit's
//! `ntddser.h`. [`SerialRequest::decode`] reads a request, and [`SerialAnswer::encode`] writes the
//! `OutputBuffer` of one that asks for something. What a field's value means is on the Microsoft
//! page each type and variant links to.

use crate::cursor::ReadCursor;
use crate::error::DecodeError;

/// `IOCTL_SERIAL_SET_BAUD_RATE`.
pub const IOCTL_SERIAL_SET_BAUD_RATE: u32 = 0x001B_0004;
/// `IOCTL_SERIAL_SET_QUEUE_SIZE`.
pub const IOCTL_SERIAL_SET_QUEUE_SIZE: u32 = 0x001B_0008;
/// `IOCTL_SERIAL_SET_LINE_CONTROL`.
pub const IOCTL_SERIAL_SET_LINE_CONTROL: u32 = 0x001B_000C;
/// `IOCTL_SERIAL_SET_BREAK_ON`.
pub const IOCTL_SERIAL_SET_BREAK_ON: u32 = 0x001B_0010;
/// `IOCTL_SERIAL_SET_BREAK_OFF`.
pub const IOCTL_SERIAL_SET_BREAK_OFF: u32 = 0x001B_0014;
/// `IOCTL_SERIAL_IMMEDIATE_CHAR`.
pub const IOCTL_SERIAL_IMMEDIATE_CHAR: u32 = 0x001B_0018;
/// `IOCTL_SERIAL_SET_TIMEOUTS`.
pub const IOCTL_SERIAL_SET_TIMEOUTS: u32 = 0x001B_001C;
/// `IOCTL_SERIAL_GET_TIMEOUTS`.
pub const IOCTL_SERIAL_GET_TIMEOUTS: u32 = 0x001B_0020;
/// `IOCTL_SERIAL_SET_DTR`.
pub const IOCTL_SERIAL_SET_DTR: u32 = 0x001B_0024;
/// `IOCTL_SERIAL_CLR_DTR`.
pub const IOCTL_SERIAL_CLR_DTR: u32 = 0x001B_0028;
/// `IOCTL_SERIAL_RESET_DEVICE`.
pub const IOCTL_SERIAL_RESET_DEVICE: u32 = 0x001B_002C;
/// `IOCTL_SERIAL_SET_RTS`.
pub const IOCTL_SERIAL_SET_RTS: u32 = 0x001B_0030;
/// `IOCTL_SERIAL_CLR_RTS`.
pub const IOCTL_SERIAL_CLR_RTS: u32 = 0x001B_0034;
/// `IOCTL_SERIAL_SET_XOFF`.
pub const IOCTL_SERIAL_SET_XOFF: u32 = 0x001B_0038;
/// `IOCTL_SERIAL_SET_XON`.
pub const IOCTL_SERIAL_SET_XON: u32 = 0x001B_003C;
/// `IOCTL_SERIAL_GET_WAIT_MASK`.
pub const IOCTL_SERIAL_GET_WAIT_MASK: u32 = 0x001B_0040;
/// `IOCTL_SERIAL_SET_WAIT_MASK`.
pub const IOCTL_SERIAL_SET_WAIT_MASK: u32 = 0x001B_0044;
/// `IOCTL_SERIAL_WAIT_ON_MASK`.
pub const IOCTL_SERIAL_WAIT_ON_MASK: u32 = 0x001B_0048;
/// `IOCTL_SERIAL_PURGE`.
pub const IOCTL_SERIAL_PURGE: u32 = 0x001B_004C;
/// `IOCTL_SERIAL_GET_BAUD_RATE`.
pub const IOCTL_SERIAL_GET_BAUD_RATE: u32 = 0x001B_0050;
/// `IOCTL_SERIAL_GET_LINE_CONTROL`.
pub const IOCTL_SERIAL_GET_LINE_CONTROL: u32 = 0x001B_0054;
/// `IOCTL_SERIAL_GET_CHARS`. `[MS-RDPESP]` 2.2.2.6 has the values of the two `CHARS` codes swapped.
pub const IOCTL_SERIAL_GET_CHARS: u32 = 0x001B_0058;
/// `IOCTL_SERIAL_SET_CHARS`. `[MS-RDPESP]` 2.2.2.6 has the values of the two `CHARS` codes swapped.
pub const IOCTL_SERIAL_SET_CHARS: u32 = 0x001B_005C;
/// `IOCTL_SERIAL_GET_HANDFLOW`.
pub const IOCTL_SERIAL_GET_HANDFLOW: u32 = 0x001B_0060;
/// `IOCTL_SERIAL_SET_HANDFLOW`.
pub const IOCTL_SERIAL_SET_HANDFLOW: u32 = 0x001B_0064;
/// `IOCTL_SERIAL_GET_MODEMSTATUS`.
pub const IOCTL_SERIAL_GET_MODEMSTATUS: u32 = 0x001B_0068;
/// `IOCTL_SERIAL_GET_COMMSTATUS`.
pub const IOCTL_SERIAL_GET_COMMSTATUS: u32 = 0x001B_006C;
/// `IOCTL_SERIAL_XOFF_COUNTER`.
pub const IOCTL_SERIAL_XOFF_COUNTER: u32 = 0x001B_0070;
/// `IOCTL_SERIAL_GET_PROPERTIES`.
pub const IOCTL_SERIAL_GET_PROPERTIES: u32 = 0x001B_0074;
/// `IOCTL_SERIAL_GET_DTRRTS`.
pub const IOCTL_SERIAL_GET_DTRRTS: u32 = 0x001B_0078;
/// `IOCTL_SERIAL_LSRMST_INSERT`.
pub const IOCTL_SERIAL_LSRMST_INSERT: u32 = 0x001B_007C;
/// `IOCTL_SERIAL_CONFIG_SIZE`.
pub const IOCTL_SERIAL_CONFIG_SIZE: u32 = 0x001B_0080;
/// `IOCTL_SERIAL_GET_STATS`.
pub const IOCTL_SERIAL_GET_STATS: u32 = 0x001B_008C;
/// `IOCTL_SERIAL_CLEAR_STATS`.
pub const IOCTL_SERIAL_CLEAR_STATS: u32 = 0x001B_0090;
/// `IOCTL_SERIAL_GET_MODEM_CONTROL`.
pub const IOCTL_SERIAL_GET_MODEM_CONTROL: u32 = 0x001B_0094;
/// `IOCTL_SERIAL_SET_MODEM_CONTROL`.
pub const IOCTL_SERIAL_SET_MODEM_CONTROL: u32 = 0x001B_0098;
/// `IOCTL_SERIAL_SET_FIFO_CONTROL`.
pub const IOCTL_SERIAL_SET_FIFO_CONTROL: u32 = 0x001B_009C;

/// A port's data bits, parity and stop bits ([`SERIAL_LINE_CONTROL`]).
///
/// [`SERIAL_LINE_CONTROL`]: https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddser/ns-ntddser-_serial_line_control
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LineControl {
    /// `StopBits`: 0 for one, 1 for one and a half, 2 for two.
    pub stop_bits: u8,
    /// `Parity`: 0 for none, 1 odd, 2 even, 3 mark, 4 space.
    pub parity: u8,
    /// `WordLength`: the data bits.
    pub word_length: u8,
}

/// When a read or a write that has not finished ends, in milliseconds ([`SERIAL_TIMEOUTS`]).
///
/// [`SERIAL_TIMEOUTS`]: https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddser/ns-ntddser-_serial_timeouts
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timeouts {
    /// `ReadIntervalTimeout`: the most time between two bytes read.
    pub read_interval: u32,
    /// `ReadTotalTimeoutMultiplier`: the time a read has for each byte asked for.
    pub read_total_multiplier: u32,
    /// `ReadTotalTimeoutConstant`: the time a read has besides.
    pub read_total_constant: u32,
    /// `WriteTotalTimeoutMultiplier`: the time a write has for each byte.
    pub write_total_multiplier: u32,
    /// `WriteTotalTimeoutConstant`: the time a write has besides.
    pub write_total_constant: u32,
}

/// The characters a port treats apart ([`SERIAL_CHARS`]).
///
/// [`SERIAL_CHARS`]: https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddser/ns-ntddser-_serial_chars
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpecialChars {
    /// `EofChar`.
    pub eof: u8,
    /// `ErrorChar`.
    pub error: u8,
    /// `BreakChar`.
    pub break_char: u8,
    /// `EventChar`.
    pub event: u8,
    /// `XonChar`.
    pub xon: u8,
    /// `XoffChar`.
    pub xoff: u8,
}

/// A port's flow control ([`SERIAL_HANDFLOW`]).
///
/// [`SERIAL_HANDFLOW`]: https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddser/ns-ntddser-_serial_handflow
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandFlow {
    /// `ControlHandShake`.
    pub control_handshake: u32,
    /// `FlowReplace`.
    pub flow_replace: u32,
    /// `XonLimit`.
    pub xon_limit: i32,
    /// `XoffLimit`.
    pub xoff_limit: i32,
}

/// The sizes asked for a port's buffers ([`SERIAL_QUEUE_SIZE`]).
///
/// [`SERIAL_QUEUE_SIZE`]: https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddser/ns-ntddser-_serial_queue_size
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueueSize {
    /// `InSize`: the receive buffer, in bytes.
    pub input: u32,
    /// `OutSize`: the send buffer, in bytes.
    pub output: u32,
}

/// What [`IOCTL_SERIAL_XOFF_COUNTER`] waits for. Microsoft publishes no page for
/// `SERIAL_XOFF_COUNTER`; this is its layout in the Windows Driver Kit's `ntddser.h`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XoffCounter {
    /// `Timeout`, in milliseconds; 0 never ends the wait.
    pub timeout: u32,
    /// `Counter`: the bytes to receive before the wait ends.
    pub counter: i32,
    /// `XoffChar`: the character sent first.
    pub xoff_char: u8,
}

/// What went wrong on a port, and what its queues hold ([`SERIAL_STATUS`]).
///
/// [`SERIAL_STATUS`]: https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddser/ns-ntddser-_serial_status
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SerialStatus {
    /// `Errors`.
    pub errors: u32,
    /// `HoldReasons`: why sending or receiving is held.
    pub hold_reasons: u32,
    /// `AmountInInQueue`: the bytes received and not read.
    pub in_queue: u32,
    /// `AmountInOutQueue`: the bytes written and not sent.
    pub out_queue: u32,
    /// `EofReceived`.
    pub eof_received: bool,
    /// `WaitForImmediate`: whether a character of [`IOCTL_SERIAL_IMMEDIATE_CHAR`] is not sent yet.
    pub wait_for_immediate: bool,
}

/// What a port can do ([`SERIAL_COMMPROP`]). [`SerialAnswer::encode`] fills the fields missing
/// here, which are the same for every serial port.
///
/// [`SERIAL_COMMPROP`]: https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddser/ns-ntddser-_serial_commprop
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SerialProperties {
    /// `MaxTxQueue`: the largest send buffer, 0 for no limit.
    pub max_tx_queue: u32,
    /// `MaxRxQueue`: the largest receive buffer, 0 for no limit.
    pub max_rx_queue: u32,
    /// `MaxBaud`: the highest speed, in bits per second or as a `SERIAL_BAUD_*` bit; Windows' own
    /// `Serial.sys` sends the bit.
    pub max_baud: u32,
    /// `ProvSubType`.
    pub provider_sub_type: u32,
    /// `ProvCapabilities`.
    pub provider_capabilities: u32,
    /// `SettableParams`.
    pub settable_params: u32,
    /// `SettableBaud`: `SERIAL_BAUD_*` bits.
    pub settable_baud: u32,
    /// `SettableData`.
    pub settable_data: u16,
    /// `SettableStopParity`.
    pub settable_stop_parity: u16,
    /// `CurrentTxQueue`: the send buffer's size, 0 where it is not known.
    pub current_tx_queue: u32,
    /// `CurrentRxQueue`: the receive buffer's size, 0 where it is not known.
    pub current_rx_queue: u32,
}

/// What a port has carried since its counts were last cleared ([`SERIALPERF_STATS`]).
///
/// [`SERIALPERF_STATS`]: https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddser/ns-ntddser-_serialperf_stats
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SerialStats {
    /// `ReceivedCount`, in bytes.
    pub received: u32,
    /// `TransmittedCount`, in bytes.
    pub transmitted: u32,
    /// `FrameErrorCount`.
    pub frame_errors: u32,
    /// `SerialOverrunErrorCount`.
    pub serial_overrun_errors: u32,
    /// `BufferOverrunErrorCount`.
    pub buffer_overrun_errors: u32,
    /// `ParityErrorCount`.
    pub parity_errors: u32,
}

/// What an `IOCTL_SERIAL_*` request asks of a port. One whose text names a [`SerialAnswer`] is
/// answered with it, and any other with no bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SerialRequest {
    /// Run at this many bits per second ([`SERIAL_BAUD_RATE`]).
    ///
    /// [`SERIAL_BAUD_RATE`]: https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddser/ns-ntddser-_serial_baud_rate
    SetBaudRate(u32),
    /// Tell the speed: [`SerialAnswer::BaudRate`].
    GetBaudRate,
    /// Use these data bits, parity and stop bits.
    SetLineControl(LineControl),
    /// Tell the data bits, parity and stop bits: [`SerialAnswer::LineControl`].
    GetLineControl,
    /// End reads and writes after these times.
    SetTimeouts(Timeouts),
    /// Tell the timeouts: [`SerialAnswer::Timeouts`].
    GetTimeouts,
    /// Treat these characters apart.
    SetChars(SpecialChars),
    /// Tell the characters treated apart: [`SerialAnswer::Chars`].
    GetChars,
    /// Use this flow control.
    SetHandFlow(HandFlow),
    /// Tell the flow control: [`SerialAnswer::HandFlow`].
    GetHandFlow,
    /// Make the receive buffer at least this large.
    SetQueueSize(QueueSize),
    /// Raise DTR.
    SetDtr,
    /// Lower DTR.
    ClearDtr,
    /// Raise RTS.
    SetRts,
    /// Lower RTS.
    ClearRts,
    /// Tell whether DTR and RTS are raised: [`SerialAnswer::DtrRts`].
    GetDtrRts,
    /// Start sending a break.
    SetBreakOn,
    /// Stop sending the break.
    SetBreakOff,
    /// Act as if XOFF was received.
    SetXoff,
    /// Act as if XON was received.
    SetXon,
    /// Reset the port.
    ResetDevice,
    /// Send this character before what is waiting to be sent ([`IMMEDIATE_CHAR`]).
    ///
    /// [`IMMEDIATE_CHAR`]: https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddser/ni-ntddser-ioctl_serial_immediate_char
    ImmediateChar(u8),
    /// Drop or end what these `SERIAL_PURGE_*` bits name ([`PURGE`]).
    ///
    /// [`PURGE`]: https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddser/ni-ntddser-ioctl_serial_purge
    Purge(u32),
    /// Watch for the events of these `SERIAL_EV_*` bits from now on, and end a
    /// [`SerialRequest::WaitOnMask`] that waits with [`SerialAnswer::Events`] of 0
    /// ([`SET_WAIT_MASK`]).
    ///
    /// [`SET_WAIT_MASK`]: https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddser/ni-ntddser-ioctl_serial_set_wait_mask
    SetWaitMask(u32),
    /// Tell the events watched for: [`SerialAnswer::WaitMask`].
    GetWaitMask,
    /// Wait until an event watched for happens, and tell which did: [`SerialAnswer::Events`].
    WaitOnMask,
    /// Tell the modem lines: [`SerialAnswer::ModemStatus`].
    GetModemStatus,
    /// Tell the errors and the queues: [`SerialAnswer::Status`].
    GetCommStatus,
    /// Tell what the port can do: [`SerialAnswer::Properties`].
    GetProperties,
    /// Send a character, then wait until this many are received, the time is over or a write comes.
    XoffCounter(XoffCounter),
    /// Put line and modem status changes in the data read, behind this escape character, or stop
    /// doing so where it is 0 ([`LSRMST_INSERT`]).
    ///
    /// [`LSRMST_INSERT`]: https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddser/ni-ntddser-ioctl_serial_lsrmst_insert
    LsrmstInsert(u8),
    /// Tell the size of the port's own configuration: [`SerialAnswer::ConfigSize`].
    GetConfigSize,
    /// Tell what the port has carried: [`SerialAnswer::Stats`].
    GetStats,
    /// Clear what [`SerialRequest::GetStats`] tells.
    ClearStats,
    /// Tell the modem control register: [`SerialAnswer::ModemControl`].
    GetModemControl,
    /// Set the modem control register ([`SET_MODEM_CONTROL`]).
    ///
    /// [`SET_MODEM_CONTROL`]: https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddser/ni-ntddser-ioctl_serial_set_modem_control
    SetModemControl(u32),
    /// Set the FIFO control register ([`SET_FIFO_CONTROL`]).
    ///
    /// [`SET_FIFO_CONTROL`]: https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddser/ni-ntddser-ioctl_serial_set_fifo_control
    SetFifoControl(u32),
}

impl SerialRequest {
    /// The request `code` and `input` make, or `None` where `code` is none that `[MS-RDPESP]`
    /// 2.2.2.6 lists for a serial port. Bytes past the code's own layout are ignored; fewer are an
    /// error.
    pub fn decode(code: u32, input: &[u8]) -> Result<Option<Self>, DecodeError> {
        let mut cur = ReadCursor::new(input, "IOCTL_SERIAL InputBuffer");
        Ok(Some(match code {
            IOCTL_SERIAL_SET_BAUD_RATE => Self::SetBaudRate(cur.read_u32_le()?),
            IOCTL_SERIAL_GET_BAUD_RATE => Self::GetBaudRate,
            IOCTL_SERIAL_SET_LINE_CONTROL => Self::SetLineControl(LineControl {
                stop_bits: cur.read_u8()?,
                parity: cur.read_u8()?,
                word_length: cur.read_u8()?,
            }),
            IOCTL_SERIAL_GET_LINE_CONTROL => Self::GetLineControl,
            IOCTL_SERIAL_SET_TIMEOUTS => Self::SetTimeouts(Timeouts {
                read_interval: cur.read_u32_le()?,
                read_total_multiplier: cur.read_u32_le()?,
                read_total_constant: cur.read_u32_le()?,
                write_total_multiplier: cur.read_u32_le()?,
                write_total_constant: cur.read_u32_le()?,
            }),
            IOCTL_SERIAL_GET_TIMEOUTS => Self::GetTimeouts,
            IOCTL_SERIAL_SET_CHARS => Self::SetChars(SpecialChars {
                eof: cur.read_u8()?,
                error: cur.read_u8()?,
                break_char: cur.read_u8()?,
                event: cur.read_u8()?,
                xon: cur.read_u8()?,
                xoff: cur.read_u8()?,
            }),
            IOCTL_SERIAL_GET_CHARS => Self::GetChars,
            IOCTL_SERIAL_SET_HANDFLOW => Self::SetHandFlow(HandFlow {
                control_handshake: cur.read_u32_le()?,
                flow_replace: cur.read_u32_le()?,
                xon_limit: cur.read_u32_le()?.cast_signed(),
                xoff_limit: cur.read_u32_le()?.cast_signed(),
            }),
            IOCTL_SERIAL_GET_HANDFLOW => Self::GetHandFlow,
            IOCTL_SERIAL_SET_QUEUE_SIZE => Self::SetQueueSize(QueueSize {
                input: cur.read_u32_le()?,
                output: cur.read_u32_le()?,
            }),
            IOCTL_SERIAL_SET_DTR => Self::SetDtr,
            IOCTL_SERIAL_CLR_DTR => Self::ClearDtr,
            IOCTL_SERIAL_SET_RTS => Self::SetRts,
            IOCTL_SERIAL_CLR_RTS => Self::ClearRts,
            IOCTL_SERIAL_GET_DTRRTS => Self::GetDtrRts,
            IOCTL_SERIAL_SET_BREAK_ON => Self::SetBreakOn,
            IOCTL_SERIAL_SET_BREAK_OFF => Self::SetBreakOff,
            IOCTL_SERIAL_SET_XOFF => Self::SetXoff,
            IOCTL_SERIAL_SET_XON => Self::SetXon,
            IOCTL_SERIAL_RESET_DEVICE => Self::ResetDevice,
            IOCTL_SERIAL_IMMEDIATE_CHAR => Self::ImmediateChar(cur.read_u8()?),
            IOCTL_SERIAL_PURGE => Self::Purge(cur.read_u32_le()?),
            IOCTL_SERIAL_SET_WAIT_MASK => Self::SetWaitMask(cur.read_u32_le()?),
            IOCTL_SERIAL_GET_WAIT_MASK => Self::GetWaitMask,
            IOCTL_SERIAL_WAIT_ON_MASK => Self::WaitOnMask,
            IOCTL_SERIAL_GET_MODEMSTATUS => Self::GetModemStatus,
            IOCTL_SERIAL_GET_COMMSTATUS => Self::GetCommStatus,
            IOCTL_SERIAL_GET_PROPERTIES => Self::GetProperties,
            IOCTL_SERIAL_XOFF_COUNTER => Self::XoffCounter(XoffCounter {
                timeout: cur.read_u32_le()?,
                counter: cur.read_u32_le()?.cast_signed(),
                xoff_char: cur.read_u8()?,
            }),
            IOCTL_SERIAL_LSRMST_INSERT => Self::LsrmstInsert(cur.read_u8()?),
            IOCTL_SERIAL_CONFIG_SIZE => Self::GetConfigSize,
            IOCTL_SERIAL_GET_STATS => Self::GetStats,
            IOCTL_SERIAL_CLEAR_STATS => Self::ClearStats,
            IOCTL_SERIAL_GET_MODEM_CONTROL => Self::GetModemControl,
            IOCTL_SERIAL_SET_MODEM_CONTROL => Self::SetModemControl(cur.read_u32_le()?),
            IOCTL_SERIAL_SET_FIFO_CONTROL => Self::SetFifoControl(cur.read_u32_le()?),
            _ => return Ok(None),
        }))
    }
}

/// The `OutputBuffer` of the answer to a [`SerialRequest`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SerialAnswer {
    /// To [`SerialRequest::GetBaudRate`]: bits per second.
    BaudRate(u32),
    /// To [`SerialRequest::GetLineControl`].
    LineControl(LineControl),
    /// To [`SerialRequest::GetTimeouts`].
    Timeouts(Timeouts),
    /// To [`SerialRequest::GetChars`].
    Chars(SpecialChars),
    /// To [`SerialRequest::GetHandFlow`].
    HandFlow(HandFlow),
    /// To [`SerialRequest::GetDtrRts`]: `SERIAL_DTR_STATE` and `SERIAL_RTS_STATE`
    /// ([`GET_DTRRTS`]).
    ///
    /// [`GET_DTRRTS`]: https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddser/ni-ntddser-ioctl_serial_get_dtrrts
    DtrRts(u32),
    /// To [`SerialRequest::GetWaitMask`]: `SERIAL_EV_*` bits ([`GET_WAIT_MASK`]).
    ///
    /// [`GET_WAIT_MASK`]: https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddser/ni-ntddser-ioctl_serial_get_wait_mask
    WaitMask(u32),
    /// To [`SerialRequest::WaitOnMask`]: the `SERIAL_EV_*` bits of what happened, or 0 where a new
    /// mask ended the wait ([`WAIT_ON_MASK`]).
    ///
    /// [`WAIT_ON_MASK`]: https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddser/ni-ntddser-ioctl_serial_wait_on_mask
    Events(u32),
    /// To [`SerialRequest::GetModemStatus`]: the modem status register ([`GET_MODEMSTATUS`]).
    ///
    /// [`GET_MODEMSTATUS`]: https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddser/ni-ntddser-ioctl_serial_get_modemstatus
    ModemStatus(u32),
    /// To [`SerialRequest::GetCommStatus`].
    Status(SerialStatus),
    /// To [`SerialRequest::GetProperties`].
    Properties(SerialProperties),
    /// To [`SerialRequest::GetConfigSize`]: 0 from Windows' own `Serial.sys` ([`CONFIG_SIZE`]).
    ///
    /// [`CONFIG_SIZE`]: https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddser/ni-ntddser-ioctl_serial_config_size
    ConfigSize(u32),
    /// To [`SerialRequest::GetStats`].
    Stats(SerialStats),
    /// To [`SerialRequest::GetModemControl`]: the modem control register ([`GET_MODEM_CONTROL`]).
    ///
    /// [`GET_MODEM_CONTROL`]: https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddser/ni-ntddser-ioctl_serial_get_modem_control
    ModemControl(u32),
}

impl SerialAnswer {
    /// The answer's bytes, as long as its structure is in `ntddser.h`, padding included.
    pub fn encode(&self) -> Vec<u8> {
        match *self {
            Self::BaudRate(value)
            | Self::DtrRts(value)
            | Self::WaitMask(value)
            | Self::Events(value)
            | Self::ModemStatus(value)
            | Self::ConfigSize(value)
            | Self::ModemControl(value) => value.to_le_bytes().to_vec(),
            Self::LineControl(line) => vec![line.stop_bits, line.parity, line.word_length],
            Self::Timeouts(times) => u32s(&[
                times.read_interval,
                times.read_total_multiplier,
                times.read_total_constant,
                times.write_total_multiplier,
                times.write_total_constant,
            ]),
            Self::Chars(chars) => vec![
                chars.eof,
                chars.error,
                chars.break_char,
                chars.event,
                chars.xon,
                chars.xoff,
            ],
            Self::HandFlow(flow) => u32s(&[
                flow.control_handshake,
                flow.flow_replace,
                flow.xon_limit.cast_unsigned(),
                flow.xoff_limit.cast_unsigned(),
            ]),
            Self::Status(status) => {
                let mut out = u32s(&[
                    status.errors,
                    status.hold_reasons,
                    status.in_queue,
                    status.out_queue,
                ]);
                out.push(status.eof_received.into());
                out.push(status.wait_for_immediate.into());
                out.extend_from_slice(&[0; 2]);
                out
            }
            Self::Properties(properties) => encode_properties(&properties),
            Self::Stats(stats) => u32s(&[
                stats.received,
                stats.transmitted,
                stats.frame_errors,
                stats.serial_overrun_errors,
                stats.buffer_overrun_errors,
                stats.parity_errors,
            ]),
        }
    }
}

fn u32s(values: &[u32]) -> Vec<u8> {
    values
        .iter()
        .flat_map(|value| value.to_le_bytes())
        .collect()
}

fn encode_properties(properties: &SerialProperties) -> Vec<u8> {
    const PACKET_LENGTH: u16 = 64;
    const PACKET_VERSION: u16 = 2;
    const SERIAL_SP_SERIALCOMM: u32 = 1;
    const RESERVED: u32 = 0;
    let mut out = Vec::with_capacity(PACKET_LENGTH.into());
    out.extend_from_slice(&PACKET_LENGTH.to_le_bytes());
    out.extend_from_slice(&PACKET_VERSION.to_le_bytes());
    out.extend(u32s(&[
        SERIAL_SP_SERIALCOMM,
        RESERVED,
        properties.max_tx_queue,
        properties.max_rx_queue,
        properties.max_baud,
        properties.provider_sub_type,
        properties.provider_capabilities,
        properties.settable_params,
        properties.settable_baud,
    ]));
    out.extend_from_slice(&properties.settable_data.to_le_bytes());
    out.extend_from_slice(&properties.settable_stop_parity.to_le_bytes());
    out.extend(u32s(&[
        properties.current_tx_queue,
        properties.current_rx_queue,
    ]));
    out.resize(PACKET_LENGTH.into(), 0);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every code of `[MS-RDPESP]` 2.2.2.6's serial list whose request carries nothing, with the
    /// value `ntddser.h` computes: `0x001B0000 | function << 2`.
    #[test]
    fn a_request_without_input_is_its_code() {
        for (function, request) in [
            (4, SerialRequest::SetBreakOn),
            (5, SerialRequest::SetBreakOff),
            (8, SerialRequest::GetTimeouts),
            (9, SerialRequest::SetDtr),
            (10, SerialRequest::ClearDtr),
            (11, SerialRequest::ResetDevice),
            (12, SerialRequest::SetRts),
            (13, SerialRequest::ClearRts),
            (14, SerialRequest::SetXoff),
            (15, SerialRequest::SetXon),
            (16, SerialRequest::GetWaitMask),
            (18, SerialRequest::WaitOnMask),
            (20, SerialRequest::GetBaudRate),
            (21, SerialRequest::GetLineControl),
            (22, SerialRequest::GetChars),
            (24, SerialRequest::GetHandFlow),
            (26, SerialRequest::GetModemStatus),
            (27, SerialRequest::GetCommStatus),
            (29, SerialRequest::GetProperties),
            (30, SerialRequest::GetDtrRts),
            (32, SerialRequest::GetConfigSize),
            (35, SerialRequest::GetStats),
            (36, SerialRequest::ClearStats),
            (37, SerialRequest::GetModemControl),
        ] {
            assert_eq!(
                SerialRequest::decode(0x001B_0000 | function << 2, &[]),
                Ok(Some(request)),
                "function {function}"
            );
        }
    }

    #[test]
    fn a_request_with_input_is_read_by_its_layout() {
        let u32s = [
            0x80, 0x25, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0, 5, 0, 0, 0,
        ];
        for (function, length, input, request) in [
            (1, 4, &u32s[..], SerialRequest::SetBaudRate(9600)),
            (
                2,
                8,
                &u32s,
                SerialRequest::SetQueueSize(QueueSize {
                    input: 9600,
                    output: 2,
                }),
            ),
            (
                3,
                3,
                &[2, 1, 7],
                SerialRequest::SetLineControl(LineControl {
                    stop_bits: 2,
                    parity: 1,
                    word_length: 7,
                }),
            ),
            (6, 1, b"!", SerialRequest::ImmediateChar(b'!')),
            (
                7,
                20,
                &u32s,
                SerialRequest::SetTimeouts(Timeouts {
                    read_interval: 9600,
                    read_total_multiplier: 2,
                    read_total_constant: 3,
                    write_total_multiplier: 4,
                    write_total_constant: 5,
                }),
            ),
            (17, 4, &[0xFB, 1, 0, 0], SerialRequest::SetWaitMask(0x1FB)),
            (19, 4, &[0x0F, 0, 0, 0], SerialRequest::Purge(0xF)),
            (
                23,
                6,
                &[1, 2, 3, 4, 0x11, 0x13],
                SerialRequest::SetChars(SpecialChars {
                    eof: 1,
                    error: 2,
                    break_char: 3,
                    event: 4,
                    xon: 0x11,
                    xoff: 0x13,
                }),
            ),
            (
                25,
                16,
                &[
                    1, 0, 0, 0x80, 0x40, 0, 0, 0, 0, 8, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF,
                ],
                SerialRequest::SetHandFlow(HandFlow {
                    control_handshake: 0x8000_0001,
                    flow_replace: 0x40,
                    xon_limit: 2048,
                    xoff_limit: -1,
                }),
            ),
            (
                28,
                9,
                &[0xE8, 3, 0, 0, 5, 0, 0, 0, 0x13],
                SerialRequest::XoffCounter(XoffCounter {
                    timeout: 1000,
                    counter: 5,
                    xoff_char: 0x13,
                }),
            ),
            (31, 1, &[0x7E], SerialRequest::LsrmstInsert(0x7E)),
            (38, 4, &[3, 0, 0, 0], SerialRequest::SetModemControl(3)),
            (39, 4, &[7, 0, 0, 0], SerialRequest::SetFifoControl(7)),
        ] {
            let code = 0x001B_0000 | function << 2;
            assert_eq!(
                SerialRequest::decode(code, input),
                Ok(Some(request)),
                "function {function}"
            );
            assert_eq!(
                SerialRequest::decode(code, &input[..length]),
                Ok(Some(request))
            );
            assert!(
                SerialRequest::decode(code, &input[..length - 1]).is_err(),
                "function {function} one byte short"
            );
        }
    }

    /// Each answer as a C compiler lays its structure out: `SERIAL_STATUS` is 20 bytes and
    /// `SERIAL_COMMPROP` 64, both ending in two bytes of padding.
    #[test]
    fn an_answer_has_its_structures_layout() {
        for (answer, bytes) in [
            (SerialAnswer::BaudRate(9600), &[0x80, 0x25, 0, 0][..]),
            (
                SerialAnswer::LineControl(LineControl {
                    stop_bits: 2,
                    parity: 1,
                    word_length: 7,
                }),
                &[2, 1, 7],
            ),
            (
                SerialAnswer::Timeouts(Timeouts {
                    read_interval: 1,
                    read_total_multiplier: 2,
                    read_total_constant: 3,
                    write_total_multiplier: 4,
                    write_total_constant: 0xFFFF_FFFF,
                }),
                &[
                    1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF,
                ],
            ),
            (
                SerialAnswer::Chars(SpecialChars {
                    eof: 1,
                    error: 2,
                    break_char: 3,
                    event: 4,
                    xon: 0x11,
                    xoff: 0x13,
                }),
                &[1, 2, 3, 4, 0x11, 0x13],
            ),
            (
                SerialAnswer::HandFlow(HandFlow {
                    control_handshake: 0x8000_0001,
                    flow_replace: 0x40,
                    xon_limit: 2048,
                    xoff_limit: -1,
                }),
                &[
                    1, 0, 0, 0x80, 0x40, 0, 0, 0, 0, 8, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF,
                ],
            ),
            (SerialAnswer::DtrRts(3), &[3, 0, 0, 0]),
            (SerialAnswer::WaitMask(0x1FB), &[0xFB, 1, 0, 0]),
            (SerialAnswer::Events(1), &[1, 0, 0, 0]),
            (SerialAnswer::ModemStatus(0xB0), &[0xB0, 0, 0, 0]),
            (
                SerialAnswer::Status(SerialStatus {
                    errors: 1,
                    hold_reasons: 2,
                    in_queue: 0x0102_0304,
                    out_queue: 4,
                    eof_received: false,
                    wait_for_immediate: true,
                }),
                &[1, 0, 0, 0, 2, 0, 0, 0, 4, 3, 2, 1, 4, 0, 0, 0, 0, 1, 0, 0],
            ),
            (
                SerialAnswer::Properties(SerialProperties {
                    max_tx_queue: 1,
                    max_rx_queue: 2,
                    max_baud: 0x1000_0000,
                    provider_sub_type: 4,
                    provider_capabilities: 5,
                    settable_params: 6,
                    settable_baud: 7,
                    settable_data: 8,
                    settable_stop_parity: 9,
                    current_tx_queue: 10,
                    current_rx_queue: 11,
                }),
                &[
                    64, 0, 2, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0x10, 4,
                    0, 0, 0, 5, 0, 0, 0, 6, 0, 0, 0, 7, 0, 0, 0, 8, 0, 9, 0, 10, 0, 0, 0, 11, 0, 0,
                    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                ],
            ),
            (SerialAnswer::ConfigSize(0), &[0, 0, 0, 0]),
            (
                SerialAnswer::Stats(SerialStats {
                    received: 1,
                    transmitted: 2,
                    frame_errors: 3,
                    serial_overrun_errors: 4,
                    buffer_overrun_errors: 5,
                    parity_errors: 6,
                }),
                &[
                    1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0, 5, 0, 0, 0, 6, 0, 0, 0,
                ],
            ),
            (SerialAnswer::ModemControl(0x0B), &[0x0B, 0, 0, 0]),
        ] {
            assert_eq!(answer.encode(), bytes, "{answer:?}");
        }
    }

    /// `GET_COMMCONFIG`, `IOCTL_SERENUM_GET_PORT_NAME` and `IOCTL_PAR_QUERY_INFORMATION`.
    #[test]
    fn a_code_that_is_no_serial_request_is_left_raw() {
        for code in [0x001B_0084, 0x0037_020C, 0x0016_0004, 0, 0x001B_0005] {
            assert_eq!(SerialRequest::decode(code, &[0; 64]), Ok(None), "{code:#x}");
        }
    }
}
