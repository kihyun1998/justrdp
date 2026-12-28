//! The drdynvc manager (MS-RDPEDYC 3.2) — the sans-IO state for the dynamic-virtual-channel
//! transport riding the `drdynvc` static channel. The manager owns the **transport**: it
//! answers the server's Capabilities Request (version 2), matches Create Requests against the
//! registered processors and the host's channel names (refusing every other name), and
//! reassembles fragmented channel data (DataFirst + Data). A core channel is a [`DvcProcessor`]
//! — the `channel_name`/`start`/`process`/`close` model (issue #8, conceptually after
//! `ironrdp-dvc`, implemented here per ADR-0002); a host channel's messages go to the host as
//! events (ADR-0018). Both only ever see complete messages. The session machine feeds the
//! manager SVC payloads and wraps whatever it wants sent; this module never sees MCS framing.

use crate::egfx::{FrameAcknowledgeError, GraphicsProcessor};
use crate::framebuffer::{FrameUpdate, Framebuffer};
use crate::receive_buffer::ReceiveBuffer;
use crate::secret_bytes::SecretBytes;
use justrdp_pdu::DecodeError;
use justrdp_pdu::displaycontrol::{self, DisplayControlPdu};
use justrdp_pdu::dvc::{self, DvcMessage};
use zeroize::Zeroizing;

/// Refuse a Create Request with this `CreationStatus` (`E_FAIL` — any negative HRESULT
/// refuses, MS-RDPEDYC 2.2.2.2).
const CREATION_STATUS_REFUSED: u32 = 0x8000_4005;

/// Accept a Create Request.
const CREATION_STATUS_OK: u32 = 0x0000_0000;

// `on_dvc_pdu` refuses compressed data PDUs, which is only right while version 3 is never answered.
const _: () = assert!(dvc::CAPS_VERSION < 3);

/// One SVC message (a drdynvc PDU) may span several 1600-byte chunks but is itself small;
/// anything beyond this declared length is treated as malformed (allocation-bound, the
/// fast-path reassembly-cap precedent).
const SVC_MESSAGE_CAP: usize = 64 << 10;

/// Reassembled dynamic-channel messages are capped too. Display Control messages are tens of
/// bytes; the cap leaves room for future channels without allowing unbounded allocation.
const DVC_MESSAGE_CAP: usize = 4 << 20;

// #86, #385, #746
const MAX_OPEN_CHANNELS_PER_PROCESSOR: usize = 128;

// #784
const MAX_OPEN_CHANNELS_PER_HOST_NAME: usize = crate::rdpdr::MAX_PRINTERS as usize;

// #746
const MAX_REASSEMBLY_PER_ENDPOINT: usize = 4 * DVC_MESSAGE_CAP;

/// A dynamic-channel endpoint: one implementation per channel the client supports
/// (Display Control today; EGFX and friends in their slices). The manager handles transport —
/// processors receive only complete, reassembled messages.
pub trait DvcProcessor {
    /// The channel name the server's Create Request must match.
    fn channel_name(&self) -> &'static str;
    /// Called when the server created the channel (after the accepting Create Response is
    /// queued). Returned outputs are processed like [`Self::process`]'s.
    fn start(&mut self, channel_id: u32) -> Vec<ProcessorOutput>;
    /// The channel the next [`Self::process`] message came on, for a processor bound to several
    /// that answers a message later.
    fn arriving_on(&mut self, _channel_id: u32) {}
    /// One complete (reassembled) channel message.
    fn process(&mut self, message: &[u8]) -> Result<Vec<ProcessorOutput>, DecodeError>;
    /// Start a session call: what this call may still paint, in decoded bytes. A processor that
    /// pauses stops a message there ([`Self::has_pending`]).
    fn begin_call(&mut self, _allowance: usize) {}
    /// What this processor painted, or otherwise spent, since [`Self::begin_call`].
    fn call_spent(&self) -> usize {
        0
    }
    /// Whether a message stopped at the call's allowance with PDUs left.
    fn has_pending(&self) -> bool {
        false
    }
    /// Continue the stopped message; returned outputs are processed like [`Self::process`]'s.
    fn resume(&mut self) -> Result<Vec<ProcessorOutput>, DecodeError> {
        Ok(Vec::new())
    }
    /// Blit any pixels this processor accumulated during [`Self::process`] straight into the
    /// session framebuffer and return the dirty rects (ADR-0010 slice #163). Called by the
    /// manager after each SVC payload, so a processor that renders (EGFX) writes the framebuffer
    /// in place — no intermediate owned copy — while a non-rendering processor keeps the default
    /// no-op. Coordinates in the returned [`FrameUpdate`]s are framebuffer/output pixels.
    fn flush_frames(&mut self, _framebuffer: &mut Framebuffer) -> Vec<FrameUpdate> {
        Vec::new()
    }
    /// Whether a frame this processor holds back from [`Self::flush_frames`] is open.
    fn frame_open(&self) -> bool {
        false
    }
    /// How many of those frames have ended or been dropped, across the processor's life.
    fn frames_ended(&self) -> u64 {
        0
    }
    /// Blit and return what an open frame holds back, as its end would, and leave it open; a
    /// processor that budgets per frame starts a fresh budget.
    fn release_frames(&mut self, _framebuffer: &mut Framebuffer) -> Vec<FrameUpdate> {
        Vec::new()
    }
    /// The IDs of ended frames awaiting the host's acknowledgement whose pixels a
    /// [`Self::flush_frames`] or [`Self::release_frames`] has handed over since the last call,
    /// oldest first.
    fn take_ended_frames(&mut self) -> Vec<u32> {
        Vec::new()
    }
    /// The channel the ended frame `frame_id` came on and the message acknowledging it, which
    /// then no longer awaits the host's acknowledgement; `None` when no ended frame with that ID
    /// awaits it.
    fn acknowledge_frame(&mut self, _frame_id: u32) -> Option<(u32, Vec<u8>)> {
        None
    }
    /// The channel closed (server Close PDU); drop per-channel state.
    fn close(&mut self);
}

/// What a [`DvcProcessor`] wants done, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProcessorOutput {
    /// A complete channel message to send (the manager fragments it into DVC data PDUs).
    Send(Vec<u8>),
    /// Display Control: the server's caps arrived — resize requests are valid now.
    DisplayControlCaps(displaycontrol::Caps),
    /// EGFX: the server reset the output size (ResetGraphics).
    OutputResized {
        /// New output width in pixels.
        width: u16,
        /// New output height in pixels.
        height: u16,
        /// The session's monitors on the server, as sent.
        monitors: Vec<justrdp_pdu::gcc::MonitorDef>,
    },
}

/// What the manager wants done after consuming one SVC payload, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DvcEvent {
    /// A drdynvc PDU to send (the session machine adds SVC chunking + MCS framing).
    Send(Vec<u8>),
    /// The Display Control channel is open and the server's caps arrived: resize requests
    /// are valid from now on.
    DisplayControlReady,
    /// EGFX output resize (the session machine rebuilds its framebuffer).
    OutputResized {
        /// The name the processor that asked for it registered under
        /// ([`DvcProcessor::channel_name`]). The session machine can refuse the size, and the
        /// refusal happens outside [`DvcProcessor::process`], so the name travels with the
        /// event rather than being recovered from the error.
        channel: &'static str,
        /// New output width in pixels.
        width: u16,
        /// New output height in pixels.
        height: u16,
        /// The session's monitors on the server, as sent.
        monitors: Vec<justrdp_pdu::gcc::MonitorDef>,
    },
    /// The server opened a host channel (ADR-0018).
    HostOpened {
        /// The name the host registered.
        name: String,
        /// The channel.
        channel: DynamicChannelHandle,
    },
    /// One complete message on a host channel.
    HostData {
        /// The channel.
        channel: DynamicChannelHandle,
        /// The message.
        data: Vec<u8>,
    },
    /// The server closed a host channel, or replaced its binding with a new Create Request.
    HostClosed {
        /// The channel.
        channel: DynamicChannelHandle,
    },
}

/// A host dynamic channel as the host addresses it (#408): the id the server gave it, and which
/// binding of that id it is. A server may close an id and give it to another channel, so a
/// handle to a binding that has ended is refused rather than reaching its successor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DynamicChannelHandle {
    channel_id: u32,
    generation: u32,
}

impl DynamicChannelHandle {
    /// The id the server gave the channel.
    pub fn channel_id(self) -> u32 {
        self.channel_id
    }

    /// A handle no session gave out, for the tests and `fuzz/` to name a channel with.
    #[doc(hidden)]
    #[cfg(any(test, feature = "fuzzing"))]
    pub fn with_generation(channel_id: u32, generation: u32) -> Self {
        Self {
            channel_id,
            generation,
        }
    }
}

impl core::fmt::Display for DynamicChannelHandle {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{} (binding {})", self.channel_id, self.generation)
    }
}

/// Why [`crate::SessionStateMachine::send_dynamic_channel`] or
/// [`crate::SessionStateMachine::close_dynamic_channel`] was refused (the session itself is
/// unaffected).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DynamicChannelError {
    /// The host channel this handle names is not open: never opened, closed, or its id given to
    /// another channel since.
    NotOpen {
        /// The channel asked for.
        channel: DynamicChannelHandle,
    },
    /// The server suspended virtual channel traffic and the messages held for its resume
    /// would exceed 64 MiB with this one.
    SuspendedQueueFull {
        /// The channel asked for.
        channel: DynamicChannelHandle,
    },
    /// The message cannot be encoded: one longer than `u32::MAX` bytes is past the 32-bit
    /// `Length` of the Data First PDU that would announce it (`[MS-RDPEDYC]` 2.2.3.1).
    Encode {
        /// The channel asked for.
        channel: DynamicChannelHandle,
        /// Why the encoder refused it.
        error: justrdp_pdu::EncodeError,
    },
}

impl core::fmt::Display for DynamicChannelError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            DynamicChannelError::NotOpen { channel } => {
                write!(f, "host dynamic channel {channel} is not open")
            }
            DynamicChannelError::SuspendedQueueFull { channel } => write!(
                f,
                "virtual channel traffic is suspended and the held messages would exceed 64 MiB \
                 (dynamic channel {channel})"
            ),
            DynamicChannelError::Encode { channel, error } => {
                write!(
                    f,
                    "host dynamic channel {channel} cannot carry the message: {error}"
                )
            }
        }
    }
}

impl core::error::Error for DynamicChannelError {}

/// Why the manager rejected an SVC payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DvcError {
    /// A failure of the drdynvc transport itself — SVC chunking, a drdynvc PDU, a reassembly
    /// cap — attributed to no channel.
    Transport(DecodeError),
    /// The processor bound to `channel` rejected a complete message (ADR-0014 Decision 2).
    Processor {
        /// The failed processor's channel name.
        channel: &'static str,
        /// What the processor returned.
        error: DecodeError,
    },
}

impl From<DecodeError> for DvcError {
    fn from(error: DecodeError) -> Self {
        DvcError::Transport(error)
    }
}

/// The Display Control channel processor (MS-RDPEDISP): consumes the server's Caps PDU —
/// the channel's only server→client message — and surfaces it; everything else on the
/// channel is skipped as well-formed-but-unknown.
#[derive(Debug, Default)]
struct DisplayControlProcessor {
    caps_seen: bool,
}

impl DvcProcessor for DisplayControlProcessor {
    fn channel_name(&self) -> &'static str {
        displaycontrol::CHANNEL_NAME
    }

    fn start(&mut self, _channel_id: u32) -> Vec<ProcessorOutput> {
        Vec::new() // the server speaks first (its Caps PDU)
    }

    fn process(&mut self, message: &[u8]) -> Result<Vec<ProcessorOutput>, DecodeError> {
        match DisplayControlPdu::decode(message)? {
            DisplayControlPdu::Caps(caps) => {
                tracing::debug!(
                    target: "rdp_displaycontrol_caps",
                    max_monitors = caps.max_num_monitors,
                    area_a = caps.max_monitor_area_factor_a,
                    area_b = caps.max_monitor_area_factor_b,
                    "DISPLAYCONTROL_CAPS received"
                );
                let first = !self.caps_seen;
                self.caps_seen = true;
                Ok(if first {
                    vec![ProcessorOutput::DisplayControlCaps(caps)]
                } else {
                    Vec::new()
                })
            }
            DisplayControlPdu::Unknown { pdu_type } => {
                tracing::debug!(
                    target: "rdp_displaycontrol_caps",
                    pdu_type,
                    "unknown Display Control PDU skipped"
                );
                Ok(Vec::new())
            }
        }
    }

    fn close(&mut self) {
        self.caps_seen = false;
    }
}

/// Who terminates an open dynamic channel's protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Endpoint {
    /// A core processor, by its index in [`Drdynvc::processors`].
    Processor(usize),
    /// The host, by the index of its name in [`Drdynvc::host_names`] (ADR-0018).
    Host(usize),
}

#[derive(Debug)]
enum Fragments {
    Processor(Vec<u8>),
    Host(ReceiveBuffer),
}

impl Fragments {
    fn new(endpoint: Endpoint, data: &[u8]) -> Self {
        match endpoint {
            Endpoint::Processor(_) => Self::Processor(data.to_vec()),
            Endpoint::Host(_) => Self::Host(Zeroizing::new(data.to_vec()).into()),
        }
    }

    fn append(&mut self, data: &[u8]) {
        match self {
            Self::Processor(bytes) => bytes.extend_from_slice(data),
            Self::Host(bytes) => bytes.append(data),
        }
    }

    fn len(&self) -> usize {
        match self {
            Self::Processor(bytes) => bytes.len(),
            Self::Host(bytes) => bytes.len(),
        }
    }

    fn into_message(self, total: usize) -> Vec<u8> {
        let mut message = match self {
            Self::Processor(bytes) => bytes,
            Self::Host(bytes) => core::mem::take(&mut *bytes.into_bytes()),
        };
        message.truncate(total);
        message
    }
}

/// One open dynamic channel: its server-assigned ID, which binding of the ID it is, the endpoint
/// that terminates it, and any fragmented message in flight (DataFirst total + accumulated
/// bytes).
#[derive(Debug)]
struct OpenChannel {
    channel_id: u32,
    generation: u32,
    endpoint: Endpoint,
    reassembly: Option<(usize, Fragments)>,
}

/// A dynamic channel name the host registered that a core processor already terminates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoreOwnedDynamicChannel {
    /// The name.
    pub name: String,
}

impl core::fmt::Display for CoreOwnedDynamicChannel {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "dynamic channel {} is terminated by the core and cannot be registered by the host",
            self.name
        )
    }
}

impl core::error::Error for CoreOwnedDynamicChannel {}

/// The drdynvc transport state plus the registered channel processors and host channel names.
pub(crate) struct Drdynvc {
    processors: Vec<Box<dyn DvcProcessor + Send>>,
    /// The dynamic channel names whose messages go to the host (ADR-0018).
    host_names: Vec<String>,
    open: Vec<OpenChannel>,
    /// The generation the next binding takes.
    next_generation: u32,
    /// SVC chunk reassembly for the drdynvc channel itself.
    svc: crate::svc::Reassembler,
    held_host_bytes: bool,
    /// The Display Control channel ID + server caps, recorded off the processor's output.
    display_control: Option<(u32, displaycontrol::Caps)>,
    /// The processor and channel of a message stopped at the call's allowance.
    paused: Option<(usize, u32)>,
}

impl core::fmt::Debug for Drdynvc {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Drdynvc")
            .field("open", &self.open)
            .field("display_control", &self.display_control)
            .finish_non_exhaustive()
    }
}

impl Default for Drdynvc {
    fn default() -> Self {
        Self::new(GraphicsProcessor::default(), &[]).expect("no host names to refuse")
    }
}

impl Drdynvc {
    /// The manager with Display Control and `graphics` registered, and `host_names` delivered to
    /// the host. A host name a core processor terminates is refused.
    pub(crate) fn new(
        graphics: GraphicsProcessor,
        host_names: &[String],
    ) -> Result<Self, CoreOwnedDynamicChannel> {
        let processors: Vec<Box<dyn DvcProcessor + Send>> = vec![
            Box::new(DisplayControlProcessor::default()),
            Box::new(graphics),
        ];
        if let Some(name) = host_names
            .iter()
            .find(|name| processors.iter().any(|p| p.channel_name() == name.as_str()))
        {
            return Err(CoreOwnedDynamicChannel { name: name.clone() });
        }
        Ok(Self {
            processors,
            host_names: host_names.to_vec(),
            open: Vec::new(),
            next_generation: 0,
            svc: crate::svc::Reassembler::new(SVC_MESSAGE_CAP),
            held_host_bytes: false,
            display_control: None,
            paused: None,
        })
    }
}

pub(crate) fn encode_own_message(channel_id: u32, message: &[u8]) -> Vec<Vec<u8>> {
    dvc::encode_data(channel_id, message).expect(
        "the core's own messages are a Frame Acknowledge, a Caps Advertise its capset count bounds \
         and a Monitor Layout of at most 16 monitors, far inside Data First's 32-bit length",
    )
}

impl Drdynvc {
    /// The Display Control channel ID and server caps, once both are known — the
    /// preconditions for a resize request (MS-RDPEDISP 1.3: the client must consume the Caps
    /// PDU before sending a Monitor Layout).
    pub(crate) fn display_control(&self) -> Option<(u32, displaycontrol::Caps)> {
        self.display_control
    }

    /// Blit every processor's pixels accumulated since the last flush into `framebuffer`,
    /// returning the dirty rects (ADR-0010 slice #163). The session calls this right after
    /// [`Self::on_svc_payload`]: EGFX draw ops mark surface regions dirty during processing, and
    /// this drains them straight into the framebuffer — no owned per-region copy on the bridge.
    pub(crate) fn flush_frames(&mut self, framebuffer: &mut Framebuffer) -> Vec<FrameUpdate> {
        let mut frames = Vec::new();
        for processor in &mut self.processors {
            frames.extend(processor.flush_frames(framebuffer));
        }
        frames
    }

    /// Whether any processor has a frame open.
    pub(crate) fn frame_open(&self) -> bool {
        self.processors
            .iter()
            .any(|processor| processor.frame_open())
    }

    /// How many frames every processor has ended.
    pub(crate) fn frames_ended(&self) -> u64 {
        self.processors
            .iter()
            .map(|processor| processor.frames_ended())
            .sum()
    }

    /// Every processor's [`DvcProcessor::release_frames`], in order.
    pub(crate) fn release_frames(&mut self, framebuffer: &mut Framebuffer) -> Vec<FrameUpdate> {
        let mut frames = Vec::new();
        for processor in &mut self.processors {
            frames.extend(processor.release_frames(framebuffer));
        }
        frames
    }

    pub(crate) fn take_ended_frames(&mut self) -> Vec<u32> {
        let mut ended = Vec::new();
        for processor in &mut self.processors {
            ended.extend(processor.take_ended_frames());
        }
        ended
    }

    pub(crate) fn acknowledge_frame(
        &mut self,
        frame_id: u32,
    ) -> Result<Vec<Vec<u8>>, FrameAcknowledgeError> {
        self.processors
            .iter_mut()
            .find_map(|processor| processor.acknowledge_frame(frame_id))
            .map(|(channel_id, message)| encode_own_message(channel_id, &message))
            .ok_or(FrameAcknowledgeError::NotPending { frame_id })
    }

    /// Consume one MCS-delivered SVC payload on the drdynvc channel.
    pub(crate) fn on_svc_payload(&mut self, payload: &[u8]) -> Result<Vec<DvcEvent>, DvcError> {
        self.held_host_bytes = true;
        match self.svc.push(payload)? {
            Some(crate::svc::Reassembled::Message(pdu)) => {
                self.held_host_bytes = self.may_hold_host_bytes(&pdu);
                let events = self.on_dvc_pdu(&pdu);
                if self.held_host_bytes {
                    drop(SecretBytes::from(pdu));
                }
                events
            }
            Some(crate::svc::Reassembled::Dropped { .. }) | None => {
                self.held_host_bytes = self
                    .svc
                    .in_flight()
                    .is_some_and(|start| self.may_hold_host_bytes(start));
                Ok(Vec::new())
            }
        }
    }

    pub(crate) fn take_held_host_bytes(&mut self) -> bool {
        core::mem::take(&mut self.held_host_bytes)
    }

    fn may_hold_host_bytes(&self, pdu: &[u8]) -> bool {
        match DvcMessage::decode(pdu) {
            Ok(DvcMessage::DataFirst { channel_id, .. } | DvcMessage::Data { channel_id, .. }) => {
                !self.open.iter().any(|c| {
                    c.channel_id == channel_id && matches!(c.endpoint, Endpoint::Processor(_))
                })
            }
            Ok(DvcMessage::Unsupported { .. }) | Err(_) => true,
            Ok(_) => false,
        }
    }

    /// Handle one complete drdynvc PDU.
    fn on_dvc_pdu(&mut self, pdu: &[u8]) -> Result<Vec<DvcEvent>, DvcError> {
        match DvcMessage::decode(pdu)? {
            DvcMessage::CapabilitiesRequest { version } => {
                let answered = version.min(dvc::CAPS_VERSION);
                tracing::debug!(
                    target: "rdp_drdynvc",
                    server_version = version,
                    answered,
                    "DYNVC capabilities request"
                );
                Ok(vec![DvcEvent::Send(dvc::encode_capabilities_response(
                    answered,
                ))])
            }
            DvcMessage::CreateRequest { channel_id, name } => {
                // A Create for a bound id replaces the binding, accepted or not.
                let mut events: Vec<DvcEvent> = self.unbind(channel_id).into_iter().collect();
                let endpoint = if let Some(processor) = self
                    .processors
                    .iter()
                    .position(|p| p.channel_name() == name)
                {
                    Endpoint::Processor(processor)
                } else if let Some(host) = self.host_names.iter().position(|n| n == name) {
                    Endpoint::Host(host)
                } else {
                    tracing::debug!(target: "rdp_drdynvc", channel_id, name, "DYNVC create refused");
                    // A name neither a core processor nor the host registered is refused, which
                    // tells the server not to send data on it.
                    events.push(DvcEvent::Send(dvc::encode_create_response(
                        channel_id,
                        CREATION_STATUS_REFUSED,
                    )));
                    return Ok(events);
                };
                let open_for_endpoint = self.open.iter().filter(|c| c.endpoint == endpoint).count();
                let cap = match endpoint {
                    Endpoint::Processor(_) => MAX_OPEN_CHANNELS_PER_PROCESSOR,
                    Endpoint::Host(_) => MAX_OPEN_CHANNELS_PER_HOST_NAME,
                };
                if open_for_endpoint >= cap {
                    tracing::warn!(
                        target: "rdp_drdynvc",
                        channel_id,
                        name,
                        "DYNVC create refused — open-channel cap reached"
                    );
                    events.push(DvcEvent::Send(dvc::encode_create_response(
                        channel_id,
                        CREATION_STATUS_REFUSED,
                    )));
                    return Ok(events);
                }
                tracing::debug!(target: "rdp_drdynvc", channel_id, name, "DYNVC create accepted");
                let generation = self.next_generation;
                self.next_generation = generation.wrapping_add(1);
                self.open.push(OpenChannel {
                    channel_id,
                    generation,
                    endpoint,
                    reassembly: None,
                });
                events.push(DvcEvent::Send(dvc::encode_create_response(
                    channel_id,
                    CREATION_STATUS_OK,
                )));
                match endpoint {
                    Endpoint::Processor(processor) => {
                        let channel = self.processors[processor].channel_name();
                        let outputs = self.processors[processor].start(channel_id);
                        events.extend(self.apply_outputs(channel_id, channel, outputs));
                    }
                    Endpoint::Host(host) => events.push(DvcEvent::HostOpened {
                        name: self.host_names[host].clone(),
                        channel: DynamicChannelHandle {
                            channel_id,
                            generation,
                        },
                    }),
                }
                Ok(events)
            }
            DvcMessage::DataFirst {
                channel_id,
                total_length,
                data,
            } => {
                let Some(at) = self.open.iter().position(|c| c.channel_id == channel_id) else {
                    return Ok(Vec::new()); // data on a refused channel: skipped
                };
                if total_length as usize > DVC_MESSAGE_CAP {
                    return Err(DvcError::Transport(DecodeError::InvalidField {
                        field: "DYNVC_DATA_FIRST.Length",
                        reason: "dynamic channel message exceeds the reassembly cap",
                    }));
                }
                self.open[at].reassembly = None;
                if data.len() >= total_length as usize {
                    // Degenerate single-fragment DataFirst: complete immediately.
                    let message = data[..total_length as usize].to_vec();
                    return self.dispatch(channel_id, message);
                }
                let endpoint = self.open[at].endpoint;
                let in_reassembly: usize = self
                    .open
                    .iter()
                    .filter(|c| c.endpoint == endpoint)
                    .filter_map(|c| c.reassembly.as_ref())
                    .map(|(total, _)| total)
                    .sum();
                if in_reassembly + total_length as usize > MAX_REASSEMBLY_PER_ENDPOINT {
                    return Err(DvcError::Transport(DecodeError::InvalidField {
                        field: "DYNVC_DATA_FIRST.Length",
                        reason: "the messages in reassembly on one channel name exceed their cap",
                    }));
                }
                self.open[at].reassembly =
                    Some((total_length as usize, Fragments::new(endpoint, data)));
                Ok(Vec::new())
            }
            DvcMessage::Data { channel_id, data } => {
                let Some(open) = self.open.iter_mut().find(|c| c.channel_id == channel_id) else {
                    return Ok(Vec::new());
                };
                match open.reassembly.as_mut() {
                    Some((total, fragments)) => {
                        fragments.append(data);
                        if fragments.len() < *total {
                            return Ok(Vec::new());
                        }
                        let message = open
                            .reassembly
                            .take()
                            .map(|(total, fragments)| fragments.into_message(total))
                            .unwrap_or_default();
                        self.dispatch(channel_id, message)
                    }
                    // No DataFirst in flight: the message fits one PDU.
                    None => {
                        let message = data.to_vec();
                        self.dispatch(channel_id, message)
                    }
                }
            }
            DvcMessage::Close { channel_id } => {
                tracing::debug!(target: "rdp_drdynvc", channel_id, "DYNVC close");
                Ok(self.unbind(channel_id).into_iter().collect())
            }
            // Compressed data PDUs need version 3, which is never answered.
            DvcMessage::Unsupported {
                cmd: dvc::CMD_DATA_FIRST_COMPRESSED,
            } => Err(DvcError::Transport(DecodeError::InvalidField {
                field: "DYNVC_DATA_FIRST_COMPRESSED.Cmd",
                reason: "compressed DVC data but version 3 was never negotiated",
            })),
            DvcMessage::Unsupported {
                cmd: dvc::CMD_DATA_COMPRESSED,
            } => Err(DvcError::Transport(DecodeError::InvalidField {
                field: "DYNVC_DATA_COMPRESSED.Cmd",
                reason: "compressed DVC data but version 3 was never negotiated",
            })),
            // Soft-sync (uninvited: no multitransport is advertised) and unassigned commands:
            // skipped (ADR-0009).
            DvcMessage::Unsupported { cmd } => {
                tracing::debug!(target: "rdp_drdynvc", cmd, "unsupported DYNVC command skipped");
                Ok(Vec::new())
            }
        }
    }

    /// Drop `channel_id`'s binding, if any: its processor state and the Display Control
    /// target it may have recorded. A host channel's binding yields the event that tells the
    /// host it closed.
    fn unbind(&mut self, channel_id: u32) -> Option<DvcEvent> {
        let mut closed = None;
        if let Some(at) = self.open.iter().position(|c| c.channel_id == channel_id) {
            let open = self.open.remove(at);
            match open.endpoint {
                Endpoint::Processor(processor) => self.processors[processor].close(),
                Endpoint::Host(_) => {
                    closed = Some(DvcEvent::HostClosed {
                        channel: DynamicChannelHandle {
                            channel_id,
                            generation: open.generation,
                        },
                    })
                }
            }
        }
        if self.display_control.map(|(id, _)| id) == Some(channel_id) {
            self.display_control = None;
        }
        closed
    }

    /// The drdynvc PDUs carrying `message` on the open host channel `channel`.
    pub(crate) fn host_send(
        &self,
        channel: DynamicChannelHandle,
        message: &[u8],
    ) -> Result<Vec<SecretBytes>, DynamicChannelError> {
        self.host_channel(channel)?;
        let pdus = dvc::encode_data(channel.channel_id, message)
            .map_err(|error| DynamicChannelError::Encode { channel, error })?;
        Ok(pdus.into_iter().map(SecretBytes::from).collect())
    }

    /// Drop the open host channel `channel`'s binding and return the Close PDU to send.
    pub(crate) fn host_close(
        &mut self,
        channel: DynamicChannelHandle,
    ) -> Result<Vec<u8>, DynamicChannelError> {
        let at = self.host_channel(channel)?;
        self.open.remove(at);
        let channel_id = channel.channel_id;
        tracing::debug!(target: "rdp_drdynvc", channel_id, "DYNVC close sent for a host channel");
        Ok(dvc::encode_close(channel_id))
    }

    /// The index in [`Self::open`] of the host channel binding `channel` names.
    fn host_channel(&self, channel: DynamicChannelHandle) -> Result<usize, DynamicChannelError> {
        self.open
            .iter()
            .position(|c| {
                c.channel_id == channel.channel_id
                    && c.generation == channel.generation
                    && matches!(c.endpoint, Endpoint::Host(_))
            })
            .ok_or(DynamicChannelError::NotOpen { channel })
    }

    /// Route one complete message to its channel's endpoint and apply the outputs.
    fn dispatch(&mut self, channel_id: u32, message: Vec<u8>) -> Result<Vec<DvcEvent>, DvcError> {
        let Some(open) = self.open.iter().find(|c| c.channel_id == channel_id) else {
            return Ok(Vec::new());
        };
        let processor = match open.endpoint {
            Endpoint::Processor(processor) => processor,
            Endpoint::Host(_) => {
                return Ok(vec![DvcEvent::HostData {
                    channel: DynamicChannelHandle {
                        channel_id,
                        generation: open.generation,
                    },
                    data: message,
                }]);
            }
        };
        let index = processor;
        let processor = &mut self.processors[index];
        let channel = processor.channel_name();
        processor.arriving_on(channel_id);
        let outputs = processor
            .process(&message)
            .map_err(|error| DvcError::Processor { channel, error })?;
        if processor.has_pending() {
            self.paused = Some((index, channel_id));
        }
        Ok(self.apply_outputs(channel_id, channel, outputs))
    }

    /// Give every processor what the session's call may still paint.
    pub(crate) fn begin_call(&mut self, allowance: usize) {
        for processor in &mut self.processors {
            processor.begin_call(allowance);
        }
    }

    /// What every processor painted, or otherwise spent, since [`Self::begin_call`].
    pub(crate) fn call_spent(&self) -> usize {
        self.processors.iter().map(|p| p.call_spent()).sum()
    }

    /// Whether a message stopped at the call's allowance with PDUs left.
    pub(crate) fn has_pending(&self) -> bool {
        self.paused.is_some()
    }

    /// Continue the stopped message.
    pub(crate) fn resume(&mut self) -> Result<Vec<DvcEvent>, DvcError> {
        let Some((index, channel_id)) = self.paused else {
            return Ok(Vec::new());
        };
        let processor = &mut self.processors[index];
        let channel = processor.channel_name();
        let outputs = processor
            .resume()
            .map_err(|error| DvcError::Processor { channel, error })?;
        if !processor.has_pending() {
            self.paused = None;
        }
        Ok(self.apply_outputs(channel_id, channel, outputs))
    }

    /// Turn processor outputs into manager events (fragmenting sends, recording the
    /// Display Control milestone).
    fn apply_outputs(
        &mut self,
        channel_id: u32,
        channel: &'static str,
        outputs: Vec<ProcessorOutput>,
    ) -> Vec<DvcEvent> {
        let mut events = Vec::new();
        for output in outputs {
            match output {
                ProcessorOutput::Send(message) => {
                    let pdus = encode_own_message(channel_id, &message);
                    events.extend(pdus.into_iter().map(DvcEvent::Send));
                }
                ProcessorOutput::DisplayControlCaps(caps) => {
                    self.display_control = Some((channel_id, caps));
                    events.push(DvcEvent::DisplayControlReady);
                }
                ProcessorOutput::OutputResized {
                    width,
                    height,
                    monitors,
                } => {
                    events.push(DvcEvent::OutputResized {
                        channel,
                        width,
                        height,
                        monitors,
                    });
                }
            }
        }
        events
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::webauthn::{WebAuthnEvent, WebAuthnRedirection};
    use justrdp_pdu::svc;
    use justrdp_pdu::webauthn::CHANNEL_NAME as WEBAUTHN;

    fn svc_payloads(message: &[u8]) -> Vec<Vec<u8>> {
        svc::encode_chunks(message).unwrap()
    }

    fn caps_request() -> Vec<u8> {
        vec![0x50, 0x00, 0x03, 0x00, 0, 0, 0, 0, 0, 0, 0, 0] // version 3 + priority charges
    }

    fn create_request(id: u8, name: &str) -> Vec<u8> {
        let mut pdu = vec![0x10, id];
        pdu.extend_from_slice(name.as_bytes());
        pdu.push(0);
        pdu
    }

    fn display_caps_pdu(monitors: u32, a: u32, b: u32) -> Vec<u8> {
        let mut pdu = Vec::new();
        pdu.extend_from_slice(&displaycontrol::TYPE_CAPS.to_le_bytes());
        pdu.extend_from_slice(&20u32.to_le_bytes());
        for v in [monitors, a, b] {
            pdu.extend_from_slice(&v.to_le_bytes());
        }
        pdu
    }

    fn feed(manager: &mut Drdynvc, dvc_pdu: &[u8]) -> Vec<DvcEvent> {
        let mut events = Vec::new();
        for payload in svc_payloads(dvc_pdu) {
            events.extend(manager.on_svc_payload(&payload).unwrap());
        }
        events
    }

    fn with_host_names(names: &[&str]) -> Drdynvc {
        let names: Vec<String> = names.iter().map(|name| name.to_string()).collect();
        Drdynvc::new(GraphicsProcessor::default(), &names).unwrap()
    }

    #[test]
    fn capabilities_request_is_answered_with_min_of_server_and_ours() {
        let mut manager = Drdynvc::default();
        // Server offers 3, we support 2 → answer 2.
        let events = feed(&mut manager, &caps_request());
        assert_eq!(
            events,
            vec![DvcEvent::Send(dvc::encode_capabilities_response(2))]
        );
        // Server offers 1 → answer is capped at the server's offer.
        let mut manager = Drdynvc::default();
        let events = feed(&mut manager, &[0x50, 0x00, 0x01, 0x00]);
        assert_eq!(
            events,
            vec![DvcEvent::Send(dvc::encode_capabilities_response(1))]
        );
    }

    #[test]
    fn display_control_create_is_accepted_and_caps_make_it_ready() {
        let mut manager = Drdynvc::default();
        let events = feed(
            &mut manager,
            &create_request(7, displaycontrol::CHANNEL_NAME),
        );
        assert_eq!(
            events,
            vec![DvcEvent::Send(dvc::encode_create_response(7, 0))]
        );
        assert!(manager.display_control().is_none(), "caps not yet received");

        let layout = display_caps_pdu(1, 3840, 2160);
        let mut events = Vec::new();
        for pdu in dvc::encode_data(7, &layout).unwrap() {
            events.extend(feed(&mut manager, &pdu));
        }
        assert_eq!(events, vec![DvcEvent::DisplayControlReady]);
        let (id, caps) = manager.display_control().unwrap();
        assert_eq!(id, 7);
        assert_eq!(caps.max_area(), 3840 * 2160);
    }

    #[test]
    fn unknown_channels_are_refused() {
        let mut manager = Drdynvc::default();
        let events = feed(
            &mut manager,
            &create_request(9, "Microsoft::Windows::RDS::Geometry"),
        );
        let [DvcEvent::Send(response)] = events.as_slice() else {
            panic!("expected one response, got {events:?}");
        };
        assert_eq!(
            response,
            &dvc::encode_create_response(9, CREATION_STATUS_REFUSED)
        );
        // Data on the refused channel is skipped without error.
        assert!(feed(&mut manager, &dvc::encode_data(9, &[1, 2, 3]).unwrap()[0]).is_empty());
    }

    #[test]
    fn fragmented_display_caps_reassemble_across_data_first_and_data() {
        let mut manager = Drdynvc::default();
        feed(
            &mut manager,
            &create_request(7, displaycontrol::CHANNEL_NAME),
        );
        let caps = display_caps_pdu(2, 1920, 1080);
        // Hand-fragment into DataFirst(8 bytes) + Data(rest) to exercise reassembly even
        // though a real caps PDU fits one fragment.
        let mut first = Vec::new();
        first.push(dvc::CMD_DATA_FIRST << 4); // cbId=0, Sp=0 (1-byte length)
        first.push(7);
        first.push(caps.len() as u8);
        first.extend_from_slice(&caps[..8]);
        let mut rest = vec![dvc::CMD_DATA << 4, 7];
        rest.extend_from_slice(&caps[8..]);

        assert!(feed(&mut manager, &first).is_empty());
        let events = feed(&mut manager, &rest);
        assert_eq!(events, vec![DvcEvent::DisplayControlReady]);
        assert_eq!(manager.display_control().unwrap().1.max_num_monitors, 2);
    }

    #[test]
    fn svc_chunked_dvc_pdu_reassembles() {
        // One DVC PDU split across two SVC chunks (FIRST then LAST).
        let mut manager = Drdynvc::default();
        let pdu = caps_request();
        let (a, b) = pdu.split_at(3);
        let mut chunk1 = Vec::new();
        chunk1.extend_from_slice(&(pdu.len() as u32).to_le_bytes());
        chunk1.extend_from_slice(&svc::CHANNEL_FLAG_FIRST.to_le_bytes());
        chunk1.extend_from_slice(a);
        let mut chunk2 = Vec::new();
        chunk2.extend_from_slice(&(pdu.len() as u32).to_le_bytes());
        chunk2.extend_from_slice(&svc::CHANNEL_FLAG_LAST.to_le_bytes());
        chunk2.extend_from_slice(b);
        assert!(manager.on_svc_payload(&chunk1).unwrap().is_empty());
        let events = manager.on_svc_payload(&chunk2).unwrap();
        assert_eq!(events.len(), 1);
    }

    #[test]
    fn creates_past_the_open_channel_cap_are_refused() {
        let mut manager = Drdynvc::default();
        let cap = MAX_OPEN_CHANNELS_PER_PROCESSOR;
        for id in 0..cap {
            let events = feed(
                &mut manager,
                &create_request(id as u8, displaycontrol::CHANNEL_NAME),
            );
            assert_eq!(
                events[0],
                DvcEvent::Send(dvc::encode_create_response(id as u32, CREATION_STATUS_OK)),
                "create #{id} under the cap must be accepted"
            );
        }
        // One more fresh id is refused — the open list must not grow without bound (#86).
        let events = feed(
            &mut manager,
            &create_request(200, displaycontrol::CHANNEL_NAME),
        );
        assert_eq!(
            events,
            vec![DvcEvent::Send(dvc::encode_create_response(
                200,
                CREATION_STATUS_REFUSED
            ))]
        );
        // Re-creating an already-open id frees its slot first: still accepted at the cap.
        let events = feed(
            &mut manager,
            &create_request(0, displaycontrol::CHANNEL_NAME),
        );
        assert_eq!(
            events[0],
            DvcEvent::Send(dvc::encode_create_response(0, CREATION_STATUS_OK))
        );
    }

    #[test]
    fn a_cancel_reaches_the_host_while_many_webauthn_requests_wait() {
        const GET_ASSERTION: &[u8] = include_bytes!(
            "../../justrdp-pdu/tests/fixtures/webauthn/win11-get-assertion-request.bin"
        );
        const MAKE_CREDENTIAL: &[u8] = include_bytes!(
            "../../justrdp-pdu/tests/fixtures/webauthn/win11-make-credential-request.bin"
        );
        const CANCEL: &[u8] =
            include_bytes!("../../justrdp-pdu/tests/fixtures/webauthn/win11-cancel-request.bin");
        let mut manager = with_host_names(&[WEBAUTHN]);
        let mut webauthn = WebAuthnRedirection::new();
        let mut id = 0;
        let mut call = |message: &[u8]| {
            id += 1;
            feed(&mut manager, &create_request(id, WEBAUTHN));
            dvc::encode_data(id.into(), message)
                .unwrap()
                .iter()
                .flat_map(|pdu| feed(&mut manager, pdu))
                .flat_map(|event| match event {
                    DvcEvent::HostData { channel, data } => webauthn.process(channel, data),
                    other => panic!("{other:?}"),
                })
                .collect::<Vec<_>>()
        };

        for _ in 0..9 {
            let [WebAuthnEvent::Request { .. }] = call(GET_ASSERTION)[..] else {
                panic!("a sign-in did not reach the host");
            };
        }
        let [WebAuthnEvent::Request { channel: made, .. }] = call(MAKE_CREDENTIAL)[..] else {
            panic!("the registration did not reach the host");
        };
        assert!(matches!(
            call(CANCEL)[..],
            [
                WebAuthnEvent::Send { .. },
                WebAuthnEvent::Cancelled { channel }
            ] if channel == made
        ));
    }

    #[test]
    fn messages_in_reassembly_on_one_name_are_bounded_together() {
        const MIB: u32 = 1 << 20;
        let begin = |manager: &mut Drdynvc, id: u8, total: u32| {
            let mut pdu = vec![dvc::CMD_DATA_FIRST << 4 | 2 << 2, id];
            pdu.extend_from_slice(&total.to_le_bytes());
            pdu.push(0);
            manager.on_svc_payload(&svc_payloads(&pdu)[0])
        };
        let mut manager = with_host_names(&[WEBAUTHN, "Other"]);
        for id in 1..=5 {
            feed(&mut manager, &create_request(id, WEBAUTHN));
        }
        feed(&mut manager, &create_request(6, "Other"));

        for id in 1..=4 {
            assert_eq!(begin(&mut manager, id, 4 * MIB), Ok(Vec::new()));
        }
        assert_eq!(begin(&mut manager, 4, 4 * MIB), Ok(Vec::new()));
        assert_eq!(begin(&mut manager, 6, 4 * MIB), Ok(Vec::new()));
        assert!(matches!(
            begin(&mut manager, 5, 2),
            Err(DvcError::Transport(DecodeError::InvalidField {
                field: "DYNVC_DATA_FIRST.Length",
                ..
            }))
        ));
        feed(&mut manager, &dvc::encode_close(1));
        assert_eq!(begin(&mut manager, 5, 4 * MIB), Ok(Vec::new()));
    }

    #[test]
    fn close_tears_down_display_control() {
        let mut manager = Drdynvc::default();
        feed(
            &mut manager,
            &create_request(7, displaycontrol::CHANNEL_NAME),
        );
        for pdu in dvc::encode_data(7, &display_caps_pdu(1, 1024, 768)).unwrap() {
            feed(&mut manager, &pdu);
        }
        assert!(manager.display_control().is_some());
        feed(&mut manager, &dvc::encode_close(7));
        assert!(manager.display_control().is_none());

        // A re-created channel starts fresh: caps must arrive again before ready.
        let events = feed(
            &mut manager,
            &create_request(8, displaycontrol::CHANNEL_NAME),
        );
        assert_eq!(
            events,
            vec![DvcEvent::Send(dvc::encode_create_response(8, 0))]
        );
        assert!(manager.display_control().is_none());
        for pdu in dvc::encode_data(8, &display_caps_pdu(1, 800, 600)).unwrap() {
            feed(&mut manager, &pdu);
        }
        assert_eq!(manager.display_control().unwrap().0, 8);
    }

    /// A stub processor that speaks first: `start` returns a message larger than one DVC
    /// data PDU, exercising the manager's Send path (fragmentation included).
    struct ChattyProcessor;

    impl DvcProcessor for ChattyProcessor {
        fn channel_name(&self) -> &'static str {
            "justrdp::test::Chatty"
        }
        fn start(&mut self, _channel_id: u32) -> Vec<ProcessorOutput> {
            vec![ProcessorOutput::Send(vec![0xAB; dvc::MAX_DATA_CHUNK + 1])]
        }
        fn process(&mut self, _message: &[u8]) -> Result<Vec<ProcessorOutput>, DecodeError> {
            Ok(Vec::new())
        }
        fn close(&mut self) {}
    }

    #[test]
    fn processor_start_messages_are_sent_and_fragmented() {
        let mut manager = Drdynvc {
            processors: vec![Box::new(ChattyProcessor)],
            ..Drdynvc::default()
        };
        let events = feed(&mut manager, &create_request(5, "justrdp::test::Chatty"));
        // Create Response + DataFirst + Data (the start message spans two fragments).
        assert_eq!(events.len(), 3);
        assert_eq!(events[0], DvcEvent::Send(dvc::encode_create_response(5, 0)));
        let DvcEvent::Send(first) = &events[1] else {
            panic!("expected a DataFirst send");
        };
        assert!(matches!(
            DvcMessage::decode(first).unwrap(),
            DvcMessage::DataFirst { channel_id: 5, .. }
        ));
        let DvcEvent::Send(rest) = &events[2] else {
            panic!("expected a Data send");
        };
        assert!(matches!(
            DvcMessage::decode(rest).unwrap(),
            DvcMessage::Data { channel_id: 5, .. }
        ));
    }

    #[test]
    fn compressed_svc_chunk_is_a_typed_error() {
        let mut manager = Drdynvc::default();
        let mut payload = Vec::new();
        payload.extend_from_slice(&4u32.to_le_bytes());
        payload.extend_from_slice(
            &(svc::CHANNEL_FLAG_FIRST
                | svc::CHANNEL_FLAG_LAST
                | svc::CHANNEL_FLAG_PACKET_COMPRESSED)
                .to_le_bytes(),
        );
        payload.extend_from_slice(&[0; 4]);
        assert!(manager.on_svc_payload(&payload).is_err());
    }

    #[test]
    fn oversized_declared_lengths_are_rejected() {
        let mut manager = Drdynvc::default();
        // SVC message declaring 1 MiB.
        let mut payload = Vec::new();
        payload.extend_from_slice(&(1u32 << 20).to_le_bytes());
        payload.extend_from_slice(&svc::CHANNEL_FLAG_FIRST.to_le_bytes());
        payload.extend_from_slice(&[0; 8]);
        assert!(manager.on_svc_payload(&payload).is_err());

        // DataFirst declaring more than the DVC cap on the accepted channel.
        let mut manager = Drdynvc::default();
        feed(
            &mut manager,
            &create_request(7, displaycontrol::CHANNEL_NAME),
        );
        let mut pdu = Vec::new();
        pdu.push((dvc::CMD_DATA_FIRST << 4) | (2 << 2)); // cbId=0, Sp=2 (4-byte length)
        pdu.push(7);
        pdu.extend_from_slice(&(64u32 << 20).to_le_bytes());
        pdu.extend_from_slice(&[0; 4]);
        let mut failed = false;
        for payload in svc_payloads(&pdu) {
            if manager.on_svc_payload(&payload).is_err() {
                failed = true;
            }
        }
        assert!(failed, "oversized DataFirst length was accepted");
    }
}
