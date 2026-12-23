//! The MCS message channel (`[MS-RDPBCGR]` 2.2.1.3.7), whose PDUs open with a basic security
//! header, under TLS too, and are named by its flags. The connect and the session read it alike.

use std::borrow::Cow;

use justrdp_pdu::DecodeError;
use justrdp_pdu::autodetect::{
    AutoDetectRequest, BandwidthMeasureResults, BandwidthMeasureStart, BandwidthMeasureStop,
    NetworkCharacteristicsResult, RttMeasureRequest, RttMeasureResponse,
};
use justrdp_pdu::client_info::{
    BASIC_SECURITY_HEADER_LEN, SEC_AUTODETECT_REQ, SEC_AUTODETECT_RSP, SEC_HEARTBEAT,
    decode_basic_security_header, encode_basic_security_header,
};
use justrdp_pdu::cursor::ReadCursor;
use justrdp_pdu::heartbeat::Heartbeat;
use justrdp_pdu::mcs::encode_send_data_request_frame;
use justrdp_security::standard::{StandardSecurity, StandardSecurityError};

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum MessageChannelError {
    Decode(DecodeError),
    StandardSecurity(StandardSecurityError),
}

impl From<DecodeError> for MessageChannelError {
    fn from(error: DecodeError) -> Self {
        Self::Decode(error)
    }
}

/// What one server PDU asks for.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Received {
    /// Nothing: a PDU that needs no answer or that the core does not read.
    Nothing,
    /// This frame, sent now.
    Answer(Vec<u8>),
    /// The time from here on: a bandwidth measurement started, or started over.
    BandwidthMeasureStarted,
    /// The time since then, which [`bandwidth_answer`] takes.
    BandwidthMeasureStopped,
    /// Nothing: what the server states of the connection, for the host.
    NetworkCharacteristics(NetworkCharacteristicsResult),
    /// Nothing: the server is alive, for the host.
    Heartbeat(Heartbeat),
}

/// What a Bandwidth Measure Payload and a connect-time Stop count beside their payload (3.2.5.14).
const COUNTED_HEADER_LEN: usize = 8;

/// The bandwidth measurement the server runs (`[MS-RDPBCGR]` 3.2.5.14).
#[derive(Debug, Default)]
pub(crate) struct BandwidthMeter {
    running: Option<Measurement>,
    /// The results of a stopped measurement, whose `time_delta_ms` the adapter still owes.
    stopped: Option<BandwidthMeasureResults>,
}

#[derive(Debug, Default)]
struct Measurement {
    /// Started by a connect-time Start, which counts the Bandwidth Measure Payloads alone.
    payloads_only: bool,
    bytes: u32,
}

impl Measurement {
    fn add(&mut self, len: usize) {
        let len = u32::try_from(len).unwrap_or(u32::MAX);
        self.bytes = self.bytes.saturating_add(len);
    }
}

impl BandwidthMeter {
    /// A meter that, with `measuring`, starts in the middle of a measurement of every byte.
    pub(crate) fn new(measuring: bool) -> Self {
        Self {
            running: measuring.then(Measurement::default),
            stopped: None,
        }
    }

    /// Whether a measurement of every byte is running.
    pub(crate) fn is_measuring(&self) -> bool {
        self.running.as_ref().is_some_and(|m| !m.payloads_only)
    }

    /// Count `len` bytes received from the server: a whole frame, or what follows the security
    /// header of one that has it.
    pub(crate) fn received(&mut self, len: usize) {
        if let Some(running) = self.running.as_mut().filter(|m| !m.payloads_only) {
            running.add(len);
        }
    }

    /// Whether a measurement stopped and [`bandwidth_answer`] has not answered it.
    pub(crate) fn awaits_elapsed(&self) -> bool {
        self.stopped.is_some()
    }

    fn start(&mut self, start: BandwidthMeasureStart) {
        self.running = Some(Measurement {
            payloads_only: start.connect_time,
            bytes: 0,
        });
    }

    fn payload(&mut self, payload: &[u8]) {
        if let Some(running) = self.running.as_mut().filter(|m| m.payloads_only) {
            running.add(COUNTED_HEADER_LEN + payload.len());
        }
    }

    /// End the measurement, and say whether one was running.
    fn stop(&mut self, stop: BandwidthMeasureStop<'_>) -> bool {
        let running = self.running.take();
        let was_running = running.is_some();
        let mut measured = running.unwrap_or_default();
        if let Some(payload) = stop.payload {
            measured.add(COUNTED_HEADER_LEN + payload.len());
        }
        self.stopped = Some(BandwidthMeasureResults {
            sequence_number: stop.sequence_number,
            connect_time: stop.payload.is_some(),
            time_delta_ms: 0,
            byte_count: measured.bytes,
        });
        was_running
    }
}

/// Read one server PDU, whose answer `initiator` sends on `channel_id`.
pub(crate) fn receive(
    user_data: &[u8],
    initiator: u16,
    channel_id: u16,
    mut security: Option<&mut StandardSecurity>,
    bandwidth: &mut BandwidthMeter,
) -> Result<Received, MessageChannelError> {
    let (flags, body) = match security.as_deref_mut() {
        Some(security) => {
            let pdu = security
                .unprotect_slow_path(user_data)
                .map_err(MessageChannelError::StandardSecurity)?;
            (pdu.flags, Cow::Owned(pdu.payload))
        }
        None => {
            let mut cur = ReadCursor::new(user_data, "message channel pdu");
            let flags = decode_basic_security_header(&mut cur)?;
            (flags, Cow::Borrowed(cur.read_slice(cur.remaining())?))
        }
    };
    if flags & SEC_AUTODETECT_REQ == 0 {
        bandwidth.received(body.len());
        if flags & SEC_HEARTBEAT != 0 {
            let heartbeat = Heartbeat::decode(&mut ReadCursor::new(&body, "heartbeat"))?;
            tracing::trace!(
                target: "rdp_heartbeat",
                period_secs = heartbeat.period_secs,
                warning_count = heartbeat.warning_count,
                reconnect_count = heartbeat.reconnect_count,
                "Heartbeat"
            );
            return Ok(Received::Heartbeat(heartbeat));
        }
        tracing::debug!(target: "rdp_message_channel", flags, "message channel PDU ignored");
        return Ok(Received::Nothing);
    }
    let request = AutoDetectRequest::decode(&mut ReadCursor::new(&body, "auto-detect request"))?;
    if !matches!(request, AutoDetectRequest::BandwidthMeasureStop(_)) {
        bandwidth.received(body.len());
    }
    match request {
        AutoDetectRequest::RttMeasure(RttMeasureRequest {
            sequence_number, ..
        }) => {
            tracing::debug!(target: "rdp_autodetect", sequence_number, "RTT Measure Request answered");
            let response = RttMeasureResponse { sequence_number }.encode();
            Ok(Received::Answer(response_frame(
                &response, initiator, channel_id, security,
            )))
        }
        AutoDetectRequest::BandwidthMeasureStart(start) => {
            tracing::debug!(
                target: "rdp_autodetect",
                connect_time = start.connect_time,
                "Bandwidth Measure Start"
            );
            bandwidth.start(start);
            Ok(Received::BandwidthMeasureStarted)
        }
        AutoDetectRequest::BandwidthMeasurePayload(load) => {
            bandwidth.payload(load.payload);
            Ok(Received::Nothing)
        }
        AutoDetectRequest::BandwidthMeasureStop(stop) => {
            if bandwidth.stop(stop) {
                return Ok(Received::BandwidthMeasureStopped);
            }
            tracing::debug!(target: "rdp_autodetect", "Bandwidth Measure Stop without a Start");
            let answer = bandwidth_answer(bandwidth, 0, initiator, channel_id, security);
            Ok(answer.map_or(Received::Nothing, Received::Answer))
        }
        AutoDetectRequest::NetworkCharacteristicsResult(result) => {
            tracing::debug!(
                target: "rdp_autodetect",
                sequence_number = result.sequence_number,
                base_rtt_ms = result.base_rtt_ms,
                bandwidth_kbps = result.bandwidth_kbps,
                average_rtt_ms = result.average_rtt_ms,
                "Network Characteristics Result"
            );
            Ok(Received::NetworkCharacteristics(result))
        }
        AutoDetectRequest::Other {
            sequence_number,
            request_type,
        } => {
            tracing::debug!(
                target: "rdp_autodetect",
                sequence_number,
                request_type = format_args!("{request_type:#06x}"),
                "auto-detect request ignored"
            );
            Ok(Received::Nothing)
        }
    }
}

/// The Bandwidth Measure Results of a stopped measurement that took `elapsed_ms`, or `None` when
/// none waits. A `timeDelta` of 0 goes out as 1, since the server divides by it (3.3.5.14).
pub(crate) fn bandwidth_answer(
    bandwidth: &mut BandwidthMeter,
    elapsed_ms: u32,
    initiator: u16,
    channel_id: u16,
    security: Option<&mut StandardSecurity>,
) -> Option<Vec<u8>> {
    let results = BandwidthMeasureResults {
        time_delta_ms: elapsed_ms.max(1),
        ..bandwidth.stopped.take()?
    };
    tracing::debug!(
        target: "rdp_autodetect",
        sequence_number = results.sequence_number,
        connect_time = results.connect_time,
        time_delta_ms = results.time_delta_ms,
        byte_count = results.byte_count,
        "Bandwidth Measure Stop answered"
    );
    Some(response_frame(
        &results.encode(),
        initiator,
        channel_id,
        security,
    ))
}

fn response_frame(
    response: &[u8],
    initiator: u16,
    channel_id: u16,
    security: Option<&mut StandardSecurity>,
) -> Vec<u8> {
    let user_data = match security {
        Some(security) => security.protect_slow_path(SEC_AUTODETECT_RSP, response),
        None => {
            let mut out = Vec::with_capacity(BASIC_SECURITY_HEADER_LEN + response.len());
            encode_basic_security_header(&mut out, SEC_AUTODETECT_RSP);
            out.extend_from_slice(response);
            out
        }
    };
    encode_send_data_request_frame(initiator, channel_id, &user_data).expect(
        "an auto-detect response is at most 14 bytes, and the server assigned the user channel id, \
         decoded at or above the 1001 base",
    )
}

/// The server's RTT Measure Request with its security header, as captured from WS2019 but for the
/// sequence number and type (#770).
#[cfg(test)]
pub(crate) fn rtt_request(sequence_number: u8, request_type: [u8; 2]) -> [u8; 10] {
    bare_request(sequence_number, request_type)
}

/// A request that ends at its type, with its security header.
#[cfg(test)]
fn bare_request(sequence_number: u8, request_type: [u8; 2]) -> [u8; 10] {
    let [t0, t1] = request_type;
    [0x00, 0x10, 0, 0, 0x06, 0x00, sequence_number, 0, t0, t1]
}

/// A Bandwidth Measure Start with its security header, as captured from WS2019 (#770) but for the
/// type.
#[cfg(test)]
pub(crate) fn bandwidth_start(request_type: [u8; 2]) -> [u8; 10] {
    bare_request(0, request_type)
}

/// A Bandwidth Measure Payload of `len` bytes with its security header.
#[cfg(test)]
pub(crate) fn bandwidth_payload(len: u8) -> Vec<u8> {
    let mut out = vec![0x00, 0x10, 0, 0, 0x08, 0x00, 0, 0, 0x02, 0x00, len, 0];
    out.resize(out.len() + usize::from(len), 0xA5);
    out
}

/// The Bandwidth Measure Stop that follows the connect sequence, with its security header, as
/// captured from WS2019 (#770) but for the sequence number.
#[cfg(test)]
pub(crate) fn bandwidth_stop(sequence_number: u8) -> [u8; 10] {
    bare_request(sequence_number, [0x29, 0x04])
}

/// A connect-time Bandwidth Measure Stop carrying two bytes, with its security header.
#[cfg(test)]
pub(crate) fn bandwidth_stop_connect_time(sequence_number: u8) -> [u8; 14] {
    [
        0x00,
        0x10,
        0,
        0,
        0x08,
        0x00,
        sequence_number,
        0,
        0x2B,
        0x00,
        2,
        0,
        0xA5,
        0xA5,
    ]
}

/// The Bandwidth Measure Results (2.2.14.2.2) that answer a Stop.
#[cfg(test)]
pub(crate) fn bandwidth_results(
    sequence_number: u8,
    response_type: u8,
    time_delta_ms: u32,
    byte_count: u32,
) -> [u8; 14] {
    let [t0, t1, t2, t3] = time_delta_ms.to_le_bytes();
    let [b0, b1, b2, b3] = byte_count.to_le_bytes();
    [
        0x0E,
        0x01,
        sequence_number,
        0x00,
        response_type,
        0x00,
        t0,
        t1,
        t2,
        t3,
        b0,
        b1,
        b2,
        b3,
    ]
}

/// [`bandwidth_results`] as the client sends them under TLS: a Send Data Request on the message
/// channel and `SEC_AUTODETECT_RSP`.
#[cfg(test)]
pub(crate) fn bandwidth_results_frame(user: u16, channel_id: u16, results: [u8; 14]) -> Vec<u8> {
    answer_frame(user, channel_id, &results)
}

#[cfg(test)]
fn answer_frame(user: u16, channel_id: u16, response: &[u8]) -> Vec<u8> {
    let len = response.len() as u8;
    let [u0, u1] = (user - 1001).to_be_bytes();
    let [c0, c1] = channel_id.to_be_bytes();
    let tpkt_and_x224 = [0x03, 0x00, 0x00, 0x12 + len, 0x02, 0xF0, 0x80];
    let send_data_request = [0x64, u0, u1, c0, c1, 0x70, 0x04 + len];
    let security_header = [0x00, 0x20, 0x00, 0x00];
    [
        &tpkt_and_x224[..],
        &send_data_request,
        &security_header,
        response,
    ]
    .concat()
}

/// The three forms of the Network Characteristics Result (`[MS-RDPBCGR]` 2.2.14.1.5) with their
/// security headers, 0x0840, 0x0880 and 0x08C0, and what each says. The last is the first one
/// WS2019 sends (#771).
#[cfg(test)]
pub(crate) fn characteristics_results() -> [(Vec<u8>, NetworkCharacteristicsResult); 3] {
    [
        (
            vec![
                0x00, 0x10, 0, 0, 0x0E, 0x00, 2, 0, 0x40, 0x08, 3, 0, 0, 0, 7, 1, 0, 0,
            ],
            NetworkCharacteristicsResult {
                sequence_number: 2,
                base_rtt_ms: Some(3),
                bandwidth_kbps: None,
                average_rtt_ms: 263,
            },
        ),
        (
            vec![
                0x00, 0x10, 0, 0, 0x0E, 0x00, 5, 0, 0x80, 0x08, 0x1C, 0x14, 0, 0, 9, 0, 0, 0,
            ],
            NetworkCharacteristicsResult {
                sequence_number: 5,
                base_rtt_ms: None,
                bandwidth_kbps: Some(5148),
                average_rtt_ms: 9,
            },
        ),
        (
            vec![
                0x00, 0x10, 0, 0, 0x12, 0x00, 0, 0, 0xC0, 0x08, 0x90, 0x01, 0, 0, 0x00, 0x02, 0, 0,
                0x90, 0x01, 0, 0,
            ],
            NetworkCharacteristicsResult {
                sequence_number: 0,
                base_rtt_ms: Some(400),
                bandwidth_kbps: Some(512),
                average_rtt_ms: 400,
            },
        ),
    ]
}

/// A Heartbeat PDU with its security header (`[MS-RDPBCGR]` 2.2.16.1).
#[cfg(test)]
pub(crate) fn heartbeat(period_secs: u8, warning_count: u8, reconnect_count: u8) -> [u8; 8] {
    [
        0x00,
        0x40,
        0,
        0,
        0,
        period_secs,
        warning_count,
        reconnect_count,
    ]
}

/// An Initiate Multitransport Request (2.2.15.1) with its security header, its fields zero.
#[cfg(test)]
pub(crate) fn multitransport_request() -> Vec<u8> {
    [&[0x02, 0, 0, 0][..], &[0; 24]].concat()
}

/// The answer to an RTT Measure Request as FreeRDP 3.33.1 sent it to WS2019 (#770), but for the
/// user, the channel and the sequence number: a Send Data Request on the message channel,
/// `SEC_AUTODETECT_RSP`, and the RTT Measure Response.
#[cfg(test)]
pub(crate) fn rtt_answer_frame(user: u16, channel_id: u16, sequence_number: u8) -> Vec<u8> {
    answer_frame(
        user,
        channel_id,
        &[0x06, 0x01, sequence_number, 0x00, 0x00, 0x00],
    )
}

/// A cut security header, a cut request, an RTT Measure Request whose `headerLength` is not 6, a
/// Network Characteristics Result without its average RTT and a Heartbeat without its last count,
/// each with the error it decodes to.
#[cfg(test)]
pub(crate) fn malformed_pdus() -> [(&'static [u8], DecodeError); 5] {
    [
        (
            &[0x00, 0x40, 0, 0, 0, 1, 8],
            DecodeError::NotEnoughBytes {
                context: "heartbeat",
                needed: 1,
                got: 0,
            },
        ),
        (
            &[0x00, 0x10, 0],
            DecodeError::NotEnoughBytes {
                context: "message channel pdu",
                needed: 2,
                got: 1,
            },
        ),
        (
            &[0x00, 0x10, 0, 0, 0x06, 0x00, 1, 0, 0x01],
            DecodeError::NotEnoughBytes {
                context: "auto-detect request",
                needed: 2,
                got: 1,
            },
        ),
        (
            &[0x00, 0x10, 0, 0, 0x08, 0x00, 1, 0, 0x01, 0x00],
            DecodeError::InvalidField {
                field: "headerLength",
                reason: "not the length of the auto-detect PDU's type",
            },
        ),
        (
            &[0x00, 0x10, 0, 0, 0x0E, 0x00, 1, 0, 0x40, 0x08, 3, 0, 0, 0],
            DecodeError::NotEnoughBytes {
                context: "auto-detect request",
                needed: 4,
                got: 0,
            },
        ),
    ]
}
