//! Graphics Pipeline Extension PDUs (MS-RDPEGFX) — the EGFX dynamic channel's payload
//! format, carried over the `Microsoft::Windows::RDS::Graphics` DVC. **Server→client** bytes
//! are wrapped in RDP_SEGMENTED_DATA + RDP8 bulk encoding (zgfx, MS-RDPEGFX 3.1.9.1) — the
//! *decompression* is a codec concern (`justrdp-codecs`); **client→server** PDUs go raw
//! (segment-wrapping them gets the connection reset — real-VM-proven, slice-9). This module
//! owns the pure PDU layer plus the uncompressed segment encoder test harnesses use to build
//! server-side messages.
//!
//! One decompressed blob can carry several PDUs back to back; [`decode_all`] walks the
//! `RDPGFX_HEADER` chain. The client speaks first on this channel: a Caps Advertise right
//! after the DVC opens; the server answers with Caps Confirm and then drives the surface
//! model (create/map/draw/cache ops bracketed by Start/End Frame).
//!
//! [`decode_all`] reads what a server sends and [`decode_client_all`] what a client sends. The
//! `encode_*` functions named for server PDUs write what a host's in-process test server sends
//! (ADR-0021 Amendment); it wraps them with [`wrap_uncompressed`].

use crate::cursor::ReadCursor;
use crate::error::{DecodeError, EncodeError, u16_length, u32_length};
use crate::gcc::{self, MonitorDef};

/// The dynamic channel name the server uses in its drdynvc Create Request.
pub const CHANNEL_NAME: &str = "Microsoft::Windows::RDS::Graphics";

/// `RDPGFX_CMDID_WIRETOSURFACE_1` — bitmap data for a surface, codec per `codecId`.
pub const CMDID_WIRE_TO_SURFACE_1: u16 = 0x0001;
/// `RDPGFX_CMDID_WIRETOSURFACE_2` — progressive bitmap data (context-keyed).
pub const CMDID_WIRE_TO_SURFACE_2: u16 = 0x0002;
/// `RDPGFX_CMDID_DELETEENCODINGCONTEXT`.
pub const CMDID_DELETE_ENCODING_CONTEXT: u16 = 0x0003;
/// `RDPGFX_CMDID_SOLIDFILL`.
pub const CMDID_SOLID_FILL: u16 = 0x0004;
/// `RDPGFX_CMDID_SURFACETOSURFACE`.
pub const CMDID_SURFACE_TO_SURFACE: u16 = 0x0005;
/// `RDPGFX_CMDID_SURFACETOCACHE`.
pub const CMDID_SURFACE_TO_CACHE: u16 = 0x0006;
/// `RDPGFX_CMDID_CACHETOSURFACE`.
pub const CMDID_CACHE_TO_SURFACE: u16 = 0x0007;
/// `RDPGFX_CMDID_EVICTCACHEENTRY`.
pub const CMDID_EVICT_CACHE_ENTRY: u16 = 0x0008;
/// `RDPGFX_CMDID_CREATESURFACE`.
pub const CMDID_CREATE_SURFACE: u16 = 0x0009;
/// `RDPGFX_CMDID_DELETESURFACE`.
pub const CMDID_DELETE_SURFACE: u16 = 0x000A;
/// `RDPGFX_CMDID_STARTFRAME`.
pub const CMDID_START_FRAME: u16 = 0x000B;
/// `RDPGFX_CMDID_ENDFRAME`.
pub const CMDID_END_FRAME: u16 = 0x000C;
/// `RDPGFX_CMDID_FRAMEACKNOWLEDGE` (client→server).
pub const CMDID_FRAME_ACKNOWLEDGE: u16 = 0x000D;
/// `RDPGFX_CMDID_RESETGRAPHICS`.
pub const CMDID_RESET_GRAPHICS: u16 = 0x000E;
/// `RDPGFX_CMDID_MAPSURFACETOOUTPUT`.
pub const CMDID_MAP_SURFACE_TO_OUTPUT: u16 = 0x000F;
/// `RDPGFX_CMDID_CAPSADVERTISE` (client→server).
pub const CMDID_CAPS_ADVERTISE: u16 = 0x0012;
/// `RDPGFX_CMDID_CAPSCONFIRM`.
pub const CMDID_CAPS_CONFIRM: u16 = 0x0013;

/// `RDPGFX_CAPVERSION_8` — the RemoteFX / Progressive / ClearCodec / Planar era baseline.
pub const CAPVERSION_8: u32 = 0x0008_0004;
/// `RDPGFX_CAPVERSION_81` — adds optional AVC420 (gated by [`CAPS_FLAG_AVC420_ENABLED`],
/// which justrdp does not set — no H.264 decoder).
pub const CAPVERSION_8_1: u32 = 0x0008_0105;
/// `RDPGFX_CAPVERSION_10` — the modern baseline; AVC is on by default and disabled via
/// [`CAPS_FLAG_AVC_DISABLED`].
pub const CAPVERSION_10: u32 = 0x000A_0002;
/// `RDPGFX_CAPVERSION_101` (2.2.3.4). Its capsData is **sixteen `reserved` bytes that MUST
/// be zero**, not a flags word — the one capset in 2.2.3 shaped differently, which is why
/// [`CapSet`] is an enum rather than a `(version, flags)` pair. **Declared, never advertised**:
/// 1.7 has it imply AVC/H.264 in YUV444v2 mode, with no `AVC_DISABLED` to decline it.
pub const CAPVERSION_101: u32 = 0x000A_0100;
/// `RDPGFX_CAPVERSION_102` (2.2.3.5).
pub const CAPVERSION_102: u32 = 0x000A_0200;
/// `RDPGFX_CAPVERSION_103` (2.2.3.6).
pub const CAPVERSION_103: u32 = 0x000A_0301;
/// `RDPGFX_CAPVERSION_104` (2.2.3.7) — the newest version justrdp advertises. Everything
/// above it obliges a scaled map-surface this client does not implement (1.5.1).
pub const CAPVERSION_104: u32 = 0x000A_0400;
/// `RDPGFX_CAPVERSION_105` (2.2.3.8). **Declared, never advertised** — 1.5.1 makes it a MUST
/// to process `RDPGFX_MAP_SURFACE_TO_SCALED_OUTPUT_PDU`, and there is no flag to decline it.
/// It is declared because 3.3.5.19 requires ignoring a confirmed capset that is *not*
/// specified in 2.2.3, which needs the full set to be nameable.
pub const CAPVERSION_105: u32 = 0x000A_0502;
/// `RDPGFX_CAPVERSION_106` (2.2.3.9). Declared, never advertised, same reason as
/// [`CAPVERSION_105`] — a real WS2019 server confirms this one when it is offered and then
/// sends the scaled map-surface command, painting nothing.
pub const CAPVERSION_106: u32 = 0x000A_0600;
/// The value 2.2.3.9 carried before the 180912 errata; the published text now reads
/// [`CAPVERSION_106`]. Kept nameable because a server built against the old text may send
/// it, and 3.3.5.19's ignore rule has to be able to recognise it either way.
pub const CAPVERSION_106_ERR: u32 = 0x000A_0601;
/// `RDPGFX_CAPVERSION_107` (2.2.3.10). Declared, never advertised: it *can* decline the
/// obligation with [`CAPS_FLAG_SCALEDMAP_DISABLE`], and nothing measured shows this server
/// selecting it — offered alongside 104 it chose 104.
pub const CAPVERSION_107: u32 = 0x000A_0701;

/// `RDPGFX_CAPS_FLAG_THINCLIENT` (8, 8.1 — 2.2.3.1, 2.2.3.2): a 16 MB bitmap cache, and RemoteFX
/// in place of RemoteFX Progressive.
pub const CAPS_FLAG_THINCLIENT: u32 = 0x0000_0001;
/// `RDPGFX_CAPS_FLAG_SMALL_CACHE` (8, 8.1, 10, 10.2, 10.4–10.7): a 16 MB bitmap cache.
pub const CAPS_FLAG_SMALL_CACHE: u32 = 0x0000_0002;
/// `RDPGFX_CAPS_FLAG_AVC420_ENABLED` (8.1): the client can decode AVC420. justrdp does not
/// set it.
pub const CAPS_FLAG_AVC420_ENABLED: u32 = 0x0000_0010;
/// `RDPGFX_CAPS_FLAG_AVC_DISABLED` (10+): the server MUST NOT use AVC — set by justrdp on
/// every 10.x capset until an H.264 decoder exists.
pub const CAPS_FLAG_AVC_DISABLED: u32 = 0x0000_0020;
/// `RDPGFX_CAPS_FLAG_SCALEDMAP_DISABLE` (10.7+, 2.2.3.10): the scaled map-surface PDUs are
/// not supported. The only opt-out 2.2.3 offers for 1.5.1's scaling obligation — 105 and 106
/// have none, which is what makes them unadvertisable here.
pub const CAPS_FLAG_SCALEDMAP_DISABLE: u32 = 0x0000_0080;

/// `RDPGFX_CODECID_UNCOMPRESSED` (WireToSurface1).
pub const CODECID_UNCOMPRESSED: u16 = 0x0000;
/// `RDPGFX_CODECID_CAVIDEO` — RemoteFX, non-progressive (WireToSurface1).
pub const CODECID_CAVIDEO: u16 = 0x0003;
/// `RDPGFX_CODECID_CLEARCODEC` (WireToSurface1).
pub const CODECID_CLEARCODEC: u16 = 0x0008;
/// `RDPGFX_CODECID_CAPROGRESSIVE` — RemoteFX Progressive (WireToSurface2).
pub const CODECID_CAPROGRESSIVE: u16 = 0x0009;
/// `RDPGFX_CODECID_PLANAR` — RDP6 planar (WireToSurface1).
pub const CODECID_PLANAR: u16 = 0x000A;
/// `RDPGFX_CODECID_AVC420` — H.264 in an [`Avc420BitmapStream`] (WireToSurface1).
pub const CODECID_AVC420: u16 = 0x000B;
/// `RDPGFX_CODECID_ALPHA` (WireToSurface1).
pub const CODECID_ALPHA: u16 = 0x000C;

/// `PIXEL_FORMAT_XRGB_8888` — 32bpp, BGRX byte order in memory, alpha ignored.
pub const PIXEL_FORMAT_XRGB_8888: u8 = 0x20;
/// `PIXEL_FORMAT_ARGB_8888` — 32bpp, BGRA byte order in memory.
pub const PIXEL_FORMAT_ARGB_8888: u8 = 0x21;

/// `QUEUE_DEPTH_UNAVAILABLE` in the Frame Acknowledge PDU.
pub const QUEUE_DEPTH_UNAVAILABLE: u32 = 0x0000_0000;

/// An inclusive-left, **exclusive**-right/bottom rectangle (`RDPGFX_RECT16`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rect16 {
    /// Left edge (inclusive).
    pub left: u16,
    /// Top edge (inclusive).
    pub top: u16,
    /// Right edge (exclusive).
    pub right: u16,
    /// Bottom edge (exclusive).
    pub bottom: u16,
}

impl Rect16 {
    fn decode(cur: &mut ReadCursor<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            left: cur.read_u16_le()?,
            top: cur.read_u16_le()?,
            right: cur.read_u16_le()?,
            bottom: cur.read_u16_le()?,
        })
    }

    fn write(&self, out: &mut Vec<u8>) {
        for edge in [self.left, self.top, self.right, self.bottom] {
            out.extend_from_slice(&edge.to_le_bytes());
        }
    }

    /// Width in pixels (0 if degenerate).
    pub fn width(&self) -> u16 {
        self.right.saturating_sub(self.left)
    }

    /// Height in pixels (0 if degenerate).
    pub fn height(&self) -> u16 {
        self.bottom.saturating_sub(self.top)
    }
}

/// A signed point (`RDPGFX_POINT16`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Point16 {
    /// X coordinate.
    pub x: i16,
    /// Y coordinate.
    pub y: i16,
}

impl Point16 {
    fn decode(cur: &mut ReadCursor<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            x: cur.read_u16_le()? as i16,
            y: cur.read_u16_le()? as i16,
        })
    }
}

/// One server→client EGFX PDU (plus [`EgfxPdu::Unknown`] for everything justrdp does not
/// consume — well-formed-but-unknown is skipped upstream, never fatal).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EgfxPdu<'a> {
    /// The server's answer to the Caps Advertise: the one version it chose.
    CapsConfirm {
        /// The confirmed capability version (e.g. [`CAPVERSION_8`]).
        version: u32,
        /// The confirmed capability flags.
        flags: u32,
    },
    /// Reset the graphics output: new output size (surfaces survive, mappings reset).
    ResetGraphics {
        /// New output width in pixels.
        width: u32,
        /// New output height in pixels.
        height: u32,
        /// `monitorDefArray`: the session's monitors on the server, at most
        /// [`RESET_GRAPHICS_MAX_MONITORS`].
        monitors: Vec<MonitorDef>,
    },
    /// Create an off-screen surface.
    CreateSurface {
        /// The new surface's ID.
        surface_id: u16,
        /// Surface width in pixels.
        width: u16,
        /// Surface height in pixels.
        height: u16,
        /// [`PIXEL_FORMAT_XRGB_8888`] or [`PIXEL_FORMAT_ARGB_8888`].
        pixel_format: u8,
    },
    /// Delete a surface.
    DeleteSurface {
        /// The surface to delete.
        surface_id: u16,
    },
    /// Map a surface's origin to a position in the output (screen) space.
    MapSurfaceToOutput {
        /// The surface being mapped.
        surface_id: u16,
        /// Output-space X of the surface's (0,0).
        origin_x: u32,
        /// Output-space Y of the surface's (0,0).
        origin_y: u32,
    },
    /// A logical frame begins; draw operations until the matching End Frame belong to it.
    StartFrame {
        /// The frame ID to acknowledge later.
        frame_id: u32,
    },
    /// The logical frame is complete; the client acknowledges it.
    EndFrame {
        /// The frame ID from the matching Start Frame.
        frame_id: u32,
    },
    /// Codec-compressed bitmap data targeting a surface rectangle.
    WireToSurface1 {
        /// The destination surface.
        surface_id: u16,
        /// `CODECID_*` (uncompressed / CAVIDEO / ClearCodec / planar / alpha).
        codec_id: u16,
        /// The payload's pixel format.
        pixel_format: u8,
        /// The destination rectangle in surface space.
        dest_rect: Rect16,
        /// The codec bitstream.
        data: &'a [u8],
    },
    /// Progressive bitmap data targeting a surface (tile grid is surface-absolute).
    WireToSurface2 {
        /// The destination surface.
        surface_id: u16,
        /// `CODECID_CAPROGRESSIVE`.
        codec_id: u16,
        /// The progressive codec context (per-context tile state).
        codec_context_id: u32,
        /// The payload's pixel format.
        pixel_format: u8,
        /// The progressive block stream.
        data: &'a [u8],
    },
    /// Free a progressive codec context.
    DeleteEncodingContext {
        /// The surface the context belonged to.
        surface_id: u16,
        /// The context to free.
        codec_context_id: u32,
    },
    /// Fill rectangles of a surface with one color.
    SolidFill {
        /// The destination surface.
        surface_id: u16,
        /// Fill color, wire order B, G, R, XA.
        color_bgrx: [u8; 4],
        /// The rectangles to fill (surface space).
        rects: Vec<Rect16>,
    },
    /// Copy a surface rectangle onto (possibly several) destinations.
    SurfaceToSurface {
        /// Source surface.
        src_surface_id: u16,
        /// Destination surface (may equal the source).
        dest_surface_id: u16,
        /// Source rectangle.
        src_rect: Rect16,
        /// Destination top-left corners, one copy each.
        dest_points: Vec<Point16>,
    },
    /// Store a surface rectangle in a bitmap-cache slot.
    SurfaceToCache {
        /// Source surface.
        surface_id: u16,
        /// Opaque cache key (persistent-cache concerns; stored verbatim).
        cache_key: u64,
        /// The destination cache slot.
        cache_slot: u16,
        /// Source rectangle.
        src_rect: Rect16,
    },
    /// Paste a cache slot onto (possibly several) surface positions.
    CacheToSurface {
        /// The source cache slot.
        cache_slot: u16,
        /// Destination surface.
        surface_id: u16,
        /// Destination top-left corners, one paste each.
        dest_points: Vec<Point16>,
    },
    /// Free a cache slot.
    EvictCacheEntry {
        /// The slot to free.
        cache_slot: u16,
    },
    /// A command justrdp does not consume (caps-gated AVC, window mapping, QoE, …).
    Unknown {
        /// The header's `cmdId`.
        cmd_id: u16,
    },
}

/// Decode every PDU in one decompressed EGFX blob (the `RDPGFX_HEADER` chain).
pub fn decode_all(blob: &[u8]) -> Result<Vec<EgfxPdu<'_>>, DecodeError> {
    walk(blob, decode_body)
}

/// Decode the first PDU of a non-empty `RDPGFX_HEADER` chain, and its `pduLength`.
pub fn decode_first(blob: &[u8]) -> Result<(EgfxPdu<'_>, usize), DecodeError> {
    let (cmd_id, body, pdu_length) = split_first(blob)?;
    Ok((decode_body(cmd_id, body)?, pdu_length))
}

/// Decode every PDU in one EGFX message a client sent (the `RDPGFX_HEADER` chain, unsegmented),
/// for a host's test server (ADR-0021 Amendment).
pub fn decode_client_all(message: &[u8]) -> Result<Vec<EgfxClientPdu>, DecodeError> {
    walk(message, decode_client_body)
}

fn split_first(blob: &[u8]) -> Result<(u16, &[u8], usize), DecodeError> {
    let mut cur = ReadCursor::new(blob, "RDPGFX_HEADER");
    let cmd_id = cur.read_u16_le()?;
    let _flags = cur.read_u16_le()?;
    let pdu_length = cur.read_u32_le()? as usize;
    if pdu_length < 8 || pdu_length > blob.len() {
        return Err(DecodeError::InvalidField {
            field: "RDPGFX_HEADER.pduLength",
            reason: "length does not cover the header or exceeds the blob",
        });
    }
    Ok((cmd_id, &blob[8..pdu_length], pdu_length))
}

fn walk<'a, T>(
    blob: &'a [u8],
    decode: fn(u16, &'a [u8]) -> Result<T, DecodeError>,
) -> Result<Vec<T>, DecodeError> {
    let mut pdus = Vec::new();
    let mut rest = blob;
    while !rest.is_empty() {
        let (cmd_id, body, length) = split_first(rest)?;
        pdus.push(decode(cmd_id, body)?);
        rest = &rest[length..];
    }
    Ok(pdus)
}

/// One client→server EGFX PDU, for a host's test server (ADR-0021 Amendment).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EgfxClientPdu {
    /// The client's Caps Advertise (2.2.2.18): its capability sets, in preference order, each
    /// read as [`CapSet`] says.
    CapsAdvertise(Vec<CapSet>),
    /// The client's Frame Acknowledge (2.2.2.13).
    FrameAcknowledge {
        /// `queueDepth`: [`QUEUE_DEPTH_UNAVAILABLE`], a byte count, or
        /// `SUSPEND_FRAME_ACKNOWLEDGEMENT` (`0xFFFFFFFF`).
        queue_depth: u32,
        /// The frame acknowledged, from its Start Frame.
        frame_id: u32,
        /// `totalFramesDecoded`.
        total_frames_decoded: u32,
    },
    /// A command this decoder does not read (QoE frame acknowledge, cache import offer, …).
    Unknown {
        /// The header's `cmdId`.
        cmd_id: u16,
    },
}

fn decode_client_body(cmd_id: u16, body: &[u8]) -> Result<EgfxClientPdu, DecodeError> {
    let mut cur = ReadCursor::new(body, "RDPGFX client pdu body");
    Ok(match cmd_id {
        CMDID_CAPS_ADVERTISE => {
            let count = usize::from(cur.read_u16_le()?);
            let mut capsets = Vec::with_capacity(count.min(cur.remaining() / 12));
            for _ in 0..count {
                if let Some(capset) = CapSet::decode(&mut cur)? {
                    capsets.push(capset);
                }
            }
            EgfxClientPdu::CapsAdvertise(capsets)
        }
        CMDID_FRAME_ACKNOWLEDGE => EgfxClientPdu::FrameAcknowledge {
            queue_depth: cur.read_u32_le()?,
            frame_id: cur.read_u32_le()?,
            total_frames_decoded: cur.read_u32_le()?,
        },
        cmd_id => EgfxClientPdu::Unknown { cmd_id },
    })
}

fn decode_body(cmd_id: u16, body: &[u8]) -> Result<EgfxPdu<'_>, DecodeError> {
    let mut cur = ReadCursor::new(body, "RDPGFX pdu body");
    Ok(match cmd_id {
        CMDID_CAPS_CONFIRM => {
            let version = cur.read_u32_le()?;
            let caps_data_length = cur.read_u32_le()?;
            let flags = if caps_data_length >= 4 {
                cur.read_u32_le()?
            } else {
                0
            };
            EgfxPdu::CapsConfirm { version, flags }
        }
        CMDID_RESET_GRAPHICS => {
            let width = cur.read_u32_le()?;
            let height = cur.read_u32_le()?;
            EgfxPdu::ResetGraphics {
                width,
                height,
                monitors: {
                    let count = gcc::read_monitor_count(
                        &mut cur,
                        "RDPGFX_RESET_GRAPHICS_PDU.monitorCount",
                    )?;
                    gcc::read_monitor_defs(&mut cur, count)?
                },
            }
        }
        CMDID_CREATE_SURFACE => EgfxPdu::CreateSurface {
            surface_id: cur.read_u16_le()?,
            width: cur.read_u16_le()?,
            height: cur.read_u16_le()?,
            pixel_format: cur.read_u8()?,
        },
        CMDID_DELETE_SURFACE => EgfxPdu::DeleteSurface {
            surface_id: cur.read_u16_le()?,
        },
        CMDID_MAP_SURFACE_TO_OUTPUT => {
            let surface_id = cur.read_u16_le()?;
            cur.read_u16_le()?; // reserved
            EgfxPdu::MapSurfaceToOutput {
                surface_id,
                origin_x: cur.read_u32_le()?,
                origin_y: cur.read_u32_le()?,
            }
        }
        CMDID_START_FRAME => {
            cur.read_u32_le()?; // timestamp
            EgfxPdu::StartFrame {
                frame_id: cur.read_u32_le()?,
            }
        }
        CMDID_END_FRAME => EgfxPdu::EndFrame {
            frame_id: cur.read_u32_le()?,
        },
        CMDID_WIRE_TO_SURFACE_1 => {
            let surface_id = cur.read_u16_le()?;
            let codec_id = cur.read_u16_le()?;
            let pixel_format = cur.read_u8()?;
            let dest_rect = Rect16::decode(&mut cur)?;
            let data_length = cur.read_u32_le()? as usize;
            let data = cur.read_slice(data_length)?;
            EgfxPdu::WireToSurface1 {
                surface_id,
                codec_id,
                pixel_format,
                dest_rect,
                data,
            }
        }
        CMDID_WIRE_TO_SURFACE_2 => {
            let surface_id = cur.read_u16_le()?;
            let codec_id = cur.read_u16_le()?;
            let codec_context_id = cur.read_u32_le()?;
            let pixel_format = cur.read_u8()?;
            // `bitmapDataLength` sits between `pixelFormat` and `bitmapData`, exactly as it
            // does in WireToSurface1 above. Slicing by `remaining()` instead handed the four
            // length bytes to the codec as the head of its stream, which silently disabled
            // the whole Progressive path against a real server (#193).
            let data_length = cur.read_u32_le()? as usize;
            let data = cur.read_slice(data_length)?;
            EgfxPdu::WireToSurface2 {
                surface_id,
                codec_id,
                codec_context_id,
                pixel_format,
                data,
            }
        }
        CMDID_DELETE_ENCODING_CONTEXT => EgfxPdu::DeleteEncodingContext {
            surface_id: cur.read_u16_le()?,
            codec_context_id: cur.read_u32_le()?,
        },
        CMDID_SOLID_FILL => {
            let surface_id = cur.read_u16_le()?;
            let mut color_bgrx = [0u8; 4];
            color_bgrx.copy_from_slice(cur.read_slice(4)?);
            let count = usize::from(cur.read_u16_le()?);
            // A **reservation** cap, not a count cap — the loop below still runs `count`
            // times, and #268's body was written reading this as the latter. Nothing here
            // bounds the work: an entry is 8 bytes on the wire and can name a whole surface.
            // The work bound is `justrdp::egfx`'s per-frame paint budget (#268), not this.
            let mut rects = Vec::with_capacity(count.min(1024));
            for _ in 0..count {
                rects.push(Rect16::decode(&mut cur)?);
            }
            EgfxPdu::SolidFill {
                surface_id,
                color_bgrx,
                rects,
            }
        }
        CMDID_SURFACE_TO_SURFACE => {
            let src_surface_id = cur.read_u16_le()?;
            let dest_surface_id = cur.read_u16_le()?;
            let src_rect = Rect16::decode(&mut cur)?;
            let count = usize::from(cur.read_u16_le()?);
            // Reservation cap, not a count cap; see the `CMDID_SOLID_FILL` arm above. A
            // destination point is 4 bytes and its cost is a bitmap chosen in another PDU.
            let mut dest_points = Vec::with_capacity(count.min(1024));
            for _ in 0..count {
                dest_points.push(Point16::decode(&mut cur)?);
            }
            EgfxPdu::SurfaceToSurface {
                src_surface_id,
                dest_surface_id,
                src_rect,
                dest_points,
            }
        }
        CMDID_SURFACE_TO_CACHE => {
            let surface_id = cur.read_u16_le()?;
            let cache_key = u64::from(cur.read_u32_le()?) | (u64::from(cur.read_u32_le()?) << 32);
            let cache_slot = cur.read_u16_le()?;
            let src_rect = Rect16::decode(&mut cur)?;
            EgfxPdu::SurfaceToCache {
                surface_id,
                cache_key,
                cache_slot,
                src_rect,
            }
        }
        CMDID_CACHE_TO_SURFACE => {
            let cache_slot = cur.read_u16_le()?;
            let surface_id = cur.read_u16_le()?;
            let count = usize::from(cur.read_u16_le()?);
            // Reservation cap, not a count cap; see the `CMDID_SOLID_FILL` arm above. A
            // destination point is 4 bytes and its cost is a bitmap chosen in another PDU.
            let mut dest_points = Vec::with_capacity(count.min(1024));
            for _ in 0..count {
                dest_points.push(Point16::decode(&mut cur)?);
            }
            EgfxPdu::CacheToSurface {
                cache_slot,
                surface_id,
                dest_points,
            }
        }
        CMDID_EVICT_CACHE_ENTRY => EgfxPdu::EvictCacheEntry {
            cache_slot: cur.read_u16_le()?,
        },
        cmd_id => EgfxPdu::Unknown { cmd_id },
    })
}

fn header(cmd_id: u16, pdu_length: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(pdu_length as usize);
    out.extend_from_slice(&cmd_id.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&pdu_length.to_le_bytes());
    out
}

fn pdu_length(body_len: usize) -> Result<u32, EncodeError> {
    u32::try_from(body_len as u64 + 8).map_err(|_| EncodeError::TooLong {
        field: "RDPGFX_HEADER.pduLength",
        len: body_len.saturating_add(8),
        max: u32::MAX as usize,
    })
}

/// One capability set in a Caps Advertise, shaped by its **version** rather than by the
/// caller.
///
/// Every capset in `[MS-RDPEGFX]` 2.2.3 carries a four-byte `flags` word except
/// [`CAPVERSION_101`], whose 2.2.3.4 payload is *sixteen `reserved` bytes that MUST be set to
/// zero*. A `(version, flags)` pair cannot express that difference, so a caller could hand
/// 101 a non-zero flag and emit a MUST violation with nothing to stop it. Making the payload
/// the variant removes the case for [`CapSet::Version101`]. `Flags` can still be built with
/// version [`CAPVERSION_101`], so [`encode_caps_advertise`] and [`encode_caps_confirm`] refuse
/// that value with [`EncodeError::InvalidField`] rather than write a four-byte 10.1 capset.
///
/// [`decode_client_all`] reads a capset by its version the same way: 10.1 must carry sixteen
/// bytes and every other version 2.2.3 lists four, or the Caps Advertise is refused, and a capset
/// whose version 2.2.3 does not list is skipped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapSet {
    /// A capset whose `capsData` is the four-byte `flags` word (2.2.3.1-.3, .5-.10).
    Flags {
        /// One of the `CAPVERSION_*` constants.
        version: u32,
        /// The `flags` word for that version.
        flags: u32,
    },
    /// `RDPGFX_CAPSET_VERSION101` (2.2.3.4) — sixteen reserved bytes, all zero. It carries no
    /// version field of its own because there is exactly one version with this shape.
    Version101,
}

impl CapSet {
    /// The `version` field this capset writes.
    pub fn version(self) -> u32 {
        match self {
            Self::Flags { version, .. } => version,
            Self::Version101 => CAPVERSION_101,
        }
    }

    /// The `capsDataLength` this capset's shape carries: 4 for a `flags` word, 0x10 for 10.1's
    /// reserved bytes.
    pub fn caps_data_length(self) -> u32 {
        match self {
            Self::Flags { .. } => 4,
            Self::Version101 => 0x10,
        }
    }

    fn check_encodable(self) -> Result<(), EncodeError> {
        match self {
            Self::Flags {
                version: CAPVERSION_101,
                ..
            } => Err(EncodeError::InvalidField {
                field: "RDPGFX_CAPSET.version",
                reason: "version 10.1 carries sixteen reserved bytes, not a flags word (2.2.3.4)",
            }),
            _ => Ok(()),
        }
    }

    fn write(self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.version().to_le_bytes());
        out.extend_from_slice(&self.caps_data_length().to_le_bytes());
        match self {
            Self::Flags { flags, .. } => out.extend_from_slice(&flags.to_le_bytes()),
            Self::Version101 => out.extend(core::iter::repeat_n(0u8, 0x10)),
        }
    }

    fn decode(cur: &mut ReadCursor<'_>) -> Result<Option<Self>, DecodeError> {
        let version = cur.read_u32_le()?;
        let caps_data_length = cur.read_u32_le()? as usize;
        let caps_data = cur.read_slice(caps_data_length)?;
        if !is_specified_capversion(version) {
            return Ok(None);
        }
        match (version, caps_data) {
            (CAPVERSION_101, data) if data.len() == 0x10 => Ok(Some(Self::Version101)),
            (CAPVERSION_101, _) => Err(DecodeError::InvalidField {
                field: "RDPGFX_CAPSET.capsDataLength",
                reason: "version 10.1 carries sixteen reserved bytes (2.2.3.4)",
            }),
            (version, &[a, b, c, d]) => Ok(Some(Self::Flags {
                version,
                flags: u32::from_le_bytes([a, b, c, d]),
            })),
            _ => Err(DecodeError::InvalidField {
                field: "RDPGFX_CAPSET.capsDataLength",
                reason: "this version carries the four-byte flags word (2.2.3)",
            }),
        }
    }
}

/// Is `version` one of the capability sets `[MS-RDPEGFX]` 2.2.3 specifies?
///
/// 3.3.5.19 requires the client to **ignore** a confirmed capability set that is not, which
/// is why the versions justrdp declines to advertise are still named here: recognising a
/// value and adhering to it are different acts, and only the second is a choice.
///
/// **[`CAPVERSION_106_ERR`] is deliberately absent.** It is what 2.2.3.9 printed before the
/// 180912 errata and the published text no longer carries it, so it is *not specified in
/// section 2.2.3* and 3.3.5.19's MUST reaches it. Storing it would be this client claiming a
/// 10.6 it cannot honour (1.5.1's scaled map-surface), and the confirmed version is read: it
/// decides whether the graphics processor may take the 3.3.5.19 reset. The constant stays
/// declared so the value has a name.
pub fn is_specified_capversion(version: u32) -> bool {
    matches!(
        version,
        CAPVERSION_8
            | CAPVERSION_8_1
            | CAPVERSION_10
            | CAPVERSION_101
            | CAPVERSION_102
            | CAPVERSION_103
            | CAPVERSION_104
            | CAPVERSION_105
            | CAPVERSION_106
            | CAPVERSION_107
    )
}

/// Encode the client's Caps Advertise (MS-RDPEGFX 2.2.2.18), in preference order.
///
/// Refused with [`EncodeError::TooLong`] when `capsets` holds more than the 65535 its
/// `capsSetCount` carries, and with [`EncodeError::InvalidField`] when one of them is
/// [`CapSet::Flags`] with version [`CAPVERSION_101`].
pub fn encode_caps_advertise(capsets: &[CapSet]) -> Result<Vec<u8>, EncodeError> {
    let count = u16_length("RDPGFX_CAPS_ADVERTISE_PDU.capsSetCount", capsets.len())?;
    capsets
        .iter()
        .try_for_each(|capset| capset.check_encodable())?;
    let body_len = 2 + capsets
        .iter()
        .map(|c| 8 + c.caps_data_length() as usize)
        .sum::<usize>();
    let mut out = header(CMDID_CAPS_ADVERTISE, pdu_length(body_len)?);
    out.extend_from_slice(&count.to_le_bytes());
    for capset in capsets {
        capset.write(&mut out);
    }
    Ok(out)
}

/// Encode the client's Frame Acknowledge (2.2.2.13).
pub fn encode_frame_acknowledge(frame_id: u32, total_frames_decoded: u32) -> Vec<u8> {
    let mut out = header(CMDID_FRAME_ACKNOWLEDGE, 8 + 12);
    out.extend_from_slice(&QUEUE_DEPTH_UNAVAILABLE.to_le_bytes());
    out.extend_from_slice(&frame_id.to_le_bytes());
    out.extend_from_slice(&total_frames_decoded.to_le_bytes());
    out
}

/// Encode the server's Caps Confirm (server→client, 2.2.2.19): the one capability set it chose.
///
/// Refused with [`EncodeError::InvalidField`] when `capset` is [`CapSet::Flags`] with version
/// [`CAPVERSION_101`].
pub fn encode_caps_confirm(capset: CapSet) -> Result<Vec<u8>, EncodeError> {
    capset.check_encodable()?;
    let mut out = header(CMDID_CAPS_CONFIRM, 8 + 8 + capset.caps_data_length());
    capset.write(&mut out);
    Ok(out)
}

/// The most monitors a Reset Graphics PDU carries (2.2.2.14).
pub const RESET_GRAPHICS_MAX_MONITORS: usize = gcc::MAX_MONITORS;

const RESET_GRAPHICS_PDU_LENGTH: u32 = 340;

/// Encode the server's Reset Graphics (server→client, 2.2.2.14), padded to the 340 bytes the spec
/// fixes. `width` and `height` are written as given.
///
/// Refused with [`EncodeError::TooLong`] when `monitors` holds more than
/// [`RESET_GRAPHICS_MAX_MONITORS`].
pub fn encode_reset_graphics(
    width: u32,
    height: u32,
    monitors: &[MonitorDef],
) -> Result<Vec<u8>, EncodeError> {
    let count = gcc::monitor_count("RDPGFX_RESET_GRAPHICS_PDU.monitorCount", monitors.len())?;
    let mut out = header(CMDID_RESET_GRAPHICS, RESET_GRAPHICS_PDU_LENGTH);
    out.extend_from_slice(&width.to_le_bytes());
    out.extend_from_slice(&height.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    gcc::write_monitor_defs(&mut out, monitors);
    out.resize(RESET_GRAPHICS_PDU_LENGTH as usize, 0);
    Ok(out)
}

/// Encode the server's Create Surface (server→client, 2.2.2.9).
pub fn encode_create_surface(
    surface_id: u16,
    width: u16,
    height: u16,
    pixel_format: u8,
) -> Vec<u8> {
    let mut out = header(CMDID_CREATE_SURFACE, 8 + 7);
    out.extend_from_slice(&surface_id.to_le_bytes());
    out.extend_from_slice(&width.to_le_bytes());
    out.extend_from_slice(&height.to_le_bytes());
    out.push(pixel_format);
    out
}

/// Encode the server's Map Surface to Output (server→client, 2.2.2.15).
pub fn encode_map_surface_to_output(surface_id: u16, origin_x: u32, origin_y: u32) -> Vec<u8> {
    let mut out = header(CMDID_MAP_SURFACE_TO_OUTPUT, 8 + 12);
    out.extend_from_slice(&surface_id.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&origin_x.to_le_bytes());
    out.extend_from_slice(&origin_y.to_le_bytes());
    out
}

/// Encode the server's Start Frame (server→client, 2.2.2.11). `timestamp` is the packed
/// `RDPGFX_START_FRAME_PDU.timestamp` field as it goes on the wire.
pub fn encode_start_frame(timestamp: u32, frame_id: u32) -> Vec<u8> {
    let mut out = header(CMDID_START_FRAME, 8 + 8);
    out.extend_from_slice(&timestamp.to_le_bytes());
    out.extend_from_slice(&frame_id.to_le_bytes());
    out
}

/// Encode the server's End Frame (server→client, 2.2.2.12).
pub fn encode_end_frame(frame_id: u32) -> Vec<u8> {
    let mut out = header(CMDID_END_FRAME, 8 + 4);
    out.extend_from_slice(&frame_id.to_le_bytes());
    out
}

/// Encode the server's WireToSurface1 (server→client, 2.2.2.1): `data` in codec `codec_id` for
/// `dest_rect` of `surface_id`. For [`CODECID_AVC420`], `data` is an
/// [`Avc420BitmapStream::encode`].
///
/// Refused with [`EncodeError::TooLong`] when the PDU is past the `u32` its `pduLength`
/// carries.
pub fn encode_wire_to_surface_1(
    surface_id: u16,
    codec_id: u16,
    pixel_format: u8,
    dest_rect: Rect16,
    data: &[u8],
) -> Result<Vec<u8>, EncodeError> {
    let mut out = header(CMDID_WIRE_TO_SURFACE_1, pdu_length(17 + data.len())?);
    out.extend_from_slice(&surface_id.to_le_bytes());
    out.extend_from_slice(&codec_id.to_le_bytes());
    out.push(pixel_format);
    dest_rect.write(&mut out);
    let data_len = u32_length("RDPGFX_WIRE_TO_SURFACE_PDU_1.bitmapDataLength", data.len())?;
    out.extend_from_slice(&data_len.to_le_bytes());
    out.extend_from_slice(data);
    Ok(out)
}

/// Encode the server's WireToSurface2 (server→client, 2.2.2.2): `data` in codec `codec_id`
/// ([`CODECID_CAPROGRESSIVE`]) for codec context `codec_context_id` of `surface_id`. `data` may
/// be empty.
///
/// Refused with [`EncodeError::TooLong`] when the PDU is past the `u32` its `pduLength`
/// carries.
pub fn encode_wire_to_surface_2(
    surface_id: u16,
    codec_id: u16,
    codec_context_id: u32,
    pixel_format: u8,
    data: &[u8],
) -> Result<Vec<u8>, EncodeError> {
    let mut out = header(CMDID_WIRE_TO_SURFACE_2, pdu_length(13 + data.len())?);
    out.extend_from_slice(&surface_id.to_le_bytes());
    out.extend_from_slice(&codec_id.to_le_bytes());
    out.extend_from_slice(&codec_context_id.to_le_bytes());
    out.push(pixel_format);
    let data_len = u32_length("RDPGFX_WIRE_TO_SURFACE_PDU_2.bitmapDataLength", data.len())?;
    out.extend_from_slice(&data_len.to_le_bytes());
    out.extend_from_slice(data);
    Ok(out)
}

/// The largest `qp` an `RDPGFX_H264_QUANT_QUALITY` carries: six bits (2.2.4.4.2).
pub const AVC420_MAX_QUANTIZATION_PARAMETER: u8 = 0x3F;

/// One region of an `RDPGFX_AVC420_METABLOCK` (2.2.4.4.1): a rectangle of the H.264 picture and
/// its `RDPGFX_H264_QUANT_QUALITY` (2.2.4.4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Avc420Region {
    /// The region, in the coordinates of the WireToSurface1 destination rectangle.
    pub rect: Rect16,
    /// `qp`: the H.264 quantization parameter, at most [`AVC420_MAX_QUANTIZATION_PARAMETER`].
    pub quantization_parameter: u8,
    /// `p`: the region is encoded progressively.
    pub progressive: bool,
    /// `qualityVal`: the region's quality, 0 to 100.
    pub quality: u8,
}

/// An `RFX_AVC420_BITMAP_STREAM` (2.2.4.4): the metablock and the H.264 bitstream it describes.
/// The bitstream is the host's; this type only frames it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Avc420BitmapStream<'a> {
    /// `avc420MetaData`: the regions, in wire order.
    pub regions: Vec<Avc420Region>,
    /// `avc420EncodedBitstream`.
    pub bitstream: &'a [u8],
}

impl<'a> Avc420BitmapStream<'a> {
    /// Decode a WireToSurface1 `bitmapData` of codec [`CODECID_AVC420`].
    pub fn decode(data: &'a [u8]) -> Result<Self, DecodeError> {
        let mut cur = ReadCursor::new(data, "RFX_AVC420_BITMAP_STREAM");
        let count = cur.read_u32_le()? as usize;
        let mut rects = Vec::with_capacity(count.min(cur.remaining() / 10));
        for _ in 0..count {
            rects.push(Rect16::decode(&mut cur)?);
        }
        let mut regions = Vec::with_capacity(rects.len());
        for rect in rects {
            let qp_val = cur.read_u8()?;
            regions.push(Avc420Region {
                rect,
                quantization_parameter: qp_val & AVC420_MAX_QUANTIZATION_PARAMETER,
                progressive: qp_val & 0x80 != 0,
                quality: cur.read_u8()?,
            });
        }
        Ok(Self {
            regions,
            bitstream: cur.read_slice(cur.remaining())?,
        })
    }

    /// Encode the stream as a WireToSurface1 `bitmapData` of codec [`CODECID_AVC420`].
    ///
    /// Refused with [`EncodeError::TooLong`] when a region's `quantization_parameter` is past
    /// [`AVC420_MAX_QUANTIZATION_PARAMETER`] or the regions are past the `u32` their
    /// `numRegionRects` carries.
    pub fn encode(&self) -> Result<Vec<u8>, EncodeError> {
        let count = u32_length("RDPGFX_AVC420_METABLOCK.numRegionRects", self.regions.len())?;
        if let Some(region) = self
            .regions
            .iter()
            .find(|r| r.quantization_parameter > AVC420_MAX_QUANTIZATION_PARAMETER)
        {
            return Err(EncodeError::TooLong {
                field: "RDPGFX_H264_QUANT_QUALITY.qp",
                len: usize::from(region.quantization_parameter),
                max: usize::from(AVC420_MAX_QUANTIZATION_PARAMETER),
            });
        }
        let mut out = Vec::with_capacity(4 + self.regions.len() * 10 + self.bitstream.len());
        out.extend_from_slice(&count.to_le_bytes());
        for region in &self.regions {
            region.rect.write(&mut out);
        }
        for region in &self.regions {
            out.push(region.quantization_parameter | if region.progressive { 0x80 } else { 0 });
            out.push(region.quality);
        }
        out.extend_from_slice(self.bitstream);
        Ok(out)
    }
}

/// Wrap an EGFX blob as RDP_SEGMENTED_DATA carrying **uncompressed** RDP8 bulk segments
/// (MS-RDPEGFX 2.2.5; descriptor `0xE0` single / `0xE1` multipart, bulk header `0x04` = RDP8
/// type with the COMPRESSED flag clear).
///
/// Segmentation is **asymmetric**: only server→client EGFX traffic is segmented; the client
/// sends its PDUs (Caps Advertise, Frame Acknowledge) raw — a segment-wrapped client PDU
/// gets the connection reset (real-VM-proven, slice-9). This encoder therefore serves test
/// harnesses building server→client messages, not the client send path.
///
/// Refused with [`EncodeError::TooLong`] when `blob` needs more than the 65535 segments of
/// 65535 bytes its `segmentCount` carries.
pub fn wrap_uncompressed(blob: &[u8]) -> Result<Vec<u8>, EncodeError> {
    if blob.len() <= SEGMENT_MAX {
        let mut out = Vec::with_capacity(2 + blob.len());
        out.push(0xE0);
        out.push(0x04);
        out.extend_from_slice(blob);
        return Ok(out);
    }
    let (count, uncompressed_size) = multipart_header(blob.len())?;
    let mut out = Vec::with_capacity(7 + blob.len() + usize::from(count) * 5);
    out.push(0xE1);
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&uncompressed_size.to_le_bytes());
    for segment in blob.chunks(SEGMENT_MAX) {
        let size = u32_length("RDP_DATA_SEGMENT.size", segment.len() + 1)?;
        out.extend_from_slice(&size.to_le_bytes());
        out.push(0x04);
        out.extend_from_slice(segment);
    }
    Ok(out)
}

const SEGMENT_MAX: usize = 65535;

/// `segmentCount` and `uncompressedSize` of a multipart RDP_SEGMENTED_DATA carrying `len`
/// bytes in segments of [`SEGMENT_MAX`].
fn multipart_header(len: usize) -> Result<(u16, u32), EncodeError> {
    let count = u16_length("RDP_SEGMENTED_DATA.segmentCount", len.div_ceil(SEGMENT_MAX))?;
    let uncompressed_size = u32::try_from(len)
        .expect("65535 segments of 65535 bytes are at most 0xFFFE0001 bytes, inside a u32");
    Ok((count, uncompressed_size))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gcc::MonitorFlags;
    use proptest::prelude::*;

    proptest! {
        // ADR-0008 / issue #97 — the no-panic robustness property for a server-controlled PDU
        // parser. `decode_all` walks an arbitrary number of RDPGFX_* PDU blocks out of one EGFX
        // payload, every length/field server-supplied, so the whole `blob` is the unbounded,
        // attacker-controlled input. Malformed bytes must surface as a typed `DecodeError`, never
        // a panic / arithmetic overflow / OOB. Reaching the end without unwinding IS the assertion;
        // proptest shrinks any failure to a minimal counterexample.
        #![proptest_config(ProptestConfig::with_cases(2048))]
        #[test]
        fn decode_all_never_panics_on_arbitrary_input(
            blob in proptest::collection::vec(any::<u8>(), 0..=512),
        ) {
            let _ = decode_all(&blob);
        }
    }

    fn pdu(cmd_id: u16, body: &[u8]) -> Vec<u8> {
        let mut out = header(cmd_id, pdu_length(body.len()).unwrap());
        out.extend_from_slice(body);
        out
    }

    #[test]
    fn decode_all_walks_the_header_chain() {
        let mut blob = pdu(CMDID_START_FRAME, &[0, 0, 0, 0, 7, 0, 0, 0]);
        blob.extend_from_slice(&pdu(CMDID_END_FRAME, &[7, 0, 0, 0]));
        let pdus = decode_all(&blob).unwrap();
        assert_eq!(
            pdus,
            vec![
                EgfxPdu::StartFrame { frame_id: 7 },
                EgfxPdu::EndFrame { frame_id: 7 },
            ]
        );
    }

    #[test]
    fn bad_pdu_length_is_a_typed_error() {
        let mut blob = pdu(CMDID_END_FRAME, &[7, 0, 0, 0]);
        blob[4] = 200; // pduLength beyond the blob
        assert!(decode_all(&blob).is_err());
        let mut blob = pdu(CMDID_END_FRAME, &[7, 0, 0, 0]);
        blob[4] = 4; // pduLength under the 8-byte header
        assert!(decode_all(&blob).is_err());
    }

    #[test]
    fn create_map_and_reset_decode() {
        let mut body = Vec::new();
        body.extend_from_slice(&3u16.to_le_bytes());
        body.extend_from_slice(&1280u16.to_le_bytes());
        body.extend_from_slice(&1024u16.to_le_bytes());
        body.push(PIXEL_FORMAT_XRGB_8888);
        let blob = pdu(CMDID_CREATE_SURFACE, &body);
        let pdus = decode_all(&blob).unwrap();
        assert_eq!(
            pdus[0],
            EgfxPdu::CreateSurface {
                surface_id: 3,
                width: 1280,
                height: 1024,
                pixel_format: PIXEL_FORMAT_XRGB_8888,
            }
        );

        let mut body = Vec::new();
        body.extend_from_slice(&3u16.to_le_bytes());
        body.extend_from_slice(&0u16.to_le_bytes());
        body.extend_from_slice(&100u32.to_le_bytes());
        body.extend_from_slice(&50u32.to_le_bytes());
        let blob = pdu(CMDID_MAP_SURFACE_TO_OUTPUT, &body);
        let pdus = decode_all(&blob).unwrap();
        assert_eq!(
            pdus[0],
            EgfxPdu::MapSurfaceToOutput {
                surface_id: 3,
                origin_x: 100,
                origin_y: 50,
            }
        );
    }

    fn two_monitor_reset_ws2019_sent() -> Vec<u8> {
        let mut body = vec![0u8; 332];
        for (at, value) in [
            2304u32, 800, 2, 0, 0, 0x4ff, 0x31f, 1, 0x500, 0x64, 0x8ff, 0x2bb,
        ]
        .into_iter()
        .enumerate()
        {
            body[at * 4..][..4].copy_from_slice(&value.to_le_bytes());
        }
        body
    }

    #[test]
    fn reset_graphics_decodes_the_servers_monitors() {
        let blob = pdu(CMDID_RESET_GRAPHICS, &two_monitor_reset_ws2019_sent());
        assert_eq!(
            decode_all(&blob).unwrap(),
            [EgfxPdu::ResetGraphics {
                width: 2304,
                height: 800,
                monitors: vec![
                    MonitorDef {
                        left: 0,
                        top: 0,
                        right: 1279,
                        bottom: 799,
                        flags: MonitorFlags::PRIMARY,
                    },
                    MonitorDef {
                        left: 1280,
                        top: 100,
                        right: 2303,
                        bottom: 699,
                        flags: MonitorFlags::empty(),
                    },
                ],
            }]
        );
    }

    #[test]
    fn reset_graphics_short_of_its_monitors_or_with_a_17th_is_a_typed_error() {
        let body = two_monitor_reset_ws2019_sent();
        for len in 0..52 {
            assert!(
                matches!(
                    decode_all(&pdu(CMDID_RESET_GRAPHICS, &body[..len])),
                    Err(DecodeError::NotEnoughBytes { .. })
                ),
                "{len} bytes"
            );
        }
        let mut seventeen = body;
        seventeen[8] = 17;
        seventeen.resize(12 + 17 * 20, 0);
        assert!(matches!(
            decode_all(&pdu(CMDID_RESET_GRAPHICS, &seventeen)),
            Err(DecodeError::InvalidField {
                field: "RDPGFX_RESET_GRAPHICS_PDU.monitorCount",
                ..
            })
        ));
    }

    #[test]
    fn wire_to_surface_1_and_2_decode() {
        let mut body = Vec::new();
        body.extend_from_slice(&5u16.to_le_bytes());
        body.extend_from_slice(&CODECID_UNCOMPRESSED.to_le_bytes());
        body.push(PIXEL_FORMAT_XRGB_8888);
        for v in [0u16, 0, 2, 1] {
            body.extend_from_slice(&v.to_le_bytes());
        }
        body.extend_from_slice(&8u32.to_le_bytes());
        body.extend_from_slice(&[1, 2, 3, 255, 4, 5, 6, 255]);
        let blob = pdu(CMDID_WIRE_TO_SURFACE_1, &body);
        let pdus = decode_all(&blob).unwrap();
        let EgfxPdu::WireToSurface1 {
            surface_id: 5,
            codec_id: CODECID_UNCOMPRESSED,
            dest_rect,
            data,
            ..
        } = pdus[0]
        else {
            panic!("expected WTS1, got {pdus:?}");
        };
        assert_eq!((dest_rect.width(), dest_rect.height()), (2, 1));
        assert_eq!(data.len(), 8);

        // WireToSurface2 carries `bitmapDataLength` between `pixelFormat` and `bitmapData`,
        // exactly as WireToSurface1 above does — the field a real server sends and this vector
        // used to omit, which is why the decoder could skip it and still pass (#193).
        let mut body = Vec::new();
        body.extend_from_slice(&5u16.to_le_bytes());
        body.extend_from_slice(&CODECID_CAPROGRESSIVE.to_le_bytes());
        body.extend_from_slice(&9u32.to_le_bytes());
        body.push(PIXEL_FORMAT_XRGB_8888);
        body.extend_from_slice(&16u32.to_le_bytes());
        body.extend_from_slice(&[0xAA; 16]);
        let blob = pdu(CMDID_WIRE_TO_SURFACE_2, &body);
        let pdus = decode_all(&blob).unwrap();
        let EgfxPdu::WireToSurface2 {
            surface_id,
            codec_id,
            codec_context_id,
            data,
            ..
        } = pdus[0]
        else {
            panic!("expected WTS2, got {pdus:?}");
        };
        assert_eq!(surface_id, 5);
        assert_eq!(codec_id, CODECID_CAPROGRESSIVE);
        assert_eq!(codec_context_id, 9);
        // The declared length, byte for byte — not merely "starts with 0xAA", which the
        // length prefix itself would satisfy once it leaks into the payload.
        assert_eq!(data, &[0xAA; 16]);
    }

    #[test]
    fn wire_to_surface_2_bitmap_data_is_bounded_by_its_declared_length() {
        // A server may pack trailing bytes after the declared bitmapData; slicing by
        // `remaining()` instead of by the field would swallow them into the codec stream.
        let mut body = Vec::new();
        body.extend_from_slice(&1u16.to_le_bytes());
        body.extend_from_slice(&CODECID_CAPROGRESSIVE.to_le_bytes());
        body.extend_from_slice(&7u32.to_le_bytes());
        body.push(PIXEL_FORMAT_XRGB_8888);
        body.extend_from_slice(&4u32.to_le_bytes());
        body.extend_from_slice(&[0x11, 0x22, 0x33, 0x44]);
        body.extend_from_slice(&[0xFF; 8]); // beyond the declared length
        let blob = pdu(CMDID_WIRE_TO_SURFACE_2, &body);
        let pdus = decode_all(&blob).unwrap();
        let EgfxPdu::WireToSurface2 { data, .. } = pdus[0] else {
            panic!("expected WTS2");
        };
        assert_eq!(data, &[0x11, 0x22, 0x33, 0x44]);
    }

    #[test]
    fn wire_to_surface_2_rejects_a_length_longer_than_the_pdu() {
        let mut body = Vec::new();
        body.extend_from_slice(&1u16.to_le_bytes());
        body.extend_from_slice(&CODECID_CAPROGRESSIVE.to_le_bytes());
        body.extend_from_slice(&7u32.to_le_bytes());
        body.push(PIXEL_FORMAT_XRGB_8888);
        body.extend_from_slice(&64u32.to_le_bytes()); // claims 64, carries 2
        body.extend_from_slice(&[0x11, 0x22]);
        let blob = pdu(CMDID_WIRE_TO_SURFACE_2, &body);
        assert!(decode_all(&blob).is_err());
    }

    #[test]
    fn blit_and_cache_ops_decode() {
        let mut body = Vec::new();
        body.extend_from_slice(&1u16.to_le_bytes());
        body.extend_from_slice(&[10, 20, 30, 0]);
        body.extend_from_slice(&2u16.to_le_bytes());
        for r in [[0u16, 0, 4, 4], [8, 8, 16, 12]] {
            for v in r {
                body.extend_from_slice(&v.to_le_bytes());
            }
        }
        let blob = pdu(CMDID_SOLID_FILL, &body);
        let pdus = decode_all(&blob).unwrap();
        let EgfxPdu::SolidFill {
            surface_id: 1,
            color_bgrx: [10, 20, 30, 0],
            ref rects,
        } = pdus[0]
        else {
            panic!("expected SolidFill");
        };
        assert_eq!(rects.len(), 2);

        let mut body = Vec::new();
        body.extend_from_slice(&1u16.to_le_bytes());
        body.extend_from_slice(&0xDEAD_BEEF_CAFE_F00Du64.to_le_bytes());
        body.extend_from_slice(&3u16.to_le_bytes());
        for v in [0u16, 0, 8, 8] {
            body.extend_from_slice(&v.to_le_bytes());
        }
        let blob = pdu(CMDID_SURFACE_TO_CACHE, &body);
        let pdus = decode_all(&blob).unwrap();
        assert!(matches!(
            pdus[0],
            EgfxPdu::SurfaceToCache {
                surface_id: 1,
                cache_key: 0xDEAD_BEEF_CAFE_F00D,
                cache_slot: 3,
                ..
            }
        ));

        let mut body = Vec::new();
        body.extend_from_slice(&3u16.to_le_bytes());
        body.extend_from_slice(&1u16.to_le_bytes());
        body.extend_from_slice(&1u16.to_le_bytes());
        for v in [32i16, -4] {
            body.extend_from_slice(&v.to_le_bytes());
        }
        let blob = pdu(CMDID_CACHE_TO_SURFACE, &body);
        let pdus = decode_all(&blob).unwrap();
        let EgfxPdu::CacheToSurface {
            cache_slot: 3,
            surface_id: 1,
            ref dest_points,
        } = pdus[0]
        else {
            panic!("expected CacheToSurface");
        };
        assert_eq!(dest_points[0], Point16 { x: 32, y: -4 });
    }

    #[test]
    fn unknown_commands_are_surfaced_not_fatal() {
        let blob = pdu(0x0016, &[0; 8]); // QoE frame ack
        let pdus = decode_all(&blob).unwrap();
        assert_eq!(pdus[0], EgfxPdu::Unknown { cmd_id: 0x0016 });
    }

    #[test]
    fn caps_advertise_and_frame_ack_wire_shape() {
        let adv = encode_caps_advertise(&[CapSet::Flags {
            version: CAPVERSION_8,
            flags: 0,
        }])
        .unwrap();
        assert_eq!(adv.len(), 8 + 2 + 12);
        assert_eq!(&adv[0..2], &CMDID_CAPS_ADVERTISE.to_le_bytes());
        assert_eq!(&adv[4..8], &(adv.len() as u32).to_le_bytes());
        assert_eq!(&adv[8..10], &1u16.to_le_bytes());
        assert_eq!(&adv[10..14], &CAPVERSION_8.to_le_bytes());
        assert_eq!(&adv[14..18], &4u32.to_le_bytes());

        let ack = encode_frame_acknowledge(7, 42);
        assert_eq!(ack.len(), 20);
        assert_eq!(&ack[8..12], &QUEUE_DEPTH_UNAVAILABLE.to_le_bytes());
        assert_eq!(&ack[12..16], &7u32.to_le_bytes());
        assert_eq!(&ack[16..20], &42u32.to_le_bytes());
    }

    /// 2.2.3.4 gives VERSION_101 sixteen **reserved** bytes that MUST be zero, where every
    /// other capset in 2.2.3 carries a four-byte flags word.
    #[test]
    fn the_101_capset_encodes_sixteen_zero_reserved_bytes() {
        let adv = encode_caps_advertise(&[CapSet::Version101]).unwrap();
        assert_eq!(adv.len(), 8 + 2 + 8 + 0x10);
        assert_eq!(&adv[10..14], &CAPVERSION_101.to_le_bytes());
        assert_eq!(
            &adv[14..18],
            &0x10u32.to_le_bytes(),
            "2.2.3.4 fixes this at 0x10"
        );
        assert!(
            adv[18..].iter().all(|b| *b == 0),
            "all sixteen reserved bytes MUST be zero"
        );
    }

    #[test]
    fn caps_advertise_refuses_101_written_as_flags() {
        let refused = Err(EncodeError::InvalidField {
            field: "RDPGFX_CAPSET.version",
            reason: "version 10.1 carries sixteen reserved bytes, not a flags word (2.2.3.4)",
        });
        let as_flags = CapSet::Flags {
            version: CAPVERSION_101,
            flags: 0,
        };
        let eight = CapSet::Flags {
            version: CAPVERSION_8,
            flags: 0,
        };
        assert_eq!(encode_caps_advertise(&[as_flags]), refused);
        assert_eq!(encode_caps_advertise(&[eight, as_flags]), refused);
        assert!(encode_caps_advertise(&[eight, CapSet::Version101]).is_ok());
    }

    #[test]
    fn caps_advertise_refuses_more_than_65535_capsets() {
        let capsets = |n| {
            vec![
                CapSet::Flags {
                    version: CAPVERSION_8,
                    flags: 0,
                };
                n
            ]
        };
        let adv = encode_caps_advertise(&capsets(0xFFFF)).unwrap();
        assert_eq!(&adv[8..10], &[0xFF, 0xFF], "capsSetCount");
        assert_eq!(adv.len(), 8 + 2 + 0xFFFF * 12);
        assert_eq!(
            encode_caps_advertise(&capsets(0x1_0000)),
            Err(EncodeError::TooLong {
                field: "RDPGFX_CAPS_ADVERTISE_PDU.capsSetCount",
                len: 0x1_0000,
                max: 0xFFFF,
            })
        );
    }

    #[test]
    fn a_blob_past_65535_segments_is_refused() {
        assert_eq!(multipart_header(SEGMENT_MAX + 1), Ok((2, 0x1_0000)));
        let most = SEGMENT_MAX * 0xFFFF;
        assert_eq!(multipart_header(most), Ok((0xFFFF, 0xFFFE_0001)));
        assert_eq!(
            multipart_header(most + 1),
            Err(EncodeError::TooLong {
                field: "RDP_SEGMENTED_DATA.segmentCount",
                len: 0x1_0000,
                max: 0xFFFF,
            })
        );
    }

    #[test]
    fn wrap_uncompressed_single_and_multipart() {
        let single = wrap_uncompressed(&[1, 2, 3]).unwrap();
        assert_eq!(single, vec![0xE0, 0x04, 1, 2, 3]);

        let big = vec![7u8; 70000];
        let multi = wrap_uncompressed(&big).unwrap();
        assert_eq!(multi[0], 0xE1);
        assert_eq!(u16::from_le_bytes([multi[1], multi[2]]), 2);
        assert_eq!(
            u32::from_le_bytes([multi[3], multi[4], multi[5], multi[6]]),
            70000
        );
        // First segment: size covers the bulk-header byte + 65535 data bytes.
        assert_eq!(
            u32::from_le_bytes([multi[7], multi[8], multi[9], multi[10]]),
            65536
        );
        assert_eq!(multi[11], 0x04);
    }

    #[test]
    fn caps_confirm_decodes() {
        let mut body = Vec::new();
        body.extend_from_slice(&CAPVERSION_8.to_le_bytes());
        body.extend_from_slice(&4u32.to_le_bytes());
        body.extend_from_slice(&0u32.to_le_bytes());
        let blob = pdu(CMDID_CAPS_CONFIRM, &body);
        let pdus = decode_all(&blob).unwrap();
        assert_eq!(
            pdus[0],
            EgfxPdu::CapsConfirm {
                version: CAPVERSION_8,
                flags: 0,
            }
        );
    }

    fn arb_capset() -> impl Strategy<Value = CapSet> {
        prop_oneof![
            Just(CapSet::Version101),
            (
                prop_oneof![
                    Just(CAPVERSION_8),
                    Just(CAPVERSION_10),
                    Just(CAPVERSION_104),
                    any::<u32>().prop_filter("10.1 is Version101", |&v| v != CAPVERSION_101),
                ],
                any::<u32>(),
            )
                .prop_map(|(version, flags)| CapSet::Flags { version, flags }),
        ]
    }

    const FOUR_BYTE_VERSIONS: [u32; 9] = [
        CAPVERSION_8,
        CAPVERSION_8_1,
        CAPVERSION_10,
        CAPVERSION_102,
        CAPVERSION_103,
        CAPVERSION_104,
        CAPVERSION_105,
        CAPVERSION_106,
        CAPVERSION_107,
    ];

    fn arb_client_capset() -> impl Strategy<Value = (CapSet, bool)> {
        prop_oneof![
            Just((CapSet::Version101, true)),
            (
                proptest::sample::select(FOUR_BYTE_VERSIONS.to_vec()),
                any::<u32>()
            )
                .prop_map(|(version, flags)| (CapSet::Flags { version, flags }, true)),
            (
                any::<u32>().prop_filter("unlisted", |&v| !is_specified_capversion(v)),
                any::<u32>(),
            )
                .prop_map(|(version, flags)| (CapSet::Flags { version, flags }, false)),
        ]
    }

    fn arb_rect() -> impl Strategy<Value = Rect16> {
        any::<[u16; 4]>().prop_map(|[left, top, right, bottom]| Rect16 {
            left,
            top,
            right,
            bottom,
        })
    }

    fn arb_region() -> impl Strategy<Value = Avc420Region> {
        (
            arb_rect(),
            0u8..=AVC420_MAX_QUANTIZATION_PARAMETER,
            any::<bool>(),
            any::<u8>(),
        )
            .prop_map(|(rect, quantization_parameter, progressive, quality)| {
                Avc420Region {
                    rect,
                    quantization_parameter,
                    progressive,
                    quality,
                }
            })
    }

    fn framed(cmd_id: u16, length: Option<u32>, body: &[u8]) -> Vec<u8> {
        let mut out = pdu(cmd_id, body);
        if let Some(length) = length {
            out[4..8].copy_from_slice(&length.to_le_bytes());
        }
        out
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(2048))]
        #[test]
        fn decode_client_all_never_panics_on_arbitrary_input(
            cmd_id in prop_oneof![
                3 => Just(CMDID_CAPS_ADVERTISE), 2 => Just(CMDID_FRAME_ACKNOWLEDGE), 1 => any::<u16>(),
            ],
            length in prop_oneof![4 => Just(None), 1 => any::<u32>().prop_map(Some)],
            count in prop_oneof![4 => 0u16..4, 1 => any::<u16>()],
            version in prop_oneof![
                2 => Just(CAPVERSION_10), 1 => Just(CAPVERSION_101), 1 => any::<u32>(),
            ],
            caps_data_length in prop_oneof![2 => Just(4u32), 1 => Just(0x10), 1 => any::<u32>()],
            tail in proptest::collection::vec(any::<u8>(), 0..=96),
        ) {
            let mut body = count.to_le_bytes().to_vec();
            body.extend_from_slice(&version.to_le_bytes());
            body.extend_from_slice(&caps_data_length.to_le_bytes());
            body.extend_from_slice(&tail);
            let blob = framed(cmd_id, length, &body);
            let _ = decode_client_all(&blob);
            let _ = decode_client_all(&tail);
        }

        #[test]
        fn avc420_decode_never_panics_on_arbitrary_input(
            count in prop_oneof![4 => 0u32..6, 1 => any::<u32>()],
            tail in proptest::collection::vec(any::<u8>(), 0..=96),
        ) {
            let mut data = count.to_le_bytes().to_vec();
            data.extend_from_slice(&tail);
            let _ = Avc420BitmapStream::decode(&data);
            let _ = Avc420BitmapStream::decode(&tail);
        }

        #[test]
        fn what_a_client_sends_round_trips(
            sent in proptest::collection::vec(arb_client_capset(), 0..=8),
            frame_id in any::<u32>(),
            total_frames_decoded in any::<u32>(),
        ) {
            let wire: Vec<CapSet> = sent.iter().map(|&(capset, _)| capset).collect();
            let capsets: Vec<CapSet> =
                sent.iter().filter(|&&(_, listed)| listed).map(|&(capset, _)| capset).collect();
            let mut blob = encode_caps_advertise(&wire).unwrap();
            blob.extend_from_slice(&encode_frame_acknowledge(frame_id, total_frames_decoded));
            prop_assert_eq!(
                decode_client_all(&blob).unwrap(),
                vec![
                    EgfxClientPdu::CapsAdvertise(capsets),
                    EgfxClientPdu::FrameAcknowledge {
                        queue_depth: QUEUE_DEPTH_UNAVAILABLE,
                        frame_id,
                        total_frames_decoded,
                    },
                ]
            );
        }

        #[test]
        fn a_101_written_as_flags_is_refused_wherever_it_sits(
            sent in proptest::collection::vec(arb_client_capset(), 0..=8),
            at in any::<proptest::sample::Index>(),
            flags in any::<u32>(),
        ) {
            let mut wire: Vec<CapSet> = sent.iter().map(|&(capset, _)| capset).collect();
            wire.insert(at.index(wire.len() + 1), CapSet::Flags { version: CAPVERSION_101, flags });
            prop_assert_eq!(
                encode_caps_advertise(&wire),
                Err(EncodeError::InvalidField {
                    field: "RDPGFX_CAPSET.version",
                    reason: "version 10.1 carries sixteen reserved bytes, not a flags word (2.2.3.4)",
                })
            );
        }

        #[test]
        fn what_a_server_sends_round_trips(
            capset in arb_capset(),
            size in any::<[u32; 2]>(),
            monitors in proptest::collection::vec(gcc::arb_monitor_def(), 0..=RESET_GRAPHICS_MAX_MONITORS),
            surface in any::<[u16; 3]>(),
            pixel_format in any::<u8>(),
            origin in any::<[u32; 2]>(),
            frame in any::<[u32; 2]>(),
            codec_id in any::<u16>(),
            dest_rect in arb_rect(),
            codec_context_id in any::<u32>(),
            data in proptest::collection::vec(any::<u8>(), 0..=64),
        ) {
            let [surface_id, width, height] = surface;
            let [timestamp, frame_id] = frame;
            let mut blob = encode_caps_confirm(capset).unwrap();
            blob.extend_from_slice(&encode_reset_graphics(size[0], size[1], &monitors).unwrap());
            blob.extend_from_slice(&encode_create_surface(surface_id, width, height, pixel_format));
            blob.extend_from_slice(&encode_map_surface_to_output(surface_id, origin[0], origin[1]));
            blob.extend_from_slice(&encode_start_frame(timestamp, frame_id));
            blob.extend_from_slice(
                &encode_wire_to_surface_1(surface_id, codec_id, pixel_format, dest_rect, &data).unwrap(),
            );
            blob.extend_from_slice(
                &encode_wire_to_surface_2(surface_id, codec_id, codec_context_id, pixel_format, &data)
                    .unwrap(),
            );
            blob.extend_from_slice(&encode_end_frame(frame_id));
            let flags = match capset {
                CapSet::Flags { flags, .. } => flags,
                CapSet::Version101 => 0,
            };
            prop_assert_eq!(
                decode_all(&blob).unwrap(),
                vec![
                    EgfxPdu::CapsConfirm { version: capset.version(), flags },
                    EgfxPdu::ResetGraphics { width: size[0], height: size[1], monitors },
                    EgfxPdu::CreateSurface { surface_id, width, height, pixel_format },
                    EgfxPdu::MapSurfaceToOutput { surface_id, origin_x: origin[0], origin_y: origin[1] },
                    EgfxPdu::StartFrame { frame_id },
                    EgfxPdu::WireToSurface1 { surface_id, codec_id, pixel_format, dest_rect, data: &data },
                    EgfxPdu::WireToSurface2 { surface_id, codec_id, codec_context_id, pixel_format, data: &data },
                    EgfxPdu::EndFrame { frame_id },
                ]
            );
        }

        #[test]
        fn avc420_bitmap_stream_round_trips(
            regions in proptest::collection::vec(arb_region(), 0..=6),
            bitstream in proptest::collection::vec(any::<u8>(), 0..=64),
        ) {
            let stream = Avc420BitmapStream { regions, bitstream: &bitstream };
            let data = stream.encode().unwrap();
            prop_assert_eq!(Avc420BitmapStream::decode(&data).unwrap(), stream);
        }
    }

    #[test]
    fn caps_confirm_wire_shape() {
        let confirm = encode_caps_confirm(CapSet::Flags {
            version: CAPVERSION_104,
            flags: CAPS_FLAG_AVC_DISABLED,
        })
        .unwrap();
        let mut expected = pdu(CMDID_CAPS_CONFIRM, &CAPVERSION_104.to_le_bytes());
        expected.extend_from_slice(&4u32.to_le_bytes());
        expected.extend_from_slice(&CAPS_FLAG_AVC_DISABLED.to_le_bytes());
        expected[4..8].copy_from_slice(&20u32.to_le_bytes());
        assert_eq!(confirm, expected);
        let confirm_101 = encode_caps_confirm(CapSet::Version101).unwrap();
        assert_eq!(confirm_101.len(), 8 + 8 + 0x10);
        assert_eq!(&confirm_101[4..8], &32u32.to_le_bytes());
        assert!(confirm_101[16..].iter().all(|b| *b == 0));
    }

    #[test]
    fn caps_confirm_refuses_101_written_as_flags() {
        assert_eq!(
            encode_caps_confirm(CapSet::Flags {
                version: CAPVERSION_101,
                flags: 0,
            }),
            Err(EncodeError::InvalidField {
                field: "RDPGFX_CAPSET.version",
                reason: "version 10.1 carries sixteen reserved bytes, not a flags word (2.2.3.4)",
            })
        );
    }

    #[test]
    fn reset_graphics_is_340_bytes_with_its_monitors_and_refuses_a_17th() {
        let monitor = MonitorDef {
            left: -1,
            top: 2,
            right: 1279,
            bottom: 1023,
            flags: MonitorFlags::PRIMARY,
        };
        let reset = encode_reset_graphics(1280, 1024, &[monitor; 16]).unwrap();
        assert_eq!(reset.len(), 340);
        assert_eq!(&reset[4..8], &340u32.to_le_bytes(), "pduLength");
        assert_eq!(&reset[16..20], &16u32.to_le_bytes(), "monitorCount");
        assert_eq!(&reset[20..24], &(-1i32).to_le_bytes(), "left");
        assert_eq!(&reset[32..36], &1023i32.to_le_bytes(), "bottom");
        assert_eq!(&reset[36..40], &1u32.to_le_bytes(), "flags");
        assert_eq!(&reset[320..340], &reset[20..40], "the sixteenth monitor");
        let empty = encode_reset_graphics(1, 2, &[]).unwrap();
        assert_eq!(empty.len(), 340);
        assert!(empty[20..].iter().all(|b| *b == 0), "padding is zero");
        assert_eq!(
            encode_reset_graphics(1280, 1024, &[monitor; 17]),
            Err(EncodeError::TooLong {
                field: "RDPGFX_RESET_GRAPHICS_PDU.monitorCount",
                len: 17,
                max: 16,
            })
        );
    }

    #[test]
    fn surface_and_frame_pdus_wire_shape() {
        assert_eq!(
            encode_create_surface(0x0102, 0x0304, 0x0506, PIXEL_FORMAT_ARGB_8888),
            pdu(CMDID_CREATE_SURFACE, &[2, 1, 4, 3, 6, 5, 0x21])
        );
        assert_eq!(
            encode_map_surface_to_output(0x0102, 0x0304_0506, 7),
            pdu(
                CMDID_MAP_SURFACE_TO_OUTPUT,
                &[2, 1, 0, 0, 6, 5, 4, 3, 7, 0, 0, 0]
            )
        );
        assert_eq!(
            encode_start_frame(0x0102_0304, 9),
            pdu(CMDID_START_FRAME, &[4, 3, 2, 1, 9, 0, 0, 0])
        );
        assert_eq!(encode_end_frame(9), pdu(CMDID_END_FRAME, &[9, 0, 0, 0]));
        let rect = Rect16 {
            left: 1,
            top: 2,
            right: 3,
            bottom: 4,
        };
        assert_eq!(
            encode_wire_to_surface_1(
                5,
                CODECID_AVC420,
                PIXEL_FORMAT_XRGB_8888,
                rect,
                &[0xAA, 0xBB]
            )
            .unwrap(),
            pdu(
                CMDID_WIRE_TO_SURFACE_1,
                &[
                    5, 0, 0x0B, 0, 0x20, 1, 0, 2, 0, 3, 0, 4, 0, 2, 0, 0, 0, 0xAA, 0xBB
                ]
            )
        );
    }

    #[test]
    fn wire_to_surface_2_wire_shape() {
        assert_eq!(
            encode_wire_to_surface_2(
                5,
                CODECID_CAPROGRESSIVE,
                0x0102_0304,
                PIXEL_FORMAT_XRGB_8888,
                &[0xAA, 0xBB]
            )
            .unwrap(),
            pdu(
                CMDID_WIRE_TO_SURFACE_2,
                &[5, 0, 9, 0, 4, 3, 2, 1, 0x20, 2, 0, 0, 0, 0xAA, 0xBB]
            )
        );
        assert_eq!(
            encode_wire_to_surface_2(5, CODECID_CAPROGRESSIVE, 1, PIXEL_FORMAT_XRGB_8888, &[])
                .unwrap(),
            pdu(
                CMDID_WIRE_TO_SURFACE_2,
                &[5, 0, 9, 0, 1, 0, 0, 0, 0x20, 0, 0, 0, 0]
            )
        );
    }

    #[test]
    fn a_pdu_past_the_u32_pdu_length_is_refused() {
        assert_eq!(pdu_length(u32::MAX as usize - 8), Ok(u32::MAX));
        assert!(matches!(
            pdu_length(u32::MAX as usize - 7),
            Err(EncodeError::TooLong {
                field: "RDPGFX_HEADER.pduLength",
                max,
                ..
            }) if max == u32::MAX as usize
        ));
    }

    #[test]
    fn avc420_metablock_wire_shape_and_qp_refusal() {
        let region = |quantization_parameter, progressive| Avc420Region {
            rect: Rect16 {
                left: 0,
                top: 0,
                right: 64,
                bottom: 32,
            },
            quantization_parameter,
            progressive,
            quality: 100,
        };
        let stream = Avc420BitmapStream {
            regions: vec![region(22, false), region(63, true)],
            bitstream: &[0, 0, 0, 1, 0x67],
        };
        assert_eq!(
            stream.encode().unwrap(),
            [
                &[2, 0, 0, 0][..],
                &[0, 0, 0, 0, 64, 0, 32, 0],
                &[0, 0, 0, 0, 64, 0, 32, 0],
                &[22, 100, 63 | 0x80, 100],
                &[0, 0, 0, 1, 0x67],
            ]
            .concat()
        );
        assert_eq!(
            Avc420BitmapStream {
                regions: vec![region(22, false), region(64, false)],
                bitstream: &[],
            }
            .encode(),
            Err(EncodeError::TooLong {
                field: "RDPGFX_H264_QUANT_QUALITY.qp",
                len: 64,
                max: 63,
            })
        );
        // The reserved bit 6 of qpVal is not part of qp.
        let decoded =
            Avc420BitmapStream::decode(&[1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1, 0, 0x40 | 5, 7]).unwrap();
        assert_eq!(decoded.regions[0].quantization_parameter, 5);
        assert!(!decoded.regions[0].progressive);
        assert!(Avc420BitmapStream::decode(&[2, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1, 0, 5, 7]).is_err());
    }

    #[test]
    fn u32_counts_past_u32_are_refused() {
        assert_eq!(
            crate::error::u32_length("f", u32::MAX as usize),
            Ok(u32::MAX)
        );
        #[cfg(target_pointer_width = "64")]
        assert_eq!(
            crate::error::u32_length("f", u32::MAX as usize + 1),
            Err(EncodeError::TooLong {
                field: "f",
                len: u32::MAX as usize + 1,
                max: u32::MAX as usize,
            })
        );
    }

    fn advertise(capsets: &[(u32, &[u8])]) -> Vec<u8> {
        let mut body = (capsets.len() as u16).to_le_bytes().to_vec();
        for (version, data) in capsets {
            body.extend_from_slice(&version.to_le_bytes());
            body.extend_from_slice(&(data.len() as u32).to_le_bytes());
            body.extend_from_slice(data);
        }
        pdu(CMDID_CAPS_ADVERTISE, &body)
    }

    #[test]
    fn version_10_1_takes_sixteen_bytes_and_nothing_else() {
        assert_eq!(
            decode_client_all(&advertise(&[(CAPVERSION_101, &[0; 16])])).unwrap(),
            vec![EgfxClientPdu::CapsAdvertise(vec![CapSet::Version101])]
        );
        for len in [0, 3, 4, 5, 15, 17] {
            assert_eq!(
                decode_client_all(&advertise(&[(CAPVERSION_101, &vec![0; len])])),
                Err(DecodeError::InvalidField {
                    field: "RDPGFX_CAPSET.capsDataLength",
                    reason: "version 10.1 carries sixteen reserved bytes (2.2.3.4)",
                }),
                "10.1 with {len} bytes"
            );
        }
    }

    #[test]
    fn every_other_listed_version_takes_the_four_byte_flags_word_and_nothing_else() {
        for version in FOUR_BYTE_VERSIONS {
            assert_eq!(
                decode_client_all(&advertise(&[(version, &[1, 2, 3, 4])])).unwrap(),
                vec![EgfxClientPdu::CapsAdvertise(vec![CapSet::Flags {
                    version,
                    flags: 0x0403_0201,
                }])]
            );
            for len in [0, 3, 5, 16] {
                assert_eq!(
                    decode_client_all(&advertise(&[(version, &vec![0; len])])),
                    Err(DecodeError::InvalidField {
                        field: "RDPGFX_CAPSET.capsDataLength",
                        reason: "this version carries the four-byte flags word (2.2.3)",
                    }),
                    "{version:#010x} with {len} bytes"
                );
            }
        }
    }

    #[test]
    fn a_capset_of_a_version_2_2_3_does_not_list_is_skipped() {
        let mut message = advertise(&[
            (CAPVERSION_8, &[0; 4]),
            (CAPVERSION_106_ERR, &[0; 4]),
            (0xDEAD_BEEF, &[0xFF; 16]),
            (0x000A_0800, &[]),
            (CAPVERSION_104, &[0x20, 0, 0, 0]),
        ]);
        message.extend_from_slice(&encode_frame_acknowledge(7, 9));
        assert_eq!(
            decode_client_all(&message).unwrap(),
            vec![
                EgfxClientPdu::CapsAdvertise(vec![
                    CapSet::Flags {
                        version: CAPVERSION_8,
                        flags: 0,
                    },
                    CapSet::Flags {
                        version: CAPVERSION_104,
                        flags: 0x20,
                    },
                ]),
                EgfxClientPdu::FrameAcknowledge {
                    queue_depth: QUEUE_DEPTH_UNAVAILABLE,
                    frame_id: 7,
                    total_frames_decoded: 9,
                },
            ]
        );
        let mut overrun = 1u16.to_le_bytes().to_vec();
        overrun.extend_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
        overrun.extend_from_slice(&5u32.to_le_bytes());
        overrun.extend_from_slice(&[0; 4]);
        assert!(
            decode_client_all(&pdu(CMDID_CAPS_ADVERTISE, &overrun)).is_err(),
            "a skipped capset still has to fit the message"
        );
    }

    #[test]
    fn client_commands_this_decoder_does_not_read_are_unknown_and_short_bodies_are_refused() {
        assert_eq!(
            decode_client_all(&pdu(0x0016, &[0; 12])).unwrap(),
            vec![EgfxClientPdu::Unknown { cmd_id: 0x0016 }]
        );
        assert!(decode_client_all(&pdu(CMDID_FRAME_ACKNOWLEDGE, &[0; 11])).is_err());
    }
}
