//! Capability sets and the Demand Active / Confirm Active PDUs (MS-RDPBCGR 2.2.7 / 2.2.1.13) —
//! the second half of `capability-exchange`, after MCS/GCC.
//!
//! Typed structs cover the sets the connect sequence and the differential criteria actually
//! consume (General, Bitmap, Order, Bitmap Cache revisions 1 and 2, Pointer, Input, Brush, Glyph
//! Cache, Offscreen Cache, Virtual Channel, Sound, Multifragment Update, Large Pointer, Surface
//! Commands, Bitmap Codecs); everything else round-trips as [`CapabilitySet::Unknown`] raw bytes
//! and is never refused.

use crate::cursor::ReadCursor;
use crate::error::u16_length;
use crate::{DecodeError, EncodeError};

/// `capabilitySetType`: General.
pub const CAPSET_GENERAL: u16 = 0x0001;
/// `capabilitySetType`: Bitmap.
pub const CAPSET_BITMAP: u16 = 0x0002;
/// `capabilitySetType`: Order.
pub const CAPSET_ORDER: u16 = 0x0003;
/// `capabilitySetType`: Bitmap Cache (revision 1).
pub const CAPSET_BITMAP_CACHE: u16 = 0x0004;
/// `capabilitySetType`: Pointer.
pub const CAPSET_POINTER: u16 = 0x0008;
/// `capabilitySetType`: Sound.
pub const CAPSET_SOUND: u16 = 0x000C;
/// `capabilitySetType`: Input.
pub const CAPSET_INPUT: u16 = 0x000D;
/// `capabilitySetType`: Brush.
pub const CAPSET_BRUSH: u16 = 0x000F;
/// `capabilitySetType`: Glyph Cache.
pub const CAPSET_GLYPH_CACHE: u16 = 0x0010;
/// `capabilitySetType`: Offscreen Bitmap Cache.
pub const CAPSET_OFFSCREEN_CACHE: u16 = 0x0011;
/// `capabilitySetType`: Bitmap Cache (revision 2).
pub const CAPSET_BITMAP_CACHE_REV2: u16 = 0x0013;
/// `capabilitySetType`: Bitmap Cache Host Support (server, 2.2.7.2.1).
pub const CAPSET_BITMAP_CACHE_HOST_SUPPORT: u16 = 0x0012;
/// `capabilitySetType`: Virtual Channel.
pub const CAPSET_VIRTUAL_CHANNEL: u16 = 0x0014;
/// `capabilitySetType`: Multifragment Update.
pub const CAPSET_MULTIFRAGMENT_UPDATE: u16 = 0x001A;
/// `capabilitySetType`: Large Pointer.
pub const CAPSET_LARGE_POINTER: u16 = 0x001B;
/// `capabilitySetType`: Surface Commands.
pub const CAPSET_SURFACE_COMMANDS: u16 = 0x001C;
/// `capabilitySetType`: Bitmap Codecs.
pub const CAPSET_BITMAP_CODECS: u16 = 0x001D;

/// `extraFlags`: fast-path output supported.
pub const GENERAL_FASTPATH_OUTPUT_SUPPORTED: u16 = 0x0001;
/// `extraFlags`: long credentials supported.
pub const GENERAL_LONG_CREDENTIALS_SUPPORTED: u16 = 0x0004;
/// `extraFlags`: auto-reconnection supported — the server then issues an auto-reconnect cookie
/// in Save Session Info (issue #306).
pub const GENERAL_AUTORECONNECT_SUPPORTED: u16 = 0x0008;
/// `extraFlags`: salted MAC (Standard RDP Security only).
pub const GENERAL_ENC_SALTED_CHECKSUM: u16 = 0x0010;
/// `extraFlags`: no bitmap compression header.
pub const GENERAL_NO_BITMAP_COMPRESSION_HDR: u16 = 0x0400;

/// `drawingFlags`: lossy compression of 32 bpp bitmaps by reducing color fidelity.
pub const DRAW_ALLOW_DYNAMIC_COLOR_FIDELITY: u8 = 0x02;
/// `drawingFlags`: chroma subsampling of 32 bpp bitmaps.
pub const DRAW_ALLOW_COLOR_SUBSAMPLING: u8 = 0x04;
/// `drawingFlags`: the alpha channel of 32 bpp bitmaps may be dropped.
pub const DRAW_ALLOW_SKIP_ALPHA: u8 = 0x08;
/// `drawingFlags`: unused, and ignored.
pub const DRAW_UNUSED_FLAG: u8 = 0x10;

/// `flags` (Virtual Channel): the client takes compressed server-to-client channel data.
pub const VCCAPS_COMPR_SC: u32 = 0x0000_0001;
/// `flags` (Virtual Channel): the server takes compressed client-to-server data, 8K.
pub const VCCAPS_COMPR_CS_8K: u32 = 0x0000_0002;

/// `inputFlags`: scancode input events (mandatory).
pub const INPUT_FLAG_SCANCODES: u16 = 0x0001;
/// `inputFlags`: extended mouse-button (MouseX) events.
pub const INPUT_FLAG_MOUSEX: u16 = 0x0004;
/// `inputFlags`: Unicode keyboard events.
pub const INPUT_FLAG_UNICODE: u16 = 0x0010;
/// `inputFlags`: fast-path input events. Server-advertised (in Demand Active); the client
/// sends fast-path input only when the server set this or [`INPUT_FLAG_FASTPATH_INPUT2`].
pub const INPUT_FLAG_FASTPATH_INPUT: u16 = 0x0008;
/// `inputFlags`: fast-path input v2 (CredSSP-era servers advertise this form).
pub const INPUT_FLAG_FASTPATH_INPUT2: u16 = 0x0020;
/// `inputFlags`: horizontal mouse wheel events (`TS_INPUT_FLAG_MOUSE_HWHEEL`).
pub const INPUT_FLAG_MOUSE_HWHEEL: u16 = 0x0100;

/// `largePointerSupportFlags`: pointer shapes up to 96×96 (`LARGE_POINTER_FLAG_96x96`, 2.2.7.2.7).
pub const LARGE_POINTER_FLAG_96X96: u16 = 0x0001;
/// `largePointerSupportFlags`: pointer shapes up to 384×384, and the Fast-Path Large Pointer
/// Update that carries the ones past 96×96 (`LARGE_POINTER_FLAG_384x384`, 2.2.7.2.7).
pub const LARGE_POINTER_FLAG_384X384: u16 = 0x0002;

/// `cmdFlags`: Set Surface Bits is supported (`SURFCMDS_SET_SURFACE_BITS`, 2.2.7.2.9).
pub const SURFCMDS_SET_SURFACE_BITS: u32 = 0x0000_0002;
/// `cmdFlags`: Frame Marker is supported (`SURFCMDS_FRAME_MARKER`).
pub const SURFCMDS_FRAME_MARKER: u32 = 0x0000_0010;
/// `cmdFlags`: Stream Surface Bits is supported (`SURFCMDS_STREAM_SURFACE_BITS`).
pub const SURFCMDS_STREAM_SURFACE_BITS: u32 = 0x0000_0040;

/// `codecGUID` of NSCodec (`CODEC_GUID_NSCODEC`, 2.2.7.2.10.1.1) in wire order: `Data1`-`Data3`
/// little-endian, `Data4` verbatim.
pub const CODEC_GUID_NSCODEC: [u8; 16] = [
    0xb9, 0x1b, 0x8d, 0xca, 0x0f, 0x00, 0x4f, 0x15, 0x58, 0x9f, 0xae, 0x2d, 0x1a, 0x87, 0xe2, 0xd6,
];
/// `codecID` of NSCodec: 2.2.7.2.10.1.1 fixes it at 1 and reserves 1 for it.
pub const CODEC_ID_NSCODEC: u8 = 0x01;

/// `soundFlags`: playing a beep is supported (`SOUND_FLAG_BEEPS`, 2.2.7.1.11) — and so the
/// Play Sound PDU must be ([`crate::sound::PlaySound`]).
pub const SOUND_FLAG_BEEPS: u16 = 0x0001;

/// `orderFlags`: order negotiation supported (MUST be set).
pub const ORDER_NEGOTIATE_SUPPORT: u16 = 0x0002;
/// `orderFlags`: zero bounds deltas supported (MUST be set).
pub const ORDER_ZERO_BOUNDS_DELTAS_SUPPORT: u16 = 0x0008;

/// `orderFlags`: `orderSupportExFlags` holds valid data (`ORDERFLAGS_EXTRA_FLAGS`).
pub const ORDER_FLAGS_EXTRA_FLAGS: u16 = 0x0080;
/// `orderSupportExFlags`: Cache Bitmap (Revision 3) is supported.
pub const ORDERFLAGS_EX_CACHE_BITMAP_REV3_SUPPORT: u16 = 0x0002;
/// `orderSupportExFlags`: the Frame Marker alternate secondary order is supported.
pub const ORDERFLAGS_EX_ALTSEC_FRAME_MARKER_SUPPORT: u16 = 0x0004;

/// `orderSupport` index of the GlyphIndex primary drawing order (`TS_NEG_INDEX_INDEX`).
pub const ORDER_NEG_INDEX_INDEX: usize = 0x1B;
/// `GlyphSupportLevel` `GLYPH_SUPPORT_FULL`: Cache Glyph (Revision 1), as `PARTIAL`.
pub const GLYPH_SUPPORT_FULL: u16 = 0x0002;
/// `GlyphSupportLevel` `GLYPH_SUPPORT_ENCODE`: Cache Glyph (Revision 2).
pub const GLYPH_SUPPORT_ENCODE: u16 = 0x0003;
/// `orderSupport` index of the DstBlt primary drawing order (`TS_NEG_DSTBLT_INDEX`).
pub const ORDER_NEG_DSTBLT_INDEX: usize = 0x00;
/// `orderSupport` index of the PatBlt and OpaqueRect primary drawing orders
/// (`TS_NEG_PATBLT_INDEX`): one index negotiates both.
pub const ORDER_NEG_PATBLT_INDEX: usize = 0x01;
/// `orderSupport` index of the ScrBlt primary drawing order (`TS_NEG_SCRBLT_INDEX`).
pub const ORDER_NEG_SCRBLT_INDEX: usize = 0x02;
/// `orderSupport` index of the MemBlt primary drawing order (`TS_NEG_MEMBLT_INDEX`).
pub const ORDER_NEG_MEMBLT_INDEX: usize = 0x03;
/// `orderSupport` index of the Mem3Blt primary drawing order (`TS_NEG_MEM3BLT_INDEX`).
pub const ORDER_NEG_MEM3BLT_INDEX: usize = 0x04;
/// `orderSupport` index of the MultiOpaqueRect primary drawing order
/// (`TS_NEG_MULTIOPAQUERECT_INDEX`).
pub const ORDER_NEG_MULTIOPAQUERECT_INDEX: usize = 0x12;
/// `orderSupport` index of the Polyline primary drawing order (`TS_NEG_POLYLINE_INDEX`).
pub const ORDER_NEG_POLYLINE_INDEX: usize = 0x16;

/// `CacheFlags` (Bitmap Cache revision 2): the client sends a Persistent Key List PDU.
pub const PERSISTENT_KEYS_EXPECTED_FLAG: u16 = 0x0001;
/// `CacheFlags` (Bitmap Cache revision 2): the client supports a cache waiting list.
pub const ALLOW_CACHE_WAITING_LIST_FLAG: u16 = 0x0002;
/// The most bitmap caches a revision 2 set describes (`NumCellCaches`).
pub const BITMAP_CACHE_REV2_MAX_CELLS: usize = 5;
/// The most entries each revision 2 bitmap cache may hold, by cache ID (2.2.7.1.4.2).
pub const BITMAP_CACHE_REV2_MAX_ENTRIES: [u32; BITMAP_CACHE_REV2_MAX_CELLS] =
    [600, 600, 65536, 4096, 2048];
/// The most entries a revision 2 cache's `NumEntries` carries: 31 bits, beside the persistence
/// bit. [`CapabilitySet::encode`] refuses more.
pub const BITMAP_CACHE_REV2_FIELD_MAX_ENTRIES: u32 = 0x7FFF_FFFF;

/// General Capability Set (TS_GENERAL_CAPABILITYSET, 2.2.7.1.1).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GeneralCapabilitySet {
    /// `osMajorType` (1 = Windows).
    pub os_major_type: u16,
    /// `osMinorType` (3 = Windows NT).
    pub os_minor_type: u16,
    /// `extraFlags` (`GENERAL_*` bits) — the Demand Active counterpart of GCC's
    /// `earlyCapabilityFlags` for output-path features.
    pub extra_flags: u16,
    /// `refreshRectSupport` (server-advertised).
    pub refresh_rect_support: u8,
    /// `suppressOutputSupport` (server-advertised).
    pub suppress_output_support: u8,
}

/// `protocolVersion` — always 0x0200.
const GENERAL_PROTOCOL_VERSION: u16 = 0x0200;

impl GeneralCapabilitySet {
    fn encode_body(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.os_major_type.to_le_bytes());
        out.extend_from_slice(&self.os_minor_type.to_le_bytes());
        out.extend_from_slice(&GENERAL_PROTOCOL_VERSION.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // pad2octetsA
        out.extend_from_slice(&0u16.to_le_bytes()); // generalCompressionTypes
        out.extend_from_slice(&self.extra_flags.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // updateCapabilityFlag
        out.extend_from_slice(&0u16.to_le_bytes()); // remoteUnshareFlag
        out.extend_from_slice(&0u16.to_le_bytes()); // generalCompressionLevel
        out.push(self.refresh_rect_support);
        out.push(self.suppress_output_support);
    }

    fn decode_body(cur: &mut ReadCursor<'_>) -> Result<Self, DecodeError> {
        let os_major_type = cur.read_u16_le()?;
        let os_minor_type = cur.read_u16_le()?;
        cur.read_u16_le()?; // protocolVersion
        cur.read_u16_le()?; // pad2octetsA
        cur.read_u16_le()?; // generalCompressionTypes
        let extra_flags = cur.read_u16_le()?;
        cur.read_u16_le()?; // updateCapabilityFlag
        cur.read_u16_le()?; // remoteUnshareFlag
        cur.read_u16_le()?; // generalCompressionLevel
        // Trailing support bytes are absent in pre-5.1 servers; default 0.
        let refresh_rect_support = cur.read_u8().unwrap_or(0);
        let suppress_output_support = cur.read_u8().unwrap_or(0);
        Ok(Self {
            os_major_type,
            os_minor_type,
            extra_flags,
            refresh_rect_support,
            suppress_output_support,
        })
    }
}

/// Bitmap Capability Set (TS_BITMAP_CAPABILITYSET, 2.2.7.1.2). The server's copy carries the
/// **negotiated desktop size**; the client echoes that size back in Confirm Active.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BitmapCapabilitySet {
    /// `preferredBitsPerPixel` — the negotiated color depth in the server's copy.
    pub preferred_bits_per_pixel: u16,
    /// `desktopWidth` — the negotiated width in the server's copy.
    pub desktop_width: u16,
    /// `desktopHeight` — the negotiated height in the server's copy.
    pub desktop_height: u16,
    /// `desktopResizeFlag` — whether desktop resizing is supported.
    pub desktop_resize_flag: u16,
    /// `drawingFlags`.
    pub drawing_flags: u8,
}

impl BitmapCapabilitySet {
    fn encode_body(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.preferred_bits_per_pixel.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes()); // receive1BitPerPixel (ignored, MUST 1)
        out.extend_from_slice(&1u16.to_le_bytes()); // receive4BitsPerPixel
        out.extend_from_slice(&1u16.to_le_bytes()); // receive8BitsPerPixel
        out.extend_from_slice(&self.desktop_width.to_le_bytes());
        out.extend_from_slice(&self.desktop_height.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // pad2octets
        out.extend_from_slice(&self.desktop_resize_flag.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes()); // bitmapCompressionFlag (MUST 1)
        out.push(0); // highColorFlags (MUST 0)
        out.push(self.drawing_flags);
        out.extend_from_slice(&1u16.to_le_bytes()); // multipleRectangleSupport (MUST 1)
        out.extend_from_slice(&0u16.to_le_bytes()); // pad2octetsB
    }

    fn decode_body(cur: &mut ReadCursor<'_>) -> Result<Self, DecodeError> {
        let preferred_bits_per_pixel = cur.read_u16_le()?;
        cur.read_u16_le()?; // receive1BitPerPixel
        cur.read_u16_le()?; // receive4BitsPerPixel
        cur.read_u16_le()?; // receive8BitsPerPixel
        let desktop_width = cur.read_u16_le()?;
        let desktop_height = cur.read_u16_le()?;
        cur.read_u16_le()?; // pad2octets
        let desktop_resize_flag = cur.read_u16_le()?;
        cur.read_u16_le()?; // bitmapCompressionFlag
        cur.read_u8()?; // highColorFlags
        let drawing_flags = cur.read_u8()?;
        // multipleRectangleSupport + pad may be truncated by old servers.
        let _ = cur.read_u16_le();
        let _ = cur.read_u16_le();
        Ok(Self {
            preferred_bits_per_pixel,
            desktop_width,
            desktop_height,
            desktop_resize_flag,
            drawing_flags,
        })
    }
}

/// Order Capability Set (TS_ORDER_CAPABILITYSET, 2.2.7.1.3). `order_support` indexes which
/// drawing orders the sender handles — all zeros means "send me bitmap updates instead",
/// which is exactly right until the orders epic (#22: false positives crash us).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrderCapabilitySet {
    /// `orderFlags` (must include the two mandatory `ORDER_*` bits).
    pub order_flags: u16,
    /// `orderSupport[32]` — one byte per order type.
    pub order_support: [u8; 32],
    /// `orderSupportExFlags` (`ORDERFLAGS_EX_*`), read by the server only under
    /// [`ORDER_FLAGS_EXTRA_FLAGS`].
    pub order_support_ex_flags: u16,
    /// `desktopSaveSize` — save-bitmap buffer size (0: unsupported).
    pub desktop_save_size: u32,
}

impl Default for OrderCapabilitySet {
    fn default() -> Self {
        Self {
            order_flags: ORDER_NEGOTIATE_SUPPORT | ORDER_ZERO_BOUNDS_DELTAS_SUPPORT,
            order_support: [0; 32],
            order_support_ex_flags: 0,
            desktop_save_size: 0,
        }
    }
}

impl OrderCapabilitySet {
    fn encode_body(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&[0u8; 16]); // terminalDescriptor (ignored)
        out.extend_from_slice(&0u32.to_le_bytes()); // pad4octetsA
        out.extend_from_slice(&1u16.to_le_bytes()); // desktopSaveXGranularity
        out.extend_from_slice(&20u16.to_le_bytes()); // desktopSaveYGranularity
        out.extend_from_slice(&0u16.to_le_bytes()); // pad2octetsA
        out.extend_from_slice(&1u16.to_le_bytes()); // maximumOrderLevel (ORD_LEVEL_1_ORDERS)
        out.extend_from_slice(&0u16.to_le_bytes()); // numberFonts (ignored)
        out.extend_from_slice(&self.order_flags.to_le_bytes());
        out.extend_from_slice(&self.order_support);
        out.extend_from_slice(&0u16.to_le_bytes()); // textFlags (ignored)
        out.extend_from_slice(&self.order_support_ex_flags.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // pad4octetsB
        out.extend_from_slice(&self.desktop_save_size.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // pad2octetsC
        out.extend_from_slice(&0u16.to_le_bytes()); // pad2octetsD
        out.extend_from_slice(&0u16.to_le_bytes()); // textANSICodePage
        out.extend_from_slice(&0u16.to_le_bytes()); // pad2octetsE
    }

    fn decode_body(cur: &mut ReadCursor<'_>) -> Result<Self, DecodeError> {
        cur.read_slice(16)?; // terminalDescriptor
        cur.read_u32_le()?; // pad4octetsA
        cur.read_u16_le()?; // desktopSaveXGranularity
        cur.read_u16_le()?; // desktopSaveYGranularity
        cur.read_u16_le()?; // pad2octetsA
        cur.read_u16_le()?; // maximumOrderLevel
        cur.read_u16_le()?; // numberFonts
        let order_flags = cur.read_u16_le()?;
        let mut order_support = [0u8; 32];
        order_support.copy_from_slice(cur.read_slice(32)?);
        cur.read_u16_le()?; // textFlags
        let order_support_ex_flags = cur.read_u16_le()?;
        cur.read_u32_le()?; // pad4octetsB
        let desktop_save_size = cur.read_u32_le()?;
        // Remaining pads/code page may be truncated; nothing read from them.
        Ok(Self {
            order_flags,
            order_support,
            order_support_ex_flags,
            desktop_save_size,
        })
    }
}

/// Pointer Capability Set (TS_POINTER_CAPABILITYSET, 2.2.7.1.5).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PointerCapabilitySet {
    /// `colorPointerFlag` (MUST be 1 from clients).
    pub color_pointer_flag: u16,
    /// `colorPointerCacheSize`.
    pub color_pointer_cache_size: u16,
    /// `pointerCacheSize` (optional trailing field; 0 when absent).
    pub pointer_cache_size: u16,
}

impl PointerCapabilitySet {
    fn encode_body(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.color_pointer_flag.to_le_bytes());
        out.extend_from_slice(&self.color_pointer_cache_size.to_le_bytes());
        out.extend_from_slice(&self.pointer_cache_size.to_le_bytes());
    }

    fn decode_body(cur: &mut ReadCursor<'_>) -> Result<Self, DecodeError> {
        let color_pointer_flag = cur.read_u16_le()?;
        let color_pointer_cache_size = cur.read_u16_le()?;
        let pointer_cache_size = cur.read_u16_le().unwrap_or(0);
        Ok(Self {
            color_pointer_flag,
            color_pointer_cache_size,
            pointer_cache_size,
        })
    }
}

/// Input Capability Set (TS_INPUT_CAPABILITYSET, 2.2.7.1.6). The keyboard fields repeat the
/// GCC Client Core Data values — the default builder copies them from there so the two never
/// disagree.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct InputCapabilitySet {
    /// `inputFlags` (`INPUT_FLAG_*` bits).
    pub input_flags: u16,
    /// `keyboardLayout` (mirrors GCC core data).
    pub keyboard_layout: u32,
    /// `keyboardType` (mirrors GCC core data).
    pub keyboard_type: u32,
    /// `keyboardSubType` (mirrors GCC core data).
    pub keyboard_subtype: u32,
    /// `keyboardFunctionKey` (mirrors GCC core data).
    pub keyboard_function_key: u32,
}

impl InputCapabilitySet {
    fn encode_body(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.input_flags.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // pad2octetsA
        out.extend_from_slice(&self.keyboard_layout.to_le_bytes());
        out.extend_from_slice(&self.keyboard_type.to_le_bytes());
        out.extend_from_slice(&self.keyboard_subtype.to_le_bytes());
        out.extend_from_slice(&self.keyboard_function_key.to_le_bytes());
        out.extend_from_slice(&[0u8; 64]); // imeFileName (zeroed; IME epic is backlog)
    }

    fn decode_body(cur: &mut ReadCursor<'_>) -> Result<Self, DecodeError> {
        let input_flags = cur.read_u16_le()?;
        cur.read_u16_le()?; // pad2octetsA
        let keyboard_layout = cur.read_u32_le()?;
        let keyboard_type = cur.read_u32_le()?;
        let keyboard_subtype = cur.read_u32_le()?;
        let keyboard_function_key = cur.read_u32_le()?;
        // imeFileName (64 bytes) may be truncated; not consumed.
        Ok(Self {
            input_flags,
            keyboard_layout,
            keyboard_type,
            keyboard_subtype,
            keyboard_function_key,
        })
    }
}

/// Virtual Channel Capability Set (TS_VIRTUALCHANNEL_CAPABILITYSET, 2.2.7.1.10).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct VirtualChannelCapabilitySet {
    /// `flags` — compression support (0 = none).
    pub flags: u32,
    /// `VCChunkSize` — optional; 0 when absent.
    pub chunk_size: u32,
}

impl VirtualChannelCapabilitySet {
    fn encode_body(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.flags.to_le_bytes());
        out.extend_from_slice(&self.chunk_size.to_le_bytes());
    }

    fn decode_body(cur: &mut ReadCursor<'_>) -> Result<Self, DecodeError> {
        let flags = cur.read_u32_le()?;
        let chunk_size = cur.read_u32_le().unwrap_or(0);
        Ok(Self { flags, chunk_size })
    }
}

/// Bitmap Cache Capability Set, revision 1 (TS_BITMAPCACHE_CAPABILITYSET, 2.2.7.1.4.1): 24
/// padding bytes, then three caches.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BitmapCacheCapabilitySet {
    /// `(CacheNEntries, CacheNMaximumCellSize)` for caches 0, 1 and 2.
    pub caches: [(u16, u16); 3],
}

impl BitmapCacheCapabilitySet {
    fn encode_body(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&[0u8; 24]); // pad1 … pad6
        for (entries, cell_size) in self.caches {
            out.extend_from_slice(&entries.to_le_bytes());
            out.extend_from_slice(&cell_size.to_le_bytes());
        }
    }

    fn decode_body(cur: &mut ReadCursor<'_>) -> Result<Self, DecodeError> {
        cur.read_slice(24)?; // pad1 … pad6
        let mut caches = [(0, 0); 3];
        for cache in &mut caches {
            *cache = (cur.read_u16_le()?, cur.read_u16_le()?);
        }
        Ok(Self { caches })
    }
}

/// Brush Capability Set (TS_BRUSH_CAPABILITYSET, 2.2.7.1.7).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BrushCapabilitySet {
    /// `brushSupportLevel`: 0 `BRUSH_DEFAULT`, 1 `BRUSH_COLOR_8x8`, 2 `BRUSH_COLOR_FULL`.
    pub brush_support_level: u32,
}

impl BrushCapabilitySet {
    fn encode_body(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.brush_support_level.to_le_bytes());
    }

    fn decode_body(cur: &mut ReadCursor<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            brush_support_level: cur.read_u32_le()?,
        })
    }
}

/// Glyph Cache Capability Set (TS_GLYPHCACHE_CAPABILITYSET, 2.2.7.1.8).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GlyphCacheCapabilitySet {
    /// `GlyphCache`: ten `(CacheEntries, CacheMaximumCellSize)` definitions.
    pub glyph_cache: [(u16, u16); 10],
    /// `FragCache`.
    pub frag_cache: u32,
    /// `GlyphSupportLevel`: 0 `GLYPH_SUPPORT_NONE`, 1 `PARTIAL`, 2 `FULL`, 3 `ENCODE`.
    pub glyph_support_level: u16,
}

impl GlyphCacheCapabilitySet {
    fn encode_body(&self, out: &mut Vec<u8>) {
        for (entries, cell_size) in self.glyph_cache {
            out.extend_from_slice(&entries.to_le_bytes());
            out.extend_from_slice(&cell_size.to_le_bytes());
        }
        out.extend_from_slice(&self.frag_cache.to_le_bytes());
        out.extend_from_slice(&self.glyph_support_level.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // pad2octets
    }

    fn decode_body(cur: &mut ReadCursor<'_>) -> Result<Self, DecodeError> {
        let mut glyph_cache = [(0, 0); 10];
        for cache in &mut glyph_cache {
            *cache = (cur.read_u16_le()?, cur.read_u16_le()?);
        }
        let frag_cache = cur.read_u32_le()?;
        let glyph_support_level = cur.read_u16_le()?;
        cur.read_u16_le()?; // pad2octets
        Ok(Self {
            glyph_cache,
            frag_cache,
            glyph_support_level,
        })
    }
}

/// One bitmap cache of a revision 2 set (TS_BITMAPCACHE_CELL_CACHE_INFO, 2.2.7.1.4.2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BitmapCacheCellInfo {
    /// `NumEntries` (31 bits).
    pub entries: u32,
    /// `k`: the cache persists across connections, so every bitmap stored in it carries a key.
    pub persistent: bool,
}

/// Revision 2 Bitmap Cache Capability Set (TS_BITMAPCACHE_CAPABILITYSET_REV2, 2.2.7.1.4.2).
/// Client to server only.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BitmapCacheRev2CapabilitySet {
    /// `CacheFlags` ([`PERSISTENT_KEYS_EXPECTED_FLAG`], [`ALLOW_CACHE_WAITING_LIST_FLAG`]).
    pub cache_flags: u16,
    /// The caches in use, by cache ID; `NumCellCaches` is the length. Decoding and
    /// [`CapabilitySet::encode`] refuse more than [`BITMAP_CACHE_REV2_MAX_CELLS`].
    pub cells: Vec<BitmapCacheCellInfo>,
}

impl BitmapCacheRev2CapabilitySet {
    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        let count = u8::try_from(self.cells.len())
            .ok()
            .filter(|_| self.cells.len() <= BITMAP_CACHE_REV2_MAX_CELLS)
            .ok_or(EncodeError::TooLong {
                field: "TS_BITMAPCACHE_CAPABILITYSET_REV2.NumCellCaches",
                len: self.cells.len(),
                max: BITMAP_CACHE_REV2_MAX_CELLS,
            })?;
        if let Some(cell) = self
            .cells
            .iter()
            .find(|c| c.entries > BITMAP_CACHE_REV2_FIELD_MAX_ENTRIES)
        {
            return Err(EncodeError::TooLong {
                field: "TS_BITMAPCACHE_CELL_CACHE_INFO.NumEntries",
                len: cell.entries as usize,
                max: BITMAP_CACHE_REV2_FIELD_MAX_ENTRIES as usize,
            });
        }
        out.extend_from_slice(&self.cache_flags.to_le_bytes());
        out.push(0); // pad2
        out.push(count);
        for index in 0..BITMAP_CACHE_REV2_MAX_CELLS {
            let cell = self.cells.get(index).copied().unwrap_or_default();
            let info = cell.entries | (u32::from(cell.persistent) << 31);
            out.extend_from_slice(&info.to_le_bytes());
        }
        out.extend_from_slice(&[0u8; 12]); // pad3
        Ok(())
    }

    fn decode_body(cur: &mut ReadCursor<'_>) -> Result<Self, DecodeError> {
        let cache_flags = cur.read_u16_le()?;
        cur.read_u8()?; // pad2
        let count = usize::from(cur.read_u8()?);
        if count > BITMAP_CACHE_REV2_MAX_CELLS {
            return Err(DecodeError::InvalidField {
                field: "TS_BITMAPCACHE_CAPABILITYSET_REV2.NumCellCaches",
                reason: "more than 5 bitmap caches",
            });
        }
        let mut cells = Vec::with_capacity(count);
        for index in 0..BITMAP_CACHE_REV2_MAX_CELLS {
            let info = cur.read_u32_le()?;
            if index < count {
                cells.push(BitmapCacheCellInfo {
                    entries: info & BITMAP_CACHE_REV2_FIELD_MAX_ENTRIES,
                    persistent: info & 0x8000_0000 != 0,
                });
            }
        }
        cur.read_slice(12)?; // pad3
        Ok(Self { cache_flags, cells })
    }
}

/// Offscreen Bitmap Cache Capability Set (TS_OFFSCREEN_CAPABILITYSET, 2.2.7.1.9).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OffscreenCacheCapabilitySet {
    /// `offscreenSupportLevel`: 0 `FALSE`, 1 `TRUE`.
    pub offscreen_support_level: u32,
    /// `offscreenCacheSize`, in KB.
    pub offscreen_cache_size: u16,
    /// `offscreenCacheEntries`.
    pub offscreen_cache_entries: u16,
}

impl OffscreenCacheCapabilitySet {
    fn encode_body(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.offscreen_support_level.to_le_bytes());
        out.extend_from_slice(&self.offscreen_cache_size.to_le_bytes());
        out.extend_from_slice(&self.offscreen_cache_entries.to_le_bytes());
    }

    fn decode_body(cur: &mut ReadCursor<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            offscreen_support_level: cur.read_u32_le()?,
            offscreen_cache_size: cur.read_u16_le()?,
            offscreen_cache_entries: cur.read_u16_le()?,
        })
    }
}

/// Sound Capability Set (TS_SOUND_CAPABILITYSET, 2.2.7.1.11). Client to server only.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SoundCapabilitySet {
    /// `soundFlags` ([`SOUND_FLAG_BEEPS`]). Bits the spec does not define are kept.
    pub sound_flags: u16,
}

impl SoundCapabilitySet {
    fn encode_body(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.sound_flags.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // pad2octetsA
    }

    fn decode_body(cur: &mut ReadCursor<'_>) -> Result<Self, DecodeError> {
        let sound_flags = cur.read_u16_le()?;
        cur.read_u16_le()?; // pad2octetsA
        Ok(Self { sound_flags })
    }
}

/// Multifragment Update Capability Set (TS_MULTIFRAGMENTUPDATE_CAPABILITYSET, 2.2.7.2.6).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MultifragmentUpdateCapabilitySet {
    /// `MaxRequestSize`: the largest reassembled fast-path update the sender accepts, in bytes.
    pub max_request_size: u32,
}

impl MultifragmentUpdateCapabilitySet {
    fn encode_body(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.max_request_size.to_le_bytes());
    }

    fn decode_body(cur: &mut ReadCursor<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            max_request_size: cur.read_u32_le()?,
        })
    }
}

/// Large Pointer Capability Set (TS_LARGE_POINTER_CAPABILITYSET, 2.2.7.2.7).
///
/// Off by default: a host adds the set to its capabilities. Without it, Windows Server 2019 hides a
/// cursor past 32×32 instead of shrinking it. With it, the ordinary arrow arrives as a shape as
/// well, not as the default system pointer.
///
/// The set needs a [`MultifragmentUpdateCapabilitySet`] beside it, whose `max_request_size` is at
/// least 38,055 for [`LARGE_POINTER_FLAG_96X96`] and 608,299 for [`LARGE_POINTER_FLAG_384X384`]. A
/// 384×384 shape is 589,824 bytes of RGBA, and the session keeps one for each slot of
/// [`PointerCapabilitySet::pointer_cache_size`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LargePointerCapabilitySet {
    /// `largePointerSupportFlags` ([`LARGE_POINTER_FLAG_96X96`], [`LARGE_POINTER_FLAG_384X384`]).
    /// Bits the spec does not define are kept.
    pub large_pointer_support_flags: u16,
}

impl LargePointerCapabilitySet {
    fn encode_body(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.large_pointer_support_flags.to_le_bytes());
    }

    fn decode_body(cur: &mut ReadCursor<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            large_pointer_support_flags: cur.read_u16_le()?,
        })
    }
}

/// Surface Commands Capability Set (TS_SURFCMDS_CAPABILITYSET, 2.2.7.2.9).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SurfaceCommandsCapabilitySet {
    /// `cmdFlags` ([`SURFCMDS_SET_SURFACE_BITS`], [`SURFCMDS_FRAME_MARKER`],
    /// [`SURFCMDS_STREAM_SURFACE_BITS`]). Bits the spec does not define are kept.
    pub cmd_flags: u32,
}

impl SurfaceCommandsCapabilitySet {
    fn encode_body(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.cmd_flags.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // reserved
    }

    fn decode_body(cur: &mut ReadCursor<'_>) -> Result<Self, DecodeError> {
        let cmd_flags = cur.read_u32_le()?;
        cur.read_u32_le()?; // reserved
        Ok(Self { cmd_flags })
    }
}

/// NSCodec Capability Set (TS_NSCODEC_CAPABILITYSET, `[MS-RDPNSC]` 2.2.1): the
/// `codecProperties` of an NSCodec entry in a Bitmap Codecs set. The receiver configures its
/// encoder from it (3.1.5.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NsCodecProperties {
    /// `fAllowDynamicFidelity`: lossy colour-loss reduction is allowed.
    pub allow_dynamic_fidelity: bool,
    /// `fAllowSubsampling`: chroma subsampling is allowed.
    pub allow_subsampling: bool,
    /// `colorLossLevel`, 1..=7.
    pub color_loss_level: u8,
}

impl NsCodecProperties {
    /// The 3-byte `codecProperties` blob.
    pub fn encode(&self) -> Vec<u8> {
        vec![
            u8::from(self.allow_dynamic_fidelity),
            u8::from(self.allow_subsampling),
            self.color_loss_level,
        ]
    }

    /// Decode a `codecProperties` blob. A flag other than 0 or 1, a `colorLossLevel` outside
    /// 1..=7, or a blob that is not exactly 3 bytes is a typed error.
    pub fn decode(properties: &[u8]) -> Result<Self, DecodeError> {
        let [fidelity, subsampling, color_loss_level] = *properties else {
            return Err(DecodeError::InvalidField {
                field: "TS_NSCODEC_CAPABILITYSET",
                reason: "codecProperties must be exactly 3 bytes",
            });
        };
        let flag = |value: u8, field: &'static str| match value {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(DecodeError::InvalidField {
                field,
                reason: "must be 0 or 1",
            }),
        };
        if !(1..=7).contains(&color_loss_level) {
            return Err(DecodeError::InvalidField {
                field: "TS_NSCODEC_CAPABILITYSET.colorLossLevel",
                reason: "must be in 1..=7",
            });
        }
        Ok(Self {
            allow_dynamic_fidelity: flag(
                fidelity,
                "TS_NSCODEC_CAPABILITYSET.fAllowDynamicFidelity",
            )?,
            allow_subsampling: flag(subsampling, "TS_NSCODEC_CAPABILITYSET.fAllowSubsampling")?,
            color_loss_level,
        })
    }
}

/// One codec entry in the Bitmap Codecs Capability Set (TS_BITMAPCODEC, 2.2.7.2.10.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BitmapCodec {
    /// `codecGUID` (16 bytes, e.g. RemoteFX / NSCodec).
    pub guid: [u8; 16],
    /// `codecID` — the per-session ID the server will reference.
    pub id: u8,
    /// `codecProperties` — codec-specific blob, kept raw ([`NsCodecProperties`] reads NSCodec's).
    pub properties: Vec<u8>,
}

/// The most codecs a Bitmap Codecs capability set carries: its `bitmapCodecCount` is one byte
/// (`[MS-RDPBCGR]` 2.2.7.2.10).
pub const MAX_BITMAP_CODECS: usize = u8::MAX as usize;

/// Bitmap Codecs Capability Set (TS_BITMAPCODECS_CAPABILITYSET, 2.2.7.2.10).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BitmapCodecsCapabilitySet {
    /// The advertised codecs, at most [`MAX_BITMAP_CODECS`]: [`CapabilitySet::encode`] refuses
    /// more (#704), as `justrdp`'s connect layer does (#674).
    pub codecs: Vec<BitmapCodec>,
}

impl BitmapCodecsCapabilitySet {
    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        let count = u8::try_from(self.codecs.len()).map_err(|_| EncodeError::TooLong {
            field: "TS_BITMAPCODECS_CAPABILITYSET.bitmapCodecCount",
            len: self.codecs.len(),
            max: MAX_BITMAP_CODECS,
        })?;
        out.push(count);
        for codec in &self.codecs {
            out.extend_from_slice(&codec.guid);
            out.push(codec.id);
            #[expect(
                clippy::cast_possible_truncation,
                reason = "a set these bytes push past 65535 is refused by its lengthCapability"
            )]
            let properties_length = codec.properties.len() as u16;
            out.extend_from_slice(&properties_length.to_le_bytes());
            out.extend_from_slice(&codec.properties);
        }
        Ok(())
    }

    fn decode_body(cur: &mut ReadCursor<'_>) -> Result<Self, DecodeError> {
        let count = cur.read_u8()? as usize;
        let mut codecs = Vec::with_capacity(count);
        for _ in 0..count {
            let mut guid = [0u8; 16];
            guid.copy_from_slice(cur.read_slice(16)?);
            let id = cur.read_u8()?;
            let len = cur.read_u16_le()? as usize;
            codecs.push(BitmapCodec {
                guid,
                id,
                properties: cur.read_slice(len)?.to_vec(),
            });
        }
        Ok(Self { codecs })
    }
}

/// One capability set: typed where the connect sequence consumes the fields, raw otherwise.
/// A server's unknown sets decode verbatim. In a client's Confirm Active an unknown set cannot
/// be judged, so `justrdp`'s connect layer refuses it rather than sending it (#357).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CapabilitySet {
    /// TS_GENERAL_CAPABILITYSET.
    General(GeneralCapabilitySet),
    /// TS_BITMAP_CAPABILITYSET.
    Bitmap(BitmapCapabilitySet),
    /// TS_ORDER_CAPABILITYSET.
    Order(OrderCapabilitySet),
    /// TS_BITMAPCACHE_CAPABILITYSET (revision 1).
    BitmapCache(BitmapCacheCapabilitySet),
    /// TS_BITMAPCACHE_CAPABILITYSET_REV2.
    BitmapCacheRev2(BitmapCacheRev2CapabilitySet),
    /// TS_POINTER_CAPABILITYSET.
    Pointer(PointerCapabilitySet),
    /// TS_INPUT_CAPABILITYSET.
    Input(InputCapabilitySet),
    /// TS_BRUSH_CAPABILITYSET.
    Brush(BrushCapabilitySet),
    /// TS_GLYPHCACHE_CAPABILITYSET.
    GlyphCache(GlyphCacheCapabilitySet),
    /// TS_OFFSCREEN_CAPABILITYSET.
    OffscreenCache(OffscreenCacheCapabilitySet),
    /// TS_VIRTUALCHANNEL_CAPABILITYSET.
    VirtualChannel(VirtualChannelCapabilitySet),
    /// TS_SOUND_CAPABILITYSET.
    Sound(SoundCapabilitySet),
    /// TS_MULTIFRAGMENTUPDATE_CAPABILITYSET.
    MultifragmentUpdate(MultifragmentUpdateCapabilitySet),
    /// TS_LARGE_POINTER_CAPABILITYSET.
    LargePointer(LargePointerCapabilitySet),
    /// TS_SURFCMDS_CAPABILITYSET.
    SurfaceCommands(SurfaceCommandsCapabilitySet),
    /// TS_BITMAPCODECS_CAPABILITYSET.
    BitmapCodecs(BitmapCodecsCapabilitySet),
    /// Any other set, kept as raw body bytes under its `capabilitySetType`.
    Unknown {
        /// `capabilitySetType`.
        set_type: u16,
        /// The body bytes (without the 4-byte set header).
        data: Vec<u8>,
    },
}

impl CapabilitySet {
    /// Encode this set including its 4-byte header.
    ///
    /// Refused with [`EncodeError::TooLong`] when the set is past the 65535 bytes its
    /// `lengthCapability` carries, a Bitmap Codecs set holds more than [`MAX_BITMAP_CODECS`]
    /// codecs, or a revision 2 Bitmap Cache set more than [`BITMAP_CACHE_REV2_MAX_CELLS`] caches
    /// or a cache past the 31 bits of its `NumEntries`; nothing is written then.
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        let (set_type, body) = self.type_and_body()?;
        let length = u16_length("TS_CAPS_SET.lengthCapability", set_len(&body))?;
        out.extend_from_slice(&set_type.to_le_bytes());
        out.extend_from_slice(&length.to_le_bytes());
        out.extend_from_slice(&body);
        Ok(())
    }

    fn type_and_body(&self) -> Result<(u16, Vec<u8>), EncodeError> {
        let mut body = Vec::new();
        let set_type = match self {
            CapabilitySet::General(c) => {
                c.encode_body(&mut body);
                CAPSET_GENERAL
            }
            CapabilitySet::Bitmap(c) => {
                c.encode_body(&mut body);
                CAPSET_BITMAP
            }
            CapabilitySet::Order(c) => {
                c.encode_body(&mut body);
                CAPSET_ORDER
            }
            CapabilitySet::BitmapCache(c) => {
                c.encode_body(&mut body);
                CAPSET_BITMAP_CACHE
            }
            CapabilitySet::BitmapCacheRev2(c) => {
                c.encode_body(&mut body)?;
                CAPSET_BITMAP_CACHE_REV2
            }
            CapabilitySet::Brush(c) => {
                c.encode_body(&mut body);
                CAPSET_BRUSH
            }
            CapabilitySet::GlyphCache(c) => {
                c.encode_body(&mut body);
                CAPSET_GLYPH_CACHE
            }
            CapabilitySet::OffscreenCache(c) => {
                c.encode_body(&mut body);
                CAPSET_OFFSCREEN_CACHE
            }
            CapabilitySet::Pointer(c) => {
                c.encode_body(&mut body);
                CAPSET_POINTER
            }
            CapabilitySet::Input(c) => {
                c.encode_body(&mut body);
                CAPSET_INPUT
            }
            CapabilitySet::VirtualChannel(c) => {
                c.encode_body(&mut body);
                CAPSET_VIRTUAL_CHANNEL
            }
            CapabilitySet::Sound(c) => {
                c.encode_body(&mut body);
                CAPSET_SOUND
            }
            CapabilitySet::MultifragmentUpdate(c) => {
                c.encode_body(&mut body);
                CAPSET_MULTIFRAGMENT_UPDATE
            }
            CapabilitySet::LargePointer(c) => {
                c.encode_body(&mut body);
                CAPSET_LARGE_POINTER
            }
            CapabilitySet::SurfaceCommands(c) => {
                c.encode_body(&mut body);
                CAPSET_SURFACE_COMMANDS
            }
            CapabilitySet::BitmapCodecs(c) => {
                c.encode_body(&mut body)?;
                CAPSET_BITMAP_CODECS
            }
            CapabilitySet::Unknown { set_type, data } => {
                body.extend_from_slice(data);
                *set_type
            }
        };
        Ok((set_type, body))
    }

    /// Decode one set (header + body). The body is decoded from its own bounded cursor so a
    /// set lying about its length cannot bleed into its neighbors.
    pub fn decode(cur: &mut ReadCursor<'_>) -> Result<Self, DecodeError> {
        let set_type = cur.read_u16_le()?;
        let length = cur.read_u16_le()? as usize;
        if length < 4 {
            return Err(DecodeError::InvalidField {
                field: "lengthCapability",
                reason: "capability set length must include its 4-byte header",
            });
        }
        let body = cur.read_slice(length - 4)?;
        let mut body_cur = ReadCursor::new(body, "capability set body");
        Ok(match set_type {
            CAPSET_GENERAL => {
                CapabilitySet::General(GeneralCapabilitySet::decode_body(&mut body_cur)?)
            }
            CAPSET_BITMAP => {
                CapabilitySet::Bitmap(BitmapCapabilitySet::decode_body(&mut body_cur)?)
            }
            CAPSET_ORDER => CapabilitySet::Order(OrderCapabilitySet::decode_body(&mut body_cur)?),
            CAPSET_POINTER => {
                CapabilitySet::Pointer(PointerCapabilitySet::decode_body(&mut body_cur)?)
            }
            CAPSET_INPUT => CapabilitySet::Input(InputCapabilitySet::decode_body(&mut body_cur)?),
            CAPSET_VIRTUAL_CHANNEL => CapabilitySet::VirtualChannel(
                VirtualChannelCapabilitySet::decode_body(&mut body_cur)?,
            ),
            CAPSET_SOUND => CapabilitySet::Sound(SoundCapabilitySet::decode_body(&mut body_cur)?),
            CAPSET_BITMAP_CACHE => {
                CapabilitySet::BitmapCache(BitmapCacheCapabilitySet::decode_body(&mut body_cur)?)
            }
            CAPSET_BITMAP_CACHE_REV2 => CapabilitySet::BitmapCacheRev2(
                BitmapCacheRev2CapabilitySet::decode_body(&mut body_cur)?,
            ),
            CAPSET_BRUSH => CapabilitySet::Brush(BrushCapabilitySet::decode_body(&mut body_cur)?),
            CAPSET_GLYPH_CACHE => {
                CapabilitySet::GlyphCache(GlyphCacheCapabilitySet::decode_body(&mut body_cur)?)
            }
            CAPSET_OFFSCREEN_CACHE => CapabilitySet::OffscreenCache(
                OffscreenCacheCapabilitySet::decode_body(&mut body_cur)?,
            ),
            CAPSET_MULTIFRAGMENT_UPDATE => CapabilitySet::MultifragmentUpdate(
                MultifragmentUpdateCapabilitySet::decode_body(&mut body_cur)?,
            ),
            CAPSET_LARGE_POINTER => {
                CapabilitySet::LargePointer(LargePointerCapabilitySet::decode_body(&mut body_cur)?)
            }
            CAPSET_SURFACE_COMMANDS => CapabilitySet::SurfaceCommands(
                SurfaceCommandsCapabilitySet::decode_body(&mut body_cur)?,
            ),
            CAPSET_BITMAP_CODECS => {
                CapabilitySet::BitmapCodecs(BitmapCodecsCapabilitySet::decode_body(&mut body_cur)?)
            }
            _ => CapabilitySet::Unknown {
                set_type,
                data: body.to_vec(),
            },
        })
    }
}

/// The most capability sets [`DemandActive::decode`] and [`ConfirmActive::decode`] read, and
/// [`DemandActive::encode`] and [`encode_confirm_active`] write.
pub const MAX_CAPABILITY_SETS: usize = 64;

const UNUSED_SESSION_ID: u32 = 0;

/// A decoded Demand Active body (TS_DEMAND_ACTIVE_PDU after the share control header; the
/// `shareID` lives in [`crate::share::ShareControlHeader`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DemandActive {
    /// `sourceDescriptor` bytes (informational; "RDP" from Windows servers).
    pub source_descriptor: Vec<u8>,
    /// The server's capability sets.
    pub capability_sets: Vec<CapabilitySet>,
}

impl DemandActive {
    /// Decode the body, refusing more than [`MAX_CAPABILITY_SETS`] capability sets. The trailing
    /// `sessionId` is consumed when present (it is ignored by clients per MS-RDPBCGR).
    pub fn decode(cur: &mut ReadCursor<'_>) -> Result<Self, DecodeError> {
        let (source_descriptor, capability_sets) = read_capabilities(cur)?;
        if cur.remaining() >= 4 {
            cur.read_u32_le()?; // sessionId (ignored)
        }
        Ok(Self {
            source_descriptor,
            capability_sets,
        })
    }

    /// Encode the body, as a host's test server sends it (ADR-0021's 2026-12-09 amendment), with
    /// `sessionId` 0: [MS-RDPBCGR] 2.2.1.13.1.1 has the client ignore it.
    ///
    /// Refused with [`EncodeError::TooLong`] when `capability_sets` holds more than
    /// [`MAX_CAPABILITY_SETS`], the most [`DemandActive::decode`] reads, when `source_descriptor`
    /// or the sets' combined length is past the 65535 its 16-bit field carries, or when
    /// [`CapabilitySet::encode`] refuses a set.
    pub fn encode(&self) -> Result<Vec<u8>, EncodeError> {
        let mut out = Vec::new();
        write_capabilities(
            &mut out,
            [
                "TS_DEMAND_ACTIVE_PDU.lengthSourceDescriptor",
                "TS_DEMAND_ACTIVE_PDU.numberCapabilities",
                "TS_DEMAND_ACTIVE_PDU.lengthCombinedCapabilities",
            ],
            &self.source_descriptor,
            &self.capability_sets,
        )?;
        out.extend_from_slice(&UNUSED_SESSION_ID.to_le_bytes());
        Ok(out)
    }

    /// Find the server's Bitmap set — the carrier of the negotiated desktop size.
    pub fn bitmap(&self) -> Option<&BitmapCapabilitySet> {
        self.capability_sets.iter().find_map(|c| match c {
            CapabilitySet::Bitmap(b) => Some(b),
            _ => None,
        })
    }
}

/// Encode a Confirm Active body (TS_CONFIRM_ACTIVE_PDU after the share control header).
/// `originator_id` echoes the server's `PDUSource` (what mstsc does; the spec's fixed
/// `0x03EA` is the same value in practice since the server is always MCS user 1002).
///
/// Refused with [`EncodeError::TooLong`] when `capability_sets` holds more than
/// [`MAX_CAPABILITY_SETS`], the most [`ConfirmActive::decode`] reads, when `source_descriptor`
/// or the sets' combined length is past the 65535 its 16-bit field carries, or when
/// [`CapabilitySet::encode`] refuses a set.
pub fn encode_confirm_active(
    originator_id: u16,
    source_descriptor: &[u8],
    capability_sets: &[CapabilitySet],
) -> Result<Vec<u8>, EncodeError> {
    let mut out = Vec::with_capacity(CONFIRM_ACTIVE_FIXED_LEN + source_descriptor.len());
    out.extend_from_slice(&originator_id.to_le_bytes());
    write_capabilities(
        &mut out,
        [
            "TS_CONFIRM_ACTIVE_PDU.lengthSourceDescriptor",
            "TS_CONFIRM_ACTIVE_PDU.numberCapabilities",
            "TS_CONFIRM_ACTIVE_PDU.lengthCombinedCapabilities",
        ],
        source_descriptor,
        capability_sets,
    )?;
    Ok(out)
}

/// A decoded Confirm Active body (TS_CONFIRM_ACTIVE_PDU after the share control header), as a
/// host's test server reads it from its client; [`encode_confirm_active`] writes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfirmActive {
    /// `originatorId`: the server's `PDUSource`, echoed.
    pub originator_id: u16,
    /// `sourceDescriptor` bytes.
    pub source_descriptor: Vec<u8>,
    /// The client's capability sets.
    pub capability_sets: Vec<CapabilitySet>,
}

impl ConfirmActive {
    /// Decode the body, refusing more than [`MAX_CAPABILITY_SETS`] capability sets as
    /// [`DemandActive::decode`] does.
    pub fn decode(cur: &mut ReadCursor<'_>) -> Result<Self, DecodeError> {
        let originator_id = cur.read_u16_le()?;
        let (source_descriptor, capability_sets) = read_capabilities(cur)?;
        Ok(Self {
            originator_id,
            source_descriptor,
            capability_sets,
        })
    }
}

fn write_capabilities(
    out: &mut Vec<u8>,
    [source_field, count_field, combined_field]: [&'static str; 3],
    source_descriptor: &[u8],
    capability_sets: &[CapabilitySet],
) -> Result<(), EncodeError> {
    if capability_sets.len() > MAX_CAPABILITY_SETS {
        return Err(EncodeError::TooLong {
            field: count_field,
            len: capability_sets.len(),
            max: MAX_CAPABILITY_SETS,
        });
    }
    let length_source_descriptor = u16_length(source_field, source_descriptor.len())?;
    let number_capabilities = u16_length(count_field, capability_sets.len())?;
    let caps_len = sets_len(capability_sets)?;
    let length_combined_capabilities = u16_length(
        combined_field,
        NUMBER_CAPABILITIES_AND_PAD2OCTETS_LEN + caps_len,
    )?;
    let mut sets = Vec::with_capacity(caps_len);
    for set in capability_sets {
        set.encode(&mut sets)?;
    }
    out.extend_from_slice(&length_source_descriptor.to_le_bytes());
    out.extend_from_slice(&length_combined_capabilities.to_le_bytes());
    out.extend_from_slice(source_descriptor);
    out.extend_from_slice(&number_capabilities.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // pad2octets
    out.extend_from_slice(&sets);
    Ok(())
}

fn read_capabilities(
    cur: &mut ReadCursor<'_>,
) -> Result<(Vec<u8>, Vec<CapabilitySet>), DecodeError> {
    let source_len = cur.read_u16_le()? as usize;
    let _combined_length = cur.read_u16_le()?;
    let source_descriptor = cur.read_slice(source_len)?.to_vec();
    let count = cur.read_u16_le()? as usize;
    let _pad = cur.read_u16_le()?;
    if count > MAX_CAPABILITY_SETS {
        return Err(DecodeError::InvalidField {
            field: "numberCapabilities",
            reason: "implausible capability set count (cap 64)",
        });
    }
    let mut capability_sets = Vec::with_capacity(count);
    for _ in 0..count {
        capability_sets.push(CapabilitySet::decode(cur)?);
    }
    Ok((source_descriptor, capability_sets))
}

/// The length of the Confirm Active body [`encode_confirm_active`] writes for
/// `source_descriptor` and `capability_sets`, whether or not its length fields carry it.
///
/// Refused as [`CapabilitySet::encode`] refuses a Bitmap Codecs set past
/// [`MAX_BITMAP_CODECS`] codecs or a revision 2 Bitmap Cache set past its five caches or a
/// cache's 31 bits of entries, the refusals not of a length.
pub fn confirm_active_len(
    source_descriptor: &[u8],
    capability_sets: &[CapabilitySet],
) -> Result<usize, EncodeError> {
    Ok(CONFIRM_ACTIVE_FIXED_LEN + source_descriptor.len() + sets_len(capability_sets)?)
}

const SET_HEADER_LEN: usize = 2 + 2;
const NUMBER_CAPABILITIES_AND_PAD2OCTETS_LEN: usize = 2 + 2;
const CONFIRM_ACTIVE_FIXED_LEN: usize = 2 + 2 + 2 + NUMBER_CAPABILITIES_AND_PAD2OCTETS_LEN;

fn set_len(body: &[u8]) -> usize {
    SET_HEADER_LEN + body.len()
}

fn sets_len(capability_sets: &[CapabilitySet]) -> Result<usize, EncodeError> {
    capability_sets
        .iter()
        .map(|set| Ok(set_len(&set.type_and_body()?.1)))
        .sum()
}

/// The client capability sets this library can actually honor today: no drawing orders, no
/// bitmap caches, no glyph support, and NSCodec over Set Surface Bits — so a server outside the
/// graphics pipeline paints in bitmap updates or NSCodec surface bits. Keyboard and desktop
/// values are copied from the GCC core data so the two advertisements never disagree.
///
/// This is a **default**, not a policy: the caller owns `ConnectConfig::capabilities` and may
/// replace or edit any entry (the same anti-hardcode contract as `earlyCapabilityFlags`,
/// ADR-0016), within what `justrdp`'s connect layer honours (#357).
pub fn default_client_capabilities(core: &crate::gcc::ClientCoreData) -> Vec<CapabilitySet> {
    vec![
        CapabilitySet::General(GeneralCapabilitySet {
            os_major_type: 1, // OSMAJORTYPE_WINDOWS
            os_minor_type: 3, // OSMINORTYPE_WINDOWS_NT
            // FASTPATH_OUTPUT is load-bearing: modern Windows servers send graphics almost
            // exclusively as fast-path updates and paint *nothing* for a client that does
            // not advertise it (verified against the test VM — only logon notifications
            // arrive, zero bitmap data).
            extra_flags: GENERAL_FASTPATH_OUTPUT_SUPPORTED
                | GENERAL_LONG_CREDENTIALS_SUPPORTED
                | GENERAL_AUTORECONNECT_SUPPORTED
                | GENERAL_NO_BITMAP_COMPRESSION_HDR,
            refresh_rect_support: 0,
            suppress_output_support: 0,
        }),
        CapabilitySet::Bitmap(BitmapCapabilitySet {
            preferred_bits_per_pixel: core.high_color_depth,
            desktop_width: core.desktop_width,
            desktop_height: core.desktop_height,
            desktop_resize_flag: 1,
            drawing_flags: 0,
        }),
        CapabilitySet::Order(OrderCapabilitySet::default()),
        // Bitmap Cache rev. 1, all caches empty: mandatory in Confirm Active, but unused
        // because order_support above never advertises MEMBLT.
        CapabilitySet::BitmapCache(BitmapCacheCapabilitySet::default()),
        CapabilitySet::Pointer(PointerCapabilitySet {
            color_pointer_flag: 1,
            color_pointer_cache_size: 20,
            pointer_cache_size: 20,
        }),
        // MOUSEX and MOUSE_HWHEEL are advertised because the input encoder handles both
        // (extended buttons; the horizontal wheel folds into pointerFlags exactly like the
        // vertical one) — what the core can honour is advertised (ADR-0016).
        // FASTPATH_INPUT/2 are deliberately absent — those are *server* flags the client
        // reads from Demand Active to pick its input transport.
        CapabilitySet::Input(InputCapabilitySet {
            input_flags: INPUT_FLAG_SCANCODES
                | INPUT_FLAG_MOUSEX
                | INPUT_FLAG_UNICODE
                | INPUT_FLAG_MOUSE_HWHEEL,
            keyboard_layout: core.keyboard_layout,
            keyboard_type: core.keyboard_type,
            keyboard_subtype: core.keyboard_subtype,
            keyboard_function_key: core.keyboard_functional_keys_count,
        }),
        // Brush: BRUSH_DEFAULT (color brushes handled server-side).
        CapabilitySet::Brush(BrushCapabilitySet::default()),
        // Glyph cache: 10 cache slots + frag cache zeroed, glyphSupportLevel GLYPH_SUPPORT_NONE.
        CapabilitySet::GlyphCache(GlyphCacheCapabilitySet::default()),
        // Offscreen bitmap cache: unsupported.
        CapabilitySet::OffscreenCache(OffscreenCacheCapabilitySet::default()),
        CapabilitySet::VirtualChannel(VirtualChannelCapabilitySet {
            flags: 0,         // VCCAPS_NO_COMPR
            chunk_size: 1600, // CHANNEL_CHUNK_LENGTH
        }),
        CapabilitySet::Sound(SoundCapabilitySet {
            sound_flags: SOUND_FLAG_BEEPS,
        }),
        // 1 MiB + 64 KiB.
        CapabilitySet::MultifragmentUpdate(MultifragmentUpdateCapabilitySet {
            max_request_size: (1 << 20) + (64 << 10),
        }),
        CapabilitySet::SurfaceCommands(SurfaceCommandsCapabilitySet {
            cmd_flags: SURFCMDS_SET_SURFACE_BITS,
        }),
        CapabilitySet::BitmapCodecs(BitmapCodecsCapabilitySet {
            codecs: vec![BitmapCodec {
                guid: CODEC_GUID_NSCODEC,
                id: CODEC_ID_NSCODEC,
                properties: NsCodecProperties {
                    allow_dynamic_fidelity: true,
                    allow_subsampling: true,
                    color_loss_level: 3,
                }
                .encode(),
            }],
        }),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `orderSupportExFlags` survives a round trip (#462).
    #[test]
    fn order_support_ex_flags_round_trip() {
        let set = CapabilitySet::Order(OrderCapabilitySet {
            order_flags: ORDER_NEGOTIATE_SUPPORT
                | ORDER_ZERO_BOUNDS_DELTAS_SUPPORT
                | ORDER_FLAGS_EXTRA_FLAGS,
            order_support_ex_flags: ORDERFLAGS_EX_ALTSEC_FRAME_MARKER_SUPPORT,
            ..Default::default()
        });
        let mut out = Vec::new();
        set.encode(&mut out).unwrap();
        let mut cur = ReadCursor::new(&out, "order set");
        assert_eq!(CapabilitySet::decode(&mut cur).unwrap(), set);
    }
    use proptest::prelude::*;

    proptest! {
        // ADR-0008 / issue #97 — the no-panic robustness property for a server-controlled PDU
        // parser. `DemandActive::decode` parses the server's TS_DEMAND_ACTIVE_PDU, walking an
        // arbitrary list of capability sets (each set's length server-supplied), so the cursor's
        // whole `data` is the unbounded, attacker-controlled input — this one property covers the
        // per-set `CapabilitySet::decode` paths transitively. Malformed bytes must surface as a
        // typed `DecodeError`, never a panic / overflow / OOB. Reaching the end without unwinding
        // IS the assertion; proptest shrinks any failure to a minimal counterexample.
        #![proptest_config(ProptestConfig::with_cases(2048))]
        #[test]
        fn demand_active_decode_never_panics_on_arbitrary_input(
            data in proptest::collection::vec(any::<u8>(), 0..=512),
        ) {
            let mut cur = ReadCursor::new(&data, "proptest demand-active");
            let _ = DemandActive::decode(&mut cur);
        }

        #[test]
        fn confirm_active_decode_never_panics_on_arbitrary_input(
            data in proptest::collection::vec(any::<u8>(), 0..=512),
        ) {
            let mut cur = ReadCursor::new(&data, "proptest confirm-active");
            let _ = ConfirmActive::decode(&mut cur);
        }

        #[test]
        fn demand_active_round_trips(
            source_descriptor in proptest::collection::vec(any::<u8>(), 0..=16),
            capability_sets in arb_capability_sets(),
        ) {
            let demand = DemandActive { source_descriptor, capability_sets };
            let body = demand.encode().unwrap();
            let mut cur = ReadCursor::new(&body, "demand active");
            prop_assert_eq!(DemandActive::decode(&mut cur), Ok(demand));
            prop_assert_eq!(cur.remaining(), 0);
        }

        #[test]
        fn confirm_active_round_trips(
            originator_id in any::<u16>(),
            source_descriptor in proptest::collection::vec(any::<u8>(), 0..=16),
            capability_sets in arb_capability_sets(),
        ) {
            let body =
                encode_confirm_active(originator_id, &source_descriptor, &capability_sets).unwrap();
            let mut cur = ReadCursor::new(&body, "confirm active");
            prop_assert_eq!(
                ConfirmActive::decode(&mut cur),
                Ok(ConfirmActive { originator_id, source_descriptor, capability_sets })
            );
            prop_assert_eq!(cur.remaining(), 0);
        }
    }

    fn arb_capability_sets() -> impl Strategy<Value = Vec<CapabilitySet>> {
        let typed = default_client_capabilities(&sample_core());
        let keep = proptest::collection::vec(any::<bool>(), typed.len());
        let unknown = proptest::collection::vec(
            (
                0x001Eu16..=u16::MAX,
                proptest::collection::vec(any::<u8>(), 0..=32),
            )
                .prop_map(|(set_type, data)| CapabilitySet::Unknown { set_type, data }),
            0..=8,
        );
        (keep, unknown).prop_map(move |(keep, unknown)| {
            typed
                .iter()
                .zip(keep)
                .filter(|(_, keep)| *keep)
                .map(|(set, _)| set.clone())
                .chain(unknown)
                .collect()
        })
    }

    #[test]
    fn demand_active_pins_wire_layout() {
        let general = CapabilitySet::General(GeneralCapabilitySet {
            os_major_type: 1,
            os_minor_type: 3,
            extra_flags: 0x0404,
            refresh_rect_support: 1,
            suppress_output_support: 1,
        });
        let body = DemandActive {
            source_descriptor: b"RDP\0".to_vec(),
            capability_sets: vec![general.clone()],
        }
        .encode()
        .unwrap();
        let mut set = Vec::new();
        general.encode(&mut set).unwrap();
        let mut expected = vec![
            0x04, 0x00, 0x1C, 0x00, b'R', b'D', b'P', 0x00, 0x01, 0x00, 0x00, 0x00,
        ];
        expected.extend_from_slice(&set);
        expected.extend_from_slice(&[0x00; 4]);
        assert_eq!(body, expected);
    }

    #[test]
    fn demand_active_refuses_more_capability_sets_than_its_decoder_reads() {
        let sets = |count| DemandActive {
            source_descriptor: b"RDP\0".to_vec(),
            capability_sets: vec![
                CapabilitySet::Unknown {
                    set_type: 0x0030,
                    data: Vec::new(),
                };
                count
            ],
        };
        let at_the_cap = sets(64);
        let body = at_the_cap.encode().unwrap();
        assert_eq!(
            DemandActive::decode(&mut ReadCursor::new(&body, "64 sets")),
            Ok(at_the_cap)
        );
        assert_eq!(
            sets(65).encode(),
            Err(EncodeError::TooLong {
                field: "TS_DEMAND_ACTIVE_PDU.numberCapabilities",
                len: 65,
                max: 64,
            })
        );
    }

    #[test]
    fn confirm_active_refuses_more_capability_sets_than_its_decoder_reads() {
        let sets = |count| {
            vec![
                CapabilitySet::Unknown {
                    set_type: 0x0030,
                    data: Vec::new(),
                };
                count
            ]
        };
        let body = encode_confirm_active(0x03EA, b"MSTSC\0", &sets(64)).unwrap();
        assert_eq!(
            ConfirmActive::decode(&mut ReadCursor::new(&body, "64 sets")),
            Ok(ConfirmActive {
                originator_id: 0x03EA,
                source_descriptor: b"MSTSC\0".to_vec(),
                capability_sets: sets(64),
            })
        );
        assert_eq!(
            encode_confirm_active(0x03EA, b"MSTSC\0", &sets(65)),
            Err(EncodeError::TooLong {
                field: "TS_CONFIRM_ACTIVE_PDU.numberCapabilities",
                len: 65,
                max: 64,
            })
        );
    }

    #[test]
    fn demand_active_refuses_a_source_descriptor_past_65535_bytes() {
        let demand = DemandActive {
            source_descriptor: vec![b'A'; 0x1_0000],
            capability_sets: Vec::new(),
        };
        assert_eq!(
            demand.encode(),
            Err(EncodeError::TooLong {
                field: "TS_DEMAND_ACTIVE_PDU.lengthSourceDescriptor",
                len: 0x1_0000,
                max: 0xFFFF,
            })
        );
    }

    fn sample_core() -> crate::gcc::ClientCoreData {
        crate::gcc::ClientCoreData {
            version: 0x0008_0004,
            desktop_width: 1280,
            desktop_height: 800,
            keyboard_layout: 0x412,
            client_build: 1,
            client_name: "t".into(),
            keyboard_type: 4,
            keyboard_subtype: 0,
            keyboard_functional_keys_count: 12,
            ime_file_name: String::new(),
            post_beta2_color_depth: 0xCA01,
            client_product_id: 1,
            serial_number: 0,
            high_color_depth: 24,
            supported_color_depths: 0x0007,
            early_capability_flags: crate::gcc::ClientEarlyCapabilityFlags::empty(),
            dig_product_id: String::new(),
            connection_type: 0,
            server_selected_protocol: crate::nego::SecurityProtocol::from_bits(0),
            dpi: None,
        }
    }

    #[test]
    fn typed_sets_round_trip() {
        let sets = default_client_capabilities(&sample_core());
        let mut encoded = Vec::new();
        for s in &sets {
            s.encode(&mut encoded).unwrap();
        }
        let mut cur = ReadCursor::new(&encoded, "test");
        let mut decoded = Vec::new();
        while cur.remaining() > 0 {
            decoded.push(CapabilitySet::decode(&mut cur).unwrap());
        }
        // Every default set is typed and survives the round trip exactly.
        assert_eq!(decoded, sets);
        assert!(
            !decoded
                .iter()
                .any(|s| matches!(s, CapabilitySet::Unknown { .. }))
        );
        match (&decoded[1], &sets[1]) {
            (CapabilitySet::Bitmap(d), CapabilitySet::Bitmap(_)) => {
                assert_eq!((d.desktop_width, d.desktop_height), (1280, 800));
                assert_eq!(d.preferred_bits_per_pixel, 24);
            }
            _ => unreachable!(),
        }
    }

    /// Issue #306: the default General set advertises auto-reconnect, which the client then
    /// implements by answering the server's cookie with a verifier.
    #[test]
    fn default_general_capset_advertises_auto_reconnect() {
        let sets = default_client_capabilities(&sample_core());
        let general = sets
            .iter()
            .find_map(|s| match s {
                CapabilitySet::General(g) => Some(g),
                _ => None,
            })
            .expect("defaults include a General capset");
        assert_eq!(
            general.extra_flags,
            GENERAL_FASTPATH_OUTPUT_SUPPORTED
                | GENERAL_LONG_CREDENTIALS_SUPPORTED
                | GENERAL_AUTORECONNECT_SUPPORTED
                | GENERAL_NO_BITMAP_COMPRESSION_HDR
        );
    }

    #[test]
    fn default_input_capset_advertises_every_handled_input_feature() {
        // What the core can honour is advertised (ADR-0016; gate #7): the encoder
        // supports scancodes, MouseX, Unicode, and the horizontal wheel — every one must be
        // advertised, and the fast-path flags must NOT be (those are server-side).
        let sets = default_client_capabilities(&sample_core());
        let input = sets
            .iter()
            .find_map(|s| match s {
                CapabilitySet::Input(i) => Some(i),
                _ => None,
            })
            .expect("defaults include an Input capset");
        for (flag, name) in [
            (INPUT_FLAG_SCANCODES, "SCANCODES"),
            (INPUT_FLAG_MOUSEX, "MOUSEX"),
            (INPUT_FLAG_UNICODE, "UNICODE"),
            (INPUT_FLAG_MOUSE_HWHEEL, "MOUSE_HWHEEL"),
        ] {
            assert!(input.input_flags & flag != 0, "{name} must be advertised");
        }
        for (flag, name) in [
            (INPUT_FLAG_FASTPATH_INPUT, "FASTPATH_INPUT"),
            (INPUT_FLAG_FASTPATH_INPUT2, "FASTPATH_INPUT2"),
        ] {
            assert!(input.input_flags & flag == 0, "{name} is a server flag");
        }
    }

    #[test]
    fn general_capset_pins_wire_layout() {
        let mut out = Vec::new();
        CapabilitySet::General(GeneralCapabilitySet {
            os_major_type: 1,
            os_minor_type: 3,
            extra_flags: 0x0404,
            refresh_rect_support: 1,
            suppress_output_support: 1,
        })
        .encode(&mut out)
        .unwrap();
        assert_eq!(out.len(), 24);
        assert_eq!(&out[0..2], &CAPSET_GENERAL.to_le_bytes());
        assert_eq!(&out[2..4], &24u16.to_le_bytes());
        assert_eq!(&out[4..6], &1u16.to_le_bytes()); // osMajorType
        assert_eq!(&out[8..10], &0x0200u16.to_le_bytes()); // protocolVersion
        assert_eq!(&out[14..16], &0x0404u16.to_le_bytes()); // extraFlags at offset 14
        assert_eq!(&out[22..24], &[1, 1]); // refreshRect + suppressOutput
    }

    #[test]
    fn demand_active_decodes_and_finds_bitmap() {
        let sets = vec![
            CapabilitySet::General(GeneralCapabilitySet::default()),
            CapabilitySet::Bitmap(BitmapCapabilitySet {
                preferred_bits_per_pixel: 32,
                desktop_width: 1920,
                desktop_height: 1080,
                desktop_resize_flag: 1,
                drawing_flags: 2,
            }),
            CapabilitySet::Unknown {
                set_type: 0x001E,
                data: vec![0xAA; 3],
            },
        ];
        let mut caps = Vec::new();
        for s in &sets {
            s.encode(&mut caps).unwrap();
        }
        let mut body = Vec::new();
        body.extend_from_slice(&4u16.to_le_bytes()); // lengthSourceDescriptor
        body.extend_from_slice(&((caps.len() + 4) as u16).to_le_bytes());
        body.extend_from_slice(b"RDP\0");
        body.extend_from_slice(&(sets.len() as u16).to_le_bytes());
        body.extend_from_slice(&0u16.to_le_bytes());
        body.extend_from_slice(&caps);
        body.extend_from_slice(&0u32.to_le_bytes()); // sessionId

        let mut cur = ReadCursor::new(&body, "test");
        let demand = DemandActive::decode(&mut cur).unwrap();
        assert_eq!(cur.remaining(), 0);
        assert_eq!(demand.source_descriptor, b"RDP\0");
        assert_eq!(demand.capability_sets, sets);
        let bitmap = demand.bitmap().unwrap();
        assert_eq!((bitmap.desktop_width, bitmap.desktop_height), (1920, 1080));
    }

    #[test]
    fn confirm_active_pins_wire_layout() {
        let sets = vec![CapabilitySet::Unknown {
            set_type: 0x0042,
            data: vec![1, 2, 3],
        }];
        let body = encode_confirm_active(1002, b"justrdp\0", &sets).unwrap();
        assert_eq!(Ok(body.len()), confirm_active_len(b"justrdp\0", &sets));
        assert_eq!(&body[0..2], &1002u16.to_le_bytes()); // originatorId
        assert_eq!(&body[2..4], &8u16.to_le_bytes()); // lengthSourceDescriptor
        // lengthCombinedCapabilities = sets (7) + count/pad (4).
        assert_eq!(&body[4..6], &11u16.to_le_bytes());
        assert_eq!(&body[6..14], b"justrdp\0");
        assert_eq!(&body[14..16], &1u16.to_le_bytes()); // numberCapabilities
        assert_eq!(&body[16..18], &[0, 0]);
        assert_eq!(&body[18..20], &0x0042u16.to_le_bytes());
        assert_eq!(&body[20..22], &7u16.to_le_bytes());
        assert_eq!(&body[22..25], &[1, 2, 3]);
        assert_eq!(body.len(), 25);
    }

    #[test]
    fn confirm_active_refuses_a_source_descriptor_past_65535_bytes() {
        let body = encode_confirm_active(1002, &vec![b'a'; 0xFFFF], &[]).unwrap();
        assert_eq!(&body[2..4], &0xFFFFu16.to_le_bytes());
        assert_eq!(
            encode_confirm_active(1002, &vec![b'a'; 0x1_0000], &[]),
            Err(EncodeError::TooLong {
                field: "TS_CONFIRM_ACTIVE_PDU.lengthSourceDescriptor",
                len: 0x1_0000,
                max: 0xFFFF,
            })
        );
    }

    #[test]
    fn confirm_active_refuses_combined_capabilities_past_65535_bytes() {
        let set = |data: usize| {
            [CapabilitySet::Unknown {
                set_type: 0x0042,
                data: vec![0; data],
            }]
        };
        let body = encode_confirm_active(1002, b"justrdp\0", &set(0xFFFF - 8)).unwrap();
        assert_eq!(&body[4..6], &0xFFFFu16.to_le_bytes());
        assert_eq!(
            Ok(body.len()),
            confirm_active_len(b"justrdp\0", &set(0xFFFF - 8))
        );
        assert_eq!(
            encode_confirm_active(1002, b"justrdp\0", &set(0xFFFF - 7)),
            Err(EncodeError::TooLong {
                field: "TS_CONFIRM_ACTIVE_PDU.lengthCombinedCapabilities",
                len: 0x1_0000,
                max: 0xFFFF,
            })
        );
        assert_eq!(
            confirm_active_len(b"justrdp\0", &set(0xFFFF - 7)),
            Ok(14 + 0x1_0000),
            "the length is measured past what the field carries"
        );
    }

    #[test]
    fn a_capability_set_past_its_16_bit_length_is_refused() {
        let unknown = |data: usize| CapabilitySet::Unknown {
            set_type: 0x0042,
            data: vec![0; data],
        };
        let mut out = Vec::new();
        unknown(0xFFFF - 4).encode(&mut out).unwrap();
        assert_eq!(&out[2..4], &0xFFFFu16.to_le_bytes());
        let mut cur = ReadCursor::new(&out, "test");
        assert_eq!(
            CapabilitySet::decode(&mut cur).unwrap(),
            unknown(0xFFFF - 4)
        );

        let mut refused = Vec::new();
        assert_eq!(
            unknown(0x1_0000 - 4).encode(&mut refused),
            Err(EncodeError::TooLong {
                field: "TS_CAPS_SET.lengthCapability",
                len: 0x1_0000,
                max: 0xFFFF,
            })
        );
        assert!(refused.is_empty());
    }

    #[test]
    fn a_codec_property_past_what_its_set_carries_is_refused_with_the_set() {
        let codecs = |properties: usize| {
            CapabilitySet::BitmapCodecs(BitmapCodecsCapabilitySet {
                codecs: vec![BitmapCodec {
                    guid: [0x11; 16],
                    id: 1,
                    properties: vec![0xAB; properties],
                }],
            })
        };
        // header 4, bitmapCodecCount 1, codecGUID 16, codecID 1, codecPropertiesLength 2.
        let most = 0xFFFF - 4 - 1 - 16 - 1 - 2;
        let mut out = Vec::new();
        codecs(most).encode(&mut out).unwrap();
        assert_eq!(&out[2..4], &0xFFFFu16.to_le_bytes());
        assert_eq!(&out[22..24], &u16::try_from(most).unwrap().to_le_bytes());
        let mut cur = ReadCursor::new(&out, "test");
        assert_eq!(CapabilitySet::decode(&mut cur).unwrap(), codecs(most));

        for properties in [most + 1, 0x1_0000] {
            let mut refused = Vec::new();
            assert_eq!(
                codecs(properties).encode(&mut refused),
                Err(EncodeError::TooLong {
                    field: "TS_CAPS_SET.lengthCapability",
                    len: properties + 0xFFFF - most,
                    max: 0xFFFF,
                })
            );
            assert!(refused.is_empty());
        }
    }

    #[test]
    fn a_bitmap_codecs_set_past_255_codecs_is_refused() {
        let codecs = |n| {
            CapabilitySet::BitmapCodecs(BitmapCodecsCapabilitySet {
                codecs: vec![
                    BitmapCodec {
                        guid: [0x11; 16],
                        id: 1,
                        properties: Vec::new(),
                    };
                    n
                ],
            })
        };
        let mut out = Vec::new();
        codecs(MAX_BITMAP_CODECS).encode(&mut out).unwrap();
        assert_eq!(out[4], 0xFF, "bitmapCodecCount");
        let mut cur = ReadCursor::new(&out, "test");
        assert_eq!(
            CapabilitySet::decode(&mut cur).unwrap(),
            codecs(MAX_BITMAP_CODECS)
        );

        let refused = EncodeError::TooLong {
            field: "TS_BITMAPCODECS_CAPABILITYSET.bitmapCodecCount",
            len: MAX_BITMAP_CODECS + 1,
            max: MAX_BITMAP_CODECS,
        };
        let mut out = vec![0xEE];
        assert_eq!(
            codecs(MAX_BITMAP_CODECS + 1).encode(&mut out),
            Err(refused.clone())
        );
        assert_eq!(out, [0xEE], "nothing is written");
        let sets = [codecs(MAX_BITMAP_CODECS + 1)];
        assert_eq!(
            encode_confirm_active(1002, b"justrdp\0", &sets),
            Err(refused.clone())
        );
        assert_eq!(confirm_active_len(b"justrdp\0", &sets), Err(refused));
    }

    #[test]
    fn a_bitmap_cache_rev2_set_past_its_fields_is_refused() {
        let rev2 = |cells: Vec<BitmapCacheCellInfo>| {
            CapabilitySet::BitmapCacheRev2(BitmapCacheRev2CapabilitySet {
                cache_flags: PERSISTENT_KEYS_EXPECTED_FLAG,
                cells,
            })
        };
        let cell = |entries, persistent| BitmapCacheCellInfo {
            entries,
            persistent,
        };
        let full = rev2(vec![
            cell(0x7FFF_FFFF, true),
            cell(600, false),
            cell(0x7FFF_FFFF, false),
            cell(1, true),
            cell(2048, true),
        ]);
        let mut out = Vec::new();
        full.encode(&mut out).unwrap();
        assert_eq!(out[7], 5, "NumCellCaches");
        let mut cur = ReadCursor::new(&out, "test");
        assert_eq!(CapabilitySet::decode(&mut cur).unwrap(), full);

        let refusals = [
            (
                rev2(vec![cell(1, false); BITMAP_CACHE_REV2_MAX_CELLS + 1]),
                EncodeError::TooLong {
                    field: "TS_BITMAPCACHE_CAPABILITYSET_REV2.NumCellCaches",
                    len: BITMAP_CACHE_REV2_MAX_CELLS + 1,
                    max: BITMAP_CACHE_REV2_MAX_CELLS,
                },
            ),
            (
                rev2(vec![cell(1, true), cell(0x8000_0000, false)]),
                EncodeError::TooLong {
                    field: "TS_BITMAPCACHE_CELL_CACHE_INFO.NumEntries",
                    len: 0x8000_0000,
                    max: 0x7FFF_FFFF,
                },
            ),
        ];
        for (set, refused) in refusals {
            let mut out = vec![0xEE];
            assert_eq!(set.encode(&mut out), Err(refused.clone()));
            assert_eq!(out, [0xEE], "nothing is written");
            let sets = [set];
            assert_eq!(
                encode_confirm_active(1002, b"justrdp\0", &sets),
                Err(refused.clone())
            );
            assert_eq!(confirm_active_len(b"justrdp\0", &sets), Err(refused));
        }
    }

    #[test]
    fn confirm_active_refuses_capability_sets_past_65535_bytes() {
        let set = CapabilitySet::Unknown {
            set_type: 0x0042,
            data: vec![0; 40_000],
        };
        assert!(matches!(
            encode_confirm_active(1002, b"justrdp\0", &[set.clone(), set]),
            Err(EncodeError::TooLong {
                field: "TS_CONFIRM_ACTIVE_PDU.lengthCombinedCapabilities",
                ..
            })
        ));
    }

    /// Issue #357: the four cache sets the default used to send raw are typed, and encode to
    /// exactly the bytes they replaced, so a default Confirm Active is unchanged on the wire.
    #[test]
    fn the_default_cache_sets_are_typed_and_send_the_same_bytes() {
        let sets = default_client_capabilities(&sample_core());
        assert!(
            !sets
                .iter()
                .any(|s| matches!(s, CapabilitySet::Unknown { .. })),
            "the default carries no set the core cannot read: {sets:?}"
        );
        for (set, set_type, body_len) in [
            (
                CapabilitySet::BitmapCache(BitmapCacheCapabilitySet::default()),
                CAPSET_BITMAP_CACHE,
                36,
            ),
            (
                CapabilitySet::Brush(BrushCapabilitySet::default()),
                CAPSET_BRUSH,
                4,
            ),
            (
                CapabilitySet::GlyphCache(GlyphCacheCapabilitySet::default()),
                CAPSET_GLYPH_CACHE,
                48,
            ),
            (
                CapabilitySet::OffscreenCache(OffscreenCacheCapabilitySet::default()),
                CAPSET_OFFSCREEN_CACHE,
                8,
            ),
        ] {
            assert!(sets.contains(&set), "the default carries {set:?}");
            let mut typed = Vec::new();
            set.encode(&mut typed).unwrap();
            let mut raw = Vec::new();
            CapabilitySet::Unknown {
                set_type,
                data: vec![0; body_len],
            }
            .encode(&mut raw)
            .unwrap();
            assert_eq!(typed, raw, "{set_type:#06x}");
        }
    }

    #[test]
    fn the_cache_sets_round_trip_every_field() {
        for set in [
            CapabilitySet::BitmapCache(BitmapCacheCapabilitySet {
                caches: [(1, 2), (0x0304, 0x0506), (u16::MAX, 7)],
            }),
            CapabilitySet::Brush(BrushCapabilitySet {
                brush_support_level: 2,
            }),
            CapabilitySet::GlyphCache(GlyphCacheCapabilitySet {
                glyph_cache: core::array::from_fn(|i| (i as u16 + 1, 0x100 + i as u16)),
                frag_cache: 0x0102_0304,
                glyph_support_level: 3,
            }),
            CapabilitySet::OffscreenCache(OffscreenCacheCapabilitySet {
                offscreen_support_level: 1,
                offscreen_cache_size: 7680,
                offscreen_cache_entries: 2000,
            }),
        ] {
            let mut out = Vec::new();
            set.encode(&mut out).unwrap();
            let mut cur = ReadCursor::new(&out, "test");
            assert_eq!(CapabilitySet::decode(&mut cur).unwrap(), set);
            assert_eq!(cur.remaining(), 0);
        }
    }

    /// Issue #354: the default Sound set is typed and still advertises beeps, in the bytes it
    /// always sent (`0C 00 08 00 01 00 00 00`).
    #[test]
    fn default_sound_capset_is_typed_and_advertises_beeps() {
        let sets = default_client_capabilities(&sample_core());
        let sound = sets
            .iter()
            .find_map(|s| match s {
                CapabilitySet::Sound(s) => Some(s),
                _ => None,
            })
            .expect("defaults include a typed Sound capset");
        assert_eq!(sound.sound_flags, SOUND_FLAG_BEEPS);
        assert!(
            !sets.iter().any(|s| matches!(
                s,
                CapabilitySet::Unknown {
                    set_type: CAPSET_SOUND,
                    ..
                }
            )),
            "the Sound set must not also travel as raw bytes"
        );

        let mut out = Vec::new();
        CapabilitySet::Sound(sound.clone())
            .encode(&mut out)
            .unwrap();
        assert_eq!(out, [0x0C, 0x00, 0x08, 0x00, 0x01, 0x00, 0x00, 0x00]);
    }

    #[test]
    fn sound_capset_round_trips_every_flag_bit() {
        for sound_flags in [0x0000u16, SOUND_FLAG_BEEPS, 0x8001] {
            let set = CapabilitySet::Sound(SoundCapabilitySet { sound_flags });
            let mut out = Vec::new();
            set.encode(&mut out).unwrap();
            let mut cur = ReadCursor::new(&out, "test");
            assert_eq!(CapabilitySet::decode(&mut cur).unwrap(), set);
            assert_eq!(cur.remaining(), 0);
        }
    }

    #[test]
    fn a_truncated_sound_capset_is_a_typed_error() {
        // lengthCapability 6: soundFlags present, pad2octetsA missing.
        let bytes = [0x0C, 0x00, 0x06, 0x00, 0x01, 0x00];
        let mut cur = ReadCursor::new(&bytes, "test");
        assert!(CapabilitySet::decode(&mut cur).is_err());
    }

    /// Issue #150: the Surface Commands and Multifragment Update sets carry their wire layout,
    /// and the server's 8-byte Surface Commands body decodes typed.
    #[test]
    fn surface_commands_and_multifragment_sets_pin_wire_layout() {
        let mut out = Vec::new();
        CapabilitySet::SurfaceCommands(SurfaceCommandsCapabilitySet {
            cmd_flags: SURFCMDS_SET_SURFACE_BITS | SURFCMDS_FRAME_MARKER,
        })
        .encode(&mut out)
        .unwrap();
        assert_eq!(
            out,
            [
                0x1C, 0x00, 0x0C, 0x00, 0x12, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
            ]
        );
        let mut out = Vec::new();
        CapabilitySet::MultifragmentUpdate(MultifragmentUpdateCapabilitySet {
            max_request_size: 0x0011_0000,
        })
        .encode(&mut out)
        .unwrap();
        assert_eq!(out, [0x1A, 0x00, 0x08, 0x00, 0x00, 0x00, 0x11, 0x00]);

        // A server's reserved field is read past, not kept.
        let server = [
            0x1C, 0x00, 0x0C, 0x00, 0x52, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF,
        ];
        let mut cur = ReadCursor::new(&server, "test");
        assert_eq!(
            CapabilitySet::decode(&mut cur).unwrap(),
            CapabilitySet::SurfaceCommands(SurfaceCommandsCapabilitySet { cmd_flags: 0x52 })
        );
        assert_eq!(cur.remaining(), 0);
        // The reserved field is part of the set: a body without it is truncated.
        let truncated = [0x1C, 0x00, 0x08, 0x00, 0x52, 0x00, 0x00, 0x00];
        assert!(CapabilitySet::decode(&mut ReadCursor::new(&truncated, "test")).is_err());
    }

    /// Issue #767: the Large Pointer set carries its wire layout, decodes typed, and is truncated
    /// without its flags.
    #[test]
    fn the_large_pointer_set_pins_its_wire_layout() {
        let set = CapabilitySet::LargePointer(LargePointerCapabilitySet {
            large_pointer_support_flags: LARGE_POINTER_FLAG_96X96 | LARGE_POINTER_FLAG_384X384,
        });
        let wire = [0x1B, 0x00, 0x06, 0x00, 0x03, 0x00];
        let mut out = Vec::new();
        set.encode(&mut out).unwrap();
        assert_eq!(out, wire);
        let mut cur = ReadCursor::new(&wire, "test");
        assert_eq!(CapabilitySet::decode(&mut cur).unwrap(), set);
        assert_eq!(cur.remaining(), 0);
        let truncated = [0x1B, 0x00, 0x05, 0x00, 0x03];
        assert!(CapabilitySet::decode(&mut ReadCursor::new(&truncated, "test")).is_err());
    }

    /// Issue #767: large pointers are the host's to turn on.
    #[test]
    fn the_defaults_advertise_no_large_pointers() {
        assert!(
            !default_client_capabilities(&sample_core())
                .iter()
                .any(|s| matches!(s, CapabilitySet::LargePointer(_)))
        );
    }

    /// Issue #150: the defaults advertise NSCodec at the codec ID 2.2.7.2.10.1.1 fixes, with
    /// Set Surface Bits to carry it and a Multifragment Update set.
    #[test]
    fn the_defaults_advertise_nscodec_over_set_surface_bits() {
        let sets = default_client_capabilities(&sample_core());
        let codecs = sets
            .iter()
            .find_map(|s| match s {
                CapabilitySet::BitmapCodecs(c) => Some(c),
                _ => None,
            })
            .expect("defaults include a Bitmap Codecs set");
        assert_eq!(codecs.codecs.len(), 1);
        assert_eq!(codecs.codecs[0].guid, CODEC_GUID_NSCODEC);
        assert_eq!(codecs.codecs[0].id, CODEC_ID_NSCODEC);
        assert_eq!(codecs.codecs[0].properties, [1, 1, 3]);
        assert!(sets.iter().any(|s| matches!(
            s,
            CapabilitySet::SurfaceCommands(c) if c.cmd_flags == SURFCMDS_SET_SURFACE_BITS
        )));
        assert!(
            sets.iter()
                .any(|s| matches!(s, CapabilitySet::MultifragmentUpdate(_)))
        );
    }

    #[test]
    fn nscodec_properties_refuse_what_the_spec_forbids() {
        let props = |b: &[u8]| NsCodecProperties::decode(b);
        assert_eq!(
            props(&[1, 0, 7]),
            Ok(NsCodecProperties {
                allow_dynamic_fidelity: true,
                allow_subsampling: false,
                color_loss_level: 7,
            })
        );
        assert_eq!(props(&[0, 1, 1]).map(|p| p.encode()), Ok(vec![0, 1, 1]));
        for bad in [
            &[1, 1, 0][..],
            &[1, 1, 8],
            &[2, 1, 3],
            &[1, 2, 3],
            &[1, 1],
            &[1, 1, 3, 0],
        ] {
            assert!(
                matches!(props(bad), Err(DecodeError::InvalidField { .. })),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn malformed_capset_length_is_an_error_not_a_panic() {
        // lengthCapability = 2 (< 4) must be rejected.
        let bytes = [0x01, 0x00, 0x02, 0x00];
        let mut cur = ReadCursor::new(&bytes, "test");
        assert!(matches!(
            CapabilitySet::decode(&mut cur),
            Err(DecodeError::InvalidField { .. })
        ));
    }
}
