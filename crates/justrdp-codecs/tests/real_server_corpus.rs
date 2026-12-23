//! Every real-server corpus carved for #554, replayed through its decoder in arrival order.
//!
//! A corpus proves **acceptance**: nothing in it is rejected. It does not prove the pixels or
//! samples are right; that is the second half of an owned basis, and none of these files holds
//! it (`docs/map/territory/verification-harness.md`). The exception is two 1 bpp pointer shapes,
//! held to the rows and columns their ink belongs in. Each fixture directory's README names the
//! server, the advertised configuration, the date, and how the file was made.
//!
//! The format is one container for every codec: a `u32` count, then per record
//! `u16 a, u16 b, u16 c, u32 len, payload[len]`, little-endian, with `a`, `b` and `c` the
//! codec's own fields.

use justrdp_codecs::color::Palette;
use justrdp_codecs::mppc::{Mppc, MppcLevel};
use justrdp_codecs::ncrush::Ncrush;
use justrdp_codecs::rfx::RemoteFx;
use justrdp_codecs::xcrush::Xcrush;
use justrdp_codecs::zgfx::Zgfx;
use justrdp_codecs::{g711, nscodec, pcm, planar, pointer, rle};

/// One record of a corpus file.
struct Record {
    a: u16,
    b: u16,
    c: u16,
    payload: Vec<u8>,
}

fn load(path: &str) -> Vec<Record> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(path);
    let buf = std::fs::read(&path).expect("the corpus is committed");
    let u16_at = |at: usize| u16::from_le_bytes(buf[at..at + 2].try_into().unwrap());
    let u32_at = |at: usize| u32::from_le_bytes(buf[at..at + 4].try_into().unwrap()) as usize;
    let count = u32_at(0);
    let mut at = 4;
    let mut records = Vec::with_capacity(count);
    for _ in 0..count {
        let len = u32_at(at + 6);
        records.push(Record {
            a: u16_at(at),
            b: u16_at(at + 2),
            c: u16_at(at + 4),
            payload: buf[at + 10..at + 10 + len].to_vec(),
        });
        at += 10 + len;
    }
    assert_eq!(
        at,
        buf.len(),
        "{}: bytes after the last record",
        path.display()
    );
    records
}

#[test]
fn nscodec_decodes_every_surface_bits_stream_ws2019_sent() {
    let records = load("nscodec/ws2019-surface-bits.bin");
    assert_eq!(records.len(), 1432);
    for (i, r) in records.iter().enumerate() {
        let bgra = nscodec::decode(&r.payload, r.a, r.b)
            .unwrap_or_else(|e| panic!("record {i} ({}x{}): {e}", r.a, r.b));
        assert_eq!(
            bgra.len(),
            usize::from(r.a) * usize::from(r.b) * 4,
            "record {i}"
        );
    }
}

#[test]
fn planar_decodes_every_32_bpp_bitmap_ws2019_sent() {
    let records = load("planar/ws2019-32bpp.bin");
    assert_eq!(records.len(), 1016);
    for (i, r) in records.iter().enumerate() {
        let (w, h) = (usize::from(r.a), usize::from(r.b));
        let bgr = planar::decompress(&r.payload, w, h)
            .unwrap_or_else(|e| panic!("record {i} ({w}x{h}): {e}"));
        assert_eq!(bgr.len(), w * h * 3, "record {i}");
    }
}

#[test]
fn planar_re_encodes_every_32_bpp_bitmap_ws2019_sent() {
    let records = load("planar/ws2019-32bpp.bin");
    assert_eq!(records.len(), 1016);
    for (i, r) in records.iter().enumerate() {
        let (w, h) = (usize::from(r.a), usize::from(r.b));
        let bgr = planar::decompress(&r.payload, w, h)
            .unwrap_or_else(|e| panic!("record {i} ({w}x{h}): {e}"));
        for rle in [true, false] {
            let stream = planar::compress(&bgr, w, h, rle)
                .unwrap_or_else(|e| panic!("record {i} ({w}x{h}) rle={rle}: {e}"));
            assert_eq!(
                planar::decompress(&stream, w, h),
                Ok(bgr.clone()),
                "record {i} ({w}x{h}) rle={rle}"
            );
        }
    }
}

#[test]
fn rle_decodes_every_bitmap_and_cache_fill_the_servers_sent() {
    for (corpus, count, bpp) in [
        ("rle/ws2019-memblt-16bpp.bin", 188, 16),
        ("rle/ws2008r2-8bpp.bin", 97, 8),
        ("rle/ws2008r2-15bpp.bin", 556, 15),
    ] {
        let records = load(corpus);
        assert_eq!(records.len(), count, "{corpus}");
        for (i, r) in records.iter().enumerate() {
            assert_eq!(r.c, bpp, "{corpus} record {i}");
            let (w, h) = (usize::from(r.a), usize::from(r.b));
            let raw = rle::decompress(&r.payload, w, h, r.c)
                .unwrap_or_else(|e| panic!("{corpus} record {i} ({w}x{h}): {e}"));
            assert_eq!(
                raw.len(),
                w * h * usize::from(bpp.div_ceil(8)),
                "{corpus} record {i}"
            );
        }
    }
}

#[test]
fn mppc_64k_decompresses_every_section_ws2019_sent_in_order() {
    let records = load("mppc/ws2019-64k.bin");
    assert_eq!(records.len(), 38);
    let mut mppc = Mppc::new(MppcLevel::Rdp5);
    for (i, r) in records.iter().enumerate() {
        mppc.decompress(&r.payload, r.a as u8)
            .unwrap_or_else(|e| panic!("record {i} (flags {:#04x}): {e}", r.a));
    }
}

#[test]
fn ncrush_decompresses_every_section_ws2019_sent_in_order() {
    let records = load("ncrush/ws2019.bin");
    assert_eq!(records.len(), 33);
    let mut ncrush = Box::<Ncrush>::default();
    for (i, r) in records.iter().enumerate() {
        ncrush
            .decompress(&r.payload, r.a as u8)
            .unwrap_or_else(|e| panic!("record {i} (flags {:#04x}): {e}", r.a));
    }
}

#[test]
fn xcrush_decompresses_every_section_ws2019_sent_in_order() {
    let records = load("xcrush/ws2019.bin");
    assert_eq!(records.len(), 34);
    let mut xcrush = Box::<Xcrush>::default();
    for (i, r) in records.iter().enumerate() {
        xcrush
            .decompress(&r.payload, r.a as u8)
            .unwrap_or_else(|e| panic!("record {i} (flags {:#04x}): {e}", r.a));
    }
}

fn pointer_rgba(r: &Record) -> Result<Vec<u8>, pointer::PointerError> {
    let xor_len = u32::from_le_bytes(r.payload[..4].try_into().unwrap()) as usize;
    let (xor, and) = r.payload[4..].split_at(xor_len);
    pointer::decode_pointer(r.a, r.b, r.c, xor, and, &Palette::default())
}

fn pointer_ink(rgba: &[u8], width: usize) -> Vec<(usize, usize)> {
    rgba.as_chunks::<4>()
        .0
        .iter()
        .enumerate()
        .filter(|(_, pixel)| pixel[3] != 0)
        .map(|(i, _)| (i / width, i % width))
        .collect()
}

#[test]
fn pointer_decodes_every_shape_the_servers_sent() {
    for (corpus, count) in [("pointer/ws2019.bin", 2), ("pointer/ws2008r2.bin", 9)] {
        let records = load(corpus);
        assert_eq!(records.len(), count, "{corpus}");
        for (i, r) in records.iter().enumerate() {
            let rgba = pointer_rgba(r).unwrap_or_else(|e| {
                panic!("{corpus} record {i} ({}x{} at {}): {e}", r.a, r.b, r.c)
            });
            assert_eq!(
                rgba.len(),
                usize::from(r.a) * usize::from(r.b) * 4,
                "{corpus} record {i}"
            );
        }
    }
}

#[test]
fn the_1_bpp_i_beam_ws2019_sent_decodes_upright() {
    let records = load("pointer/ws2019.bin");
    let i_beam = &records[1];
    assert_eq!((i_beam.a, i_beam.b, i_beam.c), (32, 32, 1));

    // Windows' own IDC_IBEAM: a stem in column 10, a serif either side of it at both ends.
    let mut want = Vec::new();
    for row in 2..=17 {
        if row == 2 || row == 17 {
            want.extend([7, 8, 9, 11, 12, 13].map(|col| (row, col)));
        } else {
            want.push((row, 10));
        }
    }
    let rgba = pointer_rgba(i_beam).unwrap();
    assert_eq!(pointer_ink(&rgba, 32), want);
}

#[test]
fn the_1_bpp_arrow_ws2008r2_sent_decodes_with_its_tip_up() {
    let records = load("pointer/ws2008r2.bin");
    let arrow = &records[0];
    assert_eq!((arrow.a, arrow.b, arrow.c), (32, 32, 1));

    let rgba = pointer_rgba(arrow).unwrap();
    let ink = pointer_ink(&rgba, 32);
    assert_eq!(ink[..3], [(10, 10), (11, 10), (11, 11)]);
    assert_eq!(ink.last().unwrap().0, 30);
    let pixel = |row: usize, col: usize| &rgba[(row * 32 + col) * 4..][..4];
    assert_eq!(pixel(10, 10), [0, 0, 0, 255]);
    assert_eq!(pixel(12, 11), [255, 255, 255, 255]);
}

#[test]
fn zgfx_decompresses_every_graphics_message_ws2019_sent_in_order() {
    let records = load("zgfx/ws2019.bin");
    assert_eq!(records.len(), 65);
    let mut zgfx = Zgfx::new();
    for (i, r) in records.iter().enumerate() {
        zgfx.decompress(&r.payload)
            .unwrap_or_else(|e| panic!("record {i}: {e}"));
    }
}

#[test]
fn remotefx_decodes_every_wire_to_surface_1_payload_ws2019_sent_in_order() {
    let records = load("remotefx/ws2019-thin-client.bin");
    assert_eq!(records.len(), 41);
    let mut remotefx = RemoteFx::new();
    let mut painted = 0;
    for (i, r) in records.iter().enumerate() {
        let mut rgba = vec![0; usize::from(r.a) * usize::from(r.b) * 4];
        if remotefx
            .decode_to_rgba(&r.payload, r.a, r.b, &mut rgba)
            .unwrap_or_else(|e| panic!("record {i} ({}x{}): {e}", r.a, r.b))
        {
            painted += 1;
        }
    }
    assert!(painted > 0, "no record carried a tileset");
}

#[test]
fn pcm_decodes_every_wave_block_ws2019_sent() {
    let records = load("pcm/ws2019-16bit-stereo.bin");
    assert_eq!(records.len(), 3);
    for (i, r) in records.iter().enumerate() {
        let samples = pcm::decode(r.a, &r.payload).unwrap_or_else(|e| panic!("record {i}: {e}"));
        assert_eq!(samples.len(), r.payload.len() / 2, "record {i}");
    }
}

#[test]
fn alaw_decodes_every_wave_block_ws2019_sent() {
    let records = load("g711/ws2019-alaw-stereo.bin");
    assert_eq!(records.len(), 3);
    for r in &records {
        assert_eq!(g711::decode_alaw(&r.payload).len(), r.payload.len());
    }
}
