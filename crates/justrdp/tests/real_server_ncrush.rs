//! What a real server sends under NCRUSH (RDP 6.0) bulk compression, replayed through the session
//! machine.
//!
//! A capture proves **acceptance**: every compressed update this server sent decompresses against
//! the shared history and the desktop it paints is the one the live session drew. It cannot prove
//! the decompressor rejects what it should; the unit tests in `ncrush.rs` and `bulk.rs` hold
//! that half.

mod common;

use justrdp::SessionOutput;
use justrdp_pdu::fastpath;

const NCRUSH: &[u8] = include_bytes!("fixtures/session/ncrush.bin");

/// FNV-1a over the framebuffer's RGB bytes, the form of the live session's PPM dump.
fn fnv1a_rgb(rgba: &[u8]) -> u64 {
    rgba.as_chunks::<4>()
        .0
        .iter()
        .flat_map(|px| &px[..3])
        .fold(0xcbf2_9ce4_8422_2325, |hash, &b| {
            (hash ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3)
        })
}

/// Issue #455. One logon's desktop, captured 2026-10-15 from the WS2019 VM advertising NCRUSH.
#[test]
fn a_real_desktop_sent_ncrush_compressed_replays() {
    let mut sm = common::machine(|_| {});
    let mut rest = NCRUSH;
    let mut flags = std::collections::BTreeMap::<u8, usize>::new();
    let mut covered = 0u64;
    while !rest.is_empty() {
        let len = fastpath::frame_len(rest).expect("a complete fast-path PDU");
        let (pdu, tail) = rest.split_at(len);
        rest = tail;
        for update in fastpath::decode_updates(pdu).expect("a fast-path PDU") {
            *flags.entry(update.compression_flags).or_default() += 1;
        }
        for output in {
            let mut outputs = sm
                .process_bytes(pdu)
                .expect("every update this server sent decompresses and decodes");
            while sm.has_pending_input() {
                outputs.extend(
                    sm.process_bytes(&[])
                        .expect("every update this server sent decompresses and decodes"),
                );
            }
            outputs
        } {
            if let SessionOutput::Frame(frame) = output {
                covered += u64::from(frame.width) * u64::from(frame.height);
            }
        }
    }
    // Uncompressed, PACKET_COMPRESSED | PACKET_COMPR_TYPE_RDP6, and PACKET_AT_FRONT on top:
    // the server slid the history six times.
    assert_eq!(
        flags.into_iter().collect::<Vec<_>>(),
        [(0x00, 136), (0x22, 27), (0x62, 6)]
    );
    assert!(
        covered >= 1280 * 800,
        "the whole desktop is painted: {covered}"
    );
    assert_eq!(
        fnv1a_rgb(sm.framebuffer().pixels()),
        0x6380_0257_3c7a_2e7b,
        "the live session's framebuffer, as dumped and looked at when the fixture was taken"
    );
}
