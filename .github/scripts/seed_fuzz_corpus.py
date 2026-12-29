#!/usr/bin/env python3
"""Seed a fuzz target's corpus from a test fixture the repo already commits (#200).

    python3 .github/scripts/seed_fuzz_corpus.py <target>

Exits 0 having done nothing when the target has no seeder — most do not need one.

## Why any of this exists

A target with no corpus starts from an empty input and mutates. Whether that bootstraps
depends entirely on the input grammar, and it is not a judgement call — it was measured on
the run that first executed both of the lane's newest targets, same 300s budget, both
genuinely cold:

    nscodec       #57,174,947   cov: 125   corp: 85/9477b
    progressive  #148,786,349   cov:  62   corp: 6/29b

`progressive` ran 2.6x more executions for half the coverage and retained **29 bytes**,
with coverage flat from the 8M mark: guidance never assembled a valid block header, so the
three-deep length nesting the target exists for was never reached. A magic-plus-nested-
lengths format is a wall a mutator cannot climb from empty; a flatter one is not.

Seeding it closed exactly that gap, on the next run of the same target at the same budget:

    empty    #148,786,349   cov:  62   ft:   64   corp: 6/29b       exec/s: 494,306
    seeded   #  8,277,846   cov: 425   ft: 1713   corp: 198/1153Kb  exec/s:  27,501

6.9x the coverage in 18x fewer executions, and the exec/s collapse is the tell: the target
is now decoding rather than bouncing off a length check.

## Why derived rather than committed

The payloads are already in the repo, as `justrdp-codecs`'s Progressive corpus fixture.
Committing a second copy under `fuzz/corpus/` would be ~900 KB of duplicate bytes and a
sixth hand-kept roster of exactly the kind #200 exists to remove — the two would drift the
first time the fixture is recaptured. This reads the fixture at run time instead, so there
is one copy and the seeds cannot disagree with it.

That rule is about *bootstrap* seeds, and there is a second kind it does not cover:
`seed_progressive_srl` commits 54 bytes because a crash artifact has no fixture to be derived
from. See its docstring for why both halves of the argument above are absent there.

Seeding is additive and idempotent: it writes fixed filenames beside whatever the corpus
cache restored, so a re-run neither duplicates nor discards the inputs libFuzzer evolved.

Printed output is ASCII-only on purpose. The CI runner is UTF-8, but the maintainer's host
console is cp949, where a single em dash in a status line raises `UnicodeEncodeError` and
takes the script with it -- measured, not guessed, on the first local run of this file.
"""

USAGE = "usage: python3 .github/scripts/seed_fuzz_corpus.py <target>"

import base64
import pathlib
import struct
import sys

REPO = pathlib.Path(__file__).resolve().parents[2]


def seed_progressive(out_dir):
    """Split the real-VM `WireToSurface2` capture into one file per payload.

    Format is documented in the fixture's README: `u32 count`, then `count` records of
    `u32 codec_context_id, u16 width, u16 height, u32 len, u8 payload[len]`. Only the
    payload is a fuzz input — the target takes the raw block stream, and the context id and
    surface dimensions are the decoder state it was captured against.
    """
    fixture = REPO / "crates/justrdp-codecs/tests/fixtures/progressive/replay.bin"
    if not fixture.is_file():
        print(f"::error::seed fixture missing: {fixture.relative_to(REPO)}")
        return None

    buf = fixture.read_bytes()
    (count,) = struct.unpack_from("<I", buf, 0)
    pos = 4
    written = 0
    for i in range(count):
        (length,) = struct.unpack_from("<8xI", buf, pos)
        pos += 12
        (out_dir / f"replay-{i:03d}.bin").write_bytes(buf[pos : pos + length])
        pos += length
        written += 1
    return written


def seed_progressive_assembly(out_dir):
    """Wrap the same capture in the assembly target's header, one seed per payload plus a few
    multi-payload runs.

    The target reads its own byte layout rather than deriving `Arbitrary` precisely so this
    function can exist -- the layout is declared in `fuzz_targets/progressive_assembly.rs` and
    this is its only other appearance:

        u16 width | u16 height | u8 flags | (u32 len, payload)*

    The top bit of `len` starts a frame before its payload.

    The dimensions written are the *real* ones the capture was taken against, which is the whole
    reason the target clamps rather than takes a modulo: a bound small enough to look prudent
    would put these seeds outside their own tile grid, and every tile would come back
    `TileOutsideSurface`. A seed that decodes nothing is worse than no seed, because it looks
    like coverage.

    The multi-payload runs are the point of this target over `progressive`: a first pass and the
    upgrades that refine it, against one live store, is the composition no single payload
    reaches. Consecutive payloads are used because the capture is in arrival order. Each run is
    written three times: with its payloads in one frame, where a region also repaints the tiles
    of the payloads before it; with a frame started before each; and in one frame again with
    the target recomputing at most one tile per payload (`flags` bit 2), so that the limit is
    reached.
    """
    fixture = REPO / "crates/justrdp-codecs/tests/fixtures/progressive/replay.bin"
    if not fixture.is_file():
        print(f"::error::seed fixture missing: {fixture.relative_to(REPO)}")
        return None

    buf = fixture.read_bytes()
    (count,) = struct.unpack_from("<I", buf, 0)
    pos = 4
    payloads = []
    width, height = struct.unpack_from("<4xHH", buf, pos)
    for _ in range(count):
        (length,) = struct.unpack_from("<8xI", buf, pos)
        pos += 12
        payloads.append(buf[pos : pos + length])
        pos += length

    def record(chunks, frame_start=0, flags=0):
        out = bytearray(struct.pack("<HHB", width, height, flags))
        for c in chunks:
            out += struct.pack("<I", len(c) | frame_start)
            out += c
        return bytes(out)

    written = 0
    for i, payload in enumerate(payloads):
        (out_dir / f"single-{i:03d}.bin").write_bytes(record([payload]))
        written += 1
    # Runs of two and three, which is where the cross-payload store is exercised. Strided so the
    # set spans the session rather than clustering at its start.
    for n in (2, 3):
        for i in range(0, len(payloads) - n + 1, n):
            run = payloads[i : i + n]
            (out_dir / f"run{n}-{i:03d}.bin").write_bytes(record(run))
            (out_dir / f"run{n}-{i:03d}-frames.bin").write_bytes(record(run, 1 << 31))
            (out_dir / f"run{n}-{i:03d}-limit.bin").write_bytes(record(run, flags=4))
            written += 3
    return written


# The minimised libFuzzer artifact from run 32206659799, which panicked `rfx::srl::accumulate`
# with `attempt to add with overflow` (#219). Under the pinned `arbitrary 1.4.2` these 54 bytes
# decode to exactly the `Input` CI reported -- verified by decoding them through that version,
# not assumed:
#
#     srl [255, 0, 255, 255, 8, 0], raw [],
#     shift [63, 0, 0, 0, 17, 32, 8, 255, 255, 160],
#     width [4, 253, 119, 10, 255, 17, 0, 32, 33, 255],
#     seed -1, sign_seed 0
CRASH_219 = "ff+zAAX/////CAEAAIA/AAAAESAI//+gBP13Cv8RACAh////AAAKAAAAAAAAJwACAAAA////"


def seed_progressive_srl(out_dir):
    """Replay #219's crashing input every run -- a *regression* seed, not a bootstrap one.

    The two kinds are worth keeping apart, because the module docstring above argues seeds
    should be **derived, never committed**, and this one is committed bytes. Both halves of
    that argument are absent here:

    - There is nothing to derive it from. The other seeders project a fixture the repo
      already holds; a crash is a *found* artifact, and 54 bytes is not the ~900 KB duplicate
      the rule was written against.
    - `progressive_srl` does not need bootstrapping. Its grammar is `Arbitrary`-derived and
      flat, so it is not behind the magic-plus-nested-lengths wall the measurement above is
      about -- which is why it had no seeder until a crash gave it a reason.

    What this buys over the unit-test regressions in `rfx::srl` (which are the actual proof,
    and which replay the same input at the public surface): the corpus is restored from a
    GitHub cache that evicts after 7 days of no access, and this lane runs **weekly** -- right
    at that edge. One eviction and libFuzzer's memory of the base unit this crash was mutated
    from is gone, so a green re-run would stop meaning anything. A committed seed does not
    evict.

    The encoding is `arbitrary`'s derived one, an implementation detail that would reinterpret
    these bytes on a version bump. That is tolerable *here* and was not in the unit test: a
    stale seed is merely another input, where a stale test would keep passing while asserting
    nothing. And `fuzz/Cargo.lock` is tracked, so the bump that would do it arrives as a
    reviewable diff rather than silently.
    """
    (out_dir / "regression-219-i64-min.bin").write_bytes(base64.b64decode(CRASH_219))
    return 1



# The connect-sequence fixtures `capture_connect_response_against_real_vm` writes, and the arms
# of the two selector targets they belong to. See `fuzz_targets/{gcc,mcs}.rs` for the layout.
CONNECT_FIXTURES = REPO / "crates/justrdp-pdu/tests/fixtures/connect"
GCC_ARMS = 13
MCS_ARMS = 10


def _selector(arm, arm_count):
    """The 4-byte little-endian prefix that makes `arbitrary` 1.4.2 pick variant `arm`.

    `derive_arbitrary` reads a `u32` from the front and resolves the variant as
    `(sel * arm_count) >> 32`, so the smallest selector landing on `arm` is
    `ceil(arm * 2**32 / arm_count)`. Measured against the pinned version rather than read off
    the derive macro, and `fuzz/Cargo.lock` is tracked so a bump arrives as a reviewable diff --
    the argument `seed_progressive_srl` records for its own encoding dependency.

    `progressive_assembly` declares a hand-rolled layout precisely so its seeder can exist, and
    that precedent does not bind here: its records are variable-length and repeated, while this
    reduces to a fixed 4-byte prefix in front of the payload verbatim, because the targets take
    `&[u8]` rather than `Vec<u8>`. That choice is load-bearing -- a `Vec<u8>` field consumes one
    byte per element from the front *and* one from the back, so a seed written into it would not
    survive as the bytes anyone captured.
    """
    return struct.pack("<I", -((-arm << 32) // arm_count))


def _seed_connect(out_dir, fixture_name, arm_count, prefix):
    """Seed a connect-sequence target from one captured fixture, one file per arm.

    Every arm gets the same real payload under its own selector. Only arm 0 parses it -- it is
    that arm's exact input -- and the rest get structurally rich bytes to mutate rather than the
    empty file they would otherwise start from.

    **This is a bootstrap seeder that turned out not to be bootstrapping anything**, and the
    distinction is worth keeping rather than quietly deleting. #203 measured 11.98% of `gcc.rs`'s
    regions from 200k undirected inputs -- every per-block decoder dark behind a ~12-byte magic
    prefix -- and read that as `rfx::progressive`'s wall. The A/B on the lane says otherwise:

        empty    cov: 515  ft: 1207  corp: 255/21Kb   exec/s: 178573
        seeded   cov: 699  ft: 1987  corp: 391/94Kb   exec/s:  46166

    Coverage guidance climbs a magic prefix unaided, because a comparison against a byte string
    feeds libFuzzer's auto-dictionary; random sampling has no such mechanism, so the local number
    was measuring the *proptest* half of ADR-0008 and not this one. `progressive`'s wall is nested
    lengths that must agree with each other, which no dictionary entry can synthesise -- a
    different kind of barrier, and the one worth predicting from.

    So this stays for the 36% coverage and 65% features it measurably buys in 4x fewer executions,
    not because the target is blind without it. If it ever has to be dropped, dropping it costs
    that and nothing more.
    """
    fixture = CONNECT_FIXTURES / fixture_name
    if not fixture.is_file():
        print(f"::error::seed fixture missing: {fixture.relative_to(REPO)}")
        return None

    payload = fixture.read_bytes()
    for arm in range(arm_count):
        (out_dir / f"{prefix}-arm{arm}.bin").write_bytes(_selector(arm, arm_count) + payload)
    return arm_count


def seed_gcc(out_dir):
    """Seed `gcc` from the captured GCC Conference Create Response."""
    return _seed_connect(out_dir, "conference-create-response.bin", GCC_ARMS, "ccr")


def seed_mcs(out_dir):
    """Seed `mcs` from the captured MCS Connect-Response."""
    return _seed_connect(out_dir, "connect-response.bin", MCS_ARMS, "connect-response")


def seed_rdpsnd(out_dir):
    """Seed `rdpsnd` from the ADPCM fixtures (#389): one input per fixture case.

    The target splits its input into messages, each a `u16` little-endian length and that many
    bytes, and feeds them to one audio output helper that takes every format the core decodes.
    A seed is a server format list naming the case's format, then the case's blocks as one
    Wave2 PDU in that format. Without it a mutator must assemble a format whose
    `wSamplesPerBlock` matches its block size before any ADPCM byte is decoded.
    """
    fixtures = REPO / "crates/justrdp-codecs/tests/fixtures/adpcm"
    if not fixtures.is_dir():
        print(f"::error::seed fixtures missing: {fixtures.relative_to(REPO)}")
        return None
    standard = [(256, 0), (512, -256), (0, 0), (192, 64), (240, 0), (460, -208), (392, -232)]

    def ms_extra(spb):
        out = struct.pack("<HH", spb, len(standard))
        return out + b"".join(struct.pack("<hh", a, b) for a, b in standard)

    def audio_format(tag, channels, block_align, extra):
        return struct.pack("<HHIIHHH", tag, channels, 44100, 0, block_align, 4, len(extra)) + extra

    def message(body):
        return struct.pack("<H", len(body)) + body

    written = 0
    for path in sorted(fixtures.glob("*.adpcm")):
        name = path.stem
        channels = 2 if "_stereo_" in name else 1
        block_align = 1024 if "_vm_" in name else 256 * channels
        if name.startswith("ms_"):
            tag = 0x0002
            extra = (fixtures / "ms_mono_vm.extra").read_bytes() if "_vm_" in name else ms_extra(
                (block_align - 7 * channels) * 2 // channels + 2
            )
        else:
            tag = 0x0011
            extra = (fixtures / "ima_mono_vm.extra").read_bytes() if "_vm_" in name else struct.pack(
                "<H", (block_align - 4 * channels) * 2 // channels + 1
            )
        fmt = audio_format(tag, channels, block_align, extra)
        formats_body = struct.pack("<IIIHHBHB", 0, 0, 0, 0, 1, 0, 8, 0) + fmt
        formats = struct.pack("<BBH", 0x07, 0, len(formats_body)) + formats_body
        data = path.read_bytes()
        wave2_body = struct.pack("<HHB3xI", 0, 0, 1, 0) + data
        wave2 = struct.pack("<BBH", 0x0D, 0, len(wave2_body)) + wave2_body
        (out_dir / f"seed-{name}").write_bytes(message(formats) + message(wave2))
        written += 1
    return written


def seed_audin(out_dir):
    """Seed `audin` with a session that reaches recording (#401).

    The target splits its input into messages, each a `u16` little-endian length and that many
    bytes, answers an Open with success and pushes each message's bytes as samples. A seed is a
    Version PDU, a Sound Formats PDU of 8- and 16-bit PCM, an Open PDU naming one of them, then a
    Format Change PDU to the other, so a mutator starts inside the recording state rather than
    having to assemble the initialization sequence first.
    """

    def pcm(channels, rate, bits):
        block_align = channels * bits // 8
        return struct.pack("<HHIIHHH", 0x0001, channels, rate, rate * block_align, block_align, bits, 0)

    def message(body):
        return struct.pack("<H", len(body)) + body

    formats = [pcm(1, 8000, 16), pcm(2, 22050, 8)]
    version = struct.pack("<BI", 0x01, 1)
    sound_formats = struct.pack("<BII", 0x02, len(formats), 0) + b"".join(formats)
    written = 0
    for frames_per_packet, initial, new in [(4, 0, 1), (441, 1, 0)]:
        open_pdu = struct.pack("<BII", 0x03, frames_per_packet, initial) + formats[initial]
        format_change = struct.pack("<BI", 0x07, new)
        samples = bytes(range(64))
        seed = b"".join(
            message(m) for m in [version, sound_formats, open_pdu, samples, format_change, samples]
        )
        (out_dir / f"seed-pcm-{frames_per_packet}").write_bytes(seed)
        written += 1
    return written


def seed_webauthn(out_dir):
    """Seed `webauthn` with the channel's requests (#746).

    The target reads its input whole as one request, and again as messages, each a channel byte, a
    `u16` little-endian length and that many bytes. A request is a CBOR map under long text keys, so
    each fixture is written as it is, and all of them as two sessions: on channels that are answered
    at once, and on channels that wait, with the cancel last.
    """
    fixtures = REPO / "crates/justrdp-pdu/tests/fixtures/webauthn"
    paths = sorted(fixtures.glob("*-request.bin"), key=lambda path: ("cancel" in path.name, path.name))
    if not paths:
        print(f"::error::seed fixtures missing: {fixtures.relative_to(REPO)}")
        return None
    requests = [path.read_bytes() for path in paths]
    for path, request in zip(paths, requests):
        (out_dir / f"seed-{path.stem}").write_bytes(request)
    for name, first in [("answered", 0), ("waiting", 1)]:
        session = b"".join(
            struct.pack("<BH", first + 2 * index, len(request)) + request
            for index, request in enumerate(requests)
        )
        (out_dir / f"seed-session-{name}").write_bytes(session)
    return len(requests) + 2


SEEDERS = {
    "audin": seed_audin,
    "progressive": seed_progressive,
    "progressive_assembly": seed_progressive_assembly,
    "progressive_srl": seed_progressive_srl,
    "gcc": seed_gcc,
    "mcs": seed_mcs,
    "rdpsnd": seed_rdpsnd,
    "webauthn": seed_webauthn,
}


def main(argv):
    if len(argv) != 2:
        print(USAGE)
        return 2
    target = argv[1]

    seeder = SEEDERS.get(target)
    if seeder is None:
        print(f"no seeder for '{target}': starting from whatever the corpus cache holds")
        return 0

    out_dir = REPO / "fuzz/corpus" / target
    out_dir.mkdir(parents=True, exist_ok=True)
    before = len(list(out_dir.glob("*")))
    written = seeder(out_dir)
    if written is None:
        return 1
    after = len(list(out_dir.glob("*")))
    print(f"seeded '{target}': {written} payloads written, corpus {before} -> {after} files")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
