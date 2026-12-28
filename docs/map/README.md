# justrdp MAP — the dependency graph

The layer that answers two questions no other artifact in this repo can:

1. **Horizontal — *if I touch this, what else moves?*** → open the **territory**
   note for the area you are in and read its `## Blast radius`. It is a
   **checklist**: opening a listed territory and finding nothing to do is a correct
   outcome; not opening it is the failure this layer exists to prevent.
2. **Vertical — *what design is this code derived from, and what decision is that
   design derived from?*** → `## Design model` (the rules in force) and
   `## Governing decisions` (the ADR that decided them). A blank
   `## Governing decisions` is not an omission — it is the answer.

The ADRs are indexed by the day a decision was contested, the issues by the
work that shipped. None of them is indexed by
**territory**, and none survives its event. That is the gap this fills.

## Reading protocol

- **Read before the design, write after the change.** In the `thegraph` skill's node
  catalog the `map` node runs **before** `boundary` — opened *before* the boundary is drawn — and `sweep` reads it again.
  Reaching for it at `verify` turns everything it would have told you into rework.
- **Step 5's lens brief starts here.** A territory's `## Blast radius` is the
  sibling set for corpus ①, and its `## Cross-cutting invariants` are the facts that
  hold beyond the territory you are standing in. The bindings doc no longer
  hand-lists either; this is the only copy.
- **Two obligations when you land a change**, and the second is what makes the map
  preventive rather than archival:
  1. **Coverage** — is the territory present, and is its blast list still right?
     Coverage may lag.
  2. **Promotion** — *is the fact this fix revealed also true outside this
     territory?* Answer it by grep, in this repo's terms: *"does this hold at any
     site that sizes a buffer from server-declared dimensions / that parses
     untrusted lengths / that forwards pixel data?"* If yes, the change does not
     land until an `invariant/` note exists. Promotion may **not** lag — the first
     site to hit a fact is where it is discovered, and at that moment no node exists.

## Why this layer exists here (measured, not asserted)

Four facts in this repo were each discovered **more than once**, at sites that do
not call each other:

| Fact | Rediscovered at | Cost of no home |
|---|---|---|
| 32-bit dimension overflow | #151 (pointer) → #155 (rle/planar/color) | the same expression, four sites, two discoveries |
| Frame path carries no owned pixels | #85 (design) → #162/#165 (`FrameUpdate`) → #163/#166 (EGFX blit) | three layers, each found after the previous fix |
| Untrusted decode never panics | #98 (proptest) → #99 (fuzz) | one property, two automations |
| Oracle agreement ≠ independence | ADR-0007 amendment #118 → #127 (ClearCodec) | the oracle *lost* an argument it was assumed to win |
| Capture coverage follows what we advertise | #193 (harness) → #194 (`connectionType` sweep) | a whole entropy layer read as absent from the server |
| A later stage can hide an earlier defect | #169, three instances in one slice | each test carried a doc comment asserting the property it could not see |

Each is now an [`invariant/`](invariant/) note carrying its own discovery history and
a recurrence test.

## What the map cannot answer

- **Only `.md` files in this repo are nodes.** Issues, epics and source files are
  *text inside* notes, never nodes — so the graph cannot show you the hottest things
  in this repo (epics #10–#29, #45, #158) as first-class objects.
- **The verified external-fact store covers 20 territories of 28** (re-derived in #820). `## Reference
  behaviour` reads `**None.**` in the other **8** — derived by the `rg` command under
  *Conventions*, not counted by hand. ADR-0003's byte-exactness ranking and ADR-0009's
  receive-path posture both depend on exactly that comparison, so this remains the map's
  single largest finding; it is now a shrinking one rather than a total one.
  [capability-exchange-activation](territory/capability-exchange-activation.md) was opened by
  #252, [logon-session-info](territory/logon-session-info.md) was born with its fixture in
  #304, and [bitmap-codecs](territory/bitmap-codecs.md) gained its first entry with #150's. **This bullet said "every territory" until #304**, having been true when written and
  false since #252 — the sentence outlived the measurement it reported.
- **The map does not track what is not built.** `## Known holes / open` names the
  gaps per territory; the **live roster of unbuilt work is the tracker** — the
  `epic`-labelled issues (decided 2026-08-10, when the two homes were found to
  disagree). The build plan's completeness audit that produced them was retired on
  2026-10-12, once every item it listed had an issue (#420–#430 filed the last ones).

## Measurements (M1–M5, taken 2026-08-10)

- **~700 public items** across four crates (`justrdp-pdu` alone: 499, of which 255
  are `pub const`), governed by **10 ADRs**.
- **"surface" appears in 9 of 10 ADRs and is the subject of none.** `session` 7/10,
  `connect` 5/10, both subjects of none. `cursor` and `clipboard`: 0/10.
- **The adapter is 1032 lines of code** (3623 with tests) — the crate where every
  concern the sans-IO core refuses ends up, and the largest file in the repo.
- **A removal obligation outlived its tracker by six weeks.** `Cargo.toml`,
  `.github/dependabot.yml` and ADR-0004 all named the **closed** #61 as the
  `[patch.crates-io]` removal tracker, while ADR-0004's own amendment asserted the
  bridge did not exist — so nothing greppable disagreed. Found by this map's first
  measurement pass; the bridge was removed on 2026-08-10.
- **The `~30-line adapter` claim was false and is now fixed** — it is 1032 lines of
  code (3623 with tests); "~30 lines" was true of the drive loop only, and shipped to
  docs.rs. Corrected in `CLAUDE.md` and `justrdp/src/lib.rs` when this map landed.
- **Fuzzing covered half its surface, and #200 closed the mechanical half of the gap**:
  the connect-sequence framing parsers now carry targets and no-panic properties, leaving
  `gcc`/`mcs` (a shape decision), `ber`/`per` (primitives, probably correctly untargeted)
  and `share`/`update`/`errinfo`. The two commands that derive both lists live with
  [the invariant](invariant/untrusted-decode-never-panics.md), because a count written
  here is a copy that rots. This bullet said "10 targets" until #200, having been true
  when written.

## Conventions

- **Territories overlap on purpose.** A fact that holds in three places is an
  invariant note, not a row forced into one territory.
- **Empty sections stay.** `**None.**` is a greppable answer; deleting the heading
  destroys the finding.
- **Symbols under `## Code`, never line numbers** — a line number is an ungated copy
  of something the compiler owns.
- **Plain relative markdown links**, not wikilinks: GitHub renders only the former,
  Obsidian resolves both.
- **Derive lists that a tool can see; hand-write only what it cannot, and label
  which is which.** Where a note carries a `rg` command, that command is the list.
- **The map links out only.** Never edit an ADR to add a backlink.

## Nodes

Territories: [x224-negotiation](territory/x224-negotiation.md) ·
[tls-transport-security](territory/tls-transport-security.md) ·
[nla-credssp](territory/nla-credssp.md) ·
[mcs-gcc-channel-setup](territory/mcs-gcc-channel-setup.md) ·
[capability-exchange-activation](territory/capability-exchange-activation.md) ·
[licensing](territory/licensing.md) ·
[session-loop-dispatch](territory/session-loop-dispatch.md) ·
[drawing-orders](territory/drawing-orders.md) ·
[logon-session-info](territory/logon-session-info.md) ·
[framebuffer-frame-delivery](territory/framebuffer-frame-delivery.md) ·
[egfx-graphics-pipeline](territory/egfx-graphics-pipeline.md) ·
[bitmap-codecs](territory/bitmap-codecs.md) ·
[pointer-cursor](territory/pointer-cursor.md) ·
[input-scancodes](territory/input-scancodes.md) ·
[virtual-channels](territory/virtual-channels.md) ·
[device-redirection](territory/device-redirection.md) ·
[easy-print](territory/easy-print.md) ·
[audio-output](territory/audio-output.md) ·
[audio-input](territory/audio-input.md) ·
[location-redirection](territory/location-redirection.md) ·
[webauthn-redirection](territory/webauthn-redirection.md) ·
[server-redirection](territory/server-redirection.md) ·
[wire-framing](territory/wire-framing.md) ·
[pdu-constants](territory/pdu-constants.md) ·
[adapter-drive-loop](territory/adapter-drive-loop.md) ·
[verification-harness](territory/verification-harness.md) ·
[supply-chain-and-gates](territory/supply-chain-and-gates.md) ·
[rd-gateway](territory/rd-gateway.md)

Invariants: [decoder-dimension-overflow-32bit](invariant/decoder-dimension-overflow-32bit.md) ·
[untrusted-decode-never-panics](invariant/untrusted-decode-never-panics.md) ·
[frame-path-carries-no-owned-pixels](invariant/frame-path-carries-no-owned-pixels.md) ·
[oracle-agreement-is-not-independence](invariant/oracle-agreement-is-not-independence.md) ·
[capture-coverage-follows-what-we-advertise](invariant/capture-coverage-follows-what-we-advertise.md) ·
[a-later-stage-can-hide-an-earlier-defect](invariant/a-later-stage-can-hide-an-earlier-defect.md) ·
[a-decoded-field-with-no-reader-is-an-unstated-decision](invariant/a-decoded-field-with-no-reader-is-an-unstated-decision.md) ·
[what-we-advertise-we-must-implement](invariant/what-we-advertise-we-must-implement.md) ·
[freed-memory-holds-no-secret](invariant/freed-memory-holds-no-secret.md)

**The graph is gated.** `python .github/scripts/check_map.py` (CI: `test.yml` job
`map`) checks that every link and `#anchor` resolves, that every path under `## Code`
exists **and that each symbol exists in the file that bullet names**, that each note
carries its full section set, and that every territory an invariant claims claims it
back. Anchors are the half that fails *silently* — a missing one falls back to the top
of the target document — and the reciprocity check found four one-way edges on its
first run.

The symbol check was tree-wide until #224, which is why the convention above (*symbols,
never line numbers*) needed the correction: **which file a symbol lives in is owned by
the compiler too**, so checking only that the name exists somewhere gated half of what
a bullet claims. It had already cost something — in #221 a bullet kept naming
`Progressive` and `ProgressiveTile` at a path they had moved out of and passed, because
both names still existed elsewhere. A bullet that names no path keeps the tree-wide
search, which is the right check there rather than a weaker one: the *stage-string*
bullets deliberately claim no location. Run `--selftest` to see the gate fail on each
defect kind it claims to catch.

**No roster table here on purpose** — "which node is governed by what" lives in the
notes and would rot within days as a second copy. Ask instead:

```sh
# scope every sentinel query to its heading — the same sentinel marks three different holes
rg -lU '## Governing decisions\r?\n\r?\n\*\*None\.\*\*' docs/map/territory/   # nobody decided
rg -lU '## Reference behaviour\r?\n\r?\n\*\*None\.\*\*'  docs/map/territory/   # nobody checked
rg -lU '## Code\r?\n\r?\n\*\*None\.\*\*'                 docs/map/territory/   # nobody built it
ls docs/map/territory/ docs/map/invariant/                                     # the folder is the roster
```

## Coverage

**Complete for what is built**, as of 2026-12-28: 28 territories covering the
connect sequence, the session loop, the logon notifications, the graphics path and its drawing
orders, input, channels and redirection, audio, location, WebAuthn, server redirection, the wire layer, the adapter,
RD Gateway, verification and the supply chain. Unbuilt protocol areas (H.264…)
have **no territory** — they live as `epic` issues in the tracker (the roster), and a
territory appears when the first slice lands.
