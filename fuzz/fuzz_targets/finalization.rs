#![no_main]
//! Fuzz the connection-finalization parsers (issue #237) — `justrdp_pdu::finalization`. Sibling
//! of that module's `*_never_panics_on_arbitrary_input` proptests.
//!
//! ## Why the module had no target at all, which is not #230's failure
//!
//! #230 closed a family where the roster matched **by module name** and a name lied: `pointer`
//! and `license` each appeared in `ls fuzz_targets/` and in the walk of what parses untrusted
//! bytes, so both read as covered while a different `pub fn` of the same name went undriven.
//!
//! `finalization` is the other shape. It appeared in **neither** list, and in no known-holes
//! entry either, so nothing was wrong about it — nothing mentioned it. The map edge is where
//! that traces to: `docs/map/territory/capability-exchange-activation.md` owns this module and
//! did not claim [untrusted decode never panics](../../docs/map/invariant/untrusted-decode-never-panics.md),
//! so the invariant's own list of territories could not reach it. Both halves of that edge are
//! drawn by the change that adds this file.

use justrdp_pdu::cursor::ReadCursor;
use justrdp_pdu::finalization::{Control, FontList, FontMap, Synchronize};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut cur = ReadCursor::new(data, "fuzz synchronize");
    let _ = Synchronize::decode(&mut cur);

    let mut cur = ReadCursor::new(data, "fuzz control");
    let _ = Control::decode(&mut cur);

    let mut cur = ReadCursor::new(data, "fuzz font map");
    let _ = FontMap::decode(&mut cur);

    let mut cur = ReadCursor::new(data, "fuzz font list");
    let _ = FontList::decode(&mut cur);
});
