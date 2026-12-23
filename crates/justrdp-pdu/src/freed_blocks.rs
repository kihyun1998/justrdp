use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

struct FreedBlocks;

#[global_allocator]
static ALLOCATOR: FreedBlocks = FreedBlocks;

thread_local! {
    static NEEDLES: Cell<&'static [Vec<u8>]> = const { Cell::new(&[]) };
    static HELD: Cell<usize> = const { Cell::new(0) };
}

pub(crate) fn freed_holding(needles: &[&[u8]], run: impl FnOnce()) -> usize {
    struct Disarm;
    impl Drop for Disarm {
        fn drop(&mut self) {
            NEEDLES.set(&[]);
        }
    }
    for needle in needles {
        assert!(needle.len() >= 12, "a shorter needle matches by chance");
        assert!(
            (4..needle.len()).any(|i| needle[i] != needle[i - 4]),
            "a needle that repeats every four bytes matches zeros"
        );
    }
    HELD.set(0);
    let needles: Vec<Vec<u8>> = needles.iter().map(|needle| needle.to_vec()).collect();
    NEEDLES.set(needles.leak());
    let disarm = Disarm;
    run();
    drop(disarm);
    HELD.get()
}

fn holds(block: &[u8], needle: &[u8]) -> bool {
    block.windows(needle.len()).any(|window| {
        (4..needle.len()).all(|i| window[i] ^ window[i - 4] == needle[i] ^ needle[i - 4])
    })
}

// SAFETY: every call goes to `System` unchanged; `dealloc` only reads the block first. `realloc` is
// the trait's own, which allocates, copies and frees, so a block that grows is always seen freed.
unsafe impl GlobalAlloc for FreedBlocks {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller's contract is `System`'s. Zeroed, so that `dealloc` reads no
        // uninitialised byte and no secret an earlier owner of the block left there.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        let needles = NEEDLES.try_with(Cell::get).unwrap_or(&[]);
        if !needles.is_empty() {
            // SAFETY: the block is `layout.size()` bytes, initialised by `alloc`, and the caller has
            // given up every reference to it.
            let bytes = unsafe { std::slice::from_raw_parts(block, layout.size()) };
            if needles.iter().any(|needle| holds(bytes, needle)) {
                HELD.set(HELD.get() + 1);
            }
        }
        // SAFETY: the caller's contract is `System`'s, and the block came from it.
        unsafe { System.dealloc(block, layout) }
    }
}

#[test]
fn a_freed_block_is_counted_only_while_it_holds_the_needle() {
    let needle = b"a secret of some length";
    let masked = |mask: [u8; 4]| -> Vec<u8> {
        needle
            .iter()
            .zip(mask.iter().cycle())
            .map(|(b, m)| b ^ m)
            .collect()
    };
    assert_eq!(freed_holding(&[needle], || drop(needle.to_vec())), 1);
    assert_eq!(
        freed_holding(&[needle], || drop(masked([0xDE, 0xAD, 0xBE, 0xEF]))),
        1
    );
    assert_eq!(freed_holding(&[needle], || drop(masked([0x36; 4]))), 1);
    assert_eq!(freed_holding(&[needle], || drop(vec![0u8; 64])), 0);
    assert_eq!(
        freed_holding(&[needle], || {
            let mut grown = needle.to_vec();
            grown.reserve_exact(100);
            grown.fill(0);
        }),
        1,
        "the block it grew out of"
    );
}
