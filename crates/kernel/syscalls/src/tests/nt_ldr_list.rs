use super::*;

/// A list of `n` entries after `head`, each `0x100` apart, closing on the head.
fn ring(head: u64, n: u64) -> impl FnMut(u64) -> Option<u64> {
    move |entry| Some(if entry == head { if n == 0 { head } else { head + 0x100 } } else if entry == head + n * 0x100 { head } else { entry + 0x100 })
}

/// A process that has loaded hundreds of modules still has every one of them
/// found: the late-loaded tail is where a module that initialises its Unix
/// half on first use sits.
#[test]
fn every_entry_of_a_long_list_is_reachable() {
    let head = 0x1000;
    for n in [1u64, 64, 65, 300, 5000] {
        let last = head + n * 0x100;
        assert_eq!(find_entry(head, ring(head, n), |e| e == last), Some(last), "entry {n} of {n}");
    }
}

#[test]
fn the_walk_ends_at_the_head_unreadable_links_and_null() {
    let head = 0x1000;
    assert_eq!(find_entry(head, ring(head, 0), |_| true), None, "an empty list");
    assert_eq!(find_entry(head, ring(head, 10), |_| false), None);
    assert_eq!(find_entry(head, |e| if e == head { Some(0x2000) } else { None }, |_| false), None);
    assert_eq!(find_entry(head, |_| Some(0), |_| true), None);
}

/// A list rewritten into a loop that never returns to the head ends.
#[test]
fn a_cycle_that_skips_the_head_ends_the_walk() {
    let head = 0x1000;
    for (start, len) in [(0x2000u64, 1u64), (0x2000, 2), (0x2000, 7), (0x2000, 1000)] {
        let mut reads = 0u64;
        let link = |e: u64| { reads += 1; Some(if e == head { start } else if e == start + (len - 1) * 0x100 { start } else { e + 0x100 }) };
        assert_eq!(find_entry(head, link, |_| false), None);
        assert!(reads <= 4 * len + 4, "a cycle of {len} ends in {reads} reads");
    }
}
