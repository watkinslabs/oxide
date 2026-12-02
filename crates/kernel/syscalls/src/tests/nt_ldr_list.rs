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

/// A load-order list laid out in a word store as the loader builds it: each
/// entry starts with its forward link and holds its image base at `0x30`.
#[test]
fn find_module_reaches_a_module_past_the_sixty_fourth() {
    use std::collections::HashMap;
    const BASE_AT: u64 = 0x30;
    let head = 0x1_0000u64;
    for n in [65u64, 300] {
        let mut words = HashMap::new();
        let entry_at = |i: u64| 0x2_0000 + i * 0x100;
        words.insert(head + LOAD_ORDER_LINK_OFFSET, entry_at(0));
        for i in 0..n {
            words.insert(entry_at(i) + LOAD_ORDER_LINK_OFFSET, if i + 1 == n { head } else { entry_at(i + 1) });
            words.insert(entry_at(i) + BASE_AT, 0x7000_0000 + i * 0x10_0000);
        }
        let read = |at: u64| words.get(&at).copied();
        let last = 0x7000_0000 + (n - 1) * 0x10_0000;
        assert_eq!(find_module(head, read, |e| read(e + BASE_AT) == Some(last)), Some(entry_at(n - 1)), "module {n} of {n}");
        assert_eq!(find_module(head, read, |e| read(e + BASE_AT) == Some(1)), None);
    }
}

/// Every kernel walk of a process's load-order list goes through this walker:
/// no file computes a load-order head and then follows links of its own.
#[test]
fn every_load_order_walk_uses_this_walker() {
    for (file, source) in [
        ("nt_loader_dir.rs", include_str!("../nt_loader_dir.rs")),
        ("nt_loader_dir/dynamic.rs", include_str!("../nt_loader_dir/dynamic.rs")),
        ("nt_loader_proc.rs", include_str!("../nt_loader_proc.rs")),
        ("nt_wine_memory.rs", include_str!("../nt_wine_memory.rs")),
    ] {
        let heads = source.matches("checked_add(LDR_LOAD_LIST_OFFSET)").count();
        let walks = source.matches("nt_ldr_list::find_module(").count() + source.matches("entry_with_base(head,").count();
        assert!(heads > 0, "{file} no longer walks the list; drop it from this check");
        assert!(walks >= heads, "{file}: {heads} load-order heads, {walks} walks through nt_ldr_list");
        for private in ["MAX_MODULE_SCAN", "LIST_LINK_OFFSET", "nt_ldr_list::find_entry("] {
            assert!(!source.contains(private), "{file} keeps a private load-order walk ({private})");
        }
    }
}
