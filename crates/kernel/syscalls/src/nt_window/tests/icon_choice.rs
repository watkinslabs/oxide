use super::resolve;
use ipc::win32_window::{ICON_BIG, ICON_SMALL};
use core::cell::RefCell;
use alloc::vec::Vec;

/// Resolve with each source answering `values` (own, answered, class, logo);
/// a source naming 0 or 99 names no usable icon. Records the sources asked.
fn run(kind: u64, values: [u64; 4]) -> (u64, Vec<&'static str>) {
    let asked = RefCell::new(Vec::new());
    let ask = |name: &'static str, value: u64| { asked.borrow_mut().push(name); value };
    let found = resolve(kind, values[0], |icon| icon != 0 && icon != 99, || ask("geticon", values[1]),
        || ask("class", values[2]), || ask("logo", values[3]));
    (found, asked.into_inner())
}

#[test]
fn the_icon_given_is_used_without_asking_the_window() {
    assert_eq!(run(ICON_BIG, [5, 6, 7, 8]), (5, Vec::new()));
}

#[test]
fn each_source_is_asked_only_when_the_earlier_ones_name_nothing_usable() {
    assert_eq!(run(ICON_BIG, [0, 6, 7, 8]), (6, alloc::vec!["geticon"]));
    assert_eq!(run(ICON_BIG, [99, 0, 7, 8]), (7, alloc::vec!["geticon", "class"]));
    assert_eq!(run(ICON_BIG, [0, 0, 0, 8]), (8, alloc::vec!["geticon", "class", "logo"]));
}

#[test]
fn the_small_kind_never_falls_back_to_the_stock_logo() {
    assert_eq!(run(ICON_SMALL, [0, 0, 0, 8]), (0, alloc::vec!["geticon", "class"]));
    assert_eq!(run(ICON_SMALL, [0, 0, 7, 8]), (7, alloc::vec!["geticon", "class"]));
}
