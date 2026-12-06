use super::*;

#[test]
fn raw_leaf_move_preserves_present_and_nonpresent_entries() {
    let old = TEST_VA;
    let new = TEST_VA + (1u64 << L3_SHIFT);
    for raw in [
        RootWalker::pack_4k_leaf(TEST_PA,
            crate::PageFlags::READ | crate::PageFlags::WRITE | crate::PageFlags::USER),
        RootWalker::pack_swap_entry(TEST_SLOT),
        RootWalker::pack_migration_entry(MigrationEntry::new(0x4321).unwrap()),
        RootWalker::pack_pte_marker(PteMarker::UFFD_WP),
    ] {
        let mut tree = Tree::new();
        let root_pa = tree.root_pa();
        let mut alloc = || -> Option<u64> {
            let t = alloc::boxed::Box::new(Table([0; ENTRIES_PER_TABLE]));
            let pa = t.0.as_ptr() as u64;
            tree.tables.push(t);
            Some(pa)
        };
        assert_eq!(unsafe { map_at_level_with_root::<RootWalker, _>(root_pa, old, 3, raw, 0, &mut alloc) }, Ok(()));
        assert_eq!(unsafe { move_leaf_4k_at_root::<RootWalker, _>(root_pa, old, new, 0, &mut alloc) }, Ok(true));
        assert_eq!(unsafe { read_leaf_4k_at_root::<RootWalker>(root_pa, old, 0) }, Some(0));
        assert_eq!(unsafe { read_leaf_4k_at_root::<RootWalker>(root_pa, new, 0) }, Some(raw));
    }
}

/// The barrier and write permission are ONE fact at pack time: asking for the
/// barrier produces a leaf that is already unwritable. That is what lets a fill
/// publish a protected page in the single store that makes it visible, instead
/// of installing it writable and re-protecting it afterwards — a window in which
/// a peer thread's write escapes the barrier exactly once.
#[test]
fn a_leaf_asked_for_protected_is_built_protected_not_protected_afterwards() {
    let rw = crate::PageFlags::READ | crate::PageFlags::WRITE | crate::PageFlags::USER;
    let built = RootWalker::pack_4k_leaf(TEST_PA, rw | crate::PageFlags::UFFD_WP);
    assert!(RootWalker::is_valid(built), "the page is present the moment it is published");
    assert!(RootWalker::leaf_is_uffd_wp(built), "and already carries the barrier");
    assert_eq!(built & TEST_WRITE, 0, "and is not writable for any window at all");
    // Identical to arming a writable leaf after the fact — same destination,
    // reached without ever publishing the writable one.
    assert_eq!(built, RootWalker::leaf_set_uffd_wp(RootWalker::leaf_wrprotect(
        RootWalker::pack_4k_leaf(TEST_PA, rw))));
}

#[test]
fn permission_transition_preserves_descriptor_state_and_requires_write_ownership() {
    let mut tree = Tree::new();
    let root = tree.with_writable_page();
    let end = TEST_VA + crate::PAGE_SIZE_BYTES;
    let ro = crate::PageFlags::READ | crate::PageFlags::USER;
    let rw = ro | crate::PageFlags::WRITE;
    const ACCESSED_DIRTY: u64 = (1 << 3) | (1 << 4);
    let initial = tree.leaf() | ACCESSED_DIRTY;
    // SAFETY: all walks below use this test's private, aligned, pinned tables.
    unsafe {
        assert!(write_leaf_4k_at_root::<RootWalker>(root, TEST_VA, initial, 0).is_some());
        assert!(protect_leaf_at_root::<RootWalker>(root, TEST_VA, end, 0, ro, |_, _| false).changed);
        assert_eq!(tree.leaf(), initial & !TEST_WRITE);
        assert!(!protect_leaf_at_root::<RootWalker>(root, TEST_VA, end, 0, rw, |_, _| false).changed);
        assert!(protect_leaf_at_root::<RootWalker>(root, TEST_VA, end, 0, rw, |_, _| true).changed);
        assert_eq!(tree.leaf(), initial);
        assert!(set_leaf_writable_if_pa_at_root::<RootWalker>(root, TEST_VA, TEST_PA, false, 0));
        assert_eq!(tree.leaf(), initial & !TEST_WRITE);
        assert!(set_leaf_writable_if_pa_at_root::<RootWalker>(root, TEST_VA, TEST_PA, true, 0));
        let monitored = (initial & !TEST_WRITE) | TEST_UFFD_WP;
        assert!(write_leaf_4k_at_root::<RootWalker>(root, TEST_VA, monitored, 0).is_some());
        assert!(!protect_leaf_at_root::<RootWalker>(root, TEST_VA, end, 0, rw, |_, _| true).changed);
        assert!(!set_leaf_writable_if_pa_at_root::<RootWalker>(root, TEST_VA, TEST_PA, true, 0));
        assert_eq!(tree.leaf(), monitored);
    }
}

#[test]
fn fault_publication_and_zap_distinguish_slots_in_the_target_root() {
    let mut tree = Tree::new();
    let root = tree.root_pa();
    let open = |size, wp| {
        // SAFETY: Tree owns the explicit root and every intermediate table throughout the test.
        unsafe { fault_slot_available::<RootWalker>(root, TEST_VA, 0, size, wp) }
    };
    use crate::PageSize::{P4K, P2M};
    assert!(open(P4K, false));
    assert!(!open(P4K, true));
    assert!(open(P2M, false));
    tree.with_writable_page();
    assert!(!open(P4K, false));
    assert!(!open(P2M, false));
    let mut before = tree.leaf();
    for (raw, protected_available) in [
        (RootWalker::pack_swap_entry(TEST_SLOT), false),
        (RootWalker::pack_pte_marker(PteMarker::POISON), false),
        (RootWalker::pack_pte_marker(PteMarker::UFFD_WP), true),
    ] {
        // SAFETY: the explicit test root has exclusive access to this populated leaf.
        assert!(unsafe { swap_leaf_if_4k_at_root::<RootWalker>(root, TEST_VA, before, raw, 0) });
        assert!(!open(P4K, false));
        assert_eq!(open(P4K, true), protected_available);
        before = raw;
    }
    // SAFETY: the test owns this root and simulates an acknowledged teardown.
    let taken = unsafe { take_leaf_if::<RootWalker>(root, TEST_VA, 0, |e, level|
        level == 3 && RootWalker::unpack_pte_marker(e).is_some()) };
    assert_eq!(taken, Some((before, 3)));
    assert!(open(P4K, false));
    assert!(!open(P2M, false));
}

#[test]
fn range_take_skips_absent_subtrees_and_removes_present_leaves() {
    let mut tree = Tree::new();
    let root = tree.with_writable_page();
    let page = 1u64 << L3_SHIFT;
    let l2_span = 1u64 << L2_SHIFT;
    // Stay within the populated L1 table but select an absent L2 descriptor.
    let hole = (TEST_VA & !(l2_span - 1)) + l2_span;
    let end = hole + 4 * l2_span;
    // SAFETY: this test exclusively owns the live root and every child table.
    let skipped = unsafe { take_leaf_step_if::<RootWalker>(root, hole, end, 0, |e, _| RootWalker::is_valid(e)) };
    assert!(skipped.removed.is_none());
    assert_eq!(skipped.next_va, hole + l2_span, "an absent L2 must skip its complete 2 MiB extent");

    let leaf = tree.leaf();
    // SAFETY: same owned tree; the mapped bottom-level leaf is retireable.
    let taken = unsafe { take_leaf_step_if::<RootWalker>(root, TEST_VA, TEST_VA + page, 0,
        |e, _| RootWalker::is_valid(e)) };
    assert_eq!(taken.next_va, TEST_VA + page);
    assert_eq!(taken.removed, Some((leaf, 3)));
    assert_eq!(tree.leaf(), 0, "taking the leaf must clear its slot");
}

#[test]
fn failed_explicit_install_leaves_only_owned_intermediate_tables_for_teardown() {
    for available in 0..3 {
        let mut root = alloc::boxed::Box::new(Table([0; ENTRIES_PER_TABLE]));
        let root_pa = root.0.as_mut_ptr() as u64;
        let mut tables = alloc::vec::Vec::new();
        let mut alloc = || {
            if tables.len() == available { return None; }
            let mut table = alloc::boxed::Box::new(Table([0; ENTRIES_PER_TABLE]));
            let pa = table.0.as_mut_ptr() as u64;
            tables.push(table);
            Some(pa)
        };
        let leaf = RootWalker::pack_4k_leaf(TEST_PA, crate::PageFlags::READ);
        // SAFETY: root and all intermediate allocations are live, page-aligned boxes.
        let result = unsafe { map_at_level_with_root::<RootWalker, _>(
            root_pa, TEST_VA, 3, leaf, 0, &mut alloc,
        ) };
        assert_eq!(result, Err(WalkErr::AllocFailed));
        let mut released = alloc::vec::Vec::new();
        // SAFETY: this test is the sole owner of the inactive tree and all tables remain live.
        unsafe { free_user_tree_leafmap::<RootWalker, _, _, _, _>(
            root_pa, 0, &mut |_, _, _| panic!("uninstalled leaf freed"), &mut |_, _| panic!(),
            &mut |_, _| panic!(), &mut |pa| released.push(pa),
        ); }
        released.sort_unstable();
        let mut allocated: alloc::vec::Vec<_> = tables.iter().map(|t| t.0.as_ptr() as u64).collect();
        allocated.sort_unstable();
        assert_eq!(released, allocated);
    }
}

#[test]
fn live_teardown_detaches_user_root_and_finishes_invalidation_before_release() {
    let mut tree = Tree::new();
    tree.with_writable_page();
    let user_slot = (TEST_VA >> L0_SHIFT) as usize;
    let kernel_slot = ENTRIES_PER_TABLE - 1;
    let kernel_entry = RootWalker::pack_table(TEST_PA);
    tree.root.0[kernel_slot] = kernel_entry;
    let root = tree.root_pa();
    let descriptor = |index| {
        // SAFETY: the aligned root remains pinned, and the single-threaded
        // callbacks read only in between descriptor writes and frame releases.
        unsafe { core::ptr::read_volatile((root as *const u64).add(index)) }
    };
    let lock = core::cell::RefCell::new(());
    let invalidated = core::cell::Cell::new(false);
    let released = core::cell::Cell::new(0);
    let release = || {
        assert_eq!(descriptor(user_slot), 0, "released a still-reachable subtree");
        assert!(invalidated.get(), "released before the translation invalidation completed");
        released.set(released.get() + 1);
    };
    // SAFETY: the test owns the complete aligned tree. Its callbacks observe
    // release order while retaining the backing boxes until the walk returns.
    unsafe { retire_user_tree::<RootWalker, _>(
        root, 0, || lock.borrow_mut(), || {
            assert!(lock.try_borrow_mut().is_ok(), "PT lock held across shootdown");
            assert_eq!(descriptor(user_slot), 0);
            assert_eq!(descriptor(kernel_slot), kernel_entry);
            assert_eq!(released.get(), 0);
            invalidated.set(true);
        }, &mut |_, _, _| release(), &mut |_, _| panic!(),
        &mut |_, _| panic!(), &mut |_| release(),
    ); }
    assert_eq!(released.get(), 4);
    assert_eq!(descriptor(kernel_slot), kernel_entry);
}
