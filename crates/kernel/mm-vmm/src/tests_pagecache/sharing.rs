use super::*;

/// T1: two MAP_SHARED mappers of ONE inode see each other's writes — both
/// faults install the SAME cache frame (one address_space), not per-backing
/// private copies.
#[test]
fn two_shared_mappers_one_address_space() {
    reset();
    let (r1, r2) = (0x1000, 0x2000);
    let va = 0x10_0000u64;
    let inode = MockMapping::new();
    let f = inode.frame(0);

    let as1 = mmap_file(r1, va, inode.clone(), VmaFlags::SHARED);
    let as2 = mmap_file(r2, va, inode.clone(), VmaFlags::SHARED);
    fault(&as1, r1, va, RD);
    fault(&as2, r2, va, RD);

    assert_eq!(cur_pa(r1, va), f, "AS1 must map the inode's cache frame");
    assert_eq!(cur_pa(r2, va), f, "AS2 must map the SAME cache frame");
    assert_eq!(rc_get(f), 2, "both shared mappers reference the one frame");

    // A write through AS1's mapping is visible through AS2's mapping.
    write_tag(cur_pa(r1, va), b"SHRD");
    assert_eq!(&read_tag(cur_pa(r2, va)), b"SHRD", "MAP_SHARED peers must see the write");
}

/// T2: fork of a MAP_SHARED page stays shared — child write is visible to the
/// parent (no COW-split), refcount tracks the live mappers exactly.
#[test]
fn fork_shared_page_stays_shared() {
    reset();
    let (pr, cr) = (0x1000, 0x2000);
    let va = 0x20_0000u64;
    let inode = MockMapping::new();
    let f = inode.frame(0);

    let parent = mmap_file(pr, va, inode.clone(), VmaFlags::SHARED);
    fault(&parent, pr, va, RD);
    assert_eq!(rc_get(f), 1, "parent maps the shared frame");

    // Fork: SHARED File VMA → NO W-strip, child maps the SAME frame.
    let child = parent.fork_cow_pages::<MultiMmu, _>(cr, 0, rc_inc).expect("fork");
    assert_eq!(rc_get(f), 2, "fork shares the frame: parent + child reference it");
    assert_eq!(cur_pa(pr, va), f, "parent still maps the cache frame");
    assert_eq!(cur_pa(cr, va), f, "child maps the SAME cache frame (no COW-split)");

    // Child writes (its PTE is already writable — shared, never W-stripped);
    // the parent sees it through the shared frame.
    write_tag(cur_pa(cr, va), b"CHLD");
    assert_eq!(&read_tag(cur_pa(pr, va)), b"CHLD", "parent must see the child's shared write");
    assert_eq!(rc_get(f), 2, "no split happened — refcount unchanged");
    let _ = child;
}

/// T2b: a write fault on a shared page that was re-RO'd (mprotect / a prior
/// W-strip) re-installs the SAME cache frame writable in place — no copy, no
/// new frame, no refcount change (Linux shmem dirty path, `:1036`).
#[test]
fn shared_write_fault_reinstalls_same_frame() {
    reset();
    let r = 0x1000;
    let va = 0x30_0000u64;
    let inode = MockMapping::new();
    let f = inode.frame(0);

    let as_ = mmap_file(r, va, inode.clone(), VmaFlags::SHARED);
    fault(&as_, r, va, RD);
    assert_eq!(cur_pa(r, va), f);
    assert_eq!(rc_get(f), 1);

    // Force the PTE read-only (simulate mprotect/W-strip), then write-fault.
    activate_root(r);
    // SAFETY: hosted; re-map the same frame RO under the active root.
    unsafe { MultiMmu::map(Va(va), Pa(f), PageFlags::USER | PageFlags::READ, PageSize::P4K); }
    fault(&as_, r, va, WR);

    assert_eq!(cur_pa(r, va), f, "shared write fault must re-use the SAME cache frame");
    assert_eq!(rc_get(f), 1, "re-install must not change the refcount");
    let (_, flags) = MultiMmu::translate(Va(va)).unwrap();
    assert!(flags.contains(PageFlags::WRITE), "frame must be writable after the dirty fault");
}

/// T3: MAP_PRIVATE write COWs a private copy and does NOT modify the cache —
/// the inode's cache frame keeps its original bytes.
#[test]
fn private_write_does_not_touch_cache() {
    reset();
    let r = 0x1000;
    let va = 0x40_0000u64;
    let inode = MockMapping::new();
    let f = inode.frame(0);
    assert_eq!(&read_tag(f), &[0xCC; 4], "cache starts at the canonical fill");

    let as_ = mmap_file(r, va, inode.clone(), VmaFlags::PRIVATE);
    // Read fault: copy the cache page into a FRESH private frame (not f).
    fault(&as_, r, va, RD);
    let priv1 = cur_pa(r, va);
    assert_ne!(priv1, f, "MAP_PRIVATE fault must NOT alias the cache frame");
    assert_eq!(&read_tag(priv1), &[0xCC; 4], "private copy starts from cache bytes");

    // Write fault: COW into another private frame; write the test tag there.
    fault(&as_, r, va, WR);
    let priv2 = cur_pa(r, va);
    write_tag(priv2, b"PRIV");

    assert_ne!(priv2, f, "the COW copy must be private, not the cache frame");
    assert_eq!(&read_tag(f), &[0xCC; 4], "the inode cache must be UNCHANGED by a private write");
    let vma = as_.find_vma(UserVirtAddr::new(va).unwrap()).expect("private mapping");
    assert!(vma.anon_vma.is_some() && vma.anon_pages.load(core::sync::atomic::Ordering::Acquire));
}

/// A populated MAP_PRIVATE file page stays private across fork: each side
/// receives the other's pre-fork bytes, then each first write splits from the
/// shared snapshot without modifying the inode cache or its peer.
#[test]
fn forked_private_file_page_splits_for_each_writer() {
    reset();
    let (pr, cr) = (0x1000, 0x2000);
    let va = 0x44_0000u64;
    let inode = MockMapping::new();
    let cache = inode.frame(0);
    let parent = mmap_file(pr, va, inode.clone(), VmaFlags::PRIVATE);

    // A normal private read fault starts from a copy of the inode page, then
    // ordinary parent activity makes that private page writable before fork.
    fault(&parent, pr, va, RD);
    fault(&parent, pr, va, WR);
    write_tag(cur_pa(pr, va), b"PAR0");
    let parent_pre_fork = cur_pa(pr, va);
    assert_ne!(parent_pre_fork, cache);

    // fork must W-strip both PTEs over the same private snapshot.
    activate_root(pr);
    let child = parent.fork_cow_pages::<MultiMmu, _>(cr, 0, rc_inc).expect("fork");
    assert_eq!(cur_pa(pr, va), parent_pre_fork);
    assert_eq!(cur_pa(cr, va), parent_pre_fork);
    let (_, pflags) = MultiMmu::translate(Va(va)).expect("parent pte");
    activate_root(cr);
    let (_, cflags) = MultiMmu::translate(Va(va)).expect("child pte");
    assert!(!pflags.contains(PageFlags::WRITE));
    assert!(!cflags.contains(PageFlags::WRITE));

    // A child write copies from the parent's private bytes, never the inode.
    fault(&child, cr, va, WR);
    write_tag(cur_pa(cr, va), b"CHLD");
    assert_ne!(cur_pa(cr, va), parent_pre_fork);
    activate_root(pr);
    assert_eq!(&read_tag(cur_pa(pr, va)), b"PAR0");
    assert_eq!(&read_tag(cache), &[0xCC; 4]);

    // The parent's later write gets a separate copy too; neither side leaks.
    fault(&parent, pr, va, WR);
    write_tag(cur_pa(pr, va), b"PAR1");
    activate_root(cr);
    assert_eq!(&read_tag(cur_pa(cr, va)), b"CHLD");
    assert_eq!(&read_tag(cache), &[0xCC; 4]);
}
