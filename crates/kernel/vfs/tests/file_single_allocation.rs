//! One Linux-shaped open description occupies one allocation.

use core::alloc::{GlobalAlloc, Layout};
use std::alloc::System;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use std::sync::Arc;
use vfs::{Dentry, File, FileType, InodeBuilder, InodeHold, OpenFlags,
    default_file_ops, default_inode_ops, mk_mode};

struct CountingAllocator;
static WATCH: AtomicBool = AtomicBool::new(false);
static ALLOCATIONS: AtomicUsize = AtomicUsize::new(0);

// SAFETY: every operation delegates unchanged to the process system allocator;
// the counter observes allocation calls without changing their contracts.
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if WATCH.load(SeqCst) { ALLOCATIONS.fetch_add(1, SeqCst); }
        // SAFETY: the caller provides GlobalAlloc's valid layout contract.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: pointer and layout came from the delegated system allocator.
        unsafe { System.dealloc(ptr, layout); }
    }
}

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

#[test]
fn one_allocation_contains_the_description_and_final_put_state() {
    let birth = InodeHold::adopt(InodeBuilder::new(
        1,
        mk_mode(FileType::Regular, 0o600),
        default_inode_ops(),
        default_file_ops(),
    ).build());
    let inode = Arc::clone(birth.inode());
    let dentry = Dentry::new_root(Arc::clone(&inode));
    let warm = File::new(Arc::clone(&inode), Arc::clone(&dentry), OpenFlags::O_RDONLY);

    ALLOCATIONS.store(0, SeqCst);
    WATCH.store(true, SeqCst);
    let file = File::new(inode, dentry, OpenFlags::O_RDONLY);
    WATCH.store(false, SeqCst);

    assert_eq!(ALLOCATIONS.load(SeqCst), 1,
        "the description, reference state, and deferred-work link must share one allocation");
    drop((file, warm));
    vfs::file::drain_delayed_files();
}
