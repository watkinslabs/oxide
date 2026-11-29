extern crate alloc;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicU32, Ordering};

use crate::dentry::Dentry;

use super::hash::DENTRY_HASHTABLE;
use alloc::string::String;

// ---------------------------------------------------------------------------
// Global rename seqlock (`16§2`, Linux `rename_lock`). A SINGLE
// process-wide seqcount the lock-free WHOLE-PATH walker brackets a multi-
// component read in: any `d_move` anywhere advances it, so a path walk that
// raced a rename detects it and retries — the per-dentry `d_seq` only guards the
// ONE renamed name, not the path's other components shifting under a concurrent
// directory rename. EVEN = no rename in flight, ODD = a `d_move` is rehoming.
// ---------------------------------------------------------------------------

static RENAME_WRITER: sync::Spinlock<(), sync::Rename> = sync::Spinlock::new(());
static RENAME_LOCK: AtomicU32 = AtomicU32::new(0);

/// Begin a lock-free whole-path read (Linux `read_seqbegin(&rename_lock)`): spin
/// until the global rename seqcount is EVEN (no `d_move` in flight) and return
/// that snapshot. Pair with [`rename_lock_retry`] after reading the path's
/// dentries. # C: O(1) amortized
pub fn rename_lock_read_begin() -> u32 {
    loop {
        let s = RENAME_LOCK.load(Ordering::Acquire);
        if s & 1 == 0 { return s; }
        sync::spin_relax::relax();
    }
}

/// Validate a lock-free whole-path read (Linux `read_seqretry(&rename_lock,…)`):
/// `true` ⇒ a `d_move` raced the walk (the global seqcount advanced or is mid-
/// write), so the caller must restart the path walk. # C: O(1)
pub fn rename_lock_retry(start: u32) -> bool {
    core::sync::atomic::fence(Ordering::Acquire);
    RENAME_LOCK.load(Ordering::Acquire) != start
}

/// A rendered path spans multiple dentries. Retry if their bindings came
/// from different rename generations.
/// # C: O(cost of read) per attempt
pub(crate) fn read_rename_consistent<T>(mut read: impl FnMut() -> T) -> T {
    loop {
        let seq = rename_lock_read_begin();
        let value = read();
        if !rename_lock_retry(seq) { return value; }
    }
}

/// Remove only the name indexes. A moved dentry keeps its inode, alias,
/// open references, children, mountpoint and accounting.
fn unhash_name(d: &Arc<Dentry>) {
    let (parent, name) = d.parent_and_name();
    DENTRY_HASHTABLE.remove(d);
    if let Some(parent) = parent { parent.forget_child_if(&name, d); }
}

/// Ordinary invalidation and rename must agree on which hash key is removed.
pub(super) fn drop_name(d: &Arc<Dentry>) {
    let _writer = RENAME_WRITER.lock();
    unhash_name(d);
}

/// Publish the same dentry at its new location. The parent directories'
/// inode locks exclude slow lookups and namespace mutations during the move.
fn publish(d: &Arc<Dentry>, parent: &Arc<Dentry>, name: String, hash: u32) {
    d.set_location(parent.clone(), &name, hash);
    parent.replace_child(name, d.clone());
    DENTRY_HASHTABLE.insert(d);
}

/// Re-key a dentry while keeping its identity and subtree. # C: O(bucket length)
pub fn d_move(old: &Arc<Dentry>, new_parent: &Arc<Dentry>, new_name: &str) -> Arc<Dentry> {
    let hash = Dentry::compute_hash(Some(new_parent), new_name);
    let name = String::from(new_name);
    let _writer = RENAME_WRITER.lock();
    RENAME_LOCK.fetch_add(1, Ordering::AcqRel);
    old.seq_write_begin();
    unhash_name(old);
    if let Some(displaced) = new_parent.cached_child(&name) {
        unhash_name(&displaced);
    }
    publish(old, new_parent, name, hash);
    old.seq_write_end();
    RENAME_LOCK.fetch_add(1, Ordering::Release);
    old.clone()
}

/// Exchange two live bindings under the same rename sequence window.
/// # C: O(bucket length + log(number of children)) index operations
pub fn d_exchange(first: &Arc<Dentry>, second: &Arc<Dentry>) {
    let _writer = RENAME_WRITER.lock();
    if Arc::ptr_eq(first, second) { return; }
    let (Some(a), a_name) = first.parent_and_name() else { return };
    let (Some(b), b_name) = second.parent_and_name() else { return };
    let (a_hash, b_hash) = (first.d_hash(), second.d_hash());
    RENAME_LOCK.fetch_add(1, Ordering::AcqRel);
    first.seq_write_begin();
    second.seq_write_begin();
    unhash_name(first);
    unhash_name(second);
    publish(first, &b, b_name, b_hash);
    publish(second, &a, a_name, a_hash);
    second.seq_write_end();
    first.seq_write_end();
    RENAME_LOCK.fetch_add(1, Ordering::Release);
}
