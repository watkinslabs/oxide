extern crate alloc;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use crate::dentry::Dentry;
use crate::inode::{InodeRef, I_CLEAR, I_DIRTY_ALL, I_DIRTY_TIME, I_FREEING, I_NEW, I_WILL_FREE};
use crate::types::Ino;
use super::{IcacheEntry, SuperBlock};

fn alias_entry<'a>(
    cache: &'a mut alloc::collections::BTreeMap<Ino, IcacheEntry>,
    inode: &InodeRef,
) -> &'a mut IcacheEntry {
    let entry = cache.entry(inode.ino()).or_insert_with(|| IcacheEntry {
        inode: Arc::downgrade(inode), aliases: Vec::new(),
    });
    if entry.inode.upgrade().is_none() { entry.inode = Arc::downgrade(inode); }
    entry
}

impl SuperBlock {
    /// `ilookup` — hit the inode cache. `None` if absent, reclaimed, or dying.
    /// # C: O(log N_ino)
pub fn ilookup(&self, ino: Ino) -> Option<InodeRef> {
        let i = self.icache_upgrade(ino)?;
        if i.is_freeing() { return None; }
        Some(i)
    }

    /// Acquire a counted cache hit against final put. The hash snapshot pins
    /// storage while taking i_lock. Revalidate in Inode → Superblock order.
    /// # C: O(log N_ino) per raced replacement
    pub fn ilookup_hold(&self, ino: Ino) -> Option<crate::InodeHold> {
        loop {
            let inode = self.icache_upgrade(ino)?;
            let state = inode.i_lock.lock();
            let cache = self.icache.lock();
            if !cache.get(&ino).is_some_and(|e| e.inode.as_ptr() == Arc::as_ptr(&inode)) {
                continue;
            }
            let hold = crate::InodeHold::try_acquire_locked(&inode);
            drop(cache);
            drop(state);
            return hold;
        }
    }

    /// Mint the next `i_generation` for an inode this instance builds with no
    /// backend-supplied one. Never returns [`crate::export::GENERATION_ANY`],
    /// which is the "unversioned" wildcard a handle matches unconditionally —
    /// handing it out would silently disable recycle detection for whichever
    /// inode drew it.
    /// # C: O(1)
    pub fn next_inode_generation(&self) -> u32 {
        let g = self.s_next_generation.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        if g == crate::export::GENERATION_ANY {
            self.s_next_generation.fetch_add(1, core::sync::atomic::Ordering::Relaxed)
        } else { g }
    }

    /// Upgrade the icache `Weak` for `ino` UNCONDITIONALLY (dying slots too) —
    /// the raw accessor behind the per-ino `i_state`/`i_nlink` helpers. # C: O(log N_ino)
    fn icache_upgrade(&self, ino: Ino) -> Option<InodeRef> {
        self.icache.lock().get(&ino).and_then(|e| e.inode.upgrade())
    }

    /// `iget` — cache hit (SAME `Arc`, `igrab` bumps `i_count`), else `build()`
    /// a fresh `Arc<Inode>` (born `i_count == 1`) and cache a `Weak`. The
    /// build-miss inode is published with `I_NEW` then cleared (Linux
    /// `unlock_new_inode`); a concurrent `ilookup` upgrades the built `Arc` and
    /// wins. A stale/dying slot (`I_FREEING`/`I_WILL_FREE`) is rebuilt over.
    /// # C: O(log N_ino)
    pub fn iget(&self, ino: Ino, build: impl FnOnce() -> crate::InodeHold) -> crate::InodeHold {
        if let Some(i) = self.ilookup_hold(ino) { return i; }
        let inode = build();
        loop {
            let mut cache = self.icache.lock();
            let previous = cache.get(&ino).and_then(|entry| entry.inode.upgrade());
            if previous.as_ref().is_some_and(|i| !i.is_freeing()) {
                drop(cache);
                drop(previous);
                if let Some(winner) = self.ilookup_hold(ino) {
                    if !Arc::ptr_eq(&winner, &inode) { inode.set_state(I_NEW, 0); }
                    return winner;
                }
                continue;
            }
            let aliases = cache.get(&ino).map(|entry| {
                entry.aliases.iter().filter(|w| w.strong_count() != 0).cloned().collect::<Vec<_>>()
            }).unwrap_or_default();
            inode.set_state(I_NEW, 0);
            cache.insert(ino, IcacheEntry { inode: Arc::downgrade(&inode), aliases });
            inode.set_state(0, I_NEW);
            drop(cache);
            drop(previous);
            return inode;
        }
    }

    /// `iput` — drop one `i_count` reference. On the LAST
    /// drop (1 → 0, `iput_final`) the `s_op->drop_inode` decision runs: when it
    /// says evict (default: `i_nlink == 0`), the inode goes through the pre-evict
    /// window — `I_WILL_FREE`, `s_op->write_inode` (flush dirty metadata),
    /// `I_FREEING`, `s_op->evict_inode` (default `clear_inode`) — then the
    /// writeback pin and icache `Weak` are dropped so a later `iget` rebuilds.
    /// When `drop_inode` declines (a still-linked inode), the inode is RETAINED
    /// cached for reuse (Linux leaves it on the LRU), exactly mirroring the
    /// kernel's keep-vs-evict split. # C: O(log N_ino)
    pub fn iput(&self, inode: InodeRef) {
        if inode.put_unless_last() { return; }
        loop {
            let state = inode.i_lock.lock();
            if inode.i_count_dec() != 1 { return; }
            // A losing iget build never acquired the filesystem identity.
            if inode.i_state() & I_NEW != 0 { return; }
            if inode.nlink() != 0 && inode.i_state() & I_DIRTY_TIME != 0 {
                inode.igrab();
                drop(state);
                crate::writeback::sync_lazytime_on(
                    Some(self), &inode, crate::inode_times::realtime_now_ns());
                continue;
            }
            if !self.s_op.drop_inode(&inode) { return; }
            inode.set_state(I_WILL_FREE, 0);
            break;
        }
        let ino = inode.ino();
        // Linux `iput_final` flushes metadata only for an inode that still has a
        // NAME (`write_inode_now` runs in the branch reached with links intact).
        // A link-less inode is being DELETED — writing its metadata out costs
        // I/O to record state that is about to be freed, and under `lazytime`
        // would defeat the option's main saving on a create/read/unlink churn.
        // The failure has nowhere to be returned to — `iput` has no caller
        // waiting on durability — so it is LATCHED rather than dropped. This is
        // the eviction case the error latch exists for: the inode is about to
        // leave the cache, and without the record a later `syncfs` on this
        // filesystem would report success for metadata that never reached the
        // backend. Dropping it, which is what this did, made a metadata
        // writeback failure at eviction invisible to every later call.
        if inode.nlink() != 0 {
            if let Err(e) = self.s_op.write_inode(&inode, true) {
                crate::writeback::flush::wb_set_error(self, &inode, e);
            }
        }
        inode.set_state(I_FREEING, I_WILL_FREE);
        self.s_op.evict_inode(&inode); // default: clear_inode (I_FREEING|I_CLEAR)
        // The inode is leaving the cache. A mark that asked not to pin its
        // object leaves with it; one that did not is unaffected.
        crate::file::fire_inode_evict_hook(&inode);
        self.wb_forget(&inode); // dirty bits gone → drop the writeback pin
        let mut cache = self.icache.lock();
        if cache.get(&ino).is_some_and(|entry| entry.inode.as_ptr() == Arc::as_ptr(&inode)) {
            cache.remove(&ino);
        }
    }

    /// `iput`/reclaim hook — drop a cache slot whose inode is gone.
    /// # C: O(log N_ino)
    pub fn iforget(&self, ino: Ino) { self.icache.lock().remove(&ino); }

    /// `s_inodes` (Linux `super_block.s_inodes`) — every LIVE inode resident on
    /// this superblock, in `ino` order (the icache is an `ino`-keyed `BTreeMap`,
    /// so iteration is naturally ordered). Slots whose `Weak` no longer upgrades
    /// (the inode's last `Arc` already dropped) are skipped — Linux's list holds
    /// only resident inodes. This is the set the per-sb sweeps walk
    /// ([`Self::evict_inodes`], [`Self::drop_caches`], writeback, quota,
    /// fsnotify). # C: O(N_ino)
    pub fn s_inodes(&self) -> Vec<InodeRef> {
        self.icache.lock().values().filter_map(|e| e.inode.upgrade()).collect()
    }

    /// Cached inode-slot count on this superblock (Linux per-sb `nr_inodes`).
    /// Counts every slot including a stale `Weak` not yet reclaimed, so it is the
    /// icache occupancy, not the live-inode count ([`Self::s_inodes`]`.len()`).
    /// # C: O(1)
    pub fn nr_cached_inodes(&self) -> usize { self.icache.lock().len() }

    /// Walk the `s_inodes` list applying `f` to every LIVE inode in `ino` order
    /// (Linux `inode_sb_list` walk behind quota/fsnotify/`sync` sweeps). Snapshots
    /// the live set FIRST and releases the icache lock before invoking `f`, so a
    /// callback may safely re-enter the SB (`iget`/`ilookup`) without
    /// self-deadlock — Linux's equivalent `igrab`s then drops `s_inode_list_lock`
    /// across the body. # C: O(N_ino)
    pub fn for_each_inode(&self, mut f: impl FnMut(&InodeRef)) {
        for i in self.s_inodes() { f(&i); }
    }

    /// `i_state` bits for `ino` (`I_NEW`/`I_DIRTY`/`I_FREEING`); `0` if not
    /// cached. # C: O(log N_ino)
    pub fn i_state(&self, ino: Ino) -> u32 {
        self.icache_upgrade(ino).map(|i| i.i_state()).unwrap_or(0)
    }

    /// Set/clear `i_state` bits for `ino` (no-op if uncached). After the change
    /// the writeback pin is reconciled ([`Self::wb_reconcile`]): a now-`I_DIRTY`
    /// inode is STRONG-pinned, a fully-clean one released. # C: O(log N_ino)
    pub fn i_set_state(&self, ino: Ino, set: u32, clear: u32) {
        if let Some(i) = self.icache_upgrade(ino) { i.set_state(set, clear); self.wb_reconcile(ino, &i); }
    }

    /// True iff `ino` is being evicted — Linux's pervasive
    /// `(i_state & (I_FREEING | I_WILL_FREE))` dying-inode predicate
    /// (`find_inode_fast`, `iput`, `evict`). A slot in this state is past
    /// resurrection: `ilookup` reports it as a miss and `iget` rebuilds over it.
    /// `false` for an uncached ino (`i_state` reads `0`). # C: O(log N_ino)
    pub fn i_is_freeing(&self, ino: Ino) -> bool {
        self.i_state(ino) & (I_FREEING | I_WILL_FREE) != 0
    }

    /// `inode->i_nlink` — the cached hard-link count for `ino`. `None` if the
    /// inode is not cached. The slot is seeded from `Inode::nlink()` when built,
    /// then maintained by [`Self::set_nlink`]/[`Self::inc_nlink`]/
    /// [`Self::drop_nlink`]. A `Some(0)` result is the Linux evict predicate
    /// (`i_nlink == 0`): the inode has no remaining names and is freed on its
    /// last `iput`. # C: O(log N_ino)
    pub fn i_nlink(&self, ino: Ino) -> Option<u32> {
        self.icache_upgrade(ino).map(|i| i.nlink())
    }

    /// True iff `ino` is an eviction candidate — cached with `i_nlink == 0`
    /// (Linux `iput_final` drops/evicts an inode whose last reference goes while
    /// `i_nlink == 0`). `false` for an uncached ino. # C: O(log N_ino)
    pub fn i_nlink_zero(&self, ino: Ino) -> bool {
        self.i_nlink(ino) == Some(0)
    }

    /// `set_nlink`: set `ino`'s stored link count to `nlink`.
    /// `0` clears it to the dead state (Linux `clear_nlink`); a nonzero value
    /// directly installs the count, including the legitimate `0 → 1` revival some
    /// filesystems perform. No-op if uncached. # C: O(log N_ino)
    pub fn set_nlink(&self, ino: Ino, nlink: u32) {
        if let Some(i) = self.icache_upgrade(ino) { i.set_nlink(nlink); }
    }

    /// `inc_nlink`: add one hard link to `ino`'s stored count,
    /// reviving a `0`-count inode (the O_TMPFILE `linkat` `I_LINKABLE` case). The
    /// count saturates rather than wrapping. No-op if uncached. # C: O(log N_ino)
    pub fn inc_nlink(&self, ino: Ino) {
        if let Some(i) = self.icache_upgrade(ino) { i.inc_nlink(); }
    }

    /// `drop_nlink`: remove one hard link from `ino`'s stored
    /// count. Reaching `0` makes the inode an eviction candidate (observable via
    /// [`Self::i_nlink_zero`] / [`Self::i_nlink`]). Saturates at `0` rather than
    /// underflowing (Linux WARNs on a drop below zero; the count never wraps).
    /// No-op if uncached. # C: O(log N_ino)
    pub fn drop_nlink(&self, ino: Ino) {
        if let Some(i) = self.icache_upgrade(ino) { i.drop_nlink(); }
    }

    /// `mark_inode_dirty` (Linux `__mark_inode_dirty`) BY INO — the cache-keyed
    /// form. Delegates to [`crate::writeback::mark_inode_dirty`] so the
    /// lazy-timestamp supersede, the `s_op->dirty_inode` notification, the
    /// lifecycle-bit mask and the writeback pin all follow one state machine.
    /// No-op if uncached. # C: O(log N_ino)
    pub fn mark_inode_dirty(&self, ino: Ino, flags: u32) {
        if let Some(i) = self.icache_upgrade(ino) {
            crate::writeback::mark_inode_dirty_on(
                Some(self), &i, flags, crate::inode_times::realtime_now_ns());
        }
    }

    /// `clear_inode`: the terminal eviction state. Sets
    /// `I_FREEING | I_CLEAR` and drops every dirty bit — the inode's metadata is
    /// gone and no writeback will follow. # C: O(log N_ino)
    pub fn clear_inode(&self, ino: Ino) {
        self.i_set_state(ino, I_FREEING | I_CLEAR, I_DIRTY_ALL);
    }

    /// Record `d` as an alias of `inode` (Linux `d_instantiate` →
    /// `inode->i_dentry`). Creates/refreshes the icache slot if needed so an
    /// inode that was built ad-hoc (not via `iget`) still tracks its dentries.
    /// Idempotent: an already-listed live alias is not duplicated; dead alias
    /// `Weak`s are pruned on touch. # C: O(N_aliases)
    pub fn i_add_alias(&self, inode: &InodeRef, d: &Arc<Dentry>) {
        let mut c = self.icache.lock();
        let e = alias_entry(&mut c, inode);
        e.aliases.retain(|w| match w.upgrade() { Some(a) => !Arc::ptr_eq(&a, d), None => false });
        e.aliases.push(Arc::downgrade(d));
    }

    /// Atomically recheck and publish `d_obtain_alias`'s candidate under the
    /// inode alias-list authority. Linux performs this second lookup and the
    /// `hlist_add_head` while holding `inode->i_lock`; using the existing
    /// icache lock for both prevents concurrent handle decodes from publishing
    /// two disconnected aliases for one inode. The losing candidate is never
    /// inserted and its transferred inode hold is released when it drops.
    /// # C: O(N_aliases)
    pub fn i_obtain_alias(&self, inode: &InodeRef, candidate: Arc<Dentry>) -> Arc<Dentry> {
        let mut cache = self.icache.lock();
        let entry = alias_entry(&mut cache, inode);
        entry.aliases.retain(|alias| alias.strong_count() != 0);
        if let Some(existing) = entry.aliases.iter().filter_map(Weak::upgrade)
            .find(|alias| alias.references_inode(inode))
        {
            return existing;
        }
        entry.aliases.push(Arc::downgrade(&candidate));
        candidate
    }

    /// Drop `d` from `ino`'s alias list (Linux `d_drop`/dentry teardown). If
    /// the slot is then empty AND the inode is gone, reclaim it.
    /// # C: O(N_aliases)
    pub fn i_drop_alias(&self, ino: Ino, d: &Arc<Dentry>) {
        let mut c = self.icache.lock();
        let gone = if let Some(e) = c.get_mut(&ino) {
            e.aliases.retain(|w| match w.upgrade() { Some(a) => !Arc::ptr_eq(&a, d), None => false });
            e.aliases.is_empty() && e.inode.upgrade().is_none()
        } else { false };
        if gone { c.remove(&ino); }
    }

    /// Live dentry aliases of `ino` (Linux walk of `inode->i_dentry`).
    /// # C: O(N_aliases)
    pub fn i_aliases(&self, ino: Ino) -> Vec<Arc<Dentry>> {
        self.icache.lock().get(&ino)
            .map(|e| e.aliases.iter().filter_map(Weak::upgrade).collect())
            .unwrap_or_default()
    }

    /// `evict_inodes` (run from `generic_shutdown_super`): evict every inode
    /// whose LOGICAL `i_count` is zero. Allocation references retained by
    /// writeback or another internal owner do not make an inode busy. Marking
    /// `I_FREEING` under `i_lock` closes acquisition before filesystem eviction.
    /// Returns the number of genuinely counted inodes which outlived unmount.
    /// # C: O(N_ino + filesystem eviction)
    pub fn evict_inodes(&self) -> u32 {
        let entries: Vec<(Ino, InodeRef)> = {
            let mut cache = self.icache.lock();
            cache.retain(|_, e| e.inode.strong_count() != 0);
            cache.iter().filter_map(|(&ino, e)| e.inode.upgrade().map(|inode| (ino, inode))).collect()
        };
        let mut busy = 0u32;
        for (ino, inode) in entries {
            let state = inode.i_lock.lock();
            if inode.i_count() != 0 { busy += 1; continue; }
            if inode.i_state() & (I_NEW | I_FREEING | I_WILL_FREE) != 0 { continue; }
            inode.set_state(I_FREEING, 0);
            drop(state);
            self.s_op.evict_inode(&inode);
            crate::file::fire_inode_evict_hook(&inode);
            self.wb_forget(&inode);
            let mut cache = self.icache.lock();
            if cache.get(&ino).is_some_and(|entry| entry.inode.as_ptr() == Arc::as_ptr(&inode)) {
                cache.remove(&ino);
            }
        }
        busy
    }

}
