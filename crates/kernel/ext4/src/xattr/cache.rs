//! Candidate leases keep cached storage alive until share admission finishes.
use alloc::sync::Arc;
use core::sync::atomic::{AtomicU32, Ordering};
#[cfg(all(not(target_os = "oxide-kernel"), test))]
use core::sync::atomic::AtomicBool;

pub(crate) struct CacheEntry {
    id: u64,
    users: AtomicU32,
    wait: sched::live::WaitList,
    #[cfg(all(not(target_os = "oxide-kernel"), test))]
    remover_waiting: AtomicBool,
}

pub(super) struct CacheLease(Arc<CacheEntry>);

impl CacheEntry {
    pub(super) fn new(id: u64) -> Arc<Self> {
        Arc::new(Self { id, users: AtomicU32::new(0), wait: sched::live::WaitList::new(),
            #[cfg(all(not(target_os = "oxide-kernel"), test))]
            remover_waiting: AtomicBool::new(false) })
    }

    pub(super) fn id(&self) -> u64 { self.id }

    /// Lookup holds the index lock while acquiring this logical candidate use.
    pub(super) fn lease(self: &Arc<Self>) -> CacheLease {
        self.users.fetch_add(1, Ordering::AcqRel);
        CacheLease(Arc::clone(self))
    }

    pub(super) fn unused(&self) -> bool { self.users.load(Ordering::Acquire) == 0 }

    /// The index entry is already removed and no buffer/allocator lock is held.
    pub(super) fn wait_unused(&self) {
        #[cfg(all(not(target_os = "oxide-kernel"), test))]
        self.remover_waiting.store(true, Ordering::Release);
        // SAFETY: candidate release publishes its last user before waking;
        // the remover owns no buffer or allocator lock while admitting sleep.
        unsafe { sched::live::wait_event_uninterruptible(&self.wait, || self.unused()); }
        #[cfg(all(not(target_os = "oxide-kernel"), test))]
        self.remover_waiting.store(false, Ordering::Release);
    }
}

impl CacheLease {
    pub(super) fn id(&self) -> u64 { self.0.id }

    #[cfg(all(not(target_os = "oxide-kernel"), test))]
    pub(super) fn remover_waiting_for_tests(&self) -> bool {
        self.0.remover_waiting.load(Ordering::Acquire)
    }
}

impl Drop for CacheLease {
    fn drop(&mut self) {
        if self.0.users.fetch_sub(1, Ordering::AcqRel) == 1 { self.0.wait.wake_all(); }
    }
}

use alloc::vec::Vec;
use crate::{Mount, MountError};
use super::BLOCK_HDR_LEN;

impl Mount {
    pub(super) fn xattr_cache_insert(&self, block: u64, image: &[u8]) {
        if !self.behaviour().mbcache { return; }
        let _guards = self.metadata_write_guards_for_lbas(&[block]);
        let Ok(current) = self.read_metadata_block_shared(block) else { return; };
        if current.len() < BLOCK_HDR_LEN || current[0..4] != super::EXT4_XATTR_MAGIC.to_le_bytes()
            || u32::from_le_bytes(current[4..8].try_into().unwrap()) == 0
            || current.get(BLOCK_HDR_LEN..) != image.get(BLOCK_HDR_LEN..) { return; }
        let key = Self::xattr_block_hash(&current);
        if key == 0 { return; }
        let mut state = self.state.lock();
        let list = state.xattr_block_cache.entry(key).or_default();
        if !list.iter().any(|entry| entry.id() == block) { list.push(CacheEntry::new(block)); }
    }

    pub(super) fn xattr_cache_remove(&self, block: u64, image: &[u8]) -> Option<Arc<CacheEntry>> {
        let key = Self::xattr_block_hash(image);
        let mut state = self.state.lock();
        let list = state.xattr_block_cache.get_mut(&key)?;
        let index = list.iter().position(|entry| entry.id() == block)?;
        let entry = list.remove(index);
        if list.is_empty() { state.xattr_block_cache.remove(&key); }
        Some(entry)
    }

    pub(super) fn xattr_cache_find(&self, image: &[u8]) -> Option<CacheLease> {
        if !self.behaviour().mbcache { return None; }
        let key = Self::xattr_block_hash(image);
        let candidates: Vec<_> = self.state.lock().xattr_block_cache.get(&key)?
            .iter().map(|entry| entry.lease()).collect();
        candidates.into_iter().find(|lease| {
            self.read_metadata_block(lease.id())
                .is_ok_and(|old| old.get(BLOCK_HDR_LEN..) == image.get(BLOCK_HDR_LEN..))
        })
    }

    /// Remove cache admission under buffer ownership, then wait without any
    /// buffer/allocator lock. A candidate may acquire its real reference while
    /// the remover waits, so the authoritative refcount is checked again.
    pub(super) fn xattr_block_make_private(&self, block: u64) -> Result<bool, MountError> {
        loop {
            let guards = self.metadata_write_guards_for_lbas(&[block]);
            let image = self.read_metadata_block(block)?;
            if image.len() < BLOCK_HDR_LEN { return Err(MountError::BadBlock); }
            let refs = u32::from_le_bytes(image[4..8].try_into().unwrap());
            if refs == 0 { return Err(MountError::BadBlock); }
            if refs != 1 { self.xattr_cache_insert(block, &image); return Ok(false); }
            let entry = self.xattr_cache_remove(block, &image);
            if entry.as_ref().is_none_or(|entry| entry.unused()) { return Ok(true); }
            drop(guards);
            entry.unwrap().wait_unused();
        }
    }

}
