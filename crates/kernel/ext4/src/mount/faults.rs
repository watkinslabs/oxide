use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use super::Mount;

pub(crate) struct HostedFaults {
    pub(crate) next_alloc_block: AtomicBool,
    pub(crate) alloc_block_after: AtomicU32,
    pub(crate) next_free_block:  AtomicBool,
    pub(crate) free_block_after: AtomicU32,
    pub(crate) free_failures: AtomicU32,
    pub(crate) next_inode_write: AtomicBool,
    pub(crate) inode_write_after: AtomicU32,
    pub(crate) inode_write_ino: AtomicU32,
    pub(crate) inode_write_ino_after: AtomicU32,
    pub(crate) next_metadata_write: AtomicBool,
    pub(crate) metadata_write_after: AtomicU32,
    pub(crate) next_inode_read: AtomicBool,
    pub(crate) inode_read_after: AtomicU32,
    pub(crate) inode_reads: AtomicU32,
    pub(crate) metadata_reads: AtomicU32,
    pub(crate) next_extent_write: AtomicBool,
    pub(crate) extent_write_after: AtomicU32,
    pub(crate) data_write_after: AtomicU32,
    pub(crate) next_quota_info_write: AtomicBool,
    pub(crate) quota_info_write_after: AtomicU32,
    pub(crate) next_quota_record_write: AtomicBool,
    pub(crate) next_quota_qblk_write: AtomicBool,
    pub(crate) quota_qblk_write_after: AtomicU32,
    pub(crate) next_quota_mark_dirty: AtomicBool,
    pub(crate) quota_mark_dirty_after: AtomicU32,
}

impl HostedFaults {
    pub(crate) fn new() -> Self {
        Self {
            next_alloc_block: AtomicBool::new(false),
            alloc_block_after: AtomicU32::new(0),
            next_free_block: AtomicBool::new(false),
            free_block_after: AtomicU32::new(0),
            free_failures: AtomicU32::new(0),
            next_inode_write: AtomicBool::new(false),
            inode_write_after: AtomicU32::new(0),
            inode_write_ino: AtomicU32::new(0),
            inode_write_ino_after: AtomicU32::new(0),
            next_metadata_write: AtomicBool::new(false),
            metadata_write_after: AtomicU32::new(0),
            next_inode_read: AtomicBool::new(false),
            inode_read_after: AtomicU32::new(0),
            inode_reads: AtomicU32::new(0),
            metadata_reads: AtomicU32::new(0),
            next_extent_write: AtomicBool::new(false),
            extent_write_after: AtomicU32::new(0),
            data_write_after: AtomicU32::new(0),
            next_quota_info_write: AtomicBool::new(false),
            quota_info_write_after: AtomicU32::new(0),
            next_quota_record_write: AtomicBool::new(false),
            next_quota_qblk_write: AtomicBool::new(false),
            quota_qblk_write_after: AtomicU32::new(0),
            next_quota_mark_dirty: AtomicBool::new(false),
            quota_mark_dirty_after: AtomicU32::new(0),
        }
    }
}

impl Mount {
    /// Observe availability of the existing activation writer. # C: O(1)
    pub fn quota_activation_write_available_for_tests(&self) -> bool {
        self.quota_activation.try_write().is_some()
    }

    /// Hosted observation: reset canonical metadata lookup requests, including
    /// cache hits. # C: O(1)
    pub fn reset_metadata_read_count_for_tests(&self) { self.faults.metadata_reads.store(0, Ordering::Release); }

    /// Hosted observation: canonical metadata lookup requests since reset.
    /// # C: O(1)
    pub fn metadata_read_count_for_tests(&self) -> u32 { self.faults.metadata_reads.load(Ordering::Acquire) }

    /// Hosted-test hook: fail the next block-allocation attempt. # C: O(1)
    pub fn fail_next_alloc_block_for_tests(&self) {
        self.faults.next_alloc_block.store(true, Ordering::Release);
    }

    /// Hosted-test hook: fail after `ok_count` successful allocation attempts. # C: O(1)
    pub fn fail_alloc_block_after_for_tests(&self, ok_count: u32) {
        self.faults.alloc_block_after.store(ok_count + 1, Ordering::Release);
    }

    /// Hosted-test hook: fail the next block-free attempt. # C: O(1)
    pub fn fail_next_free_block_for_tests(&self) {
        self.faults.free_failures.store(0, Ordering::Release);
        self.faults.next_free_block.store(true, Ordering::Release);
    }

    /// Hosted-test hook: fail after `ok_count` successful free attempts. # C: O(1)
    pub fn fail_free_block_after_for_tests(&self, ok_count: u32) {
        self.faults.free_failures.store(0, Ordering::Release);
        self.faults.free_block_after.store(ok_count + 1, Ordering::Release);
    }

    /// Actual injected free failures since arming the hosted fault. # C: O(1)
    pub fn free_block_failure_count_for_tests(&self) -> u32 {
        self.faults.free_failures.load(Ordering::Acquire)
    }

    /// Hosted-test hook: fail the next inode metadata write. # C: O(1)
    pub fn fail_next_inode_write_for_tests(&self) {
        self.faults.next_inode_write.store(true, Ordering::Release);
    }

    /// Hosted-test hook: fail after `ok_count` inode metadata writes. # C: O(1)
    pub fn fail_inode_write_after_for_tests(&self, ok_count: u32) {
        self.faults.inode_write_after.store(ok_count + 1, Ordering::Release);
    }

    /// Hosted-test hook: fail after `ok_count` metadata writes for `ino`,
    /// without consuming the fault on quota-file or other inode writes.
    /// # C: O(1)
    pub fn fail_inode_write_for_tests(&self, ino: u32, ok_count: u32) {
        self.faults.inode_write_ino.store(ino, Ordering::Release);
        self.faults.inode_write_ino_after.store(ok_count + 1, Ordering::Release);
    }

    /// Hosted-test hook: fail the next generic metadata write. # C: O(1)
    pub fn fail_next_metadata_write_for_tests(&self) {
        self.faults.next_metadata_write.store(true, Ordering::Release);
    }

    /// Hosted-test hook: fail after `ok_count` generic metadata writes. # C: O(1)
    pub fn fail_metadata_write_after_for_tests(&self, ok_count: u32) {
        self.faults.metadata_write_after.store(ok_count + 1, Ordering::Release);
    }

    pub(crate) fn should_fail_metadata_write_for_tests(&self) -> bool {
        if self.faults.next_metadata_write.swap(false, Ordering::AcqRel) { return true; }
        let n = self.faults.metadata_write_after.load(Ordering::Acquire);
        if n == 0 { return false; }
        if n == 1 {
            self.faults.metadata_write_after.store(0, Ordering::Release);
            return true;
        }
        let _ = self.faults.metadata_write_after.compare_exchange(n, n - 1, Ordering::AcqRel, Ordering::Acquire);
        false
    }

    /// Hosted-test hook: fail the next `read_inode` (an inode-table read that
    /// returns `BadChecksum`/`BlockIo` on real hardware). Load-bearing for
    /// "create must not depend on reading back what it just wrote". # C: O(1)
    pub fn fail_next_inode_read_for_tests(&self) {
        self.faults.next_inode_read.store(true, Ordering::Release);
    }

    /// Hosted-test hook: fail after `ok_count` successful `read_inode`s. # C: O(1)
    pub fn fail_inode_read_after_for_tests(&self, ok_count: u32) {
        self.faults.inode_read_after.store(ok_count + 1, Ordering::Release);
    }

    /// Hosted-test hook: `read_inode` calls since the last reset. Lets a test
    /// assert an op performs ZERO inode-table reads rather than infer it from
    /// which injected fault happened to fire first. # C: O(1)
    pub fn inode_read_count_for_tests(&self) -> u32 {
        self.faults.inode_reads.load(Ordering::Acquire)
    }

    /// Hosted-test hook: zero the `read_inode` counter. # C: O(1)
    pub fn reset_inode_read_count_for_tests(&self) {
        self.faults.inode_reads.store(0, Ordering::Release);
    }

    pub(crate) fn should_fail_inode_read_for_tests(&self) -> bool {
        self.faults.inode_reads.fetch_add(1, Ordering::AcqRel);
        if self.faults.next_inode_read.swap(false, Ordering::AcqRel) { return true; }
        let n = self.faults.inode_read_after.load(Ordering::Acquire);
        if n == 0 { return false; }
        if n == 1 {
            self.faults.inode_read_after.store(0, Ordering::Release);
            return true;
        }
        let _ = self.faults.inode_read_after.compare_exchange(n, n - 1, Ordering::AcqRel, Ordering::Acquire);
        false
    }

    /// Hosted-test hook: fail the next external extent-block write. # C: O(1)
    pub fn fail_next_extent_block_write_for_tests(&self) {
        self.faults.next_extent_write.store(true, Ordering::Release);
    }

    /// Hosted-test hook: fail after `ok_count` external extent-block writes. # C: O(1)
    pub fn fail_extent_block_write_after_for_tests(&self, ok_count: u32) {
        self.faults.extent_write_after.store(ok_count + 1, Ordering::Release);
    }

    /// Hosted-test hook: fail the next direct byte-range data write. # C: O(1)
    pub fn fail_next_data_write_for_tests(&self) {
        self.fail_data_write_after_for_tests(0);
    }

    pub fn fail_data_write_after_for_tests(&self, successes: u32) {
        self.faults.data_write_after.store(successes + 1, Ordering::Release);
    }

    /// Hosted-test hook: fail the next quota-file info write. # C: O(1)
    pub fn fail_next_quota_info_write_for_tests(&self) {
        self.faults.next_quota_info_write.store(true, Ordering::Release);
    }

    /// Hosted-test hook: fail after `ok_count` quota-info writes. # C: O(1)
    pub fn fail_quota_info_write_after_for_tests(&self, ok_count: u32) {
        self.faults.quota_info_write_after.store(ok_count + 1, Ordering::Release);
    }

    /// Hosted-test hook: fail the next quota-file record write. # C: O(1)
    pub fn fail_next_quota_record_write_for_tests(&self) {
        self.faults.next_quota_record_write.store(true, Ordering::Release);
    }

    /// Hosted-test hook: fail the next quota qtree block write. # C: O(1)
    pub fn fail_next_quota_qblk_write_for_tests(&self) {
        self.faults.next_quota_qblk_write.store(true, Ordering::Release);
    }

    /// Hosted-test hook: fail after `ok_count` quota qtree block writes. # C: O(1)
    pub fn fail_quota_qblk_write_after_for_tests(&self, ok_count: u32) {
        self.faults.quota_qblk_write_after.store(ok_count + 1, Ordering::Release);
    }

    /// Hosted-test hook: fail the next quota mark-dirty operation. # C: O(1)
    pub fn fail_next_quota_mark_dirty_for_tests(&self) {
        self.faults.next_quota_mark_dirty.store(true, Ordering::Release);
    }

    /// Hosted-test hook: fail after `ok_count` quota mark-dirty operations. # C: O(1)
    pub fn fail_quota_mark_dirty_after_for_tests(&self, ok_count: u32) {
        self.faults.quota_mark_dirty_after.store(ok_count + 1, Ordering::Release);
    }
}

impl Mount {
    /// Hosted-test hook: charge every later allocation on this mount to the
    /// named credentials instead of the kernel's own. # C: O(len(gids))
    pub fn set_alloc_cred_for_tests(&self, uid: u32, gids: &[u32], cap_sys_resource: bool) {
        *self.test_cred.lock() = Some(crate::balloc::reserve::AllocCred {
            uid, gids: gids.to_vec(), cap_sys_resource,
        });
    }

    /// Hosted-test hook: drop the clean-metadata-block cache. A test that
    /// pokes the backing device directly (simulating an out-of-band edit —
    /// `debugfs -w` on a mounted fs, or a second node in a shared-storage
    /// setup) bypasses this mount's buffer cache the same way a real
    /// out-of-band writer would; a real system reflects that only after a
    /// remount or a cache drop. Without this, `read_metadata_block` keeps
    /// serving the pre-poke bytes and the test's fault injection is racing
    /// state the mount never actually re-read. # C: O(1)
    pub fn drop_metadata_cache_for_tests(&self) {
        let mut state = self.state.lock();
        state.metadata_epoch = state.metadata_epoch.wrapping_add(1);
        state.evict_clean_metadata();
    }
}

#[cfg(test)]
mod tests {
    use alloc::sync::Arc;
    use alloc::vec;
    use alloc::vec::Vec;
    use block::{BlockDevice, BlockOp, BlockRequest, MemDisk};
    use sync::TaskList;

    use super::Mount;

    const IMAGE: &[u8] = include_bytes!("../../tests/mini-j.img");
    const SECTOR: u32 = 512;

    fn fresh_dev() -> Arc<dyn BlockDevice> {
        let cap = (IMAGE.len() as u64) / SECTOR as u64;
        let inner: Arc<MemDisk<TaskList>> = MemDisk::new(SECTOR, cap);
        let mut req = BlockRequest {
            op: BlockOp::Write, start_block: 0, len_blocks: cap as u32,
            buffer: Vec::from(IMAGE), ..Default::default()
        };
        inner.submit_sync(&mut req).unwrap();
        inner
    }

    #[test]
    fn malformed_clean_metadata_cache_is_refetched() {
        let m = Mount::open(fresh_dev()).unwrap();
        let lba = m.group_desc(0).unwrap().inode_table as u64;
        let expected = m.read_metadata_block(lba).unwrap();
        m.state.lock().metadata_buffers.get_mut(&lba).unwrap().current = Some(alloc::sync::Arc::new(vec![0; expected.len() - 1]));
        let actual = m.read_metadata_block(lba).unwrap();
        assert_eq!(actual, expected);
    }
}

impl Mount {
    /// Observe the canonical seal, live handles and detached completion slots.
    /// # C: O(1)
    pub fn journal_activity_for_tests(&self) -> (bool, bool, u32) {
        let state = self.state.lock();
        (state.sealing_handles, !state.handles.is_empty(), state.handles.reservations())
    }

    /// Hold the actual quota activation writer for deterministic contention.
    /// # C: O(writer wait + callback)
    pub fn with_quota_activation_writer_for_tests(&self, run: impl FnOnce()) {
        // SAFETY: hosted caller runs in process context, without a live handle.
        let _activation = unsafe { self.quota_activation.write() };
        run();
    }

}
