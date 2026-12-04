//! In-core delayed data blocks. Each inode mapping owns its logical intervals;
//! the superblock counts claims against blocks still free in its bitmap.
use alloc::vec::Vec;
use core::{cell::RefCell, ops::Range, sync::atomic::Ordering};
use crate::{Mount, MountError};
use crate::balloc::reserve::{has_free_blocks, may_dip_into_reserve, ReserveFlags};
use sync::{Spinlock, TaskList};

use crate::range_set::Intervals;

#[path = "delalloc/truncate.rs"]
mod truncate;

pub(crate) struct DelayedBlocks {
    ranges: Spinlock<Intervals, TaskList>,
    admission: sched::live::Mutex<()>,
    quota_change: Spinlock<Option<(u64, i64)>, TaskList>,
}

impl DelayedBlocks {
    pub(crate) fn new() -> Self { Self {
        ranges: Spinlock::new(Intervals::default()), admission: sched::live::Mutex::new(()),
        quota_change: Spinlock::new(None),
    } }

    pub(crate) fn contains(&self, block: u64) -> bool { self.ranges.lock().contains(block) }

    /// Whether one canonical delayed extent already owns every block. # C: O(log N + overlaps)
    pub(crate) fn covers(&self, range: Range<u64>) -> bool {
        if range.start >= range.end { return true; }
        let ranges = self.ranges.lock();
        let mut cursor = range.start;
        for overlap in ranges.overlaps(range.clone()) {
            if overlap.start > cursor { return false; }
            cursor = cursor.max(overlap.end);
            if cursor >= range.end { return true; }
        }
        false
    }

    /// Record the current transaction quota delta. # C: O(1)
    pub(crate) fn record_sectors(&self, old: u64, new: u64) -> Result<bool, MountError> {
        let mut change = self.quota_change.lock();
        let Some((tid, bytes)) = change.as_mut() else { return Ok(false) };
        if *tid != crate::mount::ctx_id() { return Ok(false); }
        let delta = i64::try_from((i128::from(new) - i128::from(old)) * 512).map_err(|_| MountError::BadBlock)?;
        *bytes = bytes.checked_add(delta).ok_or(MountError::BadBlock)?;
        Ok(true)
    }

    pub(crate) fn ranges(&self) -> Vec<Range<u64>> {
        self.ranges.lock().0.iter().map(|(&a,&b)| a..b).collect()
    }

    pub(crate) fn reserved_bytes(&self, m: &Mount) -> u64 {
        self.ranges.lock().0.iter().map(|(a,b)| b-a).sum::<u64>() * u64::from(m.sb.block_size)
    }

    pub(crate) fn reserve(&self, m: &Mount, raw: &crate::Inode, holes: &[u64], flags: ReserveFlags) -> Result<(), MountError> {
        if holes.is_empty() { return Ok(()); }
        // SAFETY: quota activation hydrates existing reservations while holding the write side.
        let _activation = unsafe { m.quota_activation.read() };
        // SAFETY: page writers can share one large filesystem block. Serialize
        // their quota and physical claim before publishing the logical interval.
        let _admit = unsafe { self.admission.lock() };
        let want = {
            let ranges = self.ranges.lock();
            holes.iter().filter(|&&block| !ranges.contains(block)).count() as u64
        };
        if want == 0 { return Ok(()); }
        let bytes = want as i64 * i64::from(m.sb.block_size);
        m.adjust_data_quota(raw.ino, Some(raw), 0, bytes, true)?;
        let may_dip = may_dip_into_reserve(&m.behaviour(), &m.alloc_cred(), flags);
        // SAFETY: the group-descriptor mutex serializes admission with bitmap owners.
        let guard = unsafe { m.gdt_lock.lock() };
        let free = m.unclaimed_free_blocks();
        if !has_free_blocks(free.saturating_sub(m.metadata_floor(flags)), want, m.live_reserved_blocks(), may_dip) {
            drop(guard);
            m.adjust_data_quota(raw.ino, Some(raw), 0, -bytes, false)?;
            return Err(MountError::NoSpace);
        }
        let mut ranges = self.ranges.lock();
        for &block in holes { ranges.insert(block..block + 1); }
        let before = m.claimed_blocks.fetch_add(want, Ordering::AcqRel);
        m.delayed_blocks.fetch_add(want, Ordering::AcqRel);
        drop(ranges);
        drop(guard);
        if before <= free && before + want > free - want { block::pagecache::wake_flusher(); }
        Ok(())
    }

    pub(crate) fn discard(&self, m: &Mount, ino: u32, range: Range<u64>) -> Result<(), MountError> {
        // SAFETY: releasing an existing reservation may wait for quota file activation.
        let _activation = unsafe { m.quota_activation.read() };
        let removed = self.ranges.lock().remove(range);
        let count: u64 = removed.iter().map(|r| r.end - r.start).sum();
        if count == 0 { return Ok(()); }
        if let Err(e) = m.adjust_data_quota(ino, None, 0, -(count as i64 * i64::from(m.sb.block_size)), false) {
            let mut ranges = self.ranges.lock();
            for r in removed { ranges.insert(r); }
            return Err(e);
        }
        m.claimed_blocks.fetch_sub(count, Ordering::AcqRel);
        m.delayed_blocks.fetch_sub(count, Ordering::AcqRel);
        Ok(())
    }
}

/// Undo only the logical blocks converted by this mapping operation.
pub(crate) struct Conversion<'a> {
    mount: &'a Mount,
    store: &'a crate::rootfs::framecache::Ext4FrameStore,
    _activation: &'a sched::rwsem::RwSemReadGuard<'a, ()>,
    candidates: RefCell<Intervals>,
}

impl<'a> Conversion<'a> {
    pub(crate) fn new(mount: &'a Mount, store: &'a crate::rootfs::framecache::Ext4FrameStore,
        activation: &'a sched::rwsem::RwSemReadGuard<'a, ()>) -> Self {
        if !store.delayed.ranges.lock().0.is_empty() && mount.active_data_quota(store.ino).is_some() {
            *store.delayed.quota_change.lock() = Some((crate::mount::ctx_id(), 0));
        }
        Self { mount, store, _activation: activation, candidates: RefCell::new(Intervals::default()) }
    }

    pub(crate) fn credit(&self, start: u32, count: u32) -> u32 {
        let start = u64::from(start);
        let end = start + u64::from(count);
        self.store.delayed.ranges.lock().overlaps(start..end).iter()
            .map(|r| (r.end.min(end) - r.start.max(start)) as u32).sum()
    }

    /// Visible EOF for a page-cache writeback. Cache granules may extend to a
    /// filesystem-block boundary, but those tail bytes never extend `i_size`.
    /// # C: O(1)
    pub(crate) fn visible_size(&self, old: u64) -> u64 {
        old.max(self.store.writeback_size())
    }

    pub(crate) fn alloc_data(&self, ino: u32, logical: u32, hint: u32) -> Result<u64, MountError> {
        let mut flags = self.mount.data_reserve_flags(ino);
        flags.delayed = self.credit(logical, 1);
        let block = self.mount.alloc_extent_data_block_flags(ino, logical, hint, flags)?;
        self.planned(logical, 1);
        Ok(block)
    }

    pub(crate) fn planned(&self, start: u32, count: u32) {
        let lo = u64::from(start);
        let hi = lo + u64::from(count);
        let delayed = self.store.delayed.ranges.lock();
        for overlap in delayed.overlaps(lo..hi) {
            self.candidates.borrow_mut().insert(overlap.start.max(lo)..overlap.end.min(hi));
        }
    }

    /// Settle only mappings successfully installed by the current operation.
    /// Through allocation and its error cleanup the inode retains its original
    /// logical claim, so releasing an unlinked block never exposes two credits.
    pub(crate) fn finish_quota(&self) -> Result<(), MountError> {
        self.finish_quota_inner(None)
    }

    /// Exchange converted reservations for the real allocation count before
    /// removing them from stat visibility. # C: O(converted ranges)
    pub(crate) fn finish_quota_with_blocks(&self, sectors: u64) -> Result<(), MountError> {
        self.finish_quota_inner(Some(sectors))
    }

    fn finish_quota_inner(&self, sectors: Option<u64>) -> Result<(), MountError> {
        let candidates = self.candidates.borrow();
        let count: u64 = candidates.0.iter().map(|(start, end)| end - start).sum();
        let change = *self.store.delayed.quota_change.lock();
        if let Some((_, used)) = change {
            let reserved = -(count as i64 * i64::from(self.mount.sb.block_size));
            self.mount.adjust_data_quota(self.store.ino, None, used, reserved, true)?;
        }
        if let Some(sectors) = sectors { self.store.publish_blocks(sectors); }
        let mut ranges = self.store.delayed.ranges.lock();
        for (&lo, &hi) in &candidates.0 { ranges.remove(lo..hi); }
        self.mount.claimed_blocks.fetch_sub(count, Ordering::AcqRel);
        self.mount.delayed_blocks.fetch_sub(count, Ordering::AcqRel);
        Ok(())
    }
}

impl Drop for Conversion<'_> {
    fn drop(&mut self) { self.store.delayed.quota_change.lock().take(); }
}

pub(crate) struct PhysicalClaim<'a>(&'a Mount, u64);

impl Mount {
    pub(crate) fn delayed_window(&self) -> u64 {
        if self.immediate_data_allocation() { return 0; }
        let claimed = self.claimed_blocks.load(Ordering::Acquire);
        let free = self.state_free_blocks();
        let limit = free.saturating_mul(2) / 3 + 1;
        limit.saturating_sub(claimed).saturating_mul(u64::from(self.sb.block_size))
    }

    pub(crate) fn unclaimed_free_blocks(&self) -> u64 {
        self.state_free_blocks().saturating_sub(self.claimed_blocks.load(Ordering::Acquire))
    }

    pub(crate) fn claim_physical(&self, want: u32, flags: ReserveFlags) -> Result<PhysicalClaim<'_>, MountError> {
        let may_dip = may_dip_into_reserve(&self.behaviour(), &self.alloc_cred(), flags);
        let ordinary = u64::from(want.saturating_sub(flags.delayed));
        // SAFETY: allocator admission runs in process context before bitmap selection.
        let _guard = unsafe { self.gdt_lock.lock() };
        if ordinary != 0 && !has_free_blocks(self.unclaimed_free_blocks().saturating_sub(self.metadata_floor(flags)), ordinary, self.live_reserved_blocks(), may_dip) {
            return Err(MountError::NoSpace);
        }
        self.claimed_blocks.fetch_add(ordinary, Ordering::AcqRel);
        Ok(PhysicalClaim(self, ordinary))
    }
}

impl Drop for PhysicalClaim<'_> {
    fn drop(&mut self) { self.0.claimed_blocks.fetch_sub(self.1, Ordering::AcqRel); }
}
