//! Prepared reservation retirement for a serialized inode-mapping suffix.
use core::sync::atomic::Ordering;
use super::DelayedBlocks;
use crate::{Mount, MountError};

pub(crate) struct PreparedDelayedTruncate<'a> {
    delayed: &'a DelayedBlocks,
    mount: &'a Mount,
    first: u64,
    count: u64,
    quota: Option<vfs::quota::PreparedReservedRelease>,
    // Quota references are released before the activation exclusion ends.
    _activation: sched::rwsem::RwSemReadGuard<'a, ()>,
}

impl DelayedBlocks {
    /// Pin actual quota records before mapping changes; retain every claim until success.
    /// Caller excludes changes to this inode's logical reservations. # C: O(reservations + active quota classes)
    pub(crate) fn prepare_truncate<'a>(&'a self, mount: &'a Mount, ino: u32, size: u64)
        -> Result<PreparedDelayedTruncate<'a>, MountError>
    {
        // SAFETY: the inode mapping owner runs in process context; quota-off
        // must not retire the actual accounting records during publication.
        let activation = unsafe { mount.quota_activation.read() };
        let first = size.div_ceil(u64::from(mount.sb.block_size));
        let count = self.ranges.lock().iter_overlaps(first..u64::MAX)
            .map(|r| r.end - r.start.max(first)).sum::<u64>();
        let bytes = count.checked_mul(u64::from(mount.sb.block_size)).ok_or(MountError::BadBlock)?;
        let quota = if bytes == 0 { None } else {
            mount.prepare_reserved_quota_release(ino, bytes)?
        };
        Ok(PreparedDelayedTruncate { delayed: self, mount, first, count, quota, _activation: activation })
    }
}

impl PreparedDelayedTruncate<'_> {
    /// Settle the exact suffix after successful map publication, without quota lookup.
    /// The inode mapping exclusion and quota activation guard remain held. # C: O(reservations + active quota classes)
    pub(crate) fn complete(mut self) -> vfs::quota::DquotWarns {
        let actual = self.delayed.ranges.lock().truncate_from(self.first);
        pmm::kassert!(actual == self.count, "truncate reservation owner changed during publication");
        let warnings = self.quota.take().map_or_else(vfs::quota::DquotWarns::new, |quota| quota.complete());
        let before = self.mount.claimed_blocks.fetch_sub(actual, Ordering::AcqRel);
        pmm::kassert!(before >= actual, "truncate reservation count underflow");
        let delayed_before = self.mount.delayed_blocks.fetch_sub(actual, Ordering::AcqRel);
        pmm::kassert!(delayed_before >= actual, "truncate delayed count underflow");
        warnings
    }
}
