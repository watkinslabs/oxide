//! Settle the link count of an inode removed from the namespace.

use alloc::sync::Arc;

use vfs::KResult;

use crate::volume::Removed;

use super::{errno_to_vfs, F2fs};

impl F2fs {
    /// Publish the stored link count while holding the cached inode. Its last
    /// logical put reclaims the orphan. With no in-core inode, settle the
    /// parked volume record directly. # C: O(log N_ino + reclaimed blocks)
    pub(crate) fn after_remove(self: &Arc<Self>, out: Removed) -> KResult<()> {
        let sb = self.sb.lock().upgrade();
        if let Some(victim) = sb.and_then(|sb| sb.ilookup_hold(u64::from(out.ino))) {
            victim.set_nlink(out.links);
            return Ok(());
        }
        if out.parked() {
            self.volume.lock().evict_inode(out.ino).map_err(errno_to_vfs)?;
        }
        Ok(())
    }
}
