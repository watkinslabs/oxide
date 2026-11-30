use alloc::sync::Arc;
use super::{mntget, mntput, Mount, MOUNTS, MOUNT_WRITE};

/// External mount lifetime. Arc ownership alone does not defer filesystem teardown.
pub struct MountPin(Arc<Mount>);

impl MountPin {
    /// Acquire a published mount atomically with namespace detachment. # C: O(log N)
    pub fn by_id(id: u64) -> Option<Self> {
        if id == 0 { return None; }
        let _write = MOUNT_WRITE.lock();
        let mount = MOUNTS.lock().get(&id).cloned()?;
        mntget(&mount);
        Some(Self(mount))
    }

    /// Protect a source observed during a mount-tree walk. # C: O(1)
    pub(super) fn try_live(mount: &Arc<Mount>) -> Option<Self> {
        use core::sync::atomic::Ordering;
        if mount.is_detached() { return None; }
        mount.mnt_count.fetch_update(Ordering::AcqRel, Ordering::Acquire,
            |count| count.checked_add(1).filter(|_| count > 0)).ok()?;
        let pin = Self(mount.clone());
        if pin.0.is_detached() { return None; }
        Some(pin)
    }

    /// Borrow the mount protected by this reference. # C: O(1)
    pub fn mount(&self) -> &Arc<Mount> { &self.0 }
}

impl Drop for MountPin {
    fn drop(&mut self) { mntput(&self.0); }
}

impl Clone for MountPin {
    fn clone(&self) -> Self { mntget(&self.0); Self(self.0.clone()) }
}
