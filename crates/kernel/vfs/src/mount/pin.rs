use alloc::sync::Arc;
use super::{mntget, mntput, Mount, MOUNTS, MOUNT_WRITE};

/// External mount lifetime. Arc ownership alone does not defer filesystem teardown.
pub struct MountPin(Option<Arc<Mount>>);

impl MountPin {
    /// Acquire a published mount atomically with namespace detachment. # C: O(log N)
    pub fn by_id(id: u64) -> Option<Self> {
        if id == 0 { return None; }
        let _write = MOUNT_WRITE.lock();
        let mount = MOUNTS.lock().get(&id).cloned()?;
        Self::try_get(&mount)
    }

    /// Acquire a still-live reference, including a retained detached mount. # C: O(contention)
    pub fn try_get(mount: &Arc<Mount>) -> Option<Self> {
        use core::sync::atomic::Ordering;
        mount.mnt_count.fetch_update(Ordering::AcqRel, Ordering::Acquire,
            |count| count.checked_add(1).filter(|_| count > 0)).ok()?;
        Some(Self(Some(mount.clone())))
    }

    /// Protect a source observed during a mount-tree walk. # C: O(1)
    pub(super) fn try_live(mount: &Arc<Mount>) -> Option<Self> {
        use core::sync::atomic::Ordering;
        if mount.is_detached() { return None; }
        mount.mnt_count.fetch_update(Ordering::AcqRel, Ordering::Acquire,
            |count| count.checked_add(1).filter(|_| count > 0)).ok()?;
        let pin = Self(Some(mount.clone()));
        if pin.mount().is_detached() { return None; }
        Some(pin)
    }

    /// Pair this mount's root dentry with the already-acquired lifetime reference. # C: O(1)
    pub fn root_path(self) -> crate::KResult<crate::VfsPath> {
        let dentry = self.mount().mnt_root().ok_or(crate::VfsError::Enoent)?;
        let inode = dentry.inode().ok_or(crate::VfsError::Enoent)?;
        Ok(crate::VfsPath::from_mount(self, dentry, inode, None))
    }

    /// Consume the syscall's lookup reference without clearing its expiry mark. # C: O(1)
    pub fn put_no_expire(mut self) {
        if let Some(mount) = self.0.take() { super::mntput_no_expire(&mount); }
    }

    /// Borrow the mount protected by this reference. # C: O(1)
    pub fn mount(&self) -> &Arc<Mount> { self.0.as_ref().expect("live pin owns mount") }
}

impl Drop for MountPin {
    fn drop(&mut self) { if let Some(mount) = self.0.take() { mntput(&mount); } }
}

impl Clone for MountPin {
    fn clone(&self) -> Self { mntget(self.mount()); Self(Some(self.mount().clone())) }
}
