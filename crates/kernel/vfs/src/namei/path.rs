//! One owning mount/dentry pair for resolved paths and filesystem contexts.
use alloc::{string::String, sync::Arc};
use crate::{Dentry, File, InodeRef, KResult, VfsError, mount::MountPin};
use super::LastType;

pub struct VfsPath {
    mount: Option<MountPin>,
    dentry: Option<Arc<Dentry>>,
    inode: InodeRef,
    pub last_component: Option<String>,
}

impl VfsPath {
    /// Acquire a published mount and a logical dentry reference. Zero denotes an anonymous path. # C: O(log N)
    pub fn new(id: u64, dentry: Arc<Dentry>, inode: InodeRef, leaf: Option<String>) -> KResult<Self> {
        let mount = if id == 0 { None } else { Some(MountPin::by_id(id).ok_or(VfsError::Estale)?) };
        Ok(Self::from_parts(mount, dentry, inode, leaf))
    }

    /// Retain a path before any mount exists or on an anonymous filesystem. # C: O(1)
    pub fn anonymous(dentry: Arc<Dentry>, inode: InodeRef) -> Self {
        Self::from_parts(None, dentry, inode, None)
    }

    /// Transfer an already-held mount reference into a path. # C: O(1)
    pub fn from_mount(mount: MountPin, dentry: Arc<Dentry>, inode: InodeRef, leaf: Option<String>) -> Self {
        Self::from_parts(Some(mount), dentry, inode, leaf)
    }

    fn from_parts(mount: Option<MountPin>, dentry: Arc<Dentry>, inode: InodeRef, leaf: Option<String>) -> Self {
        dentry.inc_count();
        Self { mount, dentry: Some(dentry), inode, last_component: leaf }
    }

    /// Snapshot the description's original mount without namespace lookup. # C: O(1)
    pub fn from_file(file: &File) -> Self {
        Self::from_parts(file.mount_pin().cloned(), file.dentry().clone(), file.inode().clone(), None)
    }

    /// Identity is derived from the owning mount, never separately mutable. # C: O(1)
    pub fn mnt_id(&self) -> u64 { self.mount.as_ref().map_or(0, |pin| pin.mount().mnt_id) }

    /// Borrow the retained mount across namespace detachment. # C: O(1)
    pub fn mount_pin(&self) -> Option<&MountPin> { self.mount.as_ref() }

    /// Admit a filesystem mutation through this retained mount. # C: O(1) or sleeps
    pub fn write_guard(&self) -> KResult<crate::mount::MountWriteGuard> {
        crate::mount::mount_write_guard_pin(self.mount.clone())
    }

    /// Read policy from the retained attachment and backing superblock. # C: O(1)
    pub fn readonly(&self) -> bool {
        self.mount.as_ref().is_some_and(|pin| pin.mount().flags() & crate::mount::MNT_RDONLY != 0
            || pin.mount().sb().is_readonly())
    }

    /// Snapshot this attachment's ID mapping, including after detach. # C: O(1)
    pub fn idmap(&self) -> Arc<crate::idmap::Idmap> {
        self.mount.as_ref().map(|pin| pin.mount().idmap())
            .unwrap_or_else(|| Arc::new(crate::idmap::Idmap::identity()))
    }

    /// Advance within this mount without another mount reference per component. # C: O(1)
    pub(super) fn set_dentry(&mut self, dentry: Arc<Dentry>, inode: InodeRef) {
        dentry.inc_count();
        let previous = self.dentry.replace(dentry);
        self.inode = inode;
        self.last_component = None;
        if let Some(previous) = previous { crate::dcache::dput(previous); }
    }

    /// Borrow the logically retained dentry. # C: O(1)
    pub fn dentry(&self) -> &Arc<Dentry> { self.dentry.as_ref().expect("live path owns dentry") }

    /// Borrow the inode cached from this path's dentry. # C: O(1)
    pub fn inode(&self) -> &InodeRef { &self.inode }

    /// Retain this mount while selecting another dentry on it. # C: O(1)
    pub fn with_dentry(&self, dentry: Arc<Dentry>, inode: InodeRef, leaf: Option<String>) -> Self {
        Self::from_parts(self.mount.clone(), dentry, inode, leaf)
    }

    /// Rebind a snapshot to its copied namespace mount. # C: O(log N)
    pub fn with_mount_id(&self, id: u64) -> KResult<Self> {
        Self::new(id, self.dentry().clone(), self.inode.clone(), self.last_component.clone())
    }

    /// Retain each crossed mount before releasing its containing path. # C: O(mount depth)
    pub(super) fn follow_mounts(&mut self) -> KResult<()> {
        while self.dentry().is_mounted() {
            let Some(mount) = crate::mount::__lookup_mnt(self.mnt_id(), self.dentry()) else { break };
            let pin = MountPin::try_get(&mount).ok_or(VfsError::Estale)?;
            *self = pin.root_path()?;
        }
        Ok(())
    }

    /// Retire an umount lookup without resetting the mount's expiry mark. # C: O(1)
    pub fn put_no_expire(mut self) {
        if let Some(dentry) = self.dentry.take() { crate::dcache::dput(dentry); }
        if let Some(mount) = self.mount.take() { mount.put_no_expire(); }
    }

    /// Classify a parent lookup's final component. # C: O(1)
    pub fn last_type(&self) -> LastType {
        match self.last_component.as_deref() {
            None => LastType::Root, Some(".") => LastType::Dot,
            Some("..") => LastType::Dotdot, Some(_) => LastType::Norm,
        }
    }
}

impl Clone for VfsPath {
    fn clone(&self) -> Self {
        self.with_dentry(self.dentry().clone(), self.inode.clone(), self.last_component.clone())
    }
}

impl Drop for VfsPath {
    fn drop(&mut self) {
        if let Some(dentry) = self.dentry.take() { crate::dcache::dput(dentry); }
    }
}
