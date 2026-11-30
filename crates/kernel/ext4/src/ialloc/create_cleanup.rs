//! A create owns its allocated inode until namespace/orphan publication.
use crate::{Mount, MountError};

pub(super) struct NewInode<'a> {
    mount: &'a Mount,
    pub(super) ino: u32,
    directory: bool,
    initialized: bool,
    published: bool,
}

impl NewInode<'_> {
    pub(super) fn initialized(&mut self) { self.initialized = true; }
    pub(super) fn published(&mut self) { self.published = true; }

    fn cleanup(&self) -> Result<(), MountError> {
        if !self.initialized { return self.mount.free_inode_typed(self.ino, self.directory); }
        let (mut bytes, _) = self.mount.read_inode_bytes(self.ino)?;
        bytes[0x1a..0x1c].copy_from_slice(&0u16.to_le_bytes());
        self.mount.write_inode_bytes(self.ino, &bytes)?;
        self.mount.orphan_add(self.ino)?;
        self.mount.free_orphan_inode(self.ino)
    }
}

impl Mount {
    /// Own a new inode until its caller publishes a name or orphan reference.
    /// Cleanup mutates only this inode through the existing deletion owner.
    /// # C: allocation + F; O(owned blocks) on preparation error
    pub(super) fn with_new_inode<R>(&self, hint: u32, directory: bool,
        f: impl FnOnce(&mut NewInode<'_>) -> Result<R, MountError>) -> Result<R, MountError>
    {
        let ino = self.alloc_inode_typed_in_transaction(hint, directory)?;
        let mut owner = NewInode { mount: self, ino, directory, initialized: false, published: false };
        let result = f(&mut owner);
        if result.is_err() && !owner.published { owner.cleanup()?; }
        result
    }
}
