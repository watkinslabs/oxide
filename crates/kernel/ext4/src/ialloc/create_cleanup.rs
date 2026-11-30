//! A create owns its allocated inode until namespace/orphan publication.
use crate::{Mount, MountError};

pub(crate) struct NewInode<'a> {
    mount: &'a Mount,
    pub(crate) ino: u32,
    directory: bool,
    initialized: bool,
    published: bool,
}

impl NewInode<'_> {
    pub(crate) fn initialized(&mut self) { self.initialized = true; }
    pub(crate) fn published(&mut self) { self.published = true; }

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

    /// Notify an existing charge owner only when allocation never existed or
    /// unpublished allocation cleanup has completed. A retained recovery
    /// inode keeps its charge. # C: allocation + F + optional cleanup
    pub(crate) fn with_new_inode_cleanup<R>(&self, hint: u32, directory: bool,
        f: impl FnOnce(&mut NewInode<'_>) -> Result<R, MountError>,
        charge: impl FnOnce() -> Result<(), MountError>, cleaned: impl FnOnce() -> Result<(), MountError>) -> Result<R, MountError>
    {
        charge()?;
        let ino = match self.alloc_inode_typed_in_transaction(hint, directory) {
            Ok(ino) => ino,
            Err(error) => { cleaned()?; return Err(error); }
        };
        let mut owner = NewInode { mount: self, ino, directory, initialized: false, published: false };
        let result = f(&mut owner);
        if result.is_err() && !owner.published {
            owner.cleanup()?;
            cleaned()?;
        }
        result
    }
}
