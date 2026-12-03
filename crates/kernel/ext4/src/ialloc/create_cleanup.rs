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

    /// Reclaim the allocated inode and report whether final inode deletion
    /// released its quota charge. An uninitialized slot has no persisted
    /// quota identity, so its caller still owns the precharge rollback.
    fn cleanup(&self) -> Result<bool, MountError> {
        let unanchored = |error| self.mount.filesystem_error(error,
            crate::mount::ErrorPhase::Cleanup, crate::mount::ErrorDisposition::Abort);
        if !self.initialized {
            self.mount.free_inode_typed(self.ino, self.directory).map_err(unanchored)?;
            return Ok(false);
        }
        let off = self.mount.inode_byte_offset(self.ino).map_err(unanchored)?;
        self.mount.orphan_add_with_metadata(self.ino,
            &[(off, self.mount.sb.inode_size as usize)], |_, bytes| {
                bytes[0x1a..0x1c].fill(0);
                let flags = u32::from_le_bytes(bytes[0x20..0x24].try_into().unwrap());
                if flags & crate::inode::flags::EXT4_EA_INODE_FL != 0 {
                    Mount::set_ea_inode_refcount(bytes, 0);
                }
                crate::csum::stamp_inode_csum(&self.mount.sb, self.ino, bytes);
                Ok(())
            }).map_err(unanchored)?;
        self.mount.free_orphan_inode(self.ino).map_err(|error| {
            if self.mount.has_data_journal() { error } else { unanchored(error) }
        })?;
        Ok(true)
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
            if !owner.cleanup()? { cleaned()?; }
        }
        result
    }
}
