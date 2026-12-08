//! Reads, writes and directory iteration on a merged object.
//!
//! A READ goes to whichever layer holds the data — which for a metadata-only
//! object is not the layer holding its metadata. A WRITE cannot: it has to go
//! to the writable layer, so the object and its data are brought there first.
//! That is the whole of the copy-on-write behaviour, and it is why opening a
//! container image read-only copies nothing at all.
//!
//! A MAPPING is the real object's: the overlay names the open backing file a
//! mapping maps, so faults reach that object's own page cache.

extern crate alloc;

use alloc::string::String;

use vfs::file_ops::{DirContext, FileOps};
use vfs::types::FileType;
use vfs::{Dentry, File, Inode, InodeHold, KResult, OpenFlags, VfsError};

use crate::readdir;

use super::node::{ovl_of, refresh};
use super::ops::{copy_up_chain, real_of, OvlOps};

impl FileOps for OvlOps {
    /// A mapping is made of the real object's pages: its faults reach that
    /// object's own page cache, and every mapper of the object shares them.
    /// A description open for writing is copied up first, as an open for
    /// writing is, so a shared write never lands in a lower layer.
    /// # Ctx: process # Sleeps: y # C: O(1); copy-up O(file)
    fn mmap_backing_file(&self, file: &File) -> KResult<Option<vfs::FileRef>> {
        let write = file.f_mode().contains(vfs::Fmode::WRITE);
        if write { super::ops::copy_up_with_data(file.inode()).map_err(super::ops::err)?; }
        let real = real_of(file.inode(), true).ok_or(VfsError::Eio)?;
        let flags = if write { OpenFlags::O_RDWR } else { OpenFlags::O_RDONLY };
        Ok(Some(backing_file(real, flags, file.file_cred().clone())))
    }

    fn supports_remap_file_range(&self) -> bool { true }

    fn remap_file_range(&self, src: &File, src_off: u64, dst: &File, dst_off: u64,
                        len: u64, flags: u32) -> KResult<u64> {
        const REMAP_FILE_DEDUP: u32 = 1;
        const REMAP_FILE_CAN_SHORTEN: u32 = 2;
        if flags & !(REMAP_FILE_DEDUP | REMAP_FILE_CAN_SHORTEN) != 0 {
            return Err(VfsError::Einval);
        }
        if flags & REMAP_FILE_DEDUP == 0 {
            super::ops::copy_up_with_data(dst.inode()).map_err(super::ops::err)?;
        } else if ovl_of(dst.inode()).is_none_or(|o| o.entry().upper.is_none())
            || ovl_of(src.inode()).is_none_or(|o| o.entry().upper.is_none()) {
            return Err(VfsError::Eperm);
        }
        let source = real_of(src.inode(), true).ok_or(VfsError::Eio)?;
        let target = real_of(dst.inode(), false).ok_or(VfsError::Erofs)?;
        let source_file = backing_file(source, OpenFlags::O_RDONLY, vfs::FileCred::root());
        let target_file = backing_file(target, OpenFlags::O_RDWR, vfs::FileCred::root());
        source_file.remap_file_range(src_off, &target_file, dst_off, len, flags)
    }

    fn read(&self, inode: &Inode, off: u64, buf: &mut [u8]) -> KResult<usize> {
        real_of(inode, true).ok_or(VfsError::Eio)?.read(off, buf)
    }

    fn write(&self, inode: &Inode, off: u64, buf: &[u8]) -> KResult<usize> {
        // Bringing the DATA up, not just the metadata: a metadata-only object
        // written in place would keep the lower contents for every byte the
        // write did not touch.
        copy_up_chain(inode).map_err(super::ops::err)?;
        let ovl = ovl_of(inode).ok_or(VfsError::Eio)?;
        let mut e = ovl.entry();
        if e.metacopy {
            crate::copyup::copy_up_data(&ovl.stack, &mut e).map_err(super::ops::err)?;
            ovl.set_entry(e);
        }
        let real = ovl.entry().upper.ok_or(VfsError::Erofs)?;
        let n = real.write(off, buf)?;
        refresh(inode);
        Ok(n)
    }

    fn iterate(&self, inode: &Inode, ctx: &mut DirContext) -> KResult<()> {
        let ovl = ovl_of(inode).ok_or(VfsError::Enotdir)?;
        if inode.file_type() != FileType::Directory { return Err(VfsError::Enotdir); }
        let list = readdir::merged(&ovl.stack, &ovl.entry()).map_err(super::ops::err)?;
        // The list is built whole and then emitted by position, so a caller
        // resuming from an offset resumes at the same name it left off at.
        for (i, e) in readdir::visible(&list).enumerate() {
            let pos = i as u64;
            if pos < ctx.pos { continue; }
            if !ctx.emit_dt(&e.name, e.ino, e.dtype, pos + 1) { break; }
        }
        Ok(())
    }

    fn fsync(&self, file: &vfs::file::File, datasync: bool) -> KResult<()> {
        // Only the writable layer can hold anything unwritten; a lower layer
        // is read-only for the whole life of the mount.
        let inode = file.inode();
        let Some(ovl) = ovl_of(inode) else { return Ok(()) };
        if !ovl.stack.config.should_sync() { return Ok(()); }
        let _ = datasync;
        Ok(())
    }
}

/// An open description of a real object, for an operation the overlay hands
/// to it (Linux `backing_file_open`), under the credentials `cred`. # C: O(1)
fn backing_file(inode: InodeHold, flags: OpenFlags, cred: vfs::FileCred) -> vfs::FileRef {
    File::new_anonymous(inode.inode().clone(), Dentry::new(None, String::new(), inode.inode().clone()), flags, cred)
}
