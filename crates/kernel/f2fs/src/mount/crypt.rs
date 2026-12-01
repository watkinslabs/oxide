//! F2FS storage callbacks behind common fscrypt policy and ioctl ownership.

use alloc::sync::Weak;
use alloc::vec::Vec;

use vfs::{FscryptFacts, FscryptOperations, Inode, KResult, SuperBlock, VfsError};

use super::{errno_to_vfs, node::F2fsNode, F2fs};

pub(super) struct F2fsCryptOps { fs: Weak<F2fs> }

impl F2fsCryptOps {
    pub(super) fn new(fs: Weak<F2fs>) -> Self { Self { fs } }

    fn node<'a>(&self, inode: &'a Inode) -> KResult<&'a F2fsNode> {
        let node = inode.private::<F2fsNode>().ok_or(VfsError::Exdev)?;
        let fs = self.fs.upgrade().ok_or(VfsError::Enodev)?;
        if !alloc::sync::Arc::ptr_eq(&node.fs, &fs) { return Err(VfsError::Exdev); }
        Ok(node)
    }
}

impl FscryptOperations for F2fsCryptOps {
    fn enabled(&self, _sb: &SuperBlock) -> bool {
        self.fs.upgrade().is_some_and(|fs|
            crate::features::has_encrypt(fs.volume.lock().super_block().feature))
    }

    fn get_context(&self, inode: &Inode) -> KResult<Vec<u8>> {
        let node = self.node(inode)?;
        let volume = node.fs.volume.lock();
        let raw = volume.crypt_context_raw(&node.live()?, node.ino).map_err(errno_to_vfs)?;
        raw.ok_or(VfsError::Enodata)
    }

    fn set_context(&self, inode: &Inode, context: &[u8]) -> KResult<()> {
        let node = self.node(inode)?;
        let now = super::write::now();
        node.fs.volume_now().crypt_set_context(node.ino, context, now).map_err(errno_to_vfs)?;
        inode.set_i_flags(inode.i_flags() | vfs::inode::S_ENCRYPTED);
        inode.set_times(None, None, vfs::Timespec64 { sec: now.0 as i64, nsec: now.1 })?;
        Ok(())
    }

    fn empty_dir(&self, inode: &Inode) -> KResult<bool> {
        let node = self.node(inode)?;
        let volume = node.fs.volume.lock();
        volume.dir_is_empty(&node.live()?, node.ino).map_err(errno_to_vfs)
    }

    fn facts(&self, inode: &Inode) -> KResult<FscryptFacts> {
        let node = self.node(inode)?;
        let volume = node.fs.volume.lock();
        let raw = volume.crypt_fs_facts(&node.live()?);
        Ok(FscryptFacts { max_file_bytes: raw.max_file_bytes, blkbits: raw.blkbits,
            max_name_len: raw.max_name_len, stable_inodes: raw.stable_inodes,
            inodes_32bit: raw.inodes_32bit, subblock_data_units: raw.subblock_data_units })
    }

    fn get_pwsalt(&self, inode: &Inode) -> KResult<Option<[u8; 16]>> {
        let node = self.node(inode)?;
        Ok(node.fs.volume.lock().crypt_pwsalt())
    }

    fn set_pwsalt(&self, inode: &Inode, fresh: [u8; 16]) -> KResult<[u8; 16]> {
        let node = self.node(inode)?;
        node.fs.volume.lock().crypt_initialize_pwsalt(fresh).map_err(errno_to_vfs)
    }

    fn derive_sw_secret(&self, inode: &Inode, wrapped: &[u8]) -> KResult<Vec<u8>> {
        let node = self.node(inode)?;
        if !node.fs.volume.lock().options().inlinecrypt { return Err(VfsError::Eopnotsupp); }
        let dev = node.fs.devs.first().ok_or(VfsError::Enodev)?;
        block::crypto::derive_sw_secret(dev.as_ref(), wrapped).map(|secret| secret.to_vec())
            .map_err(|error| VfsError::from_posix_errno(error as i32))
    }
}
