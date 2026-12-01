#![no_std]

//! VFS storage adapter for common fscrypt state.

#[path = "ioctl.rs"]
pub mod ioctl;

extern crate alloc;

use alloc::sync::{Arc, Weak};

/// Weak canonical-inode owner registered with the common keyring.
struct InodeOwner {
    inode: Weak<vfs::Inode>,
}

impl fscrypt::InfoOwner for InodeOwner {
    fn identity(&self) -> usize { self.inode.as_ptr() as usize }
    fn get(&self) -> Option<Arc<fscrypt::Info>> {
        self.inode.upgrade()?.crypt_info_as::<fscrypt::Info>()
    }
    fn install(&self, info: Arc<fscrypt::Info>) -> Option<Arc<fscrypt::Info>> {
        self.inode.upgrade()?.install_crypt_info(info)
    }
    fn clear(&self) {
        if let Some(inode) = self.inode.upgrade() { inode.clear_crypt_info(); }
    }
    fn evict_dentries(&self) {
        let Some(inode) = self.inode.upgrade() else { return; };
        let hold = vfs::InodeHold::acquire(&inode);
        if inode.file_type() == vfs::FileType::Directory {
            if let Some(sb) = inode.i_sb() {
                if let Some(alias) = sb.i_aliases(inode.ino()).into_iter().next() {
                    vfs::dcache::shrink_dcache_parent(&alias);
                }
            }
        }
        vfs::dcache::d_prune_aliases(&inode);
        drop(hold);
    }
}

/// Bind common fscrypt operations to a canonical VFS inode. # C: O(1)
pub fn inode_owner(inode: &Arc<vfs::Inode>) -> Arc<dyn fscrypt::InfoOwner> {
    Arc::new(InodeOwner { inode: Arc::downgrade(inode) })
}

/// Resolve an inode from the superblock cache and bind its one crypto slot.
/// # C: O(log inodes)
pub fn owner_by_ino(sb: &vfs::SuperBlock, ino: u64) -> Option<Arc<dyn fscrypt::InfoOwner>> {
    sb.ilookup(ino).map(|inode| inode_owner(&inode))
}

/// Install the mounted filesystem's one common keyring. # C: O(1)
pub fn install_keyring(sb: &vfs::SuperBlock, keys: Arc<fscrypt::Keyring>) -> vfs::KResult<()> {
    sb.install_master_keys(keys).map(|_| ()).ok_or(vfs::VfsError::Eio)
}

/// Typed snapshot of the mounted filesystem's common keyring. # C: O(1)
pub fn keyring(sb: &vfs::SuperBlock) -> Option<Arc<fscrypt::Keyring>> {
    sb.master_keys_as::<fscrypt::Keyring>()
}

/// Whether final inode put must evict a clean inode whose key was removed.
/// # C: O(1)
pub fn drop_inode(inode: &vfs::Inode) -> bool {
    if inode.i_state() & vfs::I_DIRTY_ALL != 0 { return false; }
    inode.crypt_info_as::<fscrypt::Info>()
        .is_some_and(|info| info.master_key_removed())
}

/// Detach an inode already entering final VFS eviction from its master key.
/// # C: O(keys + attached inodes)
pub fn forget_inode(inode: &vfs::Inode) {
    if let Some(sb) = inode.i_sb() {
        if let Some(keys) = keyring(&sb) {
            keys.forget_identity(inode as *const vfs::Inode as usize);
        }
    }
    inode.clear_crypt_info();
}
