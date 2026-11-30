#![cfg(target_os = "oxide-kernel")]

use alloc::sync::Arc;
use core::sync::atomic::Ordering;
use sync::{Spinlock, TaskList as LockClass};
use vfs::{FileType, InodeBuilder, default_file_ops, default_inode_ops, mk_mode};

use super::registry::NEXT_FSCTX_INO;

pub struct MountObjectInode {
    pub detached_tree: Spinlock<Option<vfs::mount::DetachedMountTree>, LockClass>,
}

impl MountObjectInode {
    /// Build an open_tree clone object owning one detached mount tree. # C: O(1)
    pub fn new_clone_tree(tree: vfs::mount::DetachedMountTree) -> vfs::InodeHold {
        let ino = NEXT_FSCTX_INO.fetch_add(1, Ordering::Relaxed);
        vfs::InodeHold::adopt(InodeBuilder::new(ino, mk_mode(FileType::Regular, 0o600), default_inode_ops(), default_file_ops())
            .private(Arc::new(Self { detached_tree: Spinlock::new(Some(tree)) }))
            .build())
    }
}
