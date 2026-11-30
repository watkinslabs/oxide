//! Final NT file-object deletion for `FILE_DELETE_ON_CLOSE`.

extern crate alloc;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, Ordering};

/// Deferred deletion attached to one NT file object, not one handle.
pub struct NtDeleteOnClose {
    dentry: Arc<vfs::Dentry>,
    victim: vfs::InodeRef,
    armed: AtomicBool,
}

impl NtDeleteOnClose {
    /// Prepare a final-close deletion for a regular file or empty directory.
    /// # C: O(1)
    pub fn new(file: &vfs::File, armed: bool) -> Option<Arc<Self>> {
        if !matches!(file.inode().file_type(), vfs::FileType::Regular | vfs::FileType::Directory) { return None; }
        file.dentry().parent()?;
        Some(Arc::new(Self { dentry: file.dentry().clone(), victim: file.inode().clone(), armed: AtomicBool::new(armed) }))
    }

    /// Change whether final object close removes the name. # C: O(1)
    pub fn set_armed(&self, armed: bool) { self.armed.store(armed, Ordering::Release); }

    /// Read the pending-delete state shared by duplicate handles. # C: O(1)
    pub fn is_armed(&self) -> bool { self.armed.load(Ordering::Acquire) }
}

impl Drop for NtDeleteOnClose {
    fn drop(&mut self) {
        if !self.is_armed() { return; }
        // A hard link to the same inode is a different name. Follow only the
        // opened dentry, retrying if it changed parents before we locked one.
        let dentry = &self.dentry;
        loop {
            let (Some(parent_dentry), name) = dentry.parent_and_name() else { return };
            let Some(parent) = parent_dentry.inode() else { return; };
            let _guard = parent.inode_lock();
            let (current_parent, current_name) = dentry.parent_and_name();
            if !current_parent.is_some_and(|p| Arc::ptr_eq(&parent_dentry, &p)) || name != current_name {
                continue;
            }
            if !dentry.is_hashed()
                || !dentry.inode().is_some_and(|i| Arc::ptr_eq(&i, &self.victim))
                || !parent_dentry.cached_child(&name).is_some_and(|c| Arc::ptr_eq(&c, dentry)) {
                return;
            }
            let result = if self.victim.file_type() == vfs::FileType::Directory {
                parent.rmdir_with_victim(&name, &self.victim)
            } else { parent.unlink_child_with_victim(&name, &self.victim) };
            if result.is_ok() { vfs::dcache::d_unlink(dentry); }
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct DeleteFs;
    impl vfs::FileSystemType for DeleteFs {
        fn name(&self) -> &str { "delete-test" }
        fn mount(&self, _src: Option<&str>, _opts: &str) -> vfs::KResult<alloc::sync::Arc<vfs::SuperBlock>> {
            Err(vfs::VfsError::Eperm)
        }
    }

    struct DeleteOps;
    impl vfs::InodeOps for DeleteOps {
        fn unlink(&self, _inode: &vfs::Inode, _name: &str) -> vfs::KResult<()> { Ok(()) }
    }

    fn test_sb() -> alloc::sync::Arc<vfs::SuperBlock> {
        vfs::SuperBlock::new(
            alloc::sync::Arc::new(DeleteFs),
            alloc::sync::Arc::new(vfs::SimpleSuperOps { magic: 1, block_size: 4096, options: alloc::string::String::new() }),
            1, 1, 4096, alloc::string::String::from("delete-test"), alloc::sync::Arc::new(()),
        )
    }

    fn test_root(sb: &alloc::sync::Arc<vfs::SuperBlock>) -> alloc::sync::Arc<vfs::Dentry> {
        let inode = vfs::InodeBuilder::new(
            1, vfs::mk_mode(vfs::FileType::Directory, 0o755),
            alloc::sync::Arc::new(DeleteOps), vfs::default_file_ops(),
        ).build();
        vfs::d_make_root(vfs::InodeHold::adopt(inode), sb)
    }

    #[test]
    fn pending_delete_state_is_shared_and_cancelable() {
        let parent_inode = vfs::make_static_file_inode(b"parent");
        let inode = vfs::make_static_file_inode(b"data");
        let parent = vfs::Dentry::new_root(parent_inode);
        let dentry = vfs::Dentry::new(Some(parent), alloc::string::String::from("data"), inode.clone());
        let file = vfs::File::new(inode, dentry, vfs::OpenFlags::O_RDONLY);
        let state = NtDeleteOnClose::new(file.as_ref(), false).unwrap();
        assert!(!state.is_armed());
        state.set_armed(true); assert!(state.is_armed());
        state.set_armed(false); assert!(!state.is_armed());
    }

    #[test]
    fn final_close_deletes_current_alias_after_rename() {
        let sb = test_sb();
        let root = test_root(&sb);
        let inode = vfs::make_static_file_inode(b"data");
        inode.bind_superblock(&sb);
        let old = vfs::d_add(&root, "old", vfs::InodeHold::adopt(inode.clone()));
        let file = vfs::File::new(inode, old, vfs::OpenFlags::O_RDONLY);
        let state = NtDeleteOnClose::new(file.as_ref(), true).unwrap();
        vfs::d_move(file.dentry(), &root, "current");
        drop(state);
        assert!(vfs::d_lookup(&root, "old").and_then(|d| d.inode()).is_none());
        assert!(vfs::d_lookup(&root, "current").and_then(|d| d.inode()).is_none(), "final close removes renamed alias");
    }

    #[test]
    fn final_close_keeps_another_hard_link() {
        let sb = test_sb();
        let root = test_root(&sb);
        let inode = vfs::make_static_file_inode(b"victim");
        inode.bind_superblock(&sb);
        let sibling = vfs::d_add(&root, "sibling", vfs::InodeHold::adopt(inode.clone()));
        let opened = vfs::d_add(&root, "opened", vfs::InodeHold::acquire(&inode));
        let file = vfs::File::new(inode, opened, vfs::OpenFlags::O_RDONLY);
        let state = NtDeleteOnClose::new(file.as_ref(), true).unwrap();
        vfs::d_move(file.dentry(), &root, "new-name");
        drop(state);
        assert!(sibling.inode().is_some());
        assert!(vfs::d_lookup(&root, "new-name").and_then(|d| d.inode()).is_none());
    }

    #[test]
    fn final_close_does_not_remove_replacement_inode() {
        let sb = test_sb();
        let root = test_root(&sb);
        let victim = vfs::make_static_file_inode(b"victim");
        victim.bind_superblock(&sb);
        let old = vfs::d_add(&root, "old", vfs::InodeHold::adopt(victim.clone()));
        let file = vfs::File::new(victim, old, vfs::OpenFlags::O_RDONLY);
        let state = NtDeleteOnClose::new(file.as_ref(), true).unwrap();
        vfs::d_move(file.dentry(), &root, "current");
        let current = vfs::d_lookup(&root, "current").unwrap();
        vfs::dcache::d_unlink(&current);
        let replacement = vfs::make_static_file_inode(b"replacement");
        replacement.bind_superblock(&sb);
        vfs::d_add(&root, "current", vfs::InodeHold::adopt(replacement.clone()));
        drop(state);
        assert!(vfs::d_lookup(&root, "current").is_some(), "replacement inode remains named");
        assert!(vfs::d_find_hashed_alias(&replacement).is_some());
    }
}
