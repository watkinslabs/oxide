//! NT delete disposition of one file object and the removal it makes.
//!
//! The disposition is the object's (shared by its duplicated handles): a
//! delete request, its POSIX-semantics form, and the `FILE_DELETE_ON_CLOSE`
//! open option, which a disposition keeps unless it carries
//! `FILE_DISPOSITION_ON_CLOSE`. When the object goes, a POSIX delete
//! removes the opened name at once; any other delete is deferred to the
//! inode's last NT close (`vfs::WindowsCloseContext`), so another open keeps
//! the file named.

extern crate alloc;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

/// `FILE_DISPOSITION_DELETE`.
pub const FILE_DISPOSITION_DELETE: u32 = 0x0000_0001;
/// `FILE_DISPOSITION_POSIX_SEMANTICS`: remove the name at this close.
pub const FILE_DISPOSITION_POSIX_SEMANTICS: u32 = 0x0000_0002;
/// `FILE_DISPOSITION_ON_CLOSE`: the request replaces the open option.
pub const FILE_DISPOSITION_ON_CLOSE: u32 = 0x0000_0008;
/// `FILE_DISPOSITION_IGNORE_READONLY_ATTRIBUTE`.
pub const FILE_DISPOSITION_IGNORE_READONLY_ATTRIBUTE: u32 = 0x0000_0010;

/// Delete disposition attached to one NT file object, not one handle.
pub struct NtDeleteOnClose {
    dentry: Arc<vfs::Dentry>,
    victim: vfs::InodeRef,
    /// `FILE_DISPOSITION_DELETE | FILE_DISPOSITION_POSIX_SEMANTICS` in force.
    flags: AtomicU32,
    /// The open carried `FILE_DELETE_ON_CLOSE` and no disposition cleared it.
    on_close: AtomicBool,
}

impl NtDeleteOnClose {
    /// Prepare the disposition of a regular file or directory open; `armed`
    /// is the `FILE_DELETE_ON_CLOSE` open option. # C: O(1)
    pub fn new(file: &vfs::File, armed: bool) -> Option<Arc<Self>> {
        if !matches!(file.inode().file_type(), vfs::FileType::Regular | vfs::FileType::Directory) { return None; }
        file.dentry().parent()?;
        Some(Arc::new(Self { dentry: file.dentry().clone(), victim: file.inode().clone(),
            flags: AtomicU32::new(if armed { FILE_DISPOSITION_DELETE } else { 0 }), on_close: AtomicBool::new(armed) }))
    }

    /// Apply a disposition request: its delete and POSIX bits, plus the
    /// open option unless the request names `FILE_DISPOSITION_ON_CLOSE`. # C: O(1)
    pub fn set_disposition(&self, flags: u32) {
        if flags & FILE_DISPOSITION_ON_CLOSE != 0 { self.on_close.store(false, Ordering::Release); }
        let option = if self.on_close.load(Ordering::Acquire) { FILE_DISPOSITION_DELETE } else { 0 };
        self.flags.store((flags & (FILE_DISPOSITION_DELETE | FILE_DISPOSITION_POSIX_SEMANTICS)) | option, Ordering::Release);
    }

    /// Change whether the object's end removes the name, as the open option
    /// would. # C: O(1)
    pub fn set_armed(&self, armed: bool) {
        self.on_close.store(armed, Ordering::Release);
        self.flags.store(if armed { FILE_DISPOSITION_DELETE } else { 0 }, Ordering::Release);
    }

    /// Whether the object's end removes the name. # C: O(1)
    pub fn is_armed(&self) -> bool { self.flags.load(Ordering::Acquire) & FILE_DISPOSITION_DELETE != 0 }
}

impl Drop for NtDeleteOnClose {
    fn drop(&mut self) {
        let flags = self.flags.load(Ordering::Acquire);
        if flags & FILE_DISPOSITION_DELETE == 0 { return; }
        let (dentry, victim) = (Arc::clone(&self.dentry), self.victim.clone());
        if flags & FILE_DISPOSITION_POSIX_SEMANTICS != 0 { remove_opened_name(&dentry, &victim); return; }
        self.victim.windows_close_context().defer(alloc::boxed::Box::new(move || remove_opened_name(&dentry, &victim)));
    }
}

/// Remove the name `dentry` gives `victim`, if it still does: a hard link to
/// the same inode is a different name, and a rename moved the opened one.
/// # C: O(depth)
fn remove_opened_name(dentry: &Arc<vfs::Dentry>, victim: &vfs::InodeRef) {
    loop {
        let (Some(parent_dentry), name) = dentry.parent_and_name() else { return };
        let Some(parent) = parent_dentry.inode() else { return; };
        let _guard = parent.inode_lock();
        let (current_parent, current_name) = dentry.parent_and_name();
        if !current_parent.is_some_and(|p| Arc::ptr_eq(&parent_dentry, &p)) || name != current_name {
            continue;
        }
        if !dentry.is_hashed()
            || !dentry.inode().is_some_and(|i| Arc::ptr_eq(&i, victim))
            || !parent_dentry.cached_child(&name).is_some_and(|c| Arc::ptr_eq(&c, dentry)) {
            return;
        }
        // A Windows case-insensitive walk may cache the queried spelling on
        // the dentry even when the filesystem stores a different spelling.
        // Namespace mutation belongs to the filesystem, so give it the
        // stored name rather than asking a case-sensitive backend to remove
        // the alias (for example, `Remove me` vs. `Remove Me`).
        let stored = vfs::namei::stored_name_casefold(&parent, &name)
            .unwrap_or_else(|| name.clone());
        let directory = victim.file_type() == vfs::FileType::Directory;
        let result = if directory { parent.rmdir_with_victim(&stored, victim) } else { parent.unlink_child_with_victim(&stored, victim) };
        if result.is_err() { return; }
        vfs::dcache::d_unlink(dentry);
        drop(_guard);
        // The removal is reported as an unlink(2) reports it, outside the
        // directory lock.
        vfs::fire_dirent_delete(&parent, &name, directory);
        return;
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

    /// A delete on one open waits for the inode's other NT open; a POSIX
    /// delete does not.
    #[test]
    fn a_delete_waits_for_the_inodes_last_open() {
        let sb = test_sb();
        let root = test_root(&sb);
        let inode = vfs::make_static_file_inode(b"shared");
        inode.bind_superblock(&sb);
        let named = vfs::d_add(&root, "shared", vfs::InodeHold::adopt(inode.clone()));
        let file = vfs::File::new(inode.clone(), named, vfs::OpenFlags::O_RDONLY);
        let (mine, theirs) = (crate::nt_object::NtFileOpen::new(inode.clone()), crate::nt_object::NtFileOpen::new(inode.clone()));
        let state = NtDeleteOnClose::new(file.as_ref(), false).unwrap();
        state.set_disposition(FILE_DISPOSITION_DELETE);
        drop(state);
        drop(mine);
        assert!(vfs::d_lookup(&root, "shared").and_then(|d| d.inode()).is_some(), "another open keeps the name");
        drop(theirs);
        assert!(vfs::d_lookup(&root, "shared").and_then(|d| d.inode()).is_none(), "the last open removes it");
        let posix = vfs::make_static_file_inode(b"posix");
        posix.bind_superblock(&sb);
        let named = vfs::d_add(&root, "posix", vfs::InodeHold::adopt(posix.clone()));
        let file = vfs::File::new(posix.clone(), named, vfs::OpenFlags::O_RDONLY);
        let _other = crate::nt_object::NtFileOpen::new(posix.clone());
        let state = NtDeleteOnClose::new(file.as_ref(), false).unwrap();
        state.set_disposition(FILE_DISPOSITION_DELETE | FILE_DISPOSITION_POSIX_SEMANTICS);
        drop(state);
        assert!(vfs::d_lookup(&root, "posix").and_then(|d| d.inode()).is_none(), "POSIX semantics remove at once");
    }

    /// The open option survives a disposition without `ON_CLOSE` and is
    /// cleared by one with it.
    #[test]
    fn the_open_option_needs_on_close_to_clear() {
        let inode = vfs::make_static_file_inode(b"opt");
        let parent = vfs::Dentry::new_root(vfs::make_static_file_inode(b"dir"));
        let dentry = vfs::Dentry::new(Some(parent), alloc::string::String::from("opt"), inode.clone());
        let file = vfs::File::new(inode, dentry, vfs::OpenFlags::O_RDONLY);
        let state = NtDeleteOnClose::new(file.as_ref(), true).unwrap();
        state.set_disposition(0);
        assert!(state.is_armed(), "FILE_DELETE_ON_CLOSE outlives a plain disposition");
        state.set_disposition(FILE_DISPOSITION_ON_CLOSE);
        assert!(!state.is_armed());
        state.set_armed(false);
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
