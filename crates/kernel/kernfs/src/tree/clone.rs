// Per-mount-namespace deep clone of a pseudo-fs tree (`unshare(CLONE_NEWNS)`).
// Split out of `tree.rs` at the 500-line cutoff; this file owns the single
// question "what does a namespace copy share, and what does it duplicate".

use alloc::sync::{Arc, Weak};

use sync::Spinlock;
use vfs::{FileType, InodeBuilder, InodeRef};

use super::{KernfsClass, PseudoDir, PseudoEntry, TreeBinding};

impl PseudoDir {
    /// Independent copy of a device-node leaf inode for a fresh mount namespace:
    /// same behaviour (i_op/i_fop/i_private/rdev — identical device + routing
    /// ino) but its OWN mutable owner/mode so per-namespace chmod/chown does not
    /// leak. # C: O(1)
    fn clone_device_leaf(leaf: &InodeRef) -> vfs::InodeHold {
        let inode = InodeBuilder::new(
            leaf.ino(),
            leaf.i_mode() as u32,
            Arc::clone(leaf.i_op()),
            Arc::clone(leaf.i_fop()),
        )
        .rdev(leaf.rdev())
        .fsid(leaf.fsid())
        .private(Arc::clone(leaf.i_private()))
        .build();
        let _ = inode.set_owner(leaf.uid().unwrap_or(0), leaf.gid().unwrap_or(0));
        // Preserve the public-device (perm-immutable) mark so a per-namespace
        // copy of /dev/null etc. keeps its universal-access invariant too.
        if leaf.is_public_device() { inode.mark_public_device(); }
        vfs::InodeHold::adopt(inode)
    }

    /// Recursive namespace copy. The clone keeps the owning filesystem's
    /// `dir_iops` default, so a private `/dev` publishes the same inode-op
    /// surface — including `fileattr` — as the tree it was cloned from.
    /// # C: O(N nodes)
    pub fn deep_clone(&self) -> Arc<PseudoDir> {
        let binding = Arc::new(Spinlock::new(self.binding.lock().clone()));
        self.clone_with_binding(&binding)
    }

    fn clone_with_binding(&self, binding: &Arc<Spinlock<TreeBinding, KernfsClass>>) -> Arc<PseudoDir> {
        let mut children = self.children.lock().clone();
        for entry in children.values_mut() {
            match entry {
                PseudoEntry::Dir(dir) => *dir = dir.clone_with_binding(binding),
                // Device-node owner and mode are mutable per private namespace.
                PseudoEntry::Leaf(inode) if matches!(inode.file_type(), FileType::CharDev | FileType::BlockDev) => {
                    *inode = Arc::clone(&Self::clone_device_leaf(inode));
                }
                PseudoEntry::Leaf(_) => {}
            }
        }
        Arc::new(PseudoDir {
            ino: self.ino,
            path: self.path.clone(),
            fsid: self.fsid,
            binding: Arc::clone(binding),
            children: Spinlock::new(children),
            bootstrap_inode: Spinlock::new((0, Weak::new())),
            hooks: Spinlock::new(self.hooks.lock().clone()),
            fs_private: Spinlock::new(self.fs_private.lock().clone()),
            // The copy inherits the owner/mode the source carries: a mount
            // namespace's private view of a tree starts as what it saw, not as
            // a fresh default that would silently undo a mount option.
            attr: Spinlock::new(*self.attr.lock()),
            dir_iops: Arc::clone(&self.dir_iops),
            dir_xattrs: self.dir_xattrs,
        })
    }
}
