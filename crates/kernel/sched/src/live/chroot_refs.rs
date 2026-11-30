//! Update task root and cwd after VFS commits a pivot of the named mounts.

use vfs::VfsPath;

/// Repoint only the paths that identify the displaced root. Both mount
/// references are held by the VFS caller throughout the registry walk.
/// # C: O(N_tasks)
pub fn chroot_fs_refs(old_root: &VfsPath, new_root: &VfsPath) {
    for task in crate::registry::snapshot() {
        task.repoint_fs_old_root(old_root, new_root);
    }
}
