// Module manifest: inode_ops and file_ops implement the VFS interfaces,
// mapping owns page-cache operations, build instantiates the inode, limits
// owns extent-vs-bitmap size admission, and sync_file implements fsync and
// mount error translation.
mod build;
mod file_ops;
mod inode_ops;
pub(crate) mod limits;
mod mapping;
mod sync_file;

pub(crate) use build::build_file_inode;
pub(crate) use sync_file::{ext4_sync_file, fs_err, vfs_error_from_dir_entry, vfs_error_from_mount};

#[cfg(test)]
#[path = "regular_tests.rs"]
mod tests;
