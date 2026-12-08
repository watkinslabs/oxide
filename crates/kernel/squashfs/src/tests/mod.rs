//! Manifest for the volume-level tests: mounting a fixture built by
//! [`crate::test_image`] and driving the real [`crate::volume::Volume`]
//! against it, end to end.
//!
//! - `mount`:    superblock/geometry refusals surfaced through `mount_with`.
//! - `lookup`:   name resolution, sorted-listing early exit, `ENOENT`.
//! - `meta`:     the shared metadata block cache, and lock-free parallel lookup.
//! - `readfile`: whole/partial/sparse reads, and symlink targets.
//! - `pages`:    a regular file's page cache and address space.
//! - `vfs_adapter`: the VFS-facing mount, its root inode and its operations.

mod lookup;
mod meta;
mod mount;
mod pages;
mod readfile;
mod vfs_adapter;
