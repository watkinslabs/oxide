// Module manifest: inode_ops owns namespace and metadata operations,
// file_ops owns directory iteration and ioctls, symlink owns target create/read,
// and build instantiates the inode.
mod build;
mod file_ops;
mod inode_ops;
mod symlink;

pub(crate) use build::build_stat_inode;

#[cfg(test)]
mod tests;
