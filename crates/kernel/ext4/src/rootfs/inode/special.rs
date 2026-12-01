// Module manifest: inode_ops owns namespace and metadata operations,
// file_ops owns directory iteration and ioctls, and build instantiates the inode.
mod build;
mod file_ops;
mod inode_ops;

pub(crate) use build::build_stat_inode;

#[cfg(test)]
mod tests;
