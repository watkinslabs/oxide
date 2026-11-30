use alloc::sync::Arc;

/// Supplies one logical inode reference for each device-node publication.
pub type NodeFactory = Arc<dyn Fn() -> vfs::InodeHold + Send + Sync>;
