//! Module manifest. Inode table reads, extent-tree lookup and logical file
//! block I/O implement the mount's block access methods.

mod extent;
mod file;
mod inode;
