// File-data RW path: append, sparse allocation, write, and truncate.
// Allocation inserts extents in logical-block order, grows adjacent physical
// runs when possible, and splits inline/external extent nodes instead of
// relying on append-only metadata layout.
//
// Module manifest:
// - append: public append entry points and top-level logical block insertion.
// - insert: recursive extent-tree insertion and inline-root growth.
// - records: extent/index vector parsing, writing, sorting, splitting helpers.
// - inode_io: raw inode byte I/O, extent-block writes, and block-group helpers.
// - meta: on-disk mode/owner/timestamp writeback (the ext4 half of setattr).
// - collect: extent leaf collection for SEEK_HOLE/SEEK_DATA.
// - convert: unwritten -> written conversion on the write path (split vs zero).
// - write: random writes, fallocate, and direct inode size updates.
// - prealloc: Linux-shaped regular-file reservation sizing.
// - limits: bounded writeback-cluster sizing shared with the frame cache.
// - truncate: size/edge handling through the common range publication owner.
// - nlink: link-count mutation helper.
// - punch: touched-path range planning, publication and physical retirement.
// - shift: fallocate COLLAPSE_RANGE / INSERT_RANGE logical-block re-indexing.

mod append;
pub(crate) mod boot_swap;
mod credits;
mod collect;
pub(crate) mod delalloc;
mod convert;
mod inode_io;
mod inode_publish;
pub(crate) mod meta;
mod insert;
mod nlink;
mod punch;
pub(crate) use punch::punch_end;
mod records;
mod shift;
mod replay;
pub(crate) use replay::LoggedExtent;
mod zero;
pub(crate) use zero::ZeroedBytes;
mod truncate;
mod write;
mod prealloc;
mod limits;
mod legacy;

pub(crate) use limits::DATA_WRITE_CLUSTER_BYTES;
pub(crate) use collect::PhysRun;

pub(crate) use crate::inode::EXT4_MAX_EXTENT_DEPTH;

/// Cap per ext4 spec: an extent's `ee_len` is 16 bits, but the
/// top bit signals "uninitialized"; usable max is 0x8000.
pub const EXTENT_LEN_MAX: u16 = 0x8000;

struct ExtentInsertResult {
    first_block: u32,
    split: Option<crate::inode::ExtentIdx>,
    extra_meta_sectors: u64,
    allocated_meta_blocks: alloc::vec::Vec<u64>,
}

#[cfg(test)]
mod extent_cases;
