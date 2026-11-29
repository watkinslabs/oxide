// ext4 read-only driver per Linux ext4 disk format.
//
// Phase 6 minimum: superblock parse + inode-table walk + path
// lookup against extent-encoded directories. Write/journaling
// (`docs/17` Phase 7b) ride later.
//
// Hosted-testable: pure on-disk-format parsers take `&[u8]`.
// Block-device I/O lives behind the `BlockDevice` trait that
// callers in the kernel side will plug in (the `block` crate's
// `MemDisk` is enough to hosted-test against synthetic images).

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]

extern crate alloc;

// Any non-kernel (host) build is for tests/tooling — pull std so the
// transaction gate's per-thread `ctx_id` works under plain `cargo test`
// (CI runs `cargo test --workspace` with no `hosted` feature). The real
// kernel target stays `no_std`.
#[cfg(not(target_os = "oxide-kernel"))]
extern crate std;

pub mod superblock;
pub use superblock::{Superblock, EXT4_SUPER_MAGIC, SuperblockError};

pub mod inode;
pub use inode::{Inode, InodeError, ExtentHeader, Extent,
                S_IFMT, S_IFREG, S_IFDIR, S_IFLNK,
                EXT4_EXT_MAGIC, parse_extent_header, parse_inline_extent};

pub mod dir;
pub use dir::{DirEntry, DirError, next_entry, iter_active, lookup,
              DT_UNKNOWN, DT_REG, DT_DIR, DT_LNK};

pub mod gdt;
pub use gdt::{GroupDesc, GdtError, desc_size_for, parse_descriptor, locate_inode};

pub mod csum;
mod layout;

pub mod timestamp;
pub use timestamp::{EXT4_EXTRA_TIMESTAMP_MAX, EXT4_NON_EXTRA_TIMESTAMP_MAX, EXT4_TIMESTAMP_MIN,
                    decode_extra_time, encode_base, encode_extra_time};

pub mod htree;
pub use htree::EXT4_INDEX_FL;

pub mod errstat;
/// `/sys/fs/ext4` entry descriptions, in terms `/sys` does not have to know.
pub mod fsattr;
pub mod mount;
#[cfg(test)]
#[path = "tests/block_validity.rs"]
mod block_validity_kunit;
pub use mount::{Mount, MountError, MountState, MountStateGuard};

pub mod balloc;
pub use balloc::{find_first_clear, group_first_block};

pub mod extent_rw;
pub use extent_rw::EXTENT_LEN_MAX;

pub mod ialloc;

pub mod xattr;

mod acl;

pub mod journal;

pub mod commit_timer;

pub mod itable_init;

#[cfg(feature = "debug-fsync-latency")]
mod fsync_latency;

pub mod quota;

pub mod mount_opts;
pub use mount_opts::{DataMode, DaxMode, ErrorsPolicy, Ext4Behaviour, Ext4MountOpts, FsQuotaFeatures, Ext4SbOpts};

// Host-compilable so the verify-left resolution harness
// (tests/walk_image.rs) can drive the real ext4 Inode impls via
// `set_test_mount`. The boot path mounts a real virtio-blk disk via
// `init_from_dev` (serial `oxide-root`); no embedded image.
pub mod surfaces;
pub mod sysfs;
pub mod rootfs;
/// D8: flush every dirty ext4 frame store (the `msync(2)` durability path).
pub use rootfs::flush_all_dirty;
pub use rootfs::commit_rootfs_journal;
pub use journal::ExtentLogReader;
pub mod jbd2;
pub use crate::jbd2::StagedBlock;

/// Scoped stamp naming why the block writes inside it are being issued, so the
/// `[FAULTCOST]` profile attributes write volume to a call site instead of
/// leaving it to be inferred. Compiled only under `debug-faultcost`.
#[cfg(feature = "debug-faultcost")]
pub(crate) struct WriteSource(usize);

#[cfg(feature = "debug-faultcost")]
impl WriteSource {
    /// # C: O(1)
    pub(crate) fn journal() -> Self { Self(pmm::faultcost::set_write_source(pmm::faultcost::WSRC_JOURNAL)) }
    /// # C: O(1)
    pub(crate) fn checkpoint() -> Self { Self(pmm::faultcost::set_write_source(pmm::faultcost::WSRC_CHECKPOINT)) }
    /// # C: O(1)
    pub(crate) fn data_writeback() -> Self { Self(pmm::faultcost::set_write_source(pmm::faultcost::WSRC_DATA_WRITEBACK)) }
    /// # C: O(1)
    pub(crate) fn data_direct() -> Self { Self(pmm::faultcost::set_write_source(pmm::faultcost::WSRC_DATA_DIRECT)) }
}

#[cfg(feature = "debug-faultcost")]
impl Drop for WriteSource {
    fn drop(&mut self) { pmm::faultcost::restore_write_source(self.0); }
}
