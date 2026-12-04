// Module manifest:
// - `ids`: ext4<->VFS inode id tagging helpers.
// - `data`: per-inode private state shared across inode kinds.
// - `state_flags`: the one ext4 i_flags -> VFS inode-state translation.
// - `crypt`: ext4 context I/O and facts supplied to common fscrypt ownership.
// - `regular`: regular-file inode/file/mapping ops + builder + seek tests.
// - `fallocate`: `ext4_fallocate` mode dispatch + ext4's `inode_newsize_ok` policy.
// - `special`: directory/symlink/device inode/file ops + builder.
// - `meta`: shared `ext4_setattr` — in-core apply + on-disk metadata writeback.
// - `tune`: typed ext4 online-superblock ioctl backend.
// - `rename`: `ext4_rename2` — plain/EXCHANGE/WHITEOUT, `..` + nlink fixups.
// - `links`: the `i_links_count` ceilings shared by mkdir / link / rename.
// - `dio`: extent-mapped direct-I/O submission and poll completion ownership.
// - `atomic`: ext4 atomic-write capability, admission and publication.
// - `dax`: persistent-memory extent translation for shared mappings.
// - `move_extent`: ordered two-inode extent-move policy and cache coherence.

mod ids;
mod data;
mod state_flags;
pub(crate) mod crypt;
mod dio;
mod atomic;
mod dax;
mod links;
mod owner;
mod fallocate;
mod truncate;
mod meta;
mod tune;
mod swap_boot;
mod control_ioctl;
pub(crate) mod verity;
mod move_extent;
pub(super) mod regular;
mod rename;
mod special;

pub use ids::{EXT4_INO_MARK, EXT4_INO_MASK, ext4_unwrap_ino, ext4_wrap_ino, is_ext4_ino};

#[allow(unused_imports)]
pub(crate) use data::ext4_state_of;
pub(crate) use data::{Ext4FileData, Ext4StatData, publish_size_max};
pub(crate) use regular::build_file_inode;
pub(crate) use rename::{RenameSides, optional_victim, rename_sides};
pub(crate) use special::build_stat_inode;
