//! Root helpers borrow the state owned by the mounted ext4 superblock.

mod state;
mod evict;
pub(crate) mod fserror;
mod inode;
mod ops;
mod quota;
mod mountquota;
pub(crate) mod framecache;
mod params;
mod swapfile;

pub use state::RootfsState;
pub(crate) use inode::ext4_state_of;
pub use inode::{EXT4_INO_MARK, EXT4_INO_MASK,
    ext4_wrap_ino, is_ext4_ino, ext4_unwrap_ino};
pub use ops::Ext4Mount;
pub use params::EXT4_PARAMS;
pub use framecache::{flush_all_dirty, flush_pass};
pub use swapfile::{SwapFileBacking, swapfile_backing, swapfile_name};

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicPtr, Ordering};

static ROOT: AtomicPtr<Arc<RootfsState>> = AtomicPtr::new(core::ptr::null_mut());

fn root() -> Option<&'static Arc<RootfsState>> {
    // SAFETY: the first published boxed Arc is retained for the lifetime of the kernel.
    unsafe { ROOT.load(Ordering::Acquire).as_ref() }
}

fn publish_root(st: Arc<RootfsState>) {
    let p = alloc::boxed::Box::into_raw(alloc::boxed::Box::new(st));
    if ROOT.compare_exchange(core::ptr::null_mut(), p, Ordering::AcqRel, Ordering::Acquire).is_err() {
        // SAFETY: this allocation did not become visible to readers.
        drop(unsafe { alloc::boxed::Box::from_raw(p) });
    }
}

/// Publish the same mount state and inode cache used by ordinary block mounts.
/// # C: O(1)
pub fn publish_boot_root(sb: &vfs::SuperBlock) -> vfs::KResult<()> {
    let inode = sb.s_root_inode().ok_or(vfs::VfsError::Eio)?;
    let (st, _) = ext4_state_of(&inode).ok_or(vfs::VfsError::Eio)?;
    publish_root(st);
    Ok(())
}

/// Commit the root fs running journal transaction (durability trigger for
/// `fsync`/`fdatasync`). No-op when batching is off or the batch is empty.
/// # C: O(N staged blocks) — one journal commit + checkpoint for the batch
pub fn commit_rootfs_journal() -> Result<(), ()> {
    match root() { Some(st) => st.mount.commit_batch().map_err(|_| ()), None => Ok(()) }
}

/// Test-only: publish a `Mount` (fixture image) as the ROOT mount, so
/// hosted resolution tests drive the real ext4 Inode impls without a
/// QEMU boot. Idempotent. Non-root fixture mounts use `Ext4Mount::open`.
/// # C: O(1)
pub fn set_test_mount(mount: crate::Mount) {
    if root().is_some() { return; }
    publish_root(RootfsState::new(Arc::new(mount)));
}

/// `ext4_evict_inode` (`Ext4SuperOps::evict_inode`) is the ONE place an ext4
/// inode with no links is freed — reached from `SuperBlock::iput` when the
/// last reference drops, for a plain unlink victim and an O_TMPFILE alike. The
/// former `vfs::file::set_close_hook(close_hook_free_orphan)` fast path is
/// gone: it fired BEFORE `File::drop`'s `dput`/`iput`, so with eviction also
/// wired the same inode could be freed twice (the second `free_inode` hitting
/// an already-clear bitmap bit). Umount (`Ext4Mount::drop`) and mount-time
/// `orphan_cleanup` remain the backstops, exactly as in Linux.
/// (hits, misses) for the root mount's canonical frame store.
/// # C: O(1)
pub fn cache_stats() -> (u64, u64) { root().map(|s| s.cache_stats()).unwrap_or((0, 0)) }

/// True iff the root ext4 mount is up.
/// # C: O(1)
pub fn mounted() -> bool { root().is_some() }

// ── Free-fn API: thin forwards to the ROOT state. Unchanged surface so
//    smoke/elf.rs, syscalls, etc. need no edits during the transition. ──

/// # C: O(path components × dir size)
pub fn lookup_path(path: &[u8]) -> Option<u32> { root()?.lookup_path(path) }
/// # C: O(N entries)
pub fn read_dir<F: FnMut(&[u8], u8)>(path: &[u8], f: F) -> Option<()> { root()?.read_dir(path, f) }
/// # C: O(file size)
pub fn read_file(path: &[u8]) -> Option<Vec<u8>> { root()?.read_file(path) }
/// # C: O(N_extents) + O(1) block I/O
pub fn write_file(path: &[u8], data: &[u8]) -> Option<()> { root()?.write_file(path, data) }
/// # C: O(path components)
pub fn lookup_inode_any(path: &[u8]) -> Option<vfs::InodeHold> { root()?.lookup_inode_any(path) }
/// # C: O(N_entries in dir)
pub fn lookup_child_ino(dir_ino: u32, name: &str) -> Option<u32> { root()?.lookup_child_ino(dir_ino, name) }
/// # C: O(1) inode read
pub fn wrap_any_ino(ino: u32) -> Option<vfs::InodeHold> { root()?.wrap_any_ino(ino) }
/// # C: O(path components × dir size)
pub fn stat_path(path: &[u8]) -> Option<(u32, vfs::FileType, u64)> { root()?.stat_path(path) }
/// # C: O(file size) on first call, O(log N) on cache hit
pub fn lookup_inode(path: &[u8]) -> Option<vfs::InodeHold> { root()?.lookup_inode(path) }
/// # C: O(N parent entries)
pub fn create_at(path: &[u8], mode_perm: u16) -> Option<vfs::InodeHold> { root()?.create_at(path, mode_perm) }
/// # C: O(1) inode alloc + 1 I/O
pub fn create_anonymous_at(dir_path: &[u8], mode_perm: u16) -> Option<vfs::InodeHold> {
    root()?.create_anonymous_at(dir_path, mode_perm)
}

/// # C: O(N_extents) block-free + 1 inode-free
pub fn free_orphan_inode(ino: u32) -> Result<(), vfs::VfsError> {
    root().ok_or(vfs::VfsError::Eio)?.free_orphan_inode(ino)
}
/// # C: O(N parent entries)
pub fn link_inode_at(ino: u32, link_path: &[u8]) -> Result<(), vfs::VfsError> {
    root().ok_or(vfs::VfsError::Eio)?.link_inode_at(ino, link_path)
}
/// # C: O(N parent entries) + (free blocks if last link)
pub fn unlink_at(path: &[u8]) -> Result<(), vfs::VfsError> {
    root().ok_or(vfs::VfsError::Eio)?.unlink_at(path)
}
/// # C: O(N parent entries)
pub fn symlink_at(target: &[u8], link_path: &[u8]) -> Result<(), vfs::VfsError> {
    root().ok_or(vfs::VfsError::Eio)?.symlink_at(target, link_path)
}
/// # C: O(N parent entries)
pub fn mknod_at(path: &[u8], mode: u16, rdev: u32) -> Result<(), vfs::VfsError> {
    root().ok_or(vfs::VfsError::Eio)?.mknod_at(path, mode, rdev)
}
/// # C: O(N parent entries)
pub fn mkdir_at(path: &[u8], mode_perm: u16) -> Result<(), vfs::VfsError> {
    root().ok_or(vfs::VfsError::Eio)?.mkdir_at(path, mode_perm)
}
/// # C: O(N parent entries)
pub fn rmdir_at(path: &[u8]) -> Result<(), vfs::VfsError> {
    root().ok_or(vfs::VfsError::Eio)?.rmdir_at(path)
}
/// # C: O(N parent entries)
pub fn link_at(target_path: &[u8], link_path: &[u8]) -> Result<(), vfs::VfsError> {
    root().ok_or(vfs::VfsError::Eio)?.link_at(target_path, link_path)
}
/// # C: O(1)
pub fn rename_at(from: &[u8], to: &[u8]) -> Result<(), vfs::VfsError> {
    root().ok_or(vfs::VfsError::Eio)?.rename_at(from, to)
}
/// Atomic `RENAME_EXCHANGE` on the root mount. # C: O(N parent entries) + 1 tx
pub fn exchange_at(a: &[u8], b: &[u8]) -> Result<(), vfs::VfsError> {
    root().ok_or(vfs::VfsError::Eio)?.exchange_at(a, b)
}
/// Atomic `RENAME_WHITEOUT` on the root mount. # C: O(N parent entries) + 1 tx
pub fn whiteout_at(from: &[u8], to: &[u8]) -> Result<(), vfs::VfsError> {
    root().ok_or(vfs::VfsError::Eio)?.whiteout_at(from, to)
}
