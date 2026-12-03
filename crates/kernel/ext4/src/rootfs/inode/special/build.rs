use alloc::sync::Arc;
use vfs::inode::InodeBuilder;
use vfs::inode_ops::mk_mode;
use vfs::{FileType, InodeRef};
use crate::rootfs::inode::data::Ext4StatData;
use crate::rootfs::inode::ids::ext4_wrap_ino;
use crate::rootfs::state::RootfsState;
use super::inode_ops::Ext4StatInodeOps;
use super::file_ops::Ext4StatFileOps;

/// Build a stat/dir/symlink/dev `vfs::Inode` for ext4 inode `ino`. The
/// captured on-disk metadata (`ft`/`perm`/`size`/`nlink`/`rdev`) is read by
/// the caller before the `iget` build closure. `rdev` is only meaningful for
/// CHR/BLK nodes (generic_fillattr reads it for those types only). # C: O(1)
pub(crate) fn build_stat_inode(
    st: Arc<RootfsState>, ino: u32, ft: FileType, perm: u16, size: u64, nlink: u32, rdev: u32,
    uid: u32, gid: u32, projid: u32, times: crate::timestamp::InodeTimes, generation: u32,
    raw_flags: u32, blocks: u64, raw: Arc<crate::inode::Inode>,
) -> InodeRef {
    let fast_link = raw.fast_symlink_target().map(|link| link.to_vec().into_boxed_slice());
    let data = Arc::new(Ext4StatData { st, ino, ft, size,
        raw_flags: core::sync::atomic::AtomicU32::new(raw_flags),
        raw: ::sync::Spinlock::new(raw),
        raw_valid: core::sync::atomic::AtomicBool::new(true),
        link_target: ::sync::Spinlock::new(None),
        dir_start_lookup: core::sync::atomic::AtomicU32::new(0),
        extent_precached: core::sync::atomic::AtomicBool::new(false),
        xattrs: crate::rootfs::inode::data::Ext4XattrState::new(), });
    let weak_sb = data.st.sb.lock().clone();
    let xattrs = vfs::SimpleXattrs::new();
    // Linux `init_special_inode` gives an on-disk `S_IFIFO` the pipe fops, and
    // `fifo_open` attaches an `i_pipe` whose `rd_wait`/`wr_wait` are the poll
    // queues — independent of the backing filesystem. A FIFO
    // that lives on ext4 must therefore carry a subscriber list exactly like
    // `vfs::make_fifo_inode` and the tmpfs one; without it `fs::pipe`'s
    // `inode.poll_subscribers()` is `None` at every notify site and a
    // poll/epoll waiter on the FIFO subscribes to nothing.
    let mut inode_flags = crate::rootfs::inode::state_flags::from_raw(raw_flags, false);
    if ft == FileType::Directory
        && raw_flags & crate::inode::flags::EXT4_CASEFOLD_FL != 0
    { inode_flags |= vfs::inode::S_CASEFOLD; }
    if raw_flags & crate::inode::flags::EXT4_ENCRYPT_FL != 0 {
        inode_flags |= vfs::inode::S_ENCRYPTED;
    }
    let mut b = InodeBuilder::new(ext4_wrap_ino(ino), mk_mode(ft, perm),
                      Arc::new(Ext4StatInodeOps), Arc::new(Ext4StatFileOps))
        .i_flags(inode_flags);
    if vfs::special_inode_needs_poll_subs(ft) { b = b.poll_subs(vfs::PollSubscribers::new()); }
    // Linux publishes a valid fast symlink body as inode->i_link. Keep the
    // immutable inline bytes on the VFS inode, but only after the ext4 layout
    // predicate has excluded inline-data inodes.
    if let Some(link) = fast_link { b = b.link(link); }
    b = b
        .sb(weak_sb)
        .size(size)
        .blocks(blocks)
        .nlink(nlink)
        .rdev(rdev)
        .owner(uid, gid)
        .projid(projid)
        .generation(generation)
        .times(times.atime, times.mtime, times.ctime)
        .xattrs(xattrs)
        .private(data);
    // Only an inode whose extra region reaches `i_crtime` reports STATX_BTIME
    // (Linux `ext4_getattr`); leaving it unset is how the VFS says "absent".
    if let Some(bt) = times.btime { b = b.btime(bt); }
    b.build()
}
