use alloc::sync::{Arc, Weak};

use vfs::{FileOps, FileType, Inode, InodeBuilder, KResult, PollSubscribers, VfsError, mk_mode};
use vfs::superblock::SuperBlock;

use super::inode::{fsid_of, iget_or_build};

struct TmpfsSpecialInodeOps;
impl vfs::InodeOps for TmpfsSpecialInodeOps {
    fn set_acl(&self, inode: &Inode, ty: vfs::posix_acl::AclType,
        acl: Option<alloc::vec::Vec<vfs::posix_acl::AclEntry>>, ctx: &vfs::CreateCtx<'_>) -> KResult<()> {
        vfs::posix_acl::simple_set_acl(inode, ty, acl, ctx)
    }
}

struct TmpfsErrFileOps;
impl FileOps for TmpfsErrFileOps {
    fn read(&self, _inode: &Inode, _off: u64, _buf: &mut [u8]) -> KResult<usize> { Err(VfsError::Eio) }
    fn write(&self, _inode: &Inode, _off: u64, _src: &[u8]) -> KResult<usize> { Err(VfsError::Eio) }
}
/// F152: socket-type tmpfs inode. bind(AF_UNIX, path) materialises one of
/// these at `path` so stat() returns S_IFSOCK + chmod() flows through normal
/// VFS. All I/O errors — datagram queueing lives in `net`. # C: O(1)
pub(super) fn make_tmpfs_sock_inode(perm: u16, uid: u32, gid: u32, sb: Weak<SuperBlock>, acct: alloc::sync::Arc<super::accounting::TmpfsSb>) -> vfs::InodeHold {
    let ino = acct.alloc_ino();
    let sb2 = sb.clone();
    iget_or_build(&sb, ino, move || {
        let mut b = InodeBuilder::new(ino, mk_mode(FileType::Socket, perm),
            Arc::new(TmpfsSpecialInodeOps), Arc::new(TmpfsErrFileOps))
            .owner(uid, gid)
            .btime(super::birth_time())
            .xattrs_with_accounting(vfs::SimpleXattrs::new(), acct.clone())
            .fsid(fsid_of(&sb2));
        if let Some(s) = sb2.upgrade() { b = b.sb(Arc::downgrade(&s)); }
        b.build()
    })
}

/// Special tmpfs inode created by mknod(2), mainly FIFO nodes under /run. The
/// mode (`ft` + `perm`) is stamped into the inode; `rdev` is meaningful only
/// for device nodes. # C: O(1)
pub(super) fn make_tmpfs_special_inode(ft: FileType, perm: u16, rdev: u32, uid: u32, gid: u32, sb: Weak<SuperBlock>, acct: alloc::sync::Arc<super::accounting::TmpfsSb>) -> vfs::InodeHold {
    let ino = acct.alloc_ino();
    let sb2 = sb.clone();
    iget_or_build(&sb, ino, move || {
        let mut b = InodeBuilder::new(ino, mk_mode(ft, perm),
            Arc::new(TmpfsSpecialInodeOps), Arc::new(TmpfsErrFileOps))
            .owner(uid, gid)
            .btime(super::birth_time())
            .rdev(rdev)
            .xattrs_with_accounting(vfs::SimpleXattrs::new(), acct.clone())
            .fsid(fsid_of(&sb2));
        // A named FIFO binds `pipefifo_fops` per-open via `fs::pipe::fifo_open`;
        // give it a poll queue so epoll/poll on the fifo gets readiness edges
        // (systemd's sd-event epolls /run/systemd/initctl). The `TmpfsErrFileOps`
        // stub stays as the on-disk `i_fop` — a bare read of an unopened FIFO is
        // still meaningless; the pipe vtable is installed on the open `File`.
        if vfs::special_inode_needs_poll_subs(ft) { b = b.poll_subs(PollSubscribers::new()); }
        if let Some(s) = sb2.upgrade() { b = b.sb(Arc::downgrade(&s)); }
        b.build()
    })
}
