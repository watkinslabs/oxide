use alloc::sync::Arc;
use core::sync::atomic::AtomicU64;
use vfs::inode::InodeBuilder;
use vfs::inode_ops::mk_mode;
use vfs::mapping::AddressSpaceOps;
use vfs::{FileType, InodeRef};
use crate::rootfs::inode::data::Ext4FileData;
use crate::rootfs::inode::ids::ext4_wrap_ino;
use crate::rootfs::state::RootfsState;
use super::inode_ops::Ext4RegInodeOps;
use super::file_ops::Ext4RegFileOps;
use super::mapping::Ext4FileMapping;

/// Build a regular-file `vfs::Inode` for ext4 inode `ino`. `mode`/`size`/
/// `nlink`/`times` are the captured on-disk metadata (read by the caller before
/// the `iget` build closure). # C: O(1)
/// `blocks` is `i_blocks` from the caller's already-read (or just-written)
/// on-disk inode. Re-reading the slot here to fetch it made every instantiation
/// a second inode-table read whose failure silently reported `st_blocks = 0`.
pub(crate) fn build_file_inode(st: Arc<RootfsState>, ino: u32, mode: u16, size: u64, nlink: u32,
    uid: u32, gid: u32, projid: u32, times: crate::timestamp::InodeTimes, blocks: u64,
    generation: u32, _raw_flags: u32) -> InodeRef
{
    let dax = st.mount.inode_dax_enabled(mode, _raw_flags);
    let (frames, file_rmap) = st.frame_store(ino, generation, size);
    let data = Arc::new(Ext4FileData { st, ino,
        dio_admission: sched::rwsem::RwSem::new(()),
        raw_flags: core::sync::atomic::AtomicU32::new(_raw_flags), size_hint: AtomicU64::new(size),
        timestamp_staged: core::sync::atomic::AtomicBool::new(false),
        extent_precached: core::sync::atomic::AtomicBool::new(false), frames,
        swap_mutations: Arc::new(AtomicU64::new(0)), swap_wait: sched::live::WaitList::new(),
        dio_count: AtomicU64::new(0), dio_wait: sched::live::WaitList::new(),
        xattrs: crate::rootfs::inode::data::Ext4XattrState::new() });
    let mapping: Arc<dyn AddressSpaceOps> = Arc::new(Ext4FileMapping { data: data.clone() });
    let weak_sb = data.st.sb.lock().clone();
    let xattrs = vfs::SimpleXattrs::new();
    let mut b = InodeBuilder::new(ext4_wrap_ino(ino), mk_mode(FileType::Regular, mode & 0o7777),
                      Arc::new(Ext4RegInodeOps), Arc::new(Ext4RegFileOps));
    b = b.sb(weak_sb);
    b = b.size(size);
    b = b.blocks(blocks);
    b = b.nlink(nlink);
    b = b.owner(uid, gid);
    b = b.projid(projid);
    b = b.i_flags(crate::rootfs::inode::state_flags::from_raw(_raw_flags, dax));
    b = b.generation(generation);
    b = b.times(times.atime, times.mtime, times.ctime);
    b = b.mapping(mapping);
    b = b.file_rmap(file_rmap);
    b = b.xattrs(xattrs);
    b = b.private(data);
    // Absent `i_crtime` ⇒ no STATX_BTIME (Linux `ext4_getattr`).
    if let Some(bt) = times.btime { b = b.btime(bt); }
    b.build()
}
