//! `sync_file`: an anonymous file holding one fence. Poll reports POLLIN once
//! the fence signaled; ioctls merge two files and describe the leaf fences.

use alloc::{sync::Arc, vec::Vec};

use syscall::errno::Errno;
use vfs::{default_inode_ops, mk_mode, File, FileOps, FileRef, FileType, FdTable, InodeBuilder, OpenFlags, PollSubscribers};

use crate::uapi::{SyncFenceInfo, SyncFileInfo, SyncMergeData, SyncSetDeadline, SYNC_NAME_LEN};
use crate::{unwrap, unwrap_merge, CallbackId, DmaFence};

/// Private state of one sync_file inode.
pub struct SyncFile {
    fence: Arc<DmaFence>,
    /// Name given at merge; all zero = derived from the fence.
    user_name: [u8; SYNC_NAME_LEN],
    /// Poll wake registered on the fence; removed at release.
    cb: Option<CallbackId>,
}

impl SyncFile {
    pub fn fence(&self) -> &Arc<DmaFence> { &self.fence }
}

struct SyncFileOps;
impl FileOps for SyncFileOps {
    fn can_poll(&self, _file: &File) -> bool { true }
    fn poll_open_file(&self, file: &File) -> u32 {
        match file.inode().private::<SyncFile>() {
            Some(sf) if sf.fence.is_signaled() => vfs::POLL_IN,
            _ => 0,
        }
    }
    fn on_release_file(&self, file: &File) {
        let Some(sf) = file.inode().private::<SyncFile>() else { return };
        if let Some(id) = sf.cb { sf.fence.remove_callback(id); }
    }
}

/// Copy `src` as a NUL-terminated name, truncating like `strscpy`. # C: O(n)
pub fn name_bytes(src: &[u8]) -> [u8; SYNC_NAME_LEN] {
    let mut out = [0u8; SYNC_NAME_LEN];
    let n = src.iter().position(|b| *b == 0).unwrap_or(src.len()).min(SYNC_NAME_LEN - 1);
    out[..n].copy_from_slice(&src[..n]);
    out
}

/// Name of a file without a merge name: `<driver>-<timeline><context>-<seqno>`
/// with the seqno printed signed. # C: O(1)
pub fn derived_name(fence: &DmaFence) -> [u8; SYNC_NAME_LEN] {
    let mut buf = Vec::with_capacity(64);
    buf.extend_from_slice(fence.driver_name().as_bytes());
    buf.push(b'-');
    buf.extend_from_slice(fence.timeline_name().as_bytes());
    push_dec(&mut buf, fence.context() as i128);
    buf.push(b'-');
    push_dec(&mut buf, fence.seqno() as i64 as i128);
    name_bytes(&buf)
}

fn push_dec(buf: &mut Vec<u8>, v: i128) {
    if v < 0 { buf.push(b'-'); }
    let mut digits = [0u8; 40];
    let mut n = v.unsigned_abs();
    let mut i = digits.len();
    loop { i -= 1; digits[i] = b'0' + (n % 10) as u8; n /= 10; if n == 0 { break; } }
    buf.extend_from_slice(&digits[i..]);
}

/// One leaf record of `SYNC_IOC_FILE_INFO`. # C: O(1)
pub fn fence_info(fence: &DmaFence) -> SyncFenceInfo {
    SyncFenceInfo {
        obj_name: name_bytes(fence.timeline_name().as_bytes()),
        driver_name: name_bytes(fence.driver_name().as_bytes()),
        status: fence.status(), flags: 0,
        timestamp_ns: if fence.is_signaled() { fence.timestamp_ns() } else { 0 },
    }
}

/// `SYNC_IOC_FILE_INFO` decision: the reply header and the leaf records the
/// caller asked for. `num_fences == 0` asks only for the count and the
/// whole-file status. # C: O(leaves)
pub fn file_info(sf: &SyncFile, req: SyncFileInfo) -> Result<(SyncFileInfo, Vec<SyncFenceInfo>), Errno> {
    if req.flags != 0 || req.pad != 0 { return Err(Errno::Einval); }
    let leaves = unwrap(&sf.fence);
    let mut reply = req;
    let mut records = Vec::new();
    if req.num_fences == 0 {
        reply.status = sf.fence.status();
    } else {
        if (req.num_fences as usize) < leaves.len() { return Err(Errno::Einval); }
        reply.status = 1;
        for leaf in leaves.iter() {
            let info = fence_info(leaf);
            if reply.status > 0 { reply.status = info.status; }
            records.push(info);
        }
    }
    reply.name = if sf.user_name[0] != 0 { sf.user_name } else { derived_name(&sf.fence) };
    reply.num_fences = leaves.len() as u32;
    Ok((reply, records))
}

/// Anonymous `sync_file` file holding `fence`. # C: O(1)
pub fn create_file(fence: Arc<DmaFence>, user_name: [u8; SYNC_NAME_LEN]) -> FileRef {
    let subs = Arc::new(PollSubscribers::new());
    let weak = Arc::downgrade(&subs);
    let cb = fence.add_callback(move |_| {
        if let Some(s) = weak.upgrade() { s.notify_mask(vfs::POLL_IN); }
    });
    let sf = Arc::new(SyncFile { fence, user_name, cb });
    let inode = InodeBuilder::new(vfs::get_next_ino() as u64, mk_mode(FileType::Regular, 0o600),
        default_inode_ops(), Arc::new(SyncFileOps))
        .private(sf)
        .poll_subs_arc(subs)
        .build();
    let dentry = vfs::dcache::d_alloc_pseudo("sync_file", inode.clone(), &vfs::dcache::ANON_INODE_OPS);
    File::new(inode, dentry, OpenFlags::O_RDWR)
}

/// The sync_file state behind `file`, if it is one. # C: O(1)
pub fn sync_file_of(file: &File) -> Option<&SyncFile> { file.inode().private::<SyncFile>() }

/// Linux `sync_file_get_fence`: the fence of sync_file descriptor `fd`.
/// # C: O(1)
pub fn fence_from_fd(fdt: &FdTable, fd: i32) -> Option<Arc<DmaFence>> {
    let file = fdt.get(fd).ok()?;
    sync_file_of(&file).map(|sf| Arc::clone(&sf.fence))
}

/// Install `file` at the lowest free descriptor with close-on-exec. # C: O(fds)
pub fn install_cloexec(fdt: &FdTable, file: FileRef, limit: usize) -> Result<i32, Errno> {
    let fd = fdt.get_unused_fd_flags(OpenFlags::O_CLOEXEC, limit).map_err(errno_of)?;
    fdt.fd_install(fd, file);
    Ok(fd)
}

/// Descriptor reservation fails only for the table limit or memory. # C: O(1)
fn errno_of(e: vfs::VfsError) -> Errno { if e == vfs::VfsError::Enomem { Errno::Enomem } else { Errno::Emfile } }

/// Export `fence` as a new close-on-exec sync_file descriptor. # C: O(fds)
pub fn export_fd(fdt: &FdTable, fence: Arc<DmaFence>, limit: usize) -> Result<i32, Errno> {
    install_cloexec(fdt, create_file(fence, [0; SYNC_NAME_LEN]), limit)
}

/// `SYNC_IOC_MERGE` decision after the argument was read: a new file whose
/// fence is the merge of both. # C: O(leaves)
pub fn merge(fdt: &FdTable, sf: &SyncFile, req: SyncMergeData) -> Result<FileRef, Errno> {
    if req.flags != 0 || req.pad != 0 { return Err(Errno::Einval); }
    let Some(other) = fence_from_fd(fdt, req.fd2) else { return Err(Errno::Enoent) };
    let fence = unwrap_merge(&[Arc::clone(&sf.fence), other]);
    Ok(create_file(fence, name_bytes(&req.name)))
}

fn neg(e: Errno) -> i64 { -(e.as_i32() as i64) }

/// ioctl on a sync_file descriptor; `None` when `file` is not a sync_file.
/// # Sleeps: n # C: O(leaves)
pub fn handle_ioctl(file: &File, req: u64, arg: u64) -> Option<i64> {
    let sf = sync_file_of(file)?;
    Some(match req {
        crate::uapi::SYNC_IOC_MERGE => ioctl_merge(sf, arg).map_or_else(neg, |_| 0),
        crate::uapi::SYNC_IOC_FILE_INFO => ioctl_file_info(sf, arg).map_or_else(neg, |_| 0),
        crate::uapi::SYNC_IOC_SET_DEADLINE => match read::<SyncSetDeadline>(arg) {
            Err(e) => neg(e),
            Ok(d) if d.pad != 0 => neg(Errno::Einval),
            Ok(d) => { sf.fence.set_deadline(d.deadline_ns); 0 }
        },
        _ => neg(Errno::Enotty),
    })
}

fn current_fdt() -> Result<(Arc<FdTable>, usize), Errno> {
    let task = sched::current().ok_or(Errno::Ebadf)?;
    Ok((task.clone_fd_table().ok_or(Errno::Ebadf)?, task.nofile_soft()))
}

fn ioctl_merge(sf: &SyncFile, arg: u64) -> Result<(), Errno> {
    let (fdt, limit) = current_fdt()?;
    let fd = fdt.get_unused_fd_flags(OpenFlags::O_CLOEXEC, limit).map_err(errno_of)?;
    let result = read::<SyncMergeData>(arg).and_then(|mut req| {
        let file = merge(&fdt, sf, req)?;
        req.fence = fd;
        write(arg, req)?;
        Ok(file)
    });
    match result {
        Ok(file) => { fdt.fd_install(fd, file); Ok(()) }
        Err(e) => { fdt.put_unused_fd(fd); Err(e) }
    }
}

fn ioctl_file_info(sf: &SyncFile, arg: u64) -> Result<(), Errno> {
    let req = read::<SyncFileInfo>(arg)?;
    let (reply, records) = file_info(sf, req)?;
    if !records.is_empty() {
        let size = records.len() * core::mem::size_of::<SyncFenceInfo>();
        // SAFETY: SyncFenceInfo is repr(C) plain data without padding; the
        // slice covers exactly the initialized records of `records`.
        let bytes = unsafe { core::slice::from_raw_parts(records.as_ptr() as *const u8, size) };
        uaccess::copy_to_user(req.sync_fence_info, bytes)?;
    }
    write(arg, reply)
}

fn read<T: Copy + Default>(arg: u64) -> Result<T, Errno> {
    let mut v = T::default();
    // SAFETY: T is a repr(C) plain-data UAPI struct; any byte image is valid
    // and the slice covers exactly the local value.
    let bytes = unsafe { core::slice::from_raw_parts_mut(&mut v as *mut T as *mut u8, core::mem::size_of::<T>()) };
    uaccess::copy_from_user(bytes, arg)?;
    Ok(v)
}

fn write<T: Copy>(arg: u64, v: T) -> Result<(), Errno> {
    // SAFETY: T is a repr(C) plain-data UAPI struct; the slice covers exactly
    // the local value for the duration of the copy.
    let bytes = unsafe { core::slice::from_raw_parts(&v as *const T as *const u8, core::mem::size_of::<T>()) };
    uaccess::copy_to_user(arg, bytes)
}
