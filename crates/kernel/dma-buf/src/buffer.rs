//! `dma-buf`: an anonymous file sharing one exporter's buffer between devices
//! and processes. Every descriptor names the one file; its release drops the
//! exporter, which releases the exported object. Poll and the sync-file
//! ioctls read the buffer's reservation for implicit synchronization.

use alloc::{sync::Arc, vec::Vec};
use core::any::Any;

use sync::{Spinlock, TaskList as NameLock};
use syscall::errno::Errno;
use vfs::{default_inode_ops, mk_mode, File, FileOps, FileRef, FileType, InodeBuilder, OpenFlags, PollSubscribers};

use crate::uapi::{DmaBufExportSyncFile, DmaBufImportSyncFile, DMA_BUF_NAME_LEN, DMA_BUF_SYNC_END,
    DMA_BUF_SYNC_RW, DMA_BUF_SYNC_WRITE};
use crate::{unwrap, FenceWait, Resv, ResvUsage};

/// Object behind an exported buffer. Importers recognise their own exports
/// by downcasting; dropping the last reference releases the object.
pub trait DmaBufExporter: Send + Sync + 'static {
    fn as_any(&self) -> &dyn Any;
}

/// Private state of one dma-buf inode.
pub struct DmaBuf {
    size: u64,
    resv: Arc<Resv>,
    /// Taken at the file's release.
    exporter: Spinlock<Option<Arc<dyn DmaBufExporter>>, NameLock>,
    name: Spinlock<Vec<u8>, NameLock>,
    subs: Arc<PollSubscribers>,
}

impl DmaBuf {
    pub fn size(&self) -> u64 { self.size }
    pub fn resv(&self) -> &Arc<Resv> { &self.resv }
    /// The exporter while the file is open. # C: O(1)
    pub fn exporter(&self) -> Option<Arc<dyn DmaBufExporter>> { self.exporter.lock().clone() }
    /// Name userspace set; empty when none. # C: O(len)
    pub fn name(&self) -> Vec<u8> { self.name.lock().clone() }
}

/// Readiness for implicit sync: readable once writers finished, writable
/// once every access finished. # C: O(fences)
pub fn poll_mask(resv: &Resv) -> u32 {
    let mut mask = 0;
    if resv.test_signaled(ResvUsage::for_access(false)) { mask |= vfs::POLL_IN; }
    if resv.test_signaled(ResvUsage::for_access(true)) { mask |= vfs::POLL_OUT; }
    mask
}

struct DmaBufOps;
impl FileOps for DmaBufOps {
    fn can_poll(&self, _file: &File) -> bool { true }
    /// The file's release is the buffer's: the exporter drops outside the
    /// state lock.
    fn on_release_file(&self, file: &File) {
        let exporter = dma_buf_of(file).and_then(|buf| buf.exporter.lock().take());
        drop(exporter);
    }
    fn poll_open_file(&self, file: &File) -> u32 {
        let Some(buf) = dma_buf_of(file) else { return 0 };
        let mask = poll_mask(&buf.resv);
        if mask != vfs::POLL_IN | vfs::POLL_OUT {
            // Wake pollers when a still-pending access completes.
            for f in buf.resv.fences(ResvUsage::for_access(true)) {
                let weak = Arc::downgrade(&buf.subs);
                let _ = f.add_callback(move |_| {
                    if let Some(s) = weak.upgrade() { s.notify_mask(vfs::POLL_IN | vfs::POLL_OUT); }
                });
            }
        }
        mask
    }
    /// Only the buffer's end can be discovered: SEEK_END and SEEK_SET with
    /// offset 0; anything else is EINVAL.
    fn seek_file(&self, file: &File, whence: vfs::SeekFrom, off: i64) -> Option<vfs::KResult<u64>> {
        let size = dma_buf_of(file)?.size;
        Some(seek(size, whence, off).map_err(|_| vfs::VfsError::Einval))
    }
}

/// `llseek` decision. # C: O(1)
pub fn seek(size: u64, whence: vfs::SeekFrom, off: i64) -> Result<u64, Errno> {
    if off != 0 { return Err(Errno::Einval); }
    match whence {
        vfs::SeekFrom::End => Ok(size),
        vfs::SeekFrom::Start => Ok(0),
        _ => Err(Errno::Einval),
    }
}

/// Anonymous dma-buf file for `exporter`'s `size`-byte buffer. # C: O(1)
pub fn export(exporter: Arc<dyn DmaBufExporter>, size: u64, resv: Arc<Resv>) -> FileRef {
    let subs = Arc::new(PollSubscribers::new());
    let buf = Arc::new(DmaBuf { size, resv, exporter: Spinlock::new(Some(exporter)), name: Spinlock::new(Vec::new()),
        subs: Arc::clone(&subs) });
    let inode = InodeBuilder::new(vfs::get_next_ino() as u64, mk_mode(FileType::Regular, 0o600),
        default_inode_ops(), Arc::new(DmaBufOps))
        .private(buf)
        .poll_subs_arc(subs)
        .size(size)
        .build();
    let dentry = vfs::dcache::d_alloc_pseudo("dmabuf", inode.clone(), &vfs::dcache::ANON_INODE_OPS);
    File::new(inode, dentry, OpenFlags::O_RDWR)
}

/// The dma-buf state behind `file`, if it is one. # C: O(1)
pub fn dma_buf_of(file: &File) -> Option<&DmaBuf> { file.inode().private::<DmaBuf>() }

/// Access a `flags` word of the sync ioctls names: READ, WRITE or both,
/// nothing else. # C: O(1)
pub fn rw_flags_ok(flags: u64) -> bool { flags & !(DMA_BUF_SYNC_RW as u64) == 0 && flags & DMA_BUF_SYNC_RW as u64 != 0 }

/// `DMA_BUF_IOCTL_SYNC`: START waits for the accesses a CPU access of that
/// direction conflicts with; END has nothing to flush on a coherent buffer.
/// # Sleeps: y # C: O(fences)
pub fn sync(buf: &DmaBuf, flags: u64) -> Result<(), Errno> {
    if flags & !((DMA_BUF_SYNC_RW | DMA_BUF_SYNC_END) as u64) != 0 { return Err(Errno::Einval); }
    if flags & DMA_BUF_SYNC_RW as u64 == 0 { return Err(Errno::Einval); }
    if flags & DMA_BUF_SYNC_END as u64 != 0 { return Ok(()); }
    let write = flags & DMA_BUF_SYNC_WRITE as u64 != 0;
    match buf.resv.wait(ResvUsage::for_access(write), true, 0) {
        FenceWait::Signaled => Ok(()),
        _ => Err(Errno::Eintr),
    }
}

/// `DMA_BUF_IOCTL_IMPORT_SYNC_FILE` after the fence was resolved: each
/// leaf joins the reservation as a writer (WRITE set) or a reader.
/// # C: O(leaves * fences)
pub fn import_fence(buf: &DmaBuf, flags: u32, fence: &Arc<crate::DmaFence>) -> Result<(), Errno> {
    if !rw_flags_ok(flags as u64) { return Err(Errno::Einval); }
    let usage = if flags & DMA_BUF_SYNC_WRITE != 0 { ResvUsage::Write } else { ResvUsage::Read };
    for leaf in unwrap(fence) { buf.resv.add_fence(leaf, usage); }
    Ok(())
}

fn neg(e: Errno) -> i64 { -(e.as_i32() as i64) }

/// ioctl on a dma-buf descriptor; `None` when `file` is not a dma-buf.
/// # Sleeps: y # C: O(fences)
pub fn handle_ioctl(file: &File, req: u64, arg: u64) -> Option<i64> {
    let buf = dma_buf_of(file)?;
    Some(match req {
        crate::uapi::DMA_BUF_IOCTL_SYNC => match read::<u64>(arg).and_then(|flags| sync(buf, flags)) {
            Ok(()) => 0,
            Err(Errno::Eintr) => -syscall::restart::ERESTARTSYS,
            Err(e) => neg(e),
        },
        crate::uapi::DMA_BUF_SET_NAME_A | crate::uapi::DMA_BUF_SET_NAME_B => {
            match uaccess::strndup_user(arg, DMA_BUF_NAME_LEN as u64) {
                Ok(name) => { *buf.name.lock() = name; 0 }
                Err(Errno::Enametoolong) => neg(Errno::Einval),
                Err(e) => neg(e),
            }
        }
        crate::uapi::DMA_BUF_IOCTL_EXPORT_SYNC_FILE => export_sync_file(buf, arg).map_or_else(neg, |_| 0),
        crate::uapi::DMA_BUF_IOCTL_IMPORT_SYNC_FILE => {
            let res = read::<DmaBufImportSyncFile>(arg).and_then(|req| {
                if !rw_flags_ok(req.flags as u64) { return Err(Errno::Einval); }
                let (fdt, _) = current_fdt()?;
                let fence = crate::sync_file::fence_from_fd(&fdt, req.fd).ok_or(Errno::Einval)?;
                import_fence(buf, req.flags, &fence)
            });
            res.map_or_else(neg, |_| 0)
        }
        _ => neg(Errno::Enotty),
    })
}

fn export_sync_file(buf: &DmaBuf, arg: u64) -> Result<(), Errno> {
    let mut req = read::<DmaBufExportSyncFile>(arg)?;
    if !rw_flags_ok(req.flags as u64) { return Err(Errno::Einval); }
    let (fdt, limit) = current_fdt()?;
    let fd = fdt.get_unused_fd_flags(OpenFlags::O_CLOEXEC, limit).map_err(|_| Errno::Emfile)?;
    let fence = buf.resv.singleton(ResvUsage::for_access(req.flags & DMA_BUF_SYNC_WRITE != 0));
    let file = crate::sync_file::create_file(fence, [0; crate::uapi::SYNC_NAME_LEN]);
    req.fd = fd;
    if let Err(e) = write(arg, req) { fdt.put_unused_fd(fd); return Err(e); }
    fdt.fd_install(fd, file);
    Ok(())
}

fn current_fdt() -> Result<(Arc<vfs::FdTable>, usize), Errno> {
    let task = sched::current().ok_or(Errno::Ebadf)?;
    Ok((task.clone_fd_table().ok_or(Errno::Ebadf)?, task.nofile_soft()))
}

fn read<T: Copy + Default>(arg: u64) -> Result<T, Errno> {
    let mut v = T::default();
    // SAFETY: T is a repr(C) plain-data UAPI value; any byte image is valid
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
