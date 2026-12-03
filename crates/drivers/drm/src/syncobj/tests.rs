//! Syncobj ioctl contract: admission order, handle reuse, binary and
//! timeline slots, waits that do not block, fd export/import, eventfd.

use alloc::{sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicU64, Ordering};

use dma_buf::{sync_file, DmaFence};
use syscall::errno::Errno;
use vfs::{FdTable, FileOps, FileRef};

use super::{ioctl, query_point, Caller, Features};
use crate::*;

const ALL: Features = Features { syncobj: true, timeline: true };
static NEXT_TOKEN: AtomicU64 = AtomicU64::new(0x5000);

fn caller() -> Caller { Caller { card_id: 3, token: NEXT_TOKEN.fetch_add(1, Ordering::Relaxed) } }
fn e(errno: Errno) -> i64 { -(errno.as_i32() as i64) }
fn call<T>(who: Caller, req: u64, v: &mut T) -> i64 {
    ioctl(ALL, who, req, v as *mut T as u64, core::mem::size_of::<T>())
}
fn create(who: Caller, flags: u32) -> u32 {
    let mut c = DrmSyncobjCreate { handle: 0, flags };
    assert_eq!(call(who, DRM_IOCTL_SYNCOBJ_CREATE, &mut c), 0);
    c.handle
}
fn obj(who: Caller, h: u32) -> Arc<super::Syncobj> { super::find(who.card_id, who.token, h).unwrap() }
fn wait(who: Caller, handles: &[u32], flags: u32) -> (i64, u32) {
    let mut w = DrmSyncobjWait { handles: handles.as_ptr() as u64, count_handles: handles.len() as u32, flags,
        first_signaled: 77, ..Default::default() };
    (call(who, DRM_IOCTL_SYNCOBJ_WAIT, &mut w), w.first_signaled)
}
fn fdt() -> Arc<FdTable> {
    let t = Arc::new(FdTable::new());
    crate::set_current_for_tests(Some((Arc::clone(&t), 1024)));
    t
}

#[test]
fn features_gate_every_ioctl_before_arguments() {
    let who = caller();
    let mut c = DrmSyncobjCreate::default();
    let none = Features { syncobj: false, timeline: false };
    assert_eq!(ioctl(none, who, DRM_IOCTL_SYNCOBJ_CREATE, 0, 8), e(Errno::Eopnotsupp));
    let binary_only = Features { syncobj: true, timeline: false };
    assert_eq!(ioctl(binary_only, who, DRM_IOCTL_SYNCOBJ_QUERY, 0, 24), e(Errno::Eopnotsupp));
    assert_eq!(ioctl(binary_only, who, DRM_IOCTL_SYNCOBJ_CREATE, &mut c as *mut _ as u64, 8), 0);
}

#[test]
fn handles_start_at_one_and_reuse_the_lowest_free() {
    let who = caller();
    assert_eq!((create(who, 0), create(who, 0), create(who, 0)), (1, 2, 3));
    let mut d = DrmSyncobjDestroy { handle: 2, pad: 0 };
    assert_eq!(call(who, DRM_IOCTL_SYNCOBJ_DESTROY, &mut d), 0);
    assert_eq!(call(who, DRM_IOCTL_SYNCOBJ_DESTROY, &mut d), e(Errno::Einval));
    assert_eq!(create(who, 0), 2);
    let mut padded = DrmSyncobjDestroy { handle: 1, pad: 1 };
    assert_eq!(call(who, DRM_IOCTL_SYNCOBJ_DESTROY, &mut padded), e(Errno::Einval));
    let mut bad = DrmSyncobjCreate { handle: 0, flags: 2 };
    assert_eq!(call(who, DRM_IOCTL_SYNCOBJ_CREATE, &mut bad), e(Errno::Einval));
    super::release_file(who.card_id, who.token);
    assert!(super::find(who.card_id, who.token, 1).is_none());
}

#[test]
fn binary_wait_admission_and_poll_results() {
    let who = caller();
    let done = create(who, DRM_SYNCOBJ_CREATE_SIGNALED);
    let empty = create(who, 0);
    assert_eq!(wait(who, &[done], 0), (0, 0));
    assert_eq!(wait(who, &[empty], 0).0, e(Errno::Einval), "no fence and no WAIT_FOR_SUBMIT");
    assert_eq!(wait(who, &[empty], DRM_SYNCOBJ_WAIT_FLAGS_WAIT_FOR_SUBMIT).0, e(Errno::Etime));
    assert_eq!(wait(who, &[empty, done], DRM_SYNCOBJ_WAIT_FLAGS_WAIT_FOR_SUBMIT), (0, 1), "any-wait names the signaled one");
    assert_eq!(wait(who, &[done, empty], DRM_SYNCOBJ_WAIT_FLAGS_WAIT_FOR_SUBMIT | DRM_SYNCOBJ_WAIT_FLAGS_WAIT_ALL).0,
        e(Errno::Etime));
    assert_eq!(wait(who, &[99], 0).0, e(Errno::Enoent));
    assert_eq!(wait(who, &[done], 1 << 7).0, e(Errno::Einval));
    let mut zero = DrmSyncobjWait::default();
    assert_eq!(call(who, DRM_IOCTL_SYNCOBJ_WAIT, &mut zero), 0, "no handles is an empty success");
    let pending = DmaFence::new(dma_buf::context_alloc(1), 1, "t", "t");
    obj(who, empty).replace_fence(Some(pending.clone()));
    assert_eq!(wait(who, &[empty], 0).0, e(Errno::Etime));
    pending.signal();
    assert_eq!(wait(who, &[empty], 0), (0, 0));
}

#[test]
fn reset_and_signal_need_handles_and_flip_the_slot() {
    let who = caller();
    let h = create(who, DRM_SYNCOBJ_CREATE_SIGNALED);
    let handles = [h];
    let mut a = DrmSyncobjArray { handles: handles.as_ptr() as u64, count_handles: 1, pad: 0 };
    assert_eq!(call(who, DRM_IOCTL_SYNCOBJ_RESET, &mut a), 0);
    assert!(obj(who, h).fence().is_none());
    assert_eq!(call(who, DRM_IOCTL_SYNCOBJ_SIGNAL, &mut a), 0);
    assert!(obj(who, h).fence().unwrap().is_signaled());
    let mut none = DrmSyncobjArray::default();
    assert_eq!(call(who, DRM_IOCTL_SYNCOBJ_RESET, &mut none), e(Errno::Einval));
}

#[test]
fn timeline_points_query_and_available_wait() {
    let who = caller();
    let h = create(who, 0);
    let pending = DmaFence::new(dma_buf::context_alloc(1), 1, "t", "t");
    let o = obj(who, h);
    o.add_point(DmaFence::stub(), 1);
    o.add_point(pending.clone(), 2);
    let handles = [h];
    let mut out = [0u64];
    let mut q = DrmSyncobjTimelineArray { handles: handles.as_ptr() as u64, points: out.as_mut_ptr() as u64,
        count_handles: 1, flags: 0 };
    assert_eq!(call(who, DRM_IOCTL_SYNCOBJ_QUERY, &mut q), 0);
    assert_eq!(out[0], 1, "point 2 is submitted but not signaled");
    q.flags = DRM_SYNCOBJ_QUERY_FLAGS_LAST_SUBMITTED;
    assert_eq!(call(who, DRM_IOCTL_SYNCOBJ_QUERY, &mut q), 0);
    assert_eq!(out[0], 2);
    let tw = |points: &[u64], flags: u32| {
        let mut w = DrmSyncobjTimelineWait { handles: handles.as_ptr() as u64, points: points.as_ptr() as u64,
            count_handles: 1, flags, ..Default::default() };
        call(who, DRM_IOCTL_SYNCOBJ_TIMELINE_WAIT, &mut w)
    };
    assert_eq!(tw(&[1], 0), 0);
    assert_eq!(tw(&[2], 0), e(Errno::Etime));
    assert_eq!(tw(&[2], DRM_SYNCOBJ_WAIT_FLAGS_WAIT_AVAILABLE), 0);
    assert_eq!(tw(&[3], 0), e(Errno::Einval), "point 3 is not submitted");
    assert_eq!(tw(&[3], DRM_SYNCOBJ_WAIT_FLAGS_WAIT_AVAILABLE), e(Errno::Etime));
    let three = [3u64];
    let mut sig = DrmSyncobjTimelineArray { handles: handles.as_ptr() as u64, points: three.as_ptr() as u64,
        count_handles: 1, flags: 0 };
    assert_eq!(call(who, DRM_IOCTL_SYNCOBJ_TIMELINE_SIGNAL, &mut sig), 0);
    assert_eq!(tw(&[3], DRM_SYNCOBJ_WAIT_FLAGS_WAIT_AVAILABLE), 0);
    assert_eq!(tw(&[3], 0), e(Errno::Etime), "point 3 completes only after point 2");
    pending.signal();
    assert_eq!(tw(&[3], 0), 0);
    q.flags = 0;
    assert_eq!(call(who, DRM_IOCTL_SYNCOBJ_QUERY, &mut q), 0);
    assert_eq!(out[0], 3);
    assert_eq!(query_point(None, false), 0);
}

#[test]
fn transfer_between_binary_and_timeline() {
    let who = caller();
    let (bin, tl) = (create(who, DRM_SYNCOBJ_CREATE_SIGNALED), create(who, 0));
    let mut t = DrmSyncobjTransfer { src_handle: bin, dst_handle: tl, src_point: 0, dst_point: 5, ..Default::default() };
    assert_eq!(call(who, DRM_IOCTL_SYNCOBJ_TRANSFER, &mut t), 0);
    assert_eq!(obj(who, tl).fence().unwrap().seqno(), 5);
    let back = create(who, 0);
    let mut t = DrmSyncobjTransfer { src_handle: tl, dst_handle: back, src_point: 5, dst_point: 0, ..Default::default() };
    assert_eq!(call(who, DRM_IOCTL_SYNCOBJ_TRANSFER, &mut t), 0);
    assert!(obj(who, back).fence().unwrap().is_signaled());
    let mut missing = DrmSyncobjTransfer { src_handle: 99, dst_handle: back, ..Default::default() };
    assert_eq!(call(who, DRM_IOCTL_SYNCOBJ_TRANSFER, &mut missing), e(Errno::Enoent));
    let mut padded = DrmSyncobjTransfer { src_handle: tl, dst_handle: back, pad: 1, ..Default::default() };
    assert_eq!(call(who, DRM_IOCTL_SYNCOBJ_TRANSFER, &mut padded), e(Errno::Einval));
}

#[test]
fn fd_export_import_shares_the_object_and_the_fence() {
    let _guard = crate::TEST_LOCK.lock();
    let t = fdt();
    let (a, b) = (caller(), caller());
    let h = create(a, 0);
    let mut out = DrmSyncobjHandle { handle: h, ..Default::default() };
    assert_eq!(call(a, DRM_IOCTL_SYNCOBJ_HANDLE_TO_FD, &mut out), 0);
    assert!(t.cloexec(out.fd).unwrap());
    let mut imp = DrmSyncobjHandle { fd: out.fd, ..Default::default() };
    assert_eq!(call(b, DRM_IOCTL_SYNCOBJ_FD_TO_HANDLE, &mut imp), 0);
    obj(a, h).assign_signaled();
    assert!(obj(b, imp.handle).fence().unwrap().is_signaled(), "both handles name one object");
    // Export as sync_file, import into a fresh syncobj of another file.
    let mut sf = DrmSyncobjHandle { handle: h, flags: DRM_SYNCOBJ_HANDLE_TO_FD_FLAGS_EXPORT_SYNC_FILE, ..Default::default() };
    assert_eq!(call(a, DRM_IOCTL_SYNCOBJ_HANDLE_TO_FD, &mut sf), 0);
    let exported = sync_file::fence_from_fd(&t, sf.fd).expect("a sync_file");
    assert!(Arc::ptr_eq(&exported, &obj(a, h).fence().unwrap()));
    let c = create(b, 0);
    let mut back = DrmSyncobjHandle { handle: c, flags: DRM_SYNCOBJ_FD_TO_HANDLE_FLAGS_IMPORT_SYNC_FILE, fd: sf.fd, ..Default::default() };
    assert_eq!(call(b, DRM_IOCTL_SYNCOBJ_FD_TO_HANDLE, &mut back), 0);
    assert!(Arc::ptr_eq(&obj(b, c).fence().unwrap(), &exported));
    // Rejections: a point without TIMELINE, a non-syncobj fd, an empty export.
    let mut pt = DrmSyncobjHandle { handle: h, point: 1, ..Default::default() };
    assert_eq!(call(a, DRM_IOCTL_SYNCOBJ_HANDLE_TO_FD, &mut pt), e(Errno::Einval));
    let mut wrong = DrmSyncobjHandle { fd: sf.fd, ..Default::default() };
    assert_eq!(call(b, DRM_IOCTL_SYNCOBJ_FD_TO_HANDLE, &mut wrong), e(Errno::Einval));
    let empty = create(a, 0);
    let before = t.count();
    let mut ex = DrmSyncobjHandle { handle: empty, flags: DRM_SYNCOBJ_HANDLE_TO_FD_FLAGS_EXPORT_SYNC_FILE, ..Default::default() };
    assert_eq!(call(a, DRM_IOCTL_SYNCOBJ_HANDLE_TO_FD, &mut ex), e(Errno::Einval));
    assert_eq!(t.count(), before, "the reserved descriptor was returned");
    crate::set_current_for_tests(None);
}

struct Counter(AtomicU64);
struct CounterOps;
impl FileOps for CounterOps {
    fn write(&self, inode: &vfs::Inode, _off: u64, buf: &[u8]) -> vfs::KResult<usize> {
        if let Some(c) = inode.private::<Counter>() { c.0.fetch_add(u64::from_ne_bytes(buf.try_into().unwrap()), Ordering::SeqCst); }
        Ok(buf.len())
    }
}

static EVENTFD: sync::Spinlock<Option<FileRef>, sync::TaskList> = sync::Spinlock::new(None);
fn test_fdget(_fdt: &FdTable, fd: i32) -> Result<FileRef, Errno> {
    if fd != 5 { return Err(Errno::Ebadf); }
    EVENTFD.lock().clone().ok_or(Errno::Einval)
}

fn count(f: &FileRef) -> u64 { f.inode().private::<Counter>().unwrap().0.load(Ordering::SeqCst) }

#[test]
fn eventfd_fires_on_availability_or_completion() {
    let _guard = crate::TEST_LOCK.lock();
    let _t = fdt();
    let inode = vfs::InodeBuilder::new(vfs::get_next_ino() as u64, vfs::mk_mode(vfs::FileType::Fifo, 0o600),
        vfs::default_inode_ops(), Arc::new(CounterOps)).private(Arc::new(Counter(AtomicU64::new(0)))).build();
    let file = vfs::File::new(inode.clone(), vfs::Dentry::new_anon(inode), vfs::OpenFlags::O_RDWR);
    *EVENTFD.lock() = Some(file.clone());
    super::set_eventfd_fdget(test_fdget);
    let who = caller();
    let h = create(who, 0);
    let reg = |point: u64, flags: u32, fd: i32| {
        let mut r = DrmSyncobjEventfd { handle: h, flags, point, fd, pad: 0 };
        call(who, DRM_IOCTL_SYNCOBJ_EVENTFD, &mut r)
    };
    assert_eq!(reg(1, 0, 9), e(Errno::Ebadf));
    assert_eq!(reg(1, 1 << 3, 5), e(Errno::Einval));
    assert_eq!(reg(1, DRM_SYNCOBJ_WAIT_FLAGS_WAIT_AVAILABLE, 5), 0);
    assert_eq!(reg(1, 0, 5), 0);
    assert_eq!(count(&file), 0);
    let pending = DmaFence::new(dma_buf::context_alloc(1), 1, "t", "t");
    obj(who, h).add_point(pending.clone(), 1);
    assert_eq!(count(&file), 1, "WAIT_AVAILABLE fires when the point is submitted");
    pending.signal();
    assert_eq!(count(&file), 2, "the plain registration fires when the point signals");
    assert_eq!(reg(1, 0, 5), 0);
    assert_eq!(count(&file), 3, "an already signaled point fires at once");
    *EVENTFD.lock() = None;
    crate::set_current_for_tests(None);
    let _ = Vec::<u8>::new();
}
