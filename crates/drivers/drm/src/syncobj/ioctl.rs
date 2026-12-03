//! DRM syncobj ioctls (`47§19`) in the UAPI's admission order: driver
//! feature, flags/pad, handle lookup, then the operation.

use alloc::{sync::Arc, vec::Vec};

use dma_buf::{chain_prev_seqno, chain_walk, sync_file, unwrap_merge, DmaFence};
use syscall::errno::Errno;
use vfs::OpenFlags;

use super::object::{EventfdEntry, Syncobj};
use super::wait::{array_wait, find_fence, neg, WaitResult};
use super::{file, table};
use crate::uarg::{read_arg_prefix, write_arg_prefix};
use crate::*;

/// Which syncobj features the device's driver declares.
#[derive(Copy, Clone)]
pub(crate) struct Features { pub(crate) syncobj: bool, pub(crate) timeline: bool }

impl Features {
    pub(crate) fn of(driver: Option<&Arc<dyn DrmDriver>>) -> Self {
        Self { syncobj: driver.is_some_and(|d| d.supports_syncobj()),
               timeline: driver.is_some_and(|d| d.supports_syncobj_timeline()) }
    }
}

/// One DRM file making syncobj calls.
#[derive(Copy, Clone)]
pub(crate) struct Caller { pub(crate) card_id: u32, pub(crate) token: u64 }

/// Dispatch one syncobj ioctl. # Sleeps: y (waits)
pub(crate) fn ioctl(feat: Features, who: Caller, req: u64, arg: u64, user_size: usize) -> i64 {
    let needs_timeline = matches!(req, DRM_IOCTL_SYNCOBJ_TRANSFER | DRM_IOCTL_SYNCOBJ_TIMELINE_WAIT
        | DRM_IOCTL_SYNCOBJ_QUERY | DRM_IOCTL_SYNCOBJ_TIMELINE_SIGNAL | DRM_IOCTL_SYNCOBJ_EVENTFD);
    if !(if needs_timeline { feat.timeline } else { feat.syncobj }) { return neg(Errno::Eopnotsupp); }
    let r = match req {
        DRM_IOCTL_SYNCOBJ_CREATE => create(who, arg, user_size),
        DRM_IOCTL_SYNCOBJ_DESTROY => destroy(who, arg, user_size),
        DRM_IOCTL_SYNCOBJ_HANDLE_TO_FD => handle_to_fd(who, arg, user_size),
        DRM_IOCTL_SYNCOBJ_FD_TO_HANDLE => fd_to_handle(who, arg, user_size),
        DRM_IOCTL_SYNCOBJ_TRANSFER => transfer(who, arg, user_size),
        DRM_IOCTL_SYNCOBJ_WAIT => wait(who, arg, user_size),
        DRM_IOCTL_SYNCOBJ_TIMELINE_WAIT => timeline_wait(who, arg, user_size),
        DRM_IOCTL_SYNCOBJ_RESET | DRM_IOCTL_SYNCOBJ_SIGNAL => reset_or_signal(who, req, arg, user_size),
        DRM_IOCTL_SYNCOBJ_TIMELINE_SIGNAL => timeline_signal(who, arg, user_size),
        DRM_IOCTL_SYNCOBJ_QUERY => query(who, arg, user_size),
        DRM_IOCTL_SYNCOBJ_EVENTFD => eventfd(who, arg, user_size),
        _ => Err(neg(Errno::Enotty)),
    };
    r.map_or_else(|e| e, |_| 0)
}

fn rd<T: Copy + Default>(arg: u64, size: usize) -> WaitResult<T> { read_arg_prefix::<T>(arg, size).map_err(neg) }
fn wr<T: Copy>(arg: u64, v: T, size: usize) -> WaitResult<()> { write_arg_prefix(arg, v, size).map_err(neg) }
fn find(who: Caller, handle: u32) -> Option<Arc<Syncobj>> { table::find(who.card_id, who.token, handle) }

fn create(who: Caller, arg: u64, size: usize) -> WaitResult<()> {
    let mut a: DrmSyncobjCreate = rd(arg, size)?;
    if a.flags & !DRM_SYNCOBJ_CREATE_SIGNALED != 0 { return Err(neg(Errno::Einval)); }
    let obj = Syncobj::new();
    if a.flags & DRM_SYNCOBJ_CREATE_SIGNALED != 0 { obj.assign_signaled(); }
    a.handle = table::insert(who.card_id, who.token, obj);
    wr(arg, a, size)
}

fn destroy(who: Caller, arg: u64, size: usize) -> WaitResult<()> {
    let a: DrmSyncobjDestroy = rd(arg, size)?;
    if a.pad != 0 { return Err(neg(Errno::Einval)); }
    let obj = table::remove(who.card_id, who.token, a.handle).ok_or(neg(Errno::Einval))?;
    drop(obj);
    Ok(())
}

fn handle_to_fd(who: Caller, arg: u64, size: usize) -> WaitResult<()> {
    let mut a: DrmSyncobjHandle = rd(arg, size)?;
    let valid = DRM_SYNCOBJ_HANDLE_TO_FD_FLAGS_TIMELINE | DRM_SYNCOBJ_HANDLE_TO_FD_FLAGS_EXPORT_SYNC_FILE;
    if a.pad != 0 || a.flags & !valid != 0 { return Err(neg(Errno::Einval)); }
    let point = if a.flags & DRM_SYNCOBJ_HANDLE_TO_FD_FLAGS_TIMELINE != 0 { a.point } else { 0 };
    let (fdt, limit) = crate::fdenv::current().map_err(neg)?;
    if a.flags & DRM_SYNCOBJ_HANDLE_TO_FD_FLAGS_EXPORT_SYNC_FILE != 0 {
        let fd = fdt.get_unused_fd_flags(OpenFlags::O_CLOEXEC, limit).map_err(|_| neg(Errno::Emfile))?;
        let fence = find(who, a.handle).ok_or(neg(Errno::Enoent)).and_then(|obj| find_fence(&obj, point, 0));
        let fence = match fence { Ok(f) => f, Err(e) => { fdt.put_unused_fd(fd); return Err(e); } };
        fdt.fd_install(fd, sync_file::create_file(fence, [0; dma_buf::uapi::SYNC_NAME_LEN]));
        a.fd = fd;
        return wr(arg, a, size);
    }
    if a.point != 0 { return Err(neg(Errno::Einval)); }
    let obj = find(who, a.handle).ok_or(neg(Errno::Einval))?;
    a.fd = sync_file::install_cloexec(&fdt, file::create(obj), limit).map_err(neg)?;
    wr(arg, a, size)
}

fn fd_to_handle(who: Caller, arg: u64, size: usize) -> WaitResult<()> {
    let mut a: DrmSyncobjHandle = rd(arg, size)?;
    let valid = DRM_SYNCOBJ_FD_TO_HANDLE_FLAGS_TIMELINE | DRM_SYNCOBJ_FD_TO_HANDLE_FLAGS_IMPORT_SYNC_FILE;
    if a.pad != 0 || a.flags & !valid != 0 { return Err(neg(Errno::Einval)); }
    let point = if a.flags & DRM_SYNCOBJ_FD_TO_HANDLE_FLAGS_TIMELINE != 0 { a.point } else { 0 };
    let (fdt, _) = crate::fdenv::current().map_err(neg)?;
    if a.flags & DRM_SYNCOBJ_FD_TO_HANDLE_FLAGS_IMPORT_SYNC_FILE != 0 {
        let fence = sync_file::fence_from_fd(&fdt, a.fd).ok_or(neg(Errno::Einval))?;
        let obj = find(who, a.handle).ok_or(neg(Errno::Enoent))?;
        if point != 0 { obj.add_point(fence, point); } else { obj.replace_fence(Some(fence)); }
        return Ok(());
    }
    if a.point != 0 { return Err(neg(Errno::Einval)); }
    let f = fdt.get(a.fd).map_err(|_| neg(Errno::Einval))?;
    let obj = file::syncobj_of(&f).ok_or(neg(Errno::Einval))?;
    a.handle = table::insert(who.card_id, who.token, obj);
    wr(arg, a, size)
}

fn transfer(who: Caller, arg: u64, size: usize) -> WaitResult<()> {
    let a: DrmSyncobjTransfer = rd(arg, size)?;
    if a.pad != 0 { return Err(neg(Errno::Einval)); }
    let dst = find(who, a.dst_handle).ok_or(neg(Errno::Enoent))?;
    let src = find(who, a.src_handle).ok_or(neg(Errno::Enoent))?;
    let fence = find_fence(&src, a.src_point, a.flags)?;
    if a.dst_point != 0 { dst.add_point(unwrap_merge(&[fence]), a.dst_point); }
    else { dst.replace_fence(Some(fence)); }
    Ok(())
}

/// `drm_syncobj_array_find`: copy the handle array and resolve every entry.
fn find_array(who: Caller, handles: u64, count: u32) -> WaitResult<Vec<Arc<Syncobj>>> {
    let raw = read_u32s(handles, count)?;
    raw.into_iter().map(|h| find(who, h).ok_or(neg(Errno::Enoent))).collect()
}

fn read_u32s(addr: u64, count: u32) -> WaitResult<Vec<u32>> {
    let mut bytes = alloc::vec![0u8; count as usize * 4];
    uaccess::copy_from_user(&mut bytes, addr).map_err(neg)?;
    Ok(bytes.chunks_exact(4).map(|c| u32::from_ne_bytes([c[0], c[1], c[2], c[3]])).collect())
}

/// User point array; a null pointer means every point is 0.
fn read_points(addr: u64, count: u32) -> WaitResult<Vec<u64>> {
    if addr == 0 { return Ok(alloc::vec![0; count as usize]); }
    let mut bytes = alloc::vec![0u8; count as usize * 8];
    uaccess::copy_from_user(&mut bytes, addr).map_err(neg)?;
    Ok(bytes.chunks_exact(8).map(|c| u64::from_ne_bytes([c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]])).collect())
}

fn wait(who: Caller, arg: u64, size: usize) -> WaitResult<()> {
    let mut a: DrmSyncobjWait = rd(arg, size)?;
    let possible = DRM_SYNCOBJ_WAIT_FLAGS_WAIT_ALL | DRM_SYNCOBJ_WAIT_FLAGS_WAIT_FOR_SUBMIT
        | DRM_SYNCOBJ_WAIT_FLAGS_WAIT_DEADLINE;
    if a.flags & !possible != 0 { return Err(neg(Errno::Einval)); }
    if a.count_handles == 0 { return Ok(()); }
    let objs = find_array(who, a.handles, a.count_handles)?;
    let points = alloc::vec![0u64; objs.len()];
    a.first_signaled = array_wait(&objs, &points, a.flags, a.timeout_nsec)?;
    wr(arg, a, size)
}

fn timeline_wait(who: Caller, arg: u64, size: usize) -> WaitResult<()> {
    let mut a: DrmSyncobjTimelineWait = rd(arg, size)?;
    let possible = DRM_SYNCOBJ_WAIT_FLAGS_WAIT_ALL | DRM_SYNCOBJ_WAIT_FLAGS_WAIT_FOR_SUBMIT
        | DRM_SYNCOBJ_WAIT_FLAGS_WAIT_AVAILABLE | DRM_SYNCOBJ_WAIT_FLAGS_WAIT_DEADLINE;
    if a.flags & !possible != 0 { return Err(neg(Errno::Einval)); }
    if a.count_handles == 0 { return Ok(()); }
    let objs = find_array(who, a.handles, a.count_handles)?;
    let points = read_points(a.points, a.count_handles)?;
    a.first_signaled = array_wait(&objs, &points, a.flags, a.timeout_nsec)?;
    wr(arg, a, size)
}

fn reset_or_signal(who: Caller, req: u64, arg: u64, size: usize) -> WaitResult<()> {
    let a: DrmSyncobjArray = rd(arg, size)?;
    if a.pad != 0 || a.count_handles == 0 { return Err(neg(Errno::Einval)); }
    for obj in find_array(who, a.handles, a.count_handles)? {
        if req == DRM_IOCTL_SYNCOBJ_RESET { obj.replace_fence(None); } else { obj.assign_signaled(); }
    }
    Ok(())
}

fn timeline_signal(who: Caller, arg: u64, size: usize) -> WaitResult<()> {
    let a: DrmSyncobjTimelineArray = rd(arg, size)?;
    if a.flags != 0 || a.count_handles == 0 { return Err(neg(Errno::Einval)); }
    let objs = find_array(who, a.handles, a.count_handles)?;
    let points = read_points(a.points, a.count_handles)?;
    for (obj, point) in objs.iter().zip(points) { obj.add_point(DmaFence::stub(), point); }
    Ok(())
}

/// Highest signaled point of a timeline slot; `last_submitted` reports the
/// newest point instead. A binary slot reports 0. # C: O(points)
pub(crate) fn query_point(slot: Option<Arc<DmaFence>>, last_submitted: bool) -> u64 {
    let Some(fence) = slot.filter(|f| f.is_chain()) else { return 0 };
    if last_submitted { return fence.seqno(); }
    let mut last = Arc::clone(&fence);
    let mut iter = Some(Arc::clone(&fence));
    while let Some(f) = iter {
        if f.context() != fence.context() { break; }
        iter = chain_walk(&f);
        last = f;
    }
    if last.is_signaled() { last.seqno() } else { chain_prev_seqno(&last) }
}

fn query(who: Caller, arg: u64, size: usize) -> WaitResult<()> {
    let a: DrmSyncobjTimelineArray = rd(arg, size)?;
    if a.flags & !DRM_SYNCOBJ_QUERY_FLAGS_LAST_SUBMITTED != 0 || a.count_handles == 0 { return Err(neg(Errno::Einval)); }
    let objs = find_array(who, a.handles, a.count_handles)?;
    let last = a.flags & DRM_SYNCOBJ_QUERY_FLAGS_LAST_SUBMITTED != 0;
    for (i, obj) in objs.iter().enumerate() {
        let point = query_point(obj.fence(), last);
        uaccess::put_user_u64(a.points + i as u64 * 8, point).map_err(neg)?;
    }
    Ok(())
}

fn eventfd(who: Caller, arg: u64, size: usize) -> WaitResult<()> {
    let a: DrmSyncobjEventfd = rd(arg, size)?;
    if a.flags & !DRM_SYNCOBJ_WAIT_FLAGS_WAIT_AVAILABLE != 0 || a.pad != 0 { return Err(neg(Errno::Einval)); }
    let obj = find(who, a.handle).ok_or(neg(Errno::Enoent))?;
    let (fdt, _) = crate::fdenv::current().map_err(neg)?;
    let file = super::eventfd::fdget(&fdt, a.fd).map_err(neg)?;
    obj.add_eventfd(EventfdEntry { file, point: a.point, flags: a.flags });
    Ok(())
}
