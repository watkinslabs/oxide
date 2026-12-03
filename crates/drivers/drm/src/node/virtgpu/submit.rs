//! `DRM_IOCTL_VIRTGPU_EXECBUFFER`: admission, buffer list, in-fences
//! (sync_file and syncobjs), the out fence, and its sync_file/syncobj
//! publication after the command is queued.

use alloc::{sync::Arc, vec::Vec};

use dma_buf::{sync_file, unwrap, DmaFence, FenceWait};
use syscall::errno::Errno;
use vfs::OpenFlags;

use super::ioctl::{ensure_context, file_context, FileContext};
use crate::dumb::TABLES;
use crate::syncobj::{self, Syncobj};
use crate::{DrmDriver, DrmVirtgpuExecbuffer, DrmVirtgpuExecbufferSyncobj, VirtgpuFence};

fn neg(e: Errno) -> i64 { -(e.as_i32() as i64) }

/// Fence context and ring a submission completes on: the file's ring
/// context with RING_IDX, else the device context and ring 0.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(super) struct Timeline { pub(super) context: u64, pub(super) ring_idx: u32, pub(super) ring_info: bool }

/// EXECBUFFER admission in UAPI order: flag mask, ring index against the
/// file's rings and their fence contexts, then the stream the device can
/// carry. A zero-length stream is a valid submission (a pure fence point).
/// The context itself is created after admission when the file has none.
/// # C: O(1)
pub(super) fn execbuffer_admission(request: &DrmVirtgpuExecbuffer, ctx: &FileContext, device_fence_ctx: u64,
    max_command_bytes: u32) -> Result<Timeline, Errno>
{
    if request.flags & !crate::VIRTGPU_EXECBUF_FLAGS != 0 { return Err(Errno::Einval); }
    let ring = request.flags & crate::VIRTGPU_EXECBUF_RING_IDX != 0;
    let timeline = if ring {
        if request.ring_idx >= ctx.num_rings || ctx.base_fence_ctx == 0 { return Err(Errno::Einval); }
        Timeline { context: ctx.base_fence_ctx + request.ring_idx as u64, ring_idx: request.ring_idx, ring_info: true }
    } else {
        Timeline { context: device_fence_ctx, ring_idx: 0, ring_info: false }
    };
    // Fence events on the DRM file need a typed event queue this node does
    // not have; a polled ring would never report completion.
    if ring && ctx.ring_mask & (1u64 << request.ring_idx) != 0 { return Err(Errno::Enotsupp); }
    // The stream is copied into one device buffer; a larger one cannot be
    // allocated.
    if request.size > max_command_bytes { return Err(Errno::Enomem); }
    Ok(timeline)
}

/// An out fence exists when a descriptor, a syncobj or a buffer object's
/// reservation will publish it. # C: O(1)
pub(super) fn wants_out_fence(request: &DrmVirtgpuExecbuffer) -> bool {
    request.flags & crate::VIRTGPU_EXECBUF_FENCE_FD_OUT != 0 || request.num_out_syncobjs != 0
        || request.num_bo_handles != 0
}

/// Read entry `i` of a syncobj descriptor array: `stride` bytes apart, a
/// shorter stride zero-extends, a longer one is truncated. # C: O(1)
fn syncobj_desc(base: u64, stride: u32, i: u32) -> Result<DrmVirtgpuExecbufferSyncobj, i64> {
    let addr = base.wrapping_add(i as u64 * stride as u64);
    crate::uarg::read_arg_prefix::<DrmVirtgpuExecbufferSyncobj>(addr, stride as usize).map_err(neg)
}

/// Wait for every leaf of `fence` that is not on `timeline`. # Sleeps: y
pub(super) fn wait_foreign(fence: &Arc<DmaFence>, timeline: u64) -> Result<(), i64> {
    for leaf in unwrap(fence) {
        if leaf.context() == timeline { continue; }
        match leaf.wait(true, 0) {
            FenceWait::Signaled => {}
            _ => return Err(-syscall::restart::ERESTARTSYS),
        }
    }
    Ok(())
}

struct PostDep { obj: Arc<Syncobj>, point: u64 }

/// Submission state that must be unwound on every exit (`cleanup_submit`).
struct Submit { fd: Option<i32>, resets: Vec<Arc<Syncobj>> }

pub(super) fn execbuffer(driver: Option<Arc<dyn DrmDriver>>, arg: u64, card_id: u32, token: u64) -> i64 {
    let Ok(mut request) = crate::uarg::read_arg::<DrmVirtgpuExecbuffer>(arg) else { return neg(Errno::Efault) };
    let Some(driver) = driver else { return neg(Errno::Enotty) };
    let Some(caps) = driver.virtgpu_blob_caps().filter(|caps| caps.virgl_3d) else { return neg(Errno::Enosys) };
    let ctx = file_context(card_id, token);
    let timeline = match execbuffer_admission(&request, &ctx, driver.virtgpu_fence_context(), caps.max_command_bytes) {
        Ok(t) => t,
        Err(e) => return neg(e),
    };
    let ctx = ensure_context(&driver, card_id, token);
    if ctx.context_id == 0 { return neg(Errno::Enomem); }
    let mut submit = Submit { fd: None, resets: Vec::new() };
    let result = run(&driver, &mut request, ctx, timeline, card_id, token, &mut submit);
    // Consumed in-syncobjs are reset whether or not the submission went out.
    for obj in submit.resets.drain(..) { obj.replace_fence(None); }
    match result {
        Ok(()) => if crate::uarg::write_arg(arg, request).is_err() { neg(Errno::Efault) } else { 0 },
        Err(e) => {
            if let (Some(fd), Ok((fdt, _))) = (submit.fd, crate::fdenv::current()) { fdt.put_unused_fd(fd); }
            e
        }
    }
}

fn run(driver: &Arc<dyn DrmDriver>, request: &mut DrmVirtgpuExecbuffer, ctx: FileContext, timeline: Timeline,
    card_id: u32, token: u64, submit: &mut Submit) -> Result<(), i64>
{
    let out = wants_out_fence(request).then(|| VirtgpuFence {
        fence: DmaFence::new(timeline.context, 0, crate::VIRTGPU_FENCE_DRIVER, crate::VIRTGPU_FENCE_TIMELINE),
        ring_info: timeline.ring_info,
    });
    let (resources, resvs) = buffer_list(request, card_id, token)?;
    let mut command = alloc::vec![0u8; request.size as usize];
    if !command.is_empty() && uaccess::copy_from_user(&mut command, request.command).is_err() {
        return Err(neg(Errno::Efault));
    }
    let fdt = if request.flags & (crate::VIRTGPU_EXECBUF_FENCE_FD_OUT | crate::VIRTGPU_EXECBUF_FENCE_FD_IN) != 0 {
        Some(crate::fdenv::current().map_err(neg)?)
    } else { None };
    if request.flags & crate::VIRTGPU_EXECBUF_FENCE_FD_OUT != 0 {
        let (t, limit) = fdt.as_ref().ok_or(neg(Errno::Ebadf))?;
        submit.fd = Some(t.get_unused_fd_flags(OpenFlags::O_CLOEXEC, *limit).map_err(|_| neg(Errno::Emfile))?);
    }
    let mut post = Vec::with_capacity(request.num_out_syncobjs as usize);
    for i in 0..request.num_out_syncobjs {
        let d = syncobj_desc(request.out_syncobjs, request.syncobj_stride, i)?;
        if d.flags != 0 { return Err(neg(Errno::Einval)); }
        let obj = syncobj::find(card_id, token, d.handle).ok_or(neg(Errno::Einval))?;
        post.push(PostDep { obj, point: d.point });
    }
    for i in 0..request.num_in_syncobjs {
        let d = syncobj_desc(request.in_syncobjs, request.syncobj_stride, i)?;
        if d.flags & !crate::VIRTGPU_EXECBUF_SYNCOBJ_FLAGS != 0 { return Err(neg(Errno::Einval)); }
        let obj = syncobj::find(card_id, token, d.handle).ok_or(neg(Errno::Enoent))?;
        let fence = syncobj::find_fence(&obj, d.point, 0)?;
        wait_foreign(&fence, timeline.context)?;
        if d.flags & crate::VIRTGPU_EXECBUF_SYNCOBJ_RESET != 0 { submit.resets.push(obj); }
    }
    if request.flags & crate::VIRTGPU_EXECBUF_FENCE_FD_IN != 0 {
        let (t, _) = fdt.as_ref().ok_or(neg(Errno::Ebadf))?;
        let fence = sync_file::fence_from_fd(t, request.fence_fd).ok_or(neg(Errno::Einval))?;
        wait_foreign(&fence, timeline.context)?;
    }
    if !driver.virtgpu_submit(ctx.context_id, timeline.ring_idx, &command, &resources, out.clone()) {
        return Err(neg(Errno::Enotsupp));
    }
    let Some(out) = out else { return Ok(()) };
    // Implicit sync: every object the stream names is written until it ends.
    for resv in resvs { resv.add_fence(Arc::clone(&out.fence), dma_buf::ResvUsage::Write); }
    if let (Some(fd), Some((t, _))) = (submit.fd.take(), fdt.as_ref()) {
        t.fd_install(fd, sync_file::create_file(Arc::clone(&out.fence), [0; dma_buf::uapi::SYNC_NAME_LEN]));
        request.fence_fd = fd;
    }
    for p in post {
        if p.point != 0 { p.obj.add_point(Arc::clone(&out.fence), p.point); }
        else { p.obj.replace_fence(Some(Arc::clone(&out.fence))); }
    }
    Ok(())
}

/// Copy the BO handle list and resolve each owned handle to its resource
/// and reservation.
fn buffer_list(request: &DrmVirtgpuExecbuffer, card_id: u32, token: u64)
    -> Result<(Vec<u32>, Vec<Arc<dma_buf::Resv>>), i64>
{
    let bytes = request.num_bo_handles as usize * 4;
    let mut handles = Vec::new();
    if handles.try_reserve_exact(bytes).is_err() { return Err(neg(Errno::Enomem)); }
    handles.resize(bytes, 0u8);
    if !handles.is_empty() && uaccess::copy_from_user(&mut handles, request.bo_handles).is_err() {
        return Err(neg(Errno::Efault));
    }
    let tables = TABLES.lock();
    let mut resources = Vec::with_capacity(handles.len() / 4);
    let mut resvs = Vec::with_capacity(handles.len() / 4);
    for raw in handles.chunks_exact(4) {
        let handle = u32::from_ne_bytes([raw[0], raw[1], raw[2], raw[3]]);
        let Some(buf) = tables.find_buf_owned(card_id, token, handle) else { return Err(neg(Errno::Enoent)) };
        if buf.resource_id == 0 { return Err(neg(Errno::Einval)); }
        resources.push(buf.resource_id);
        resvs.push(Arc::clone(&buf.resv));
    }
    Ok((resources, resvs))
}
