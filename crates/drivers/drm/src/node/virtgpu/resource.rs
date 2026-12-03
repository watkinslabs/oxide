//! Guest-backed resources: RESOURCE_CREATE, RESOURCE_INFO, TRANSFER_TO_HOST
//! / TRANSFER_FROM_HOST and WAIT. Every device command that accesses an
//! object carries a fence, published in the object's reservation.

use alloc::sync::Arc;

use dma_buf::{DmaFence, FenceWait, Resv, ResvUsage};
use syscall::errno::Errno;

use super::blob::open_handle;
use super::ioctl::ensure_context;
use crate::dumb::{alloc_dumb_handle, free_buf_pages, order_for_bytes, release_object, DumbBuf, TABLES};
use crate::{DrmDriver, VirtgpuFence, VIRTGPU_BLOB_MEM_GUEST, VIRTGPU_BLOB_MEM_HOST3D, VIRTGPU_BLOB_MEM_HOST3D_GUEST};

fn neg(e: Errno) -> i64 { -(e.as_i32() as i64) }

/// Longest a blocking WAIT sleeps before reporting the object busy.
const WAIT_TIMEOUT_NS: u64 = 15_000_000_000;

/// Fence of one in-kernel command on the device timeline. # C: O(1)
fn device_fence(driver: &Arc<dyn DrmDriver>) -> VirtgpuFence {
    VirtgpuFence {
        fence: DmaFence::new(driver.virtgpu_fence_context(), 0, crate::VIRTGPU_FENCE_DRIVER, crate::VIRTGPU_FENCE_TIMELINE),
        ring_info: false,
    }
}

/// RESOURCE_CREATE parameter check on a device without 3D: only a single
/// 2D texture is expressible. # C: O(1)
pub(super) fn verify_2d(rc: &crate::DrmVirtgpuResourceCreate) -> bool {
    rc.depth <= 1 && rc.nr_samples <= 1 && rc.last_level <= 1 && rc.target == 2 && rc.array_size <= 1
}

/// `DRM_IOCTL_VIRTGPU_RESOURCE_CREATE`: a guest-backed host resource. Only
/// the two handles are written back. # Sleeps: y # C: O(pages)
pub(super) fn create(driver: Option<Arc<dyn DrmDriver>>, arg: u64, card_id: u32, token: u64) -> i64 {
    let Ok(mut rc) = crate::uarg::read_arg::<crate::DrmVirtgpuResourceCreate>(arg) else { return neg(Errno::Efault) };
    let Some(driver) = driver else { return neg(Errno::Enotty) };
    let Some(caps) = driver.virtgpu_blob_caps() else { return neg(Errno::Enotty) };
    let mut params = crate::VirtgpuResourceParams { format: rc.format, width: rc.width, height: rc.height,
        ..Default::default() };
    if caps.virgl_3d {
        ensure_context(&driver, card_id, token);
        params = crate::VirtgpuResourceParams { target: rc.target, bind: rc.bind, depth: rc.depth,
            array_size: rc.array_size, last_level: rc.last_level, nr_samples: rc.nr_samples, flags: rc.flags,
            virgl: true, ..params };
    } else if !verify_2d(&rc) {
        return neg(Errno::Einval);
    }
    // A zero size is one page; the backing is whole pages.
    let size = crate::dumb::align_up_u64((rc.size as u64).max(1), hal::PAGE_SIZE_BYTES as u64);
    let order = order_for_bytes(size);
    let Some(pa) = pmm::setup::alloc_contig_object(pmm::Order(order)) else { return neg(Errno::Enomem) };
    params.pa = pa;
    params.size = size;
    let fence = device_fence(&driver);
    let Some(resource_id) = driver.virtgpu_resource_create(&params, Some(fence.clone())) else {
        free_buf_pages(pa, order);
        return neg(Errno::Enomem);
    };
    let resv = Resv::new();
    resv.add_fence(fence.fence, ResvUsage::Write);
    let handle = alloc_dumb_handle();
    TABLES.lock().insert_buf(DumbBuf {
        card_id, handle, resource_id, pa, size, order, w: rc.width, h: rc.height, refcnt: 1, resv,
        ..Default::default()
    }, token);
    open_handle(&driver, card_id, token, resource_id);
    rc.bo_handle = handle;
    rc.res_handle = resource_id;
    if crate::uarg::write_arg(arg, rc).is_err() {
        let freed = TABLES.lock().close_handle(card_id, token, handle).ok().flatten();
        if let Some(obj) = freed { release_object(card_id, obj); }
        return neg(Errno::Efault);
    }
    0
}

/// `DRM_IOCTL_VIRTGPU_RESOURCE_INFO`: `blob_mem` is reported for host3d
/// blobs only; other objects leave the caller's value. # C: O(handles)
pub(super) fn info(arg: u64, card_id: u32, token: u64) -> i64 {
    let Ok(mut info) = crate::uarg::read_arg::<crate::DrmVirtgpuResourceInfo>(arg) else { return neg(Errno::Efault) };
    let (resource_id, size, blob_mem) = {
        let tables = TABLES.lock();
        let Some(buf) = tables.find_buf_owned(card_id, token, info.bo_handle) else { return neg(Errno::Enoent) };
        (buf.resource_id, buf.size, buf.blob_mem)
    };
    info.res_handle = resource_id;
    info.size = size.min(u32::MAX as u64) as u32;
    if matches!(blob_mem, VIRTGPU_BLOB_MEM_HOST3D | VIRTGPU_BLOB_MEM_HOST3D_GUEST) { info.blob_mem = blob_mem; }
    if crate::uarg::write_arg(arg, info).is_err() { return neg(Errno::Efault); }
    0
}

/// A transfer needs a host copy: a guest-only blob (or an object without a
/// resource) has none. # C: O(1)
pub(super) fn has_host_copy(blob_mem: u32, resource_id: u32) -> bool {
    blob_mem != VIRTGPU_BLOB_MEM_GUEST && resource_id != 0
}

/// Explicit strides describe a host3d blob's backing only. # C: O(1)
pub(super) fn strides_ok(blob_mem: u32, req: &crate::DrmVirtgpu3dTransfer) -> bool {
    matches!(blob_mem, VIRTGPU_BLOB_MEM_HOST3D | VIRTGPU_BLOB_MEM_HOST3D_GUEST)
        || (req.stride == 0 && req.layer_stride == 0)
}

/// `DRM_IOCTL_VIRTGPU_TRANSFER_TO_HOST` / `_FROM_HOST`, decided in UAPI
/// order: FROM_HOST needs a 3D device and creates the context before the
/// lookup; TO_HOST looks up first, and a 2D device only uploads. A 3D
/// transfer runs in the file's context and fences the object.
/// # Sleeps: y # C: O(handles)
pub(super) fn transfer(driver: Option<Arc<dyn DrmDriver>>, arg: u64, card_id: u32, token: u64, to_host: bool) -> i64 {
    let Ok(req) = crate::uarg::read_arg::<crate::DrmVirtgpu3dTransfer>(arg) else { return neg(Errno::Efault) };
    let Some(driver) = driver else { return neg(Errno::Enotty) };
    let virgl = driver.virtgpu_blob_caps().is_some_and(|c| c.virgl_3d);
    if !to_host && !virgl { return neg(Errno::Enosys); }
    if !to_host { ensure_context(&driver, card_id, token); }
    let Some((resource_id, blob_mem, resv)) = TABLES.lock().find_buf_owned(card_id, token, req.bo_handle)
        .map(|b| (b.resource_id, b.blob_mem, Arc::clone(&b.resv))) else { return neg(Errno::Enoent) };
    if !has_host_copy(blob_mem, resource_id) { return neg(Errno::Einval); }
    let ctx_id = if virgl { ensure_context(&driver, card_id, token).context_id } else { 0 };
    if virgl && !strides_ok(blob_mem, &req) { return neg(Errno::Einval); }
    let transfer = crate::VirtgpuTransfer { to_host, ctx_id, resource_id, bx: req.bx, offset: req.offset as u64,
        level: req.level, stride: req.stride, layer_stride: req.layer_stride };
    let fence = virgl.then(|| device_fence(&driver));
    if !driver.virtgpu_transfer(&transfer, fence.clone()) { return neg(Errno::Enomem); }
    if let Some(f) = fence { resv.add_fence(f.fence, ResvUsage::Write); }
    0
}

/// `DRM_IOCTL_VIRTGPU_WAIT`: the object's implicit read and write fences.
/// NOWAIT reports busy with EBUSY; a blocking wait gives up after 15 s with
/// EBUSY. # Sleeps: y # C: O(fences)
pub(super) fn wait(arg: u64, card_id: u32, token: u64) -> i64 {
    let Ok(req) = crate::uarg::read_arg::<crate::DrmVirtgpu3dWait>(arg) else { return neg(Errno::Efault) };
    let Some(resv) = TABLES.lock().find_buf_owned(card_id, token, req.handle).map(|b| Arc::clone(&b.resv))
        else { return neg(Errno::Enoent) };
    if req.flags & crate::VIRTGPU_WAIT_NOWAIT != 0 {
        return if resv.test_signaled(ResvUsage::Read) { 0 } else { neg(Errno::Ebusy) };
    }
    let deadline = sched::live::timer_list::now_ns().saturating_add(WAIT_TIMEOUT_NS);
    match resv.wait(ResvUsage::Read, true, deadline) {
        FenceWait::Signaled => 0,
        FenceWait::TimedOut => neg(Errno::Ebusy),
        FenceWait::Interrupted => -syscall::restart::ERESTARTSYS,
    }
}
