use alloc::{sync::Arc, vec::Vec};
use sync::{Spinlock, TaskList as DriverLockClass};

use crate::{DrmDriver, VirtgpuCaps};
use crate::dumb::{alloc_dumb_handle, dumb_size, free_buf_pages, order_for_bytes, DumbBuf, TABLES};
use syscall::errno::Errno;

/// Per-file context (`virtio_gpu_fpriv`): `num_rings` bounds EXECBUFFER's
/// ring index; `ring_mask` only selects rings that post DRM fence events;
/// `base_fence_ctx` is the first of `num_rings` fence contexts, 0 until
/// CONTEXT_INIT named a ring count.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub(super) struct FileContext { pub(super) card_id: u32, pub(super) token: u64, pub(super) context_id: u32,
    pub(super) num_rings: u32, pub(super) ring_mask: u64, pub(super) base_fence_ctx: u64 }
static FILE_CONTEXTS: Spinlock<Vec<FileContext>, DriverLockClass> = Spinlock::new(Vec::new());

/// DRM matches an ioctl by direction, type and number, not size: a caller
/// built against an older (shorter) or newer struct is served with its own
/// length — input zero-extended, output truncated. Map such a request to the
/// canonical number and the caller's length. Only ioctls whose handler
/// transfers the caller's length are listed. # C: O(1)
pub(in crate::node) fn canonical_request(req: u64) -> Option<(u64, usize)> {
    let sizeless = |r: u64| r & !(crate::IOC_SIZE_MASK << crate::IOC_SIZE_SHIFT);
    [crate::DRM_IOCTL_VIRTGPU_RESOURCE_CREATE_BLOB,
     crate::DRM_IOCTL_SYNCOBJ_CREATE, crate::DRM_IOCTL_SYNCOBJ_DESTROY, crate::DRM_IOCTL_SYNCOBJ_HANDLE_TO_FD,
     crate::DRM_IOCTL_SYNCOBJ_FD_TO_HANDLE, crate::DRM_IOCTL_SYNCOBJ_WAIT, crate::DRM_IOCTL_SYNCOBJ_RESET,
     crate::DRM_IOCTL_SYNCOBJ_SIGNAL, crate::DRM_IOCTL_SYNCOBJ_TIMELINE_WAIT, crate::DRM_IOCTL_SYNCOBJ_QUERY,
     crate::DRM_IOCTL_SYNCOBJ_TRANSFER, crate::DRM_IOCTL_SYNCOBJ_TIMELINE_SIGNAL,
     crate::DRM_IOCTL_SYNCOBJ_EVENTFD].into_iter()
        .find(|canonical| sizeless(*canonical) == sizeless(req))
        .map(|canonical| (canonical, crate::ioc_size(req)))
}

/// The file's created context id, or 0 before CONTEXT_INIT. # C: O(files)
pub(in crate::node) fn context_of(card_id: u32, token: u64) -> u32 {
    file_context(card_id, token).context_id
}

/// The file's context state; all zero before CONTEXT_INIT. # C: O(files)
pub(super) fn file_context(card_id: u32, token: u64) -> FileContext {
    FILE_CONTEXTS.lock().iter().find(|c| c.card_id == card_id && c.token == token).copied()
        .unwrap_or(FileContext { card_id, token, ..Default::default() })
}

/// Dispatch virtio-gpu's driver-private UAPI.  The generic DRM node owns
/// descriptor routing; driver identity decides whether the command exists.
pub(in crate::node) fn ioctl(driver: Option<Arc<dyn DrmDriver>>, req: u64, arg: u64, card_id: u32, token: u64,
    user_size: usize) -> i64 {
    match req {
        crate::DRM_IOCTL_VIRTGPU_MAP => super::blob::map(arg, card_id, token),
        crate::DRM_IOCTL_VIRTGPU_GETPARAM => getparam(driver, arg),
        crate::DRM_IOCTL_VIRTGPU_GET_CAPS => get_caps(driver, arg),
        crate::DRM_IOCTL_VIRTGPU_CONTEXT_INIT => context_init(driver, arg, card_id, token),
        crate::DRM_IOCTL_VIRTGPU_RESOURCE_CREATE => resource_create(driver, arg, card_id, token),
        crate::DRM_IOCTL_VIRTGPU_RESOURCE_CREATE_BLOB => super::blob::create_blob(driver, arg, card_id, token, user_size),
        crate::DRM_IOCTL_VIRTGPU_RESOURCE_INFO => resource_info(arg, card_id, token),
        crate::DRM_IOCTL_VIRTGPU_EXECBUFFER => super::submit::execbuffer(driver, arg, card_id, token),
        _ => -(Errno::Enotty.as_i32() as i64),
    }
}

fn resource_create(driver: Option<Arc<dyn DrmDriver>>, arg: u64, card_id: u32, token: u64) -> i64 {
    let Ok(mut request) = crate::uarg::read_arg::<crate::DrmVirtgpuResourceCreate>(arg)
        else { return -(Errno::Efault.as_i32() as i64) };
    if request.target != 2 || request.width == 0 || request.height == 0
        || request.depth > 1 || request.array_size > 1 || request.last_level > 1
        || request.nr_samples > 1 || request.flags != 0 || request.bo_handle != 0 {
        return -(Errno::Einval.as_i32() as i64);
    }
    let Some(driver) = driver else { return -(Errno::Enotty.as_i32() as i64) };
    let Some(stride) = request.width.checked_mul(4) else {
        return -(Errno::Einval.as_i32() as i64);
    };
    let Some(required) = dumb_size(stride, request.height).filter(|size| *size != 0) else {
        return -(Errno::Einval.as_i32() as i64);
    };
    let size = required.max(request.size as u64);
    let order = order_for_bytes(size);
    let Some(pa) = pmm::setup::alloc_contig_object(pmm::Order(order)) else {
        return -(Errno::Enomem.as_i32() as i64);
    };
    let handle = alloc_dumb_handle();
    let Some(resource_id) = driver.virtgpu_resource_create(pa, size, request.format,
        request.width, request.height) else {
        free_buf_pages(pa, order);
        return -(Errno::Enotsupp.as_i32() as i64);
    };
    TABLES.lock().insert_buf(DumbBuf {
        card_id, handle, resource_id, blob_mem: 0, owner_token: token, pa, size, order,
        w: request.width, h: request.height, pitch: stride, bpp: 32,
        refcnt: 1, mmap_refs: 0, deleted: false,
    });
    super::blob::open_handle(&driver, card_id, token, resource_id);
    request.bo_handle = handle;
    request.res_handle = resource_id;
    request.size = size.min(u32::MAX as u64) as u32;
    request.stride = stride;
    if crate::uarg::write_arg(arg, request).is_err() {
        let _ = driver.virtgpu_resource_destroy(resource_id);
        if let Some((pa, order)) = TABLES.lock().unref_handle(card_id, handle) { free_buf_pages(pa, order); }
        return -(Errno::Efault.as_i32() as i64);
    }
    0
}

fn resource_info(arg: u64, card_id: u32, token: u64) -> i64 {
    let Ok(mut info) = crate::uarg::read_arg::<crate::DrmVirtgpuResourceInfo>(arg)
        else { return -(Errno::Efault.as_i32() as i64) };
    let (resource_id, size, blob_mem) = {
        let tables = TABLES.lock();
        let Some(buf) = tables.find_buf_owned(card_id, token, info.bo_handle) else {
            return -(Errno::Einval.as_i32() as i64);
        };
        (buf.resource_id, buf.size, buf.blob_mem)
    };
    info.res_handle = resource_id;
    info.size = size.min(u32::MAX as u64) as u32;
    info.blob_mem = blob_mem;
    if crate::uarg::write_arg(arg, info).is_err() { return -(Errno::Efault.as_i32() as i64); }
    0
}

fn context_init(driver: Option<Arc<dyn DrmDriver>>, arg: u64, card_id: u32, token: u64) -> i64 {
    let Ok(request) = crate::uarg::read_arg::<crate::DrmVirtgpuContextInit>(arg)
        else { return -(Errno::Efault.as_i32() as i64) };
    if request.num_params > 4 || (request.num_params != 0 && request.ctx_set_params == 0) {
        return -(Errno::Einval.as_i32() as i64);
    }
    let mut capset_id = 0u32;
    let mut num_rings = 0u32;
    let mut ring_mask = 0u64;
    let mut rings_named = false;
    let mut debug_name = Vec::new();
    let mut seen = 0u8;
    for index in 0..request.num_params {
        let Some(offset) = (index as u64).checked_mul(16)
            .and_then(|n| request.ctx_set_params.checked_add(n)) else {
            return -(Errno::Efault.as_i32() as i64);
        };
        let Ok(param) = crate::uarg::read_arg::<crate::DrmVirtgpuContextSetParam>(offset)
            else { return -(Errno::Efault.as_i32() as i64) };
        match param.param {
            crate::VIRTGPU_CONTEXT_PARAM_CAPSET_ID => {
                if seen & 1 != 0 { return -(Errno::Einval.as_i32() as i64); }
                if param.value > u32::MAX as u64 { return -(Errno::Einval.as_i32() as i64); }
                capset_id = param.value as u32;
                seen |= 1;
            }
            crate::VIRTGPU_CONTEXT_PARAM_NUM_RINGS => {
                if seen & 2 != 0 { return -(Errno::Einval.as_i32() as i64); }
                if param.value > u32::MAX as u64 { return -(Errno::Einval.as_i32() as i64); }
                num_rings = param.value as u32;
                rings_named = true;
                seen |= 2;
            }
            crate::VIRTGPU_CONTEXT_PARAM_POLL_RINGS_MASK => {
                if seen & 4 != 0 { return -(Errno::Einval.as_i32() as i64); }
                ring_mask = param.value;
                seen |= 4;
            }
            crate::VIRTGPU_CONTEXT_PARAM_DEBUG_NAME => {
                if seen & 8 != 0 { return -(Errno::Einval.as_i32() as i64); }
                let Ok(name) = uaccess::strncpy_from_user(param.value, 64) else {
                    return -(Errno::Efault.as_i32() as i64);
                };
                debug_name = name;
                seen |= 8;
            }
            _ => return -(Errno::Einval.as_i32() as i64),
        }
    }
    if num_rings > 64 { return -(Errno::Einval.as_i32() as i64); }
    let valid_mask = if num_rings == 64 { u64::MAX } else { (1u64 << num_rings).wrapping_sub(1) };
    if ring_mask & !valid_mask != 0 { return -(Errno::Einval.as_i32() as i64); }
    let Some(driver) = driver else { return -(Errno::Enotty.as_i32() as i64) };
    let contexts = FILE_CONTEXTS.lock();
    if contexts.iter().any(|c| c.card_id == card_id && c.token == token) {
        return -(Errno::Ebusy.as_i32() as i64);
    }
    drop(contexts);
    let Some(context_id) = driver.virtgpu_context_init(capset_id, num_rings, &debug_name) else {
        return -(Errno::Enotsupp.as_i32() as i64);
    };
    // One fence context per ring, reserved when the ring count is named.
    let base_fence_ctx = if rings_named && num_rings <= 64 { dma_buf::context_alloc(num_rings as u64) } else { 0 };
    FILE_CONTEXTS.lock().push(FileContext { card_id, token, context_id, num_rings, ring_mask, base_fence_ctx });
    0
}

pub(in crate::node) fn release_file(card_id: u32, token: u64, driver: Option<Arc<dyn DrmDriver>>) {
    super::blob::reap_closed(card_id);
    let mut contexts = FILE_CONTEXTS.lock();
    let Some(index) = contexts.iter().position(|c| c.card_id == card_id && c.token == token)
        else { return };
    let context = contexts.remove(index);
    drop(contexts);
    if let Some(driver) = driver { let _ = driver.virtgpu_context_destroy(context.context_id); }
}

fn getparam(driver: Option<Arc<dyn DrmDriver>>, arg: u64) -> i64 {
    let Ok([param, value_ptr]) = crate::uarg::read_arg::<[u64; 2]>(arg)
        else { return -(Errno::Efault.as_i32() as i64) };
    let Some(value) = driver.as_ref().and_then(|d| d.virtgpu_getparam(param)) else {
        return -(Errno::Enotty.as_i32() as i64);
    };
    let value = match value {
        Ok(value) => value,
        Err(crate::Error::NoEnt) => return -(Errno::Enoent.as_i32() as i64),
        Err(_) => return -(Errno::Einval.as_i32() as i64),
    };
    // The UAPI answer is a C `int`: exactly four bytes reach `value`.
    if crate::uarg::write_arg(value_ptr, value as u32).is_err() {
        return -(Errno::Efault.as_i32() as i64);
    }
    0
}

fn get_caps(driver: Option<Arc<dyn DrmDriver>>, arg: u64) -> i64 {
    match driver.as_ref().and_then(|d| d.virtgpu_get_caps(arg)) {
        Some(VirtgpuCaps::NoCapsets) => -(Errno::Enosys.as_i32() as i64),
        Some(VirtgpuCaps::Available) => {
            let Ok(request) = crate::uarg::read_arg::<crate::DrmVirtgpuGetCaps>(arg)
                else { return -(Errno::Efault.as_i32() as i64) };
            // Only a zero size is malformed; version 0 is a valid request (the
            // Venus driver asks for it). An unknown id or a version above the
            // capset's maximum is EINVAL.
            if request.size == 0 { return -(Errno::Einval.as_i32() as i64); }
            let Some(blob) = driver.as_ref().and_then(|d| d.virtgpu_capset(request.cap_set_id, request.cap_set_ver))
                else { return -(Errno::Einval.as_i32() as i64) };
            let bytes = &blob[..(request.size as usize).min(blob.len())];
            if crate::uarg::write_bytes(request.addr, bytes).is_err() {
                return -(Errno::Efault.as_i32() as i64);
            }
            0
        }
        None => -(Errno::Enotty.as_i32() as i64),
    }
}
