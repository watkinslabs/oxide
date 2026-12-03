use alloc::{sync::Arc, vec::Vec};
use sync::{Spinlock, TaskList as DriverLockClass};

use crate::{DrmDriver, VirtgpuCaps};
use crate::dumb::{alloc_dumb_handle, dumb_size, free_buf_pages, order_for_bytes, DumbBuf, TABLES};
use syscall::errno::Errno;

/// Per-file context (`virtio_gpu_fpriv`): `num_rings` bounds EXECBUFFER's
/// ring index; `ring_mask` only selects rings that post DRM fence events.
struct FileContext { card_id: u32, token: u64, context_id: u32, num_rings: u32, ring_mask: u64 }
static FILE_CONTEXTS: Spinlock<Vec<FileContext>, DriverLockClass> = Spinlock::new(Vec::new());
const MAX_SUBMIT_BOS: usize = 256;

/// DRM matches an ioctl by direction, type and number, not size: a caller
/// built against an older (shorter) or newer struct is served with its own
/// length — input zero-extended, output truncated. Map such a request to the
/// canonical number and the caller's length. Only ioctls whose handler
/// transfers the caller's length are listed. # C: O(1)
pub(in crate::node) fn canonical_request(req: u64) -> Option<(u64, usize)> {
    let sizeless = |r: u64| r & !(crate::IOC_SIZE_MASK << crate::IOC_SIZE_SHIFT);
    [crate::DRM_IOCTL_VIRTGPU_RESOURCE_CREATE_BLOB].into_iter()
        .find(|canonical| sizeless(*canonical) == sizeless(req))
        .map(|canonical| (canonical, crate::ioc_size(req)))
}

/// The file's created context id, or 0 before CONTEXT_INIT. # C: O(files)
pub(in crate::node) fn context_of(card_id: u32, token: u64) -> u32 {
    FILE_CONTEXTS.lock().iter().find(|c| c.card_id == card_id && c.token == token)
        .map_or(0, |c| c.context_id)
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
        crate::DRM_IOCTL_VIRTGPU_EXECBUFFER => execbuffer(driver, arg, card_id, token),
        _ => -(Errno::Enotty.as_i32() as i64),
    }
}

fn execbuffer(driver: Option<Arc<dyn DrmDriver>>, arg: u64, card_id: u32, token: u64) -> i64 {
    let Ok(request) = crate::uarg::read_arg::<crate::DrmVirtgpuExecbuffer>(arg)
        else { return -(Errno::Efault.as_i32() as i64) };
    let Some(driver) = driver else { return -(Errno::Enotty.as_i32() as i64) };
    let Some(caps) = driver.virtgpu_blob_caps().filter(|caps| caps.virgl_3d) else {
        return -(Errno::Enosys.as_i32() as i64);
    };
    let num_rings = {
        let contexts = FILE_CONTEXTS.lock();
        contexts.iter().find(|c| c.card_id == card_id && c.token == token).map(|c| (c.context_id, c.num_rings))
    };
    let (context_id, num_rings) = num_rings.unwrap_or((0, 0));
    if let Err(errno) = execbuffer_admission(request, num_rings, context_id, caps.max_command_bytes) {
        return -(errno.as_i32() as i64);
    }
    let mut command = Vec::with_capacity(request.size as usize);
    command.resize(request.size as usize, 0);
    if !command.is_empty() && uaccess::copy_from_user(&mut command, request.command).is_err() {
        return -(Errno::Efault.as_i32() as i64);
    }
    let mut handles = Vec::with_capacity(request.num_bo_handles as usize * 4);
    handles.resize(request.num_bo_handles as usize * 4, 0u8);
    if !handles.is_empty() && uaccess::copy_from_user(&mut handles, request.bo_handles).is_err() {
        return -(Errno::Efault.as_i32() as i64);
    }
    let resources = {
        let tables = TABLES.lock();
        let mut resources = Vec::with_capacity(handles.len());
        for raw in handles.chunks_exact(4) {
            let handle = u32::from_ne_bytes([raw[0], raw[1], raw[2], raw[3]]);
            let Some(buf) = tables.find_buf_owned(card_id, token, handle) else {
                return -(Errno::Enoent.as_i32() as i64);
            };
            if buf.resource_id == 0 { return -(Errno::Einval.as_i32() as i64); }
            resources.push(buf.resource_id);
        }
        resources
    };
    if driver.virtgpu_submit(context_id,
        if request.flags & crate::VIRTGPU_EXECBUF_RING_IDX != 0 { request.ring_idx } else { 0 },
        &command, &resources) { 0 } else { -(Errno::Enotsupp.as_i32() as i64) }
}

/// EXECBUFFER admission in UAPI order: flag mask, ring index against the
/// context's ring count, then this kernel's own limits. A zero-length stream
/// is a valid submission (a pure fence point). # C: O(1)
pub(super) fn execbuffer_admission(request: crate::DrmVirtgpuExecbuffer, num_rings: u32,
    context_id: u32, max_command_bytes: u32) -> Result<(), Errno>
{
    let known = crate::VIRTGPU_EXECBUF_FENCE_FD_IN | crate::VIRTGPU_EXECBUF_FENCE_FD_OUT
        | crate::VIRTGPU_EXECBUF_RING_IDX;
    if request.flags & !known != 0 { return Err(Errno::Einval); }
    if request.flags & crate::VIRTGPU_EXECBUF_RING_IDX != 0 && request.ring_idx >= num_rings {
        return Err(Errno::Einval);
    }
    if request.size > max_command_bytes || request.num_bo_handles as usize > MAX_SUBMIT_BOS {
        return Err(Errno::Einval);
    }
    // Fence and sync-object descriptors need a sync_file/syncobj owner this
    // kernel does not yet have; accepting them and dropping synchronization
    // would violate the UAPI completion contract.
    if request.flags & (crate::VIRTGPU_EXECBUF_FENCE_FD_IN | crate::VIRTGPU_EXECBUF_FENCE_FD_OUT) != 0
        || request.num_in_syncobjs != 0 || request.num_out_syncobjs != 0 {
        return Err(Errno::Enotsupp);
    }
    // The context is created by CONTEXT_INIT; this kernel has no implicit
    // default-context creation path yet.
    if context_id == 0 { return Err(Errno::Einval); }
    Ok(())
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
    FILE_CONTEXTS.lock().push(FileContext { card_id, token, context_id, num_rings, ring_mask });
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
