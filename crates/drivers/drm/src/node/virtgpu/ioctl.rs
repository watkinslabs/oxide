use alloc::{sync::Arc, vec::Vec};
use sync::{Spinlock, TaskList as DriverLockClass};

use crate::{DrmDriver, VirtgpuCaps};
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

/// Every virtio-gpu driver-private ioctl; all are render-node ioctls.
/// # C: O(1)
pub(in crate::node) fn is_virtgpu_ioctl(req: u64) -> bool {
    matches!(req, crate::DRM_IOCTL_VIRTGPU_MAP | crate::DRM_IOCTL_VIRTGPU_EXECBUFFER
        | crate::DRM_IOCTL_VIRTGPU_GETPARAM | crate::DRM_IOCTL_VIRTGPU_RESOURCE_CREATE
        | crate::DRM_IOCTL_VIRTGPU_RESOURCE_INFO | crate::DRM_IOCTL_VIRTGPU_TRANSFER_FROM_HOST
        | crate::DRM_IOCTL_VIRTGPU_TRANSFER_TO_HOST | crate::DRM_IOCTL_VIRTGPU_WAIT
        | crate::DRM_IOCTL_VIRTGPU_GET_CAPS | crate::DRM_IOCTL_VIRTGPU_RESOURCE_CREATE_BLOB
        | crate::DRM_IOCTL_VIRTGPU_CONTEXT_INIT)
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
        crate::DRM_IOCTL_VIRTGPU_RESOURCE_CREATE => super::resource::create(driver, arg, card_id, token),
        crate::DRM_IOCTL_VIRTGPU_RESOURCE_CREATE_BLOB => super::blob::create_blob(driver, arg, card_id, token, user_size),
        crate::DRM_IOCTL_VIRTGPU_RESOURCE_INFO => super::resource::info(arg, card_id, token),
        crate::DRM_IOCTL_VIRTGPU_TRANSFER_FROM_HOST => super::resource::transfer(driver, arg, card_id, token, false),
        crate::DRM_IOCTL_VIRTGPU_TRANSFER_TO_HOST => super::resource::transfer(driver, arg, card_id, token, true),
        crate::DRM_IOCTL_VIRTGPU_WAIT => super::resource::wait(arg, card_id, token),
        crate::DRM_IOCTL_VIRTGPU_EXECBUFFER => super::submit::execbuffer(driver, arg, card_id, token),
        _ => -(Errno::Enotty.as_i32() as i64),
    }
}

fn context_init(driver: Option<Arc<dyn DrmDriver>>, arg: u64, card_id: u32, token: u64) -> i64 {
    let Ok(request) = crate::uarg::read_arg::<crate::DrmVirtgpuContextInit>(arg)
        else { return -(Errno::Efault.as_i32() as i64) };
    let Some(driver) = driver else { return -(Errno::Enotty.as_i32() as i64) };
    let context_init = matches!(driver.virtgpu_getparam(crate::VIRTGPU_PARAM_CONTEXT_INIT), Some(Ok(v)) if v != 0);
    if !context_init || !driver.virtgpu_blob_caps().is_some_and(|c| c.virgl_3d) || request.num_params > 4 {
        return -(Errno::Einval.as_i32() as i64);
    }
    let mut params = Vec::with_capacity(request.num_params as usize);
    for index in 0..request.num_params as u64 {
        let Ok(param) = crate::uarg::read_arg::<crate::DrmVirtgpuContextSetParam>(
            request.ctx_set_params.wrapping_add(index * 16)) else { return -(Errno::Efault.as_i32() as i64) };
        params.push(param);
    }
    // One context per file: a second init, or one after a 3D ioctl created
    // the default context, is EEXIST before any parameter is judged.
    if file_context(card_id, token).context_id != 0 { return -(Errno::Eexist.as_i32() as i64); }
    let capsets = match driver.virtgpu_getparam(crate::VIRTGPU_PARAM_SUPPORTED_CAPSET_IDS) { Some(Ok(m)) => m, _ => 0 };
    let mut capset_id = 0u32;
    let mut num_rings = 0u32;
    let mut ring_mask = 0u64;
    let mut rings_named = false;
    let mut debug_name = None;
    for param in params {
        match param.param {
            crate::VIRTGPU_CONTEXT_PARAM_CAPSET_ID => {
                if param.value > MAX_CAPSET_ID || capsets & (1u64 << param.value) == 0 || capset_id != 0 {
                    return -(Errno::Einval.as_i32() as i64);
                }
                capset_id = param.value as u32;
            }
            crate::VIRTGPU_CONTEXT_PARAM_NUM_RINGS => {
                if rings_named || param.value > 64 { return -(Errno::Einval.as_i32() as i64); }
                num_rings = param.value as u32;
                rings_named = true;
            }
            crate::VIRTGPU_CONTEXT_PARAM_POLL_RINGS_MASK => {
                if ring_mask != 0 { return -(Errno::Einval.as_i32() as i64); }
                ring_mask = param.value;
            }
            crate::VIRTGPU_CONTEXT_PARAM_DEBUG_NAME => {
                if debug_name.is_some() { return -(Errno::Einval.as_i32() as i64); }
                let Ok(name) = uaccess::strncpy_from_user(param.value, DEBUG_NAME_MAX - 1) else {
                    return -(Errno::Efault.as_i32() as i64);
                };
                debug_name = Some(name);
            }
            _ => return -(Errno::Einval.as_i32() as i64),
        }
    }
    let valid_mask = if num_rings == 64 { u64::MAX } else { (1u64 << num_rings).wrapping_sub(1) };
    if ring_mask & !valid_mask != 0 { return -(Errno::Einval.as_i32() as i64); }
    let debug_name = debug_name.unwrap_or_else(task_name);
    let Some(context_id) = driver.virtgpu_context_init(capset_id, num_rings, &debug_name) else {
        return -(Errno::Enotsupp.as_i32() as i64);
    };
    // One fence context per ring, reserved when the ring count is named.
    let base_fence_ctx = if rings_named { dma_buf::context_alloc(num_rings as u64) } else { 0 };
    let ctx = FileContext { card_id, token, context_id, num_rings, ring_mask, base_fence_ctx };
    if publish_context(&driver, ctx) != ctx { return -(Errno::Eexist.as_i32() as i64); }
    0
}

/// Largest capset id a context may name.
const MAX_CAPSET_ID: u64 = 63;
/// Context debug-name buffer, terminator included.
const DEBUG_NAME_MAX: u64 = 64;

/// Publish a created context unless a concurrent ioctl published the file's
/// context first; the loser's host context is destroyed. Returns the file's
/// context. # Sleeps: y (loser destroy) # C: O(files)
fn publish_context(driver: &Arc<dyn DrmDriver>, ctx: FileContext) -> FileContext {
    let mut contexts = FILE_CONTEXTS.lock();
    if let Some(won) = contexts.iter().find(|c| c.card_id == ctx.card_id && c.token == ctx.token).copied() {
        drop(contexts);
        let _ = driver.virtgpu_context_destroy(ctx.context_id);
        return won;
    }
    contexts.push(ctx);
    ctx
}

/// Name the host context carries when userspace named none: the creating
/// task's command name. # C: O(1)
fn task_name() -> Vec<u8> {
    sched::current().map(|t| t.comm().into_bytes()).unwrap_or_default()
}

/// The file's 3D context, created with no capset on first 3D use when
/// CONTEXT_INIT did not create it (`virtio_gpu_create_context`). The context
/// id is 0 only when the device refused the create. # Sleeps: y # C: O(files)
pub(super) fn ensure_context(driver: &Arc<dyn DrmDriver>, card_id: u32, token: u64) -> FileContext {
    let ctx = file_context(card_id, token);
    if ctx.context_id != 0 { return ctx; }
    let Some(context_id) = driver.virtgpu_context_init(0, 0, &task_name()) else { return ctx };
    publish_context(driver, FileContext { card_id, token, context_id, ..Default::default() })
}

pub(in crate::node) fn release_file(card_id: u32, token: u64, driver: Option<Arc<dyn DrmDriver>>) {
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
