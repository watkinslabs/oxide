//! Blob objects: RESOURCE_CREATE_BLOB, MAP, per-context handle open/close and
//! the host-visible window a mappable host3d blob is mmapped through.

use alloc::sync::Arc;

use super::ioctl::context_of;
use crate::dumb::{alloc_dumb_handle, free_buf_pages, order_for_bytes, release_object, DumbBuf, TABLES};
use crate::{DrmDriver, VirtgpuVram, VramCache};
use syscall::errno::Errno;

fn errno(e: Errno) -> i64 { -(e.as_i32() as i64) }

/// Handle creation in a file whose context exists makes the resource visible
/// to that context, as opening a GEM object does. # C: O(files)
pub(super) fn open_handle(driver: &Arc<dyn DrmDriver>, card_id: u32, token: u64, resource_id: u32) {
    let context_id = context_of(card_id, token);
    if context_id != 0 && resource_id != 0 {
        let _ = driver.virtgpu_context_resource(context_id, resource_id, true);
    }
}

/// `DRM_IOCTL_VIRTGPU_RESOURCE_CREATE_BLOB`. # C: O(cmd bytes) # Sleeps: y
pub(super) fn create_blob(driver: Option<Arc<dyn DrmDriver>>, arg: u64, card_id: u32, token: u64,
    user_size: usize) -> i64 {
    // Callers built before `blob_hints` pass the 48-byte struct.
    let Ok(mut request) = crate::uarg::read_arg_prefix::<crate::DrmVirtgpuResourceCreateBlob>(arg, user_size)
        else { return errno(Errno::Efault) };
    let Some(driver) = driver else { return errno(Errno::Enotty) };
    let Some(caps) = driver.virtgpu_blob_caps() else { return errno(Errno::Enotty) };
    let Ok(mut params) = crate::verify_blob(caps, context_of(card_id, token), request.blob_mem,
        request.blob_flags, request.blob_id, request.cmd_size, request.size, request.blob_hints)
        else { return errno(Errno::Einval) };
    if request.cmd_size != 0 {
        if request.cmd_size > caps.max_command_bytes { return errno(Errno::Einval); }
        params.cmd.resize(request.cmd_size as usize, 0);
        if uaccess::copy_from_user(&mut params.cmd, request.cmd).is_err() { return errno(Errno::Efault); }
    }
    let size = crate::dumb::align_up_u64(params.size, hal::PAGE_SIZE_BYTES as u64);
    if size < params.size || size == 0 { return errno(Errno::Einval); }
    params.size = size;
    let mut backing = None;
    if params.guest_blob() {
        if size > u32::MAX as u64 { return errno(Errno::Einval); }
        let order = order_for_bytes(size);
        let Some(pa) = pmm::setup::alloc_contig_object(pmm::Order(order)) else { return errno(Errno::Enomem) };
        params.guest_pa = pa;
        backing = Some((pa, order));
    }
    let blob = match driver.virtgpu_resource_create_blob(&params) {
        Ok(blob) => blob,
        Err(error) => {
            if let Some((pa, order)) = backing { free_buf_pages(pa, order); }
            return errno(match error { crate::Error::NoMem => Errno::Enomem, crate::Error::NoSpc => Errno::Enospc,
                crate::Error::OpNotSupp => Errno::Enotsupp, _ => Errno::Einval });
        }
    };
    let handle = alloc_dumb_handle();
    let (pa, order) = backing.unwrap_or((0, 0));
    // The object holds the host-visible window; each mapping VMA holds its
    // own clone, so the host resource outlives the object's last handle
    // until the last mapping is gone.
    TABLES.lock().insert_buf(DumbBuf {
        card_id, handle, resource_id: blob.resource_id, blob_mem: params.blob_mem, pa, size, order, refcnt: 1,
        vram: blob.vram, ..Default::default()
    }, token);
    open_handle(&driver, card_id, token, blob.resource_id);
    request.bo_handle = handle;
    request.res_handle = blob.resource_id;
    if crate::uarg::write_arg_prefix(arg, request, user_size).is_err() {
        close_handle(&driver, card_id, token, handle);
        return errno(Errno::Efault);
    }
    0
}

/// `DRM_IOCTL_VIRTGPU_MAP`: the mmap offset of an owned handle. # C: O(handles)
pub(super) fn map(arg: u64, card_id: u32, token: u64) -> i64 {
    let Ok(mut request) = crate::uarg::read_arg::<crate::DrmVirtgpuMap>(arg)
        else { return errno(Errno::Efault) };
    let Some(obj) = TABLES.lock().handle_entry(card_id, token, request.handle).map(|e| e.obj)
        else { return errno(Errno::Enoent) };
    request.offset = crate::dumb::cookie_for(obj);
    if crate::uarg::write_arg(arg, request).is_err() { return errno(Errno::Efault); }
    0
}

/// `DRM_IOCTL_GEM_CLOSE` for a virtio-gpu file: withdraw the resource from the
/// file's context, then release the object once no handle or FB holds it.
/// # C: O(handles)
pub(in crate::node) fn gem_close(driver: Option<Arc<dyn DrmDriver>>, card_id: u32, token: u64, arg: u64) -> i64 {
    let Ok(req) = crate::uarg::read_arg::<crate::dumb::DrmGemClose>(arg) else { return errno(Errno::Efault) };
    let Some(driver) = driver else { return crate::dumb::gem_close(card_id, token, arg) };
    if TABLES.lock().find_buf_owned(card_id, token, req.handle).is_none() { return errno(Errno::Einval); }
    close_handle(&driver, card_id, token, req.handle);
    0
}

fn close_handle(driver: &Arc<dyn DrmDriver>, card_id: u32, token: u64, handle: u32) {
    let Some(resource_id) = TABLES.lock().find_buf_owned(card_id, token, handle).map(|buf| buf.resource_id)
        else { return };
    let context_id = context_of(card_id, token);
    if context_id != 0 && resource_id != 0 {
        let _ = driver.virtgpu_context_resource(context_id, resource_id, false);
    }
    let freed = TABLES.lock().close_handle(card_id, token, handle).ok().flatten();
    if let Some(obj) = freed { release_object(card_id, obj); }
}

/// A host-visible window ready to map, and the reference the VMA keeps.
pub struct VramMmap { pub pa: u64, pub size: u64, pub cache: VramCache, pub obj: Arc<dyn VirtgpuVram> }

/// Resolve an mmap cookie to a host3d blob's window. `None` = not a host3d
/// blob (the caller tries guest-page objects); `Err(EINVAL)` = not mappable
/// or the host refused the mapping. # C: O(n) # Sleeps: y
pub(in crate::node) fn vram_mmap(card_id: u32, cookie: u64) -> Option<Result<VramMmap, Errno>> {
    let handle = crate::dumb::handle_of_cookie(cookie)?;
    let obj = TABLES.lock().find_buf(card_id, handle).and_then(|b| b.vram.clone())?;
    Some(match obj.wait_mapped() {
        Some((pa, size, cache)) => Ok(VramMmap { pa, size, cache, obj }),
        None => Err(Errno::Einval),
    })
}
