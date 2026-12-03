//! Host3d blob objects: the `MAP_BLOB` reply a mapping waits for, and the
//! object whose last reference unmaps the window and releases the resource.

use alloc::sync::Arc;
use core::sync::atomic::{AtomicU32, Ordering};

use super::runtime_queue::{self, RuntimeCmd};
use crate::HostVisible;

const PENDING: u32 = 0;
const MAPPED: u32 = 1;
const REFUSED: u32 = 2;

/// Outcome of one `RESOURCE_MAP_BLOB`, published once by the CTRLQ worker.
pub(super) struct MapReply {
    state: AtomicU32,
    map_info: AtomicU32,
    wait: sched::live::WaitList,
}

impl MapReply {
    fn new() -> Self {
        Self { state: AtomicU32::new(PENDING), map_info: AtomicU32::new(0), wait: sched::live::WaitList::new() }
    }

    /// Publish the host's answer (`None` = refused or never submitted); only
    /// the first answer counts. # C: O(waiters)
    pub(super) fn complete(&self, map_info: Option<u32>) {
        if let Some(info) = map_info { self.map_info.store(info, Ordering::Relaxed); }
        let next = if map_info.is_some() { MAPPED } else { REFUSED };
        if self.state.compare_exchange(PENDING, next, Ordering::Release, Ordering::Relaxed).is_ok() {
            self.wait.wake_all();
        }
    }

    #[cfg(test)]
    pub(super) fn new_for_test() -> Self { Self::new() }

    /// Non-blocking view: `None` while pending, else the published answer.
    #[cfg(test)]
    pub(super) fn answer(&self) -> Option<Option<u32>> {
        match self.state.load(Ordering::Acquire) {
            PENDING => None,
            MAPPED => Some(Some(self.map_info.load(Ordering::Relaxed))),
            _ => Some(None),
        }
    }

    /// Sleep until answered; the map_info on success. # Sleeps: y
    fn wait(&self) -> Option<u32> {
        // SAFETY: called from mmap in process context with no driver lock held;
        // `complete` wakes this list after publishing the state.
        unsafe {
            let _ = sched::live::wait_event_uninterruptible(&self.wait,
                || self.state.load(Ordering::Acquire) != PENDING);
        }
        (self.state.load(Ordering::Acquire) == MAPPED).then(|| self.map_info.load(Ordering::Relaxed))
    }
}

/// Command-ring handle to a reply; equal only to itself.
#[derive(Clone)]
pub(super) struct MapReplyRef(pub(super) Arc<MapReply>);
impl PartialEq for MapReplyRef { fn eq(&self, other: &Self) -> bool { Arc::ptr_eq(&self.0, &other.0) } }
impl Eq for MapReplyRef {}
impl core::fmt::Debug for MapReplyRef {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result { f.write_str("MapReply") }
}

/// Window placement of a mappable blob.
struct Window { host: Arc<HostVisible>, offset: u64, size: u64, reply: Arc<MapReply> }

/// One host3d blob resource (Linux's VRAM object).
pub struct VramObject {
    key: virtio::VirtioChildDeviceKey,
    res_id: u32,
    window: Option<Window>,
}

impl drm::VirtgpuVram for VramObject {
    fn wait_mapped(&self) -> Option<(u64, u64, drm::VramCache)> {
        let window = self.window.as_ref()?;
        let info = window.reply.wait()?;
        Some((window.host.base_pa + window.offset, window.size, drm::vram_cache_from_map_info(info)))
    }
}

impl Drop for VramObject {
    fn drop(&mut self) {
        // The last reference may drop under a caller's locks (VMA teardown),
        // so this admission never sleeps.
        let unref = RuntimeCmd::Unref { res_id: self.res_id };
        let queued = match &self.window {
            Some(_) => runtime_queue::enqueue_ctrl(self.key, &[RuntimeCmd::UnmapBlob { res_id: self.res_id }, unref]),
            None => runtime_queue::enqueue_ctrl(self.key, &[unref]),
        };
        let Some(window) = &self.window else { return };
        // FIFO order puts the unmap ahead of any later MAP_BLOB at this offset,
        // so the range is reusable once admitted. Unadmitted means the device
        // is gone or its ring is full; the range stays reserved.
        if queued || runtime_queue::cancelled(self.key) { let _ = window.host.mm.lock().free(window.offset); }
        else { klog::write_raw(b"[virtio-gpu] blob unmap not admitted; window range retained\n"); }
    }
}

/// Admit one host3d blob: the context stream, the create, then (mappable
/// and not deferred) the window mapping. # Sleeps: y # C: O(cmd bytes)
pub fn create_host3d_blob(key: virtio::VirtioChildDeviceKey, res_id: u32,
    params: &drm::VirtgpuBlobParams, host: Option<&Arc<HostVisible>>) -> drm::KResult<VramObject>
{
    if res_id == 0 || params.size == 0 { return Err(drm::Error::Inval); }
    let mappable = params.blob_flags & drm::VIRTGPU_BLOB_FLAG_USE_MAPPABLE != 0
        && params.blob_hints & drm::VIRTGPU_BLOB_FLAG_HINT_DEFER_MAPPING == 0;
    let window = if mappable {
        let host = host.ok_or(drm::Error::Inval)?;
        let offset = host.mm.lock().alloc(params.size).ok_or(drm::Error::NoSpc)?;
        Some(Window { host: host.clone(), offset, size: params.size, reply: Arc::new(MapReply::new()) })
    } else { None };
    let mut cmds = alloc::vec::Vec::with_capacity(3);
    if !params.cmd.is_empty() {
        cmds.push(RuntimeCmd::Submit3d { context_id: params.ctx_id, ring_idx: 0, payload: Arc::new(params.cmd.clone()), fence: None });
    }
    cmds.push(RuntimeCmd::CreateBlob { ctx_id: params.ctx_id, res_id, blob_mem: params.blob_mem,
        blob_flags: params.blob_flags, blob_id: params.blob_id, bytes: params.size, entry: None });
    if let Some(window) = &window {
        cmds.push(RuntimeCmd::MapBlob { res_id, offset: window.offset, reply: MapReplyRef(window.reply.clone()) });
    }
    if !runtime_queue::enqueue_ctrl_wait(key, &cmds) {
        if let Some(window) = &window { let _ = window.host.mm.lock().free(window.offset); }
        return Err(drm::Error::NoMem);
    }
    Ok(VramObject { key, res_id, window })
}

/// Admit one guest-backed blob (guest or host3d-guest): the context stream,
/// then the create carrying its single backing entry. # Sleeps: y
pub fn create_guest_blob(key: virtio::VirtioChildDeviceKey, res_id: u32, params: &drm::VirtgpuBlobParams) -> bool {
    if res_id == 0 || params.guest_pa == 0 || params.size == 0 || params.size > u32::MAX as u64 { return false; }
    let mut cmds = alloc::vec::Vec::with_capacity(2);
    if !params.cmd.is_empty() {
        cmds.push(RuntimeCmd::Submit3d { context_id: params.ctx_id, ring_idx: 0, payload: Arc::new(params.cmd.clone()), fence: None });
    }
    cmds.push(RuntimeCmd::CreateBlob { ctx_id: params.ctx_id, res_id, blob_mem: params.blob_mem,
        blob_flags: params.blob_flags, blob_id: params.blob_id, bytes: params.size,
        entry: Some((params.guest_pa, params.size as u32)) });
    runtime_queue::enqueue_ctrl_wait(key, &cmds)
}
