//! Runtime request admission: encode ordered commands, workers submit them.

use super::*;
use super::runtime_queue::{self, RuntimeCmd};

fn key_from_raw(raw: u32) -> virtio::VirtioChildDeviceKey {
    virtio::VirtioChildDeviceKey::from_raw(raw)
}

fn key_from_scanout_driver(driver_key: drm::node::ScanoutDriverKey) -> virtio::VirtioChildDeviceKey {
    key_from_raw(driver_key.raw())
}

/// Admit a context create on the persistent CTRLQ worker. The DRM layer
/// publishes its per-file ownership only after this admission succeeds.
pub fn create_context_for_key(key: virtio::VirtioChildDeviceKey, context_id: u32,
    context_init: u32, name: &[u8]) -> bool {
    let mut debug_name = [0u8; 64];
    let nlen = name.len().min(debug_name.len());
    debug_name[..nlen].copy_from_slice(&name[..nlen]);
    runtime_queue::enqueue_ctrl_wait(key, &[RuntimeCmd::ContextCreate {
        context_id, context_init, nlen: nlen as u32, name: debug_name,
    }])
}

/// Retire a file's host context. Admitted like an object release: never
/// refused for room and never sleeping, as the file's last reference may
/// drop anywhere; FIFO order keeps it behind every command the context
/// submitted. # Sleeps: n # C: O(1)
pub fn destroy_context_for_key(key: virtio::VirtioChildDeviceKey, context_id: u32) -> bool {
    runtime_queue::enqueue_release(key, &[RuntimeCmd::ContextDestroy { context_id }], None)
}

/// Admit a fenced 2D resource and its one contiguous backing in FIFO
/// order. # Sleeps: y
pub fn create_resource_for_key(key: virtio::VirtioChildDeviceKey, resource_id: u32,
    params: drm::VirtgpuResourceParams, fence: Option<drm::VirtgpuFence>) -> bool {
    let (fmt, w, h, bytes) = (params.format, params.width, params.height, params.size);
    if resource_id == 0 || bytes == 0 || bytes > u32::MAX as u64 { return false; }
    runtime_queue::enqueue_ctrl_wait(key, &[
        RuntimeCmd::Create2d { res_id: resource_id, fmt, w, h, fence: fence.map(runtime_queue::SubmitFence) },
        RuntimeCmd::AttachBacking { res_id: resource_id, dma: params.pa, bytes: bytes as u32 },
    ])
}

/// Admit a 3D resource, fenced, and its one contiguous backing in FIFO
/// order. # Sleeps: y
pub fn create_resource_3d_for_key(key: virtio::VirtioChildDeviceKey, resource_id: u32,
    params: drm::VirtgpuResourceParams, fence: Option<drm::VirtgpuFence>) -> bool {
    if resource_id == 0 || params.size == 0 || params.size > u32::MAX as u64 { return false; }
    runtime_queue::enqueue_ctrl_wait(key, &[
        RuntimeCmd::Create3d { res_id: resource_id, params, fence: fence.map(runtime_queue::SubmitFence) },
        RuntimeCmd::AttachBacking { res_id: resource_id, dma: params.pa, bytes: params.size as u32 },
    ])
}

/// Admit one transfer: a fenced 3D transfer in the file's context, or (no
/// 3D) a 2D upload of the box. # Sleeps: y
pub fn transfer_for_key(key: virtio::VirtioChildDeviceKey, virgl: bool, transfer: drm::VirtgpuTransfer,
    fence: Option<drm::VirtgpuFence>) -> bool {
    let res_id = transfer.resource_id;
    if res_id == 0 { return false; }
    let cmd = if virgl {
        RuntimeCmd::Transfer3d { res_id, transfer, fence: fence.map(runtime_queue::SubmitFence) }
    } else {
        let b = transfer.bx;
        RuntimeCmd::Transfer { res_id, x: b.x, y: b.y, w: b.w, h: b.h, off: transfer.offset }
    };
    runtime_queue::enqueue_ctrl_wait(key, &[cmd])
}

/// A GEM object's last reference: UNREF its host resource (`resource_id` 0
/// = none) and hold its guest `pages` until the device answered every
/// command admitted before them, the reference's free-from-the-UNREF-reply.
/// # Sleeps: n # C: O(1)
pub fn release_resource_for_key(key: virtio::VirtioChildDeviceKey, resource_id: u32,
    pages: Option<drm::dumb::GuestPages>) {
    if resource_id == 0 { let _ = runtime_queue::enqueue_release(key, &[], pages); return; }
    let _ = runtime_queue::enqueue_release(key, &[RuntimeCmd::Unref { res_id: resource_id }], pages);
}

/// Admit one 3D command stream. The resources it names were made visible to
/// the context when their handles were opened. # Sleeps: y # C: O(command bytes)
pub fn submit_3d_for_key(key: virtio::VirtioChildDeviceKey, context_id: u32,
    ring_idx: u32, command: &[u8], fence: Option<drm::VirtgpuFence>) -> bool {
    if context_id == 0 || command.len() > super::runtime_submit::MAX_PAYLOAD_BYTES { return false; }
    #[cfg(feature = "debug-present-lat")]
    if klog::latwin::active().is_some() {
        let comm = sched::live::current().map(|t| t.comm_bytes()).unwrap_or([0; 16]);
        klog::latwin::emit(b"S3Q", &comm, context_id as u64, fence.is_some() as u64);
    }
    runtime_queue::enqueue_ctrl_wait(key, &[RuntimeCmd::Submit3d {
        context_id, ring_idx, payload: alloc::sync::Arc::new(command.to_vec()),
        fence: fence.map(runtime_queue::SubmitFence),
    }])
}

/// Attach (or detach) one resource to a context. # Sleeps: y # C: O(1)
pub fn context_resource_for_key(key: virtio::VirtioChildDeviceKey,
    context_id: u32, resource_id: u32, attach: bool) -> bool {
    runtime_queue::enqueue_ctrl_wait(key, &[RuntimeCmd::ContextResource { context_id, resource_id, attach }])
}

pub fn boot_scanout_res_id_for_key(_driver_key: drm::node::ScanoutDriverKey) -> u32 { BOOT_SCANOUT_RES_ID }

pub fn create_scanout_from_pa_for_key(driver_key: drm::node::ScanoutDriverKey, pa: u64,
    w: u32, h: u32, pitch: u32, fmt_drm: u32) -> Option<u32>
{
    let owner = key_from_scanout_driver(driver_key);
    let fmt = crate::drm_fourcc_to_virtio(fmt_drm)?;
    if w == 0 || h == 0 { return None; }
    const BYTES_PER_PIXEL: u64 = 4;
    if pitch as u64 != (w as u64).checked_mul(BYTES_PER_PIXEL)? { return None; }
    let bytes = (pitch as u64).checked_mul(h as u64)?;
    if bytes == 0 || bytes > u32::MAX as u64 { return None; }
    let res_id = crate::alloc_resource_id();
    let ctxs = ctx_lock();
    let ctx = ctxs.iter().find(|ctx| ctx.device_key == owner)?;
    if ctx.quiesced { return None; }
    drop(ctxs);
    if !runtime_queue::enqueue_ctrl(owner, &[
        RuntimeCmd::Create2d { res_id, fmt, w, h, fence: None },
        RuntimeCmd::AttachBacking { res_id, dma: pa, bytes: bytes as u32 },
    ]) { return None; }
    Some(res_id)
}

pub fn unref_scanout_resource_for_key(driver_key: drm::node::ScanoutDriverKey, res_id: u32) -> bool {
    if res_id == 0 || res_id == BOOT_SCANOUT_RES_ID { return false; }
    let owner = key_from_scanout_driver(driver_key);
    let ctxs = ctx_lock();
    let Some(ctx) = ctxs.iter().find(|ctx| ctx.device_key == owner) else { return false };
    if ctx.quiesced { return false; }
    drop(ctxs);
    runtime_queue::enqueue_release(owner, &[RuntimeCmd::Unref { res_id }], None)
}

/// Present `rect` of `res_id` by atomically admitting the transfer/bind/flush
/// sequence to the one CTRLQ worker. # C: O(1)
pub fn present_rect_for_key(driver_key: drm::node::ScanoutDriverKey, res_id: u32,
    w: u32, h: u32, rect: present::Rect, upload: bool) -> bool
{
    let owner = key_from_scanout_driver(driver_key);
    if w == 0 || h == 0 { return false; }
    let Some(rect) = present::clamp_rect(rect, w, h) else { return false };
    let ctxs = ctx_lock();
    let Some(ctx) = ctxs.iter().find(|ctx| ctx.device_key == owner) else { return false };
    if ctx.quiesced { return false; }
    drop(ctxs);
    runtime_queue::enqueue_present(owner, res_id, w, h, rect, upload)
}

/// Bind a complete resource on scanout zero. # C: O(1)
pub fn set_scanout_for_key(driver_key: drm::node::ScanoutDriverKey, res_id: u32, w: u32, h: u32) -> bool {
    present_rect_for_key(driver_key, res_id, w, h, present::Rect::full(w, h), true)
}

/// `ScanoutOps::present` — present the damaged region userspace reported.
/// # C: O(1)
pub fn present_for_key(driver_key: drm::node::ScanoutDriverKey, res_id: u32, w: u32, h: u32,
    damage: drm::node::DamageRect, upload: bool) -> bool
{
    present_rect_for_key(driver_key, res_id, w, h,
        present::Rect { x: damage.x, y: damage.y, w: damage.w, h: damage.h }, upload)
}

/// Publish a cursor after its CTRLQ transfer/flush barrier has retired.
/// # C: O(1)
pub fn set_cursor_for_key(driver_key: drm::node::ScanoutDriverKey, res_id: u32,
    w: u32, h: u32, x: i32, y: i32, hot_x: i32, hot_y: i32, upload: bool) -> bool
{
    let owner = key_from_scanout_driver(driver_key);
    let ctxs = ctx_lock();
    let Some(ctx) = ctxs.iter().find(|ctx| ctx.device_key == owner) else { return false };
    if ctx.quiesced { return false; }
    drop(ctxs);
    if res_id == 0 {
        return runtime_queue::enqueue_cursor(owner, &[
            RuntimeCmd::UpdateCursor { res_id: 0, w: 0, h: 0, x: 0, y: 0, hot_x: 0, hot_y: 0 },
        ]);
    }
    if w == 0 || h == 0 || w > 64 || h > 64 || hot_x < 0 || hot_y < 0
        || hot_x as u32 >= w || hot_y as u32 >= h { return false; }
    // A host-rendered cursor image is already the host's copy.
    let update = RuntimeCmd::QueueCursorUpdate { res_id, w, h, x, y, hot_x, hot_y };
    if !upload { return runtime_queue::enqueue_ctrl(owner, &[RuntimeCmd::Flush { res_id, x: 0, y: 0, w, h }, update]); }
    runtime_queue::enqueue_ctrl(owner, &[
        RuntimeCmd::Transfer { res_id, x: 0, y: 0, w, h, off: 0 },
        RuntimeCmd::Flush { res_id, x: 0, y: 0, w, h },
        update,
    ])
}

/// Reposition the current cursor without re-uploading its resource. # C: O(1)
pub fn move_cursor_for_key(driver_key: drm::node::ScanoutDriverKey, x: i32, y: i32) -> bool {
    let owner = key_from_scanout_driver(driver_key);
    let ctxs = ctx_lock();
    let Some(ctx) = ctxs.iter().find(|ctx| ctx.device_key == owner) else { return false };
    if ctx.quiesced { return false; }
    drop(ctxs);
    runtime_queue::enqueue_cursor(owner, &[RuntimeCmd::MoveCursor { x, y }])
}

pub fn restore_console_scanout_for_key(driver_key: drm::node::ScanoutDriverKey) -> bool {
    let owner = key_from_scanout_driver(driver_key);
    let (w, h) = match dimensions_for_key(owner) { Some(d) => d, None => return false };
    let ok = set_scanout_for_key(driver_key, BOOT_SCANOUT_RES_ID, w, h);
    fbcon::kernel::force_repaint();
    ok
}

pub fn register_drm_hooks(card_id: u32, device_key: virtio::VirtioChildDeviceKey) {
    let Some(driver_key) = drm::node::ScanoutDriverKey::from_raw(device_key.raw()) else { return };
    drm::node::set_scanout_ops(card_id, drm::node::ScanoutOps {
        driver_key,
        create_from_pa: create_scanout_from_pa_for_key,
        destroy_resource: unref_scanout_resource_for_key,
        present: present_for_key,
        set_cursor: Some(set_cursor_for_key),
        move_cursor: Some(move_cursor_for_key),
        restore_console: restore_console_scanout_for_key,
        boot_res_id: boot_scanout_res_id_for_key,
    });
}

pub fn unregister_drm_hooks(card_id: u32) { drm::node::clear_scanout_ops(card_id); }

pub fn flush_scanout_for_key(driver_key: fbdev::FbDriverKey) {
    let owner = key_from_raw(driver_key.raw());
    let ctxs = ctx_lock();
    let Some(ctx) = ctxs.iter().find(|ctx| ctx.device_key == owner) else { return };
    if ctx.quiesced { return; }
    let (res_id, w, h) = (ctx.res_id, ctx.w, ctx.h);
    drop(ctxs);
    let _ = runtime_queue::enqueue_ctrl(owner, &[
        RuntimeCmd::Transfer { res_id, x: 0, y: 0, w, h, off: 0 },
        RuntimeCmd::Flush { res_id, x: 0, y: 0, w, h },
    ]);
}
