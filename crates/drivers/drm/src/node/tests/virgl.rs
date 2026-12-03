//! Mesa virgl first contact on a card node, in the order its DRM winsys and
//! gbm issue it: params, context, capset, a buffer resource mapped and
//! submitted against, implicit-sync WAIT, transfers, a scanout texture
//! presented through a framebuffer, and release.

use super::*;
use crate::{
    DrmVirtgpu3dTransfer, DrmVirtgpu3dWait, DrmVirtgpuContextInit, DrmVirtgpuContextSetParam,
    DrmVirtgpuExecbuffer, DrmVirtgpuGetCaps, DrmVirtgpuMap, DrmVirtgpuResourceCreate, DrmVirtgpuResourceInfo,
    VirtgpuBlobCaps, VirtgpuCaps, VirtgpuFence, VirtgpuResourceParams, VirtgpuTransfer,
};
use alloc::vec::Vec;
use sync::{Spinlock, TaskList};

pub(super) const VIRGL2_CAPSET: u32 = 2;
/// Gallium targets and virgl formats/binds as Mesa's virgl driver names them.
const PIPE_BUFFER: u32 = 0;
pub(super) const PIPE_TEXTURE_2D: u32 = 2;
const VIRGL_FORMAT_R8_UNORM: u32 = 64;
pub(super) const VIRGL_FORMAT_B8G8R8X8_UNORM: u32 = 2;
const VIRGL_BIND_RENDER_TARGET: u32 = 1 << 1;
const VIRGL_BIND_SAMPLER_VIEW: u32 = 1 << 3;
const VIRGL_BIND_INDEX_BUFFER: u32 = 1 << 5;
pub(super) const VIRGL_BIND_SCANOUT: u32 = 1 << 18;
const DEVICE_FENCE_CTX: u64 = 700;
/// Mesa's command buffer holds 65K dwords; one flush carries far more than
/// the old 3 KiB frame.
const STREAM_BYTES: usize = 64 * 1024;

#[derive(Default)]
pub(super) struct Log {
    pub(super) contexts: Vec<(u32, Vec<u8>)>, pub(super) creates: Vec<VirtgpuResourceParams>,
    pub(super) transfers: Vec<VirtgpuTransfer>, pub(super) submits: Vec<(u32, usize, Vec<u32>)>,
    pub(super) attached: Vec<(u32, u32, bool)>, pub(super) destroyed: Vec<u32>, pub(super) fences: Vec<VirtgpuFence>,
    /// Guest pages the driver owns until its device released them.
    pub(super) held: Vec<crate::dumb::GuestPages>,
}
pub(super) static LOG: Spinlock<Option<Log>, TaskList> = Spinlock::new(None);
pub(super) fn log<R>(f: impl FnOnce(&mut Log) -> R) -> R { f(LOG.lock().get_or_insert_with(Log::default)) }
/// The device answers every command admitted so far.
pub(super) fn device_answers() { for f in log(|l| core::mem::take(&mut l.fences)) { f.fence.signal(); } }

pub(super) struct VirglDrv;
impl crate::DrmDriver for VirglDrv {
    fn name(&self) -> &'static str { "virtio_gpu" }
    fn version(&self) -> (u32, u32, u32) { (0, 1, 0) }
    fn date(&self) -> &'static str { "0" }
    fn desc(&self) -> &'static str { "virgl" }
    fn unique(&self) -> &str { "pci:0000:00:02.0" }
    fn resource_counts(&self) -> (u32, u32, u32, u32) { (0, 0, 0, 0) }
    fn dim_bounds(&self) -> (u32, u32, u32, u32) { (0, 0, 0, 0) }
    fn cap(&self, cap: u64) -> u64 { crate::default_cap(cap) }
    fn virtgpu_getparam(&self, param: u64) -> Option<crate::KResult<u64>> {
        Some(match param {
            crate::VIRTGPU_PARAM_3D_FEATURES | crate::VIRTGPU_PARAM_CAPSET_QUERY_FIX
            | crate::VIRTGPU_PARAM_CONTEXT_INIT => Ok(1),
            crate::VIRTGPU_PARAM_SUPPORTED_CAPSET_IDS => Ok((1 << 1) | (1 << VIRGL2_CAPSET)),
            crate::VIRTGPU_PARAM_RESOURCE_BLOB | crate::VIRTGPU_PARAM_HOST_VISIBLE
            | crate::VIRTGPU_PARAM_CROSS_DEVICE => Ok(0),
            _ => Err(crate::Error::Inval),
        })
    }
    fn virtgpu_get_caps(&self, _arg: u64) -> Option<VirtgpuCaps> { Some(VirtgpuCaps::Available) }
    fn virtgpu_capset(&self, id: u32, _version: u32) -> Option<Vec<u8>> {
        (id == VIRGL2_CAPSET).then(|| alloc::vec![3u8; 64])
    }
    fn virtgpu_context_init(&self, capset_id: u32, _num_rings: u32, name: &[u8]) -> Option<u32> {
        log(|l| { l.contexts.push((capset_id, name.to_vec())); Some(l.contexts.len() as u32 + 10) })
    }
    fn virtgpu_context_destroy(&self, _context_id: u32) -> bool { true }
    fn virtgpu_blob_caps(&self) -> Option<VirtgpuBlobCaps> {
        Some(VirtgpuBlobCaps { resource_blob: false, virgl_3d: true, resource_uuid: false, blob_alignment: 0,
            max_command_bytes: 16 << 20 })
    }
    fn virtgpu_fence_context(&self) -> u64 { DEVICE_FENCE_CTX }
    fn virtgpu_resource_create(&self, params: &VirtgpuResourceParams, fence: Option<VirtgpuFence>) -> Option<u32> {
        log(|l| {
            l.creates.push(*params);
            l.fences.extend(fence);
            Some(100 + l.creates.len() as u32)
        })
    }
    fn virtgpu_release(&self, resource_id: u32, pages: Option<crate::dumb::GuestPages>) {
        log(|l| { if resource_id != 0 { l.destroyed.push(resource_id); } l.held.extend(pages); });
    }
    fn virtgpu_transfer(&self, transfer: &VirtgpuTransfer, fence: Option<VirtgpuFence>) -> bool {
        log(|l| { l.transfers.push(*transfer); l.fences.extend(fence); });
        true
    }
    fn virtgpu_context_resource(&self, context_id: u32, resource_id: u32, attach: bool) -> bool {
        log(|l| l.attached.push((context_id, resource_id, attach)));
        true
    }
    fn virtgpu_submit(&self, context_id: u32, _ring_idx: u32, command: &[u8], resources: &[u32],
        fence: Option<VirtgpuFence>) -> bool {
        log(|l| { l.submits.push((context_id, command.len(), resources.to_vec())); l.fences.extend(fence); });
        true
    }
}

pub(super) fn ioctl(file: &File, req: u64, arg: u64) -> i64 { handle_drm_ioctl(file, req, arg).unwrap() }
pub(super) fn ptr<T>(v: &mut T) -> u64 { v as *mut T as u64 }
const EBUSY: i64 = -(syscall::errno::Errno::Ebusy as i64);
const EEXIST: i64 = -(syscall::errno::Errno::Eexist as i64);

pub(super) fn setup() -> (u32, vfs::InodeRef) {
    *LOG.lock() = None;
    crate::registry::clear_cards_for_tests();
    unregister_all();
    let card_id = crate::register(Arc::new(VirglDrv));
    (card_id, make_card_inode(card_id))
}

pub(super) fn create(file: &File, target: u32, format: u32, bind: u32, width: u32, height: u32, size: u32)
    -> DrmVirtgpuResourceCreate
{
    let mut rc = DrmVirtgpuResourceCreate { target, format, bind, width, height, depth: 1, array_size: 1,
        last_level: 0, nr_samples: 0, size, stride: width, ..Default::default() };
    assert_eq!(ioctl(file, crate::DRM_IOCTL_VIRTGPU_RESOURCE_CREATE, ptr(&mut rc)), 0);
    rc
}

pub(super) fn wait(file: &File, handle: u32, flags: u32) -> i64 {
    let mut w = DrmVirtgpu3dWait { handle, flags };
    ioctl(file, crate::DRM_IOCTL_VIRTGPU_WAIT, ptr(&mut w))
}

#[test]
fn mesa_virgl_screen_context_and_first_frame() {
    let _guard = crate::TEST_LOCK.lock();
    let (card_id, card) = setup();
    let file = open_file(card.clone());
    // Winsys create: every parameter Mesa reads answers.
    for param in [crate::VIRTGPU_PARAM_3D_FEATURES, crate::VIRTGPU_PARAM_CAPSET_QUERY_FIX,
        crate::VIRTGPU_PARAM_RESOURCE_BLOB, crate::VIRTGPU_PARAM_HOST_VISIBLE, crate::VIRTGPU_PARAM_CROSS_DEVICE,
        crate::VIRTGPU_PARAM_CONTEXT_INIT, crate::VIRTGPU_PARAM_SUPPORTED_CAPSET_IDS] {
        let mut value = 0u64;
        let mut req = [param, ptr(&mut value)];
        assert_eq!(ioctl(&file, crate::DRM_IOCTL_VIRTGPU_GETPARAM, req.as_mut_ptr() as u64), 0, "param {param}");
    }
    let mut set = DrmVirtgpuContextSetParam { param: crate::VIRTGPU_CONTEXT_PARAM_CAPSET_ID, value: VIRGL2_CAPSET as u64 };
    let mut init = DrmVirtgpuContextInit { num_params: 1, pad: 0, ctx_set_params: ptr(&mut set) };
    assert_eq!(ioctl(&file, crate::DRM_IOCTL_VIRTGPU_CONTEXT_INIT, ptr(&mut init)), 0);
    let mut caps = [0u8; 64];
    let mut gc = DrmVirtgpuGetCaps { cap_set_id: VIRGL2_CAPSET, cap_set_ver: 0, addr: caps.as_mut_ptr() as u64, size: 64, pad: 0 };
    assert_eq!(ioctl(&file, crate::DRM_IOCTL_VIRTGPU_GET_CAPS, ptr(&mut gc)), 0);
    // Stream uploader: a 1 MiB index buffer, mapped by the guest.
    let buf = create(&file, PIPE_BUFFER, VIRGL_FORMAT_R8_UNORM, VIRGL_BIND_INDEX_BUFFER, 1 << 20, 1, 1 << 20);
    assert_eq!(buf.res_handle, 101);
    assert_eq!((buf.size, buf.stride), (1 << 20, 1 << 20), "only the handles are written back");
    let mut map = DrmVirtgpuMap { handle: buf.bo_handle, ..Default::default() };
    assert_eq!(ioctl(&file, crate::DRM_IOCTL_VIRTGPU_MAP, ptr(&mut map)), 0);
    let pin = pin_mmap_backing(&card, map.offset).expect("guest-backed resource maps");
    assert_eq!(pin.size, 1 << 20);
    crate::dumb::unpin_mmap(pin);
    // The create is fenced: busy until the device answers.
    assert_eq!(wait(&file, buf.bo_handle, crate::VIRTGPU_WAIT_NOWAIT), EBUSY);
    device_answers();
    assert_eq!(wait(&file, buf.bo_handle, crate::VIRTGPU_WAIT_NOWAIT), 0);
    // One flush: a full command buffer naming the buffer.
    let stream = alloc::vec![0u8; STREAM_BYTES];
    let handles = [buf.bo_handle];
    let mut exec = DrmVirtgpuExecbuffer { size: STREAM_BYTES as u32, command: stream.as_ptr() as u64,
        bo_handles: handles.as_ptr() as u64, num_bo_handles: 1, ..Default::default() };
    assert_eq!(ioctl(&file, crate::DRM_IOCTL_VIRTGPU_EXECBUFFER, ptr(&mut exec)), 0);
    assert_eq!(wait(&file, buf.bo_handle, crate::VIRTGPU_WAIT_NOWAIT), EBUSY, "submission fences its objects");
    device_answers();
    assert_eq!(wait(&file, buf.bo_handle, 0), 0);
    // Transfers in both directions run in the context and fence the object.
    let mut xfer = DrmVirtgpu3dTransfer { bo_handle: buf.bo_handle, level: 0, offset: 64, ..Default::default() };
    xfer.bx = crate::DrmVirtgpu3dBox { x: 0, y: 0, z: 0, w: 256, h: 1, d: 1 };
    assert_eq!(ioctl(&file, crate::DRM_IOCTL_VIRTGPU_TRANSFER_TO_HOST, ptr(&mut xfer)), 0);
    assert_eq!(ioctl(&file, crate::DRM_IOCTL_VIRTGPU_TRANSFER_FROM_HOST, ptr(&mut xfer)), 0);
    assert_eq!(wait(&file, buf.bo_handle, crate::VIRTGPU_WAIT_NOWAIT), EBUSY);
    device_answers();
    // gbm scanout surface: a 2D render target the compositor scans out.
    let tex = create(&file, PIPE_TEXTURE_2D, VIRGL_FORMAT_B8G8R8X8_UNORM,
        VIRGL_BIND_RENDER_TARGET | VIRGL_BIND_SAMPLER_VIEW | VIRGL_BIND_SCANOUT, 64, 32, 64 * 32 * 4);
    let mut info = DrmVirtgpuResourceInfo { bo_handle: tex.bo_handle, blob_mem: 0x55, ..Default::default() };
    assert_eq!(ioctl(&file, crate::DRM_IOCTL_VIRTGPU_RESOURCE_INFO, ptr(&mut info)), 0);
    assert_eq!((info.res_handle, info.size, info.blob_mem), (102, 8192, 0x55), "non-blob leaves blob_mem");
    let mut fb = crate::dumb::DrmModeFbCmd2 { width: 64, height: 32, pixel_format: crate::DRM_FORMAT_XRGB8888,
        handles: [tex.bo_handle, 0, 0, 0], pitches: [256, 0, 0, 0], ..Default::default() };
    assert_eq!(ioctl(&file, crate::DRM_IOCTL_MODE_ADDFB2, ptr(&mut fb)), 0);
    let ops = ScanoutOps { driver_key: scanout_key(0x7001), create_from_pa: record_create,
        destroy_resource: record_destroy, present: record_set_scanout, set_cursor: None, move_cursor: None,
        restore_console: record_restore, boot_res_id: record_boot };
    // The host renders this resource: it is scanned out as is, never
    // re-created over its guest pages and never uploaded.
    assert_eq!(crate::crtc::fb_scanout_resource(card_id, ops, fb.fb_id), Some((102, 64, 32, false)));
    // The handle closes first; the framebuffer keeps the object and its
    // resource until it is removed.
    let mut close = [tex.bo_handle, 0u32];
    assert_eq!(ioctl(&file, crate::DRM_IOCTL_GEM_CLOSE, close.as_mut_ptr() as u64), 0);
    assert!(log(|l| l.destroyed.is_empty()));
    let mut fb_id = fb.fb_id;
    assert_eq!(ioctl(&file, crate::DRM_IOCTL_MODE_RMFB, ptr(&mut fb_id)), 0);
    // The last reference hands the pages to the driver with the resource:
    // they stay allocated until the driver's device released them.
    let tex_pa = log(|l| l.creates[1].pa);
    assert!(log(|l| l.held.iter().any(|p| p.pa() == tex_pa)));
    assert!(!crate::dumb::hosted_released(tex_pa), "pages returned before the device released them");
    log(|l| l.held.retain(|p| p.pa() != tex_pa));
    assert!(crate::dumb::hosted_released(tex_pa));
    log(|l| {
        assert_eq!(l.destroyed, [102]);
        assert_eq!(l.contexts.len(), 1);
        assert_eq!(l.contexts[0].0, VIRGL2_CAPSET);
        let p = l.creates[0];
        assert_eq!((p.target, p.format, p.bind, p.width, p.height, p.depth, p.array_size, p.virgl, p.size),
            (PIPE_BUFFER, VIRGL_FORMAT_R8_UNORM, VIRGL_BIND_INDEX_BUFFER, 1 << 20, 1, 1, 1, true, 1 << 20));
        assert_eq!(l.creates[1].format, VIRGL_FORMAT_B8G8R8X8_UNORM, "format passes through as virgl names it");
        assert_eq!(l.submits, [(11, STREAM_BYTES, alloc::vec![101])]);
        assert_eq!(l.transfers.len(), 2);
        assert!(l.transfers[0].to_host && !l.transfers[1].to_host);
        assert_eq!((l.transfers[0].ctx_id, l.transfers[0].resource_id, l.transfers[0].offset), (11, 101, 64));
        assert_eq!(l.attached, [(11, 101, true), (11, 102, true), (11, 102, false)]);
    });
    drop(file);
    assert!(crate::unregister(card_id));
    unregister_all();
}

#[test]
fn first_3d_use_creates_the_default_context_and_init_then_reports_eexist() {
    let _guard = crate::TEST_LOCK.lock();
    let (card_id, card) = setup();
    let file = open_file(card);
    // A compositor's first object arrives before any CONTEXT_INIT.
    let rc = create(&file, PIPE_TEXTURE_2D, VIRGL_FORMAT_B8G8R8X8_UNORM, VIRGL_BIND_SCANOUT, 16, 16, 1024);
    let mut set = DrmVirtgpuContextSetParam { param: crate::VIRTGPU_CONTEXT_PARAM_CAPSET_ID, value: VIRGL2_CAPSET as u64 };
    let mut init = DrmVirtgpuContextInit { num_params: 1, pad: 0, ctx_set_params: ptr(&mut set) };
    assert_eq!(ioctl(&file, crate::DRM_IOCTL_VIRTGPU_CONTEXT_INIT, ptr(&mut init)), EEXIST);
    log(|l| {
        assert_eq!(l.contexts.len(), 1);
        assert_eq!(l.contexts[0].0, 0, "default context names no capset");
        assert_eq!(l.attached, [(11, rc.res_handle, true)]);
    });
    drop(file);
    assert!(crate::unregister(card_id));
    unregister_all();
}
