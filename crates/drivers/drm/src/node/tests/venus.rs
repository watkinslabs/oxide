//! Venus first-contact sequence on a render node, in the order Mesa's virtio
//! Vulkan driver issues it: params, capset, context, ring shmem blob, map,
//! mmap window, submission, close.

use super::*;
use crate::{
    DrmVirtgpuContextInit, DrmVirtgpuContextSetParam, DrmVirtgpuExecbuffer, DrmVirtgpuGetCaps,
    DrmVirtgpuMap, VirtgpuBlob, VirtgpuBlobCaps, VirtgpuBlobParams,
    VirtgpuCaps, VirtgpuVram, VramCache,
};
use alloc::vec::Vec;
use sync::{Spinlock, TaskList};

const VENUS_CAPSET: u32 = 4;
/// Mesa's `drm_virtgpu_resource_create_blob` predates `blob_hints`: 48 bytes.
const MESA_CREATE_BLOB: u64 = 0xc030_644a;

#[repr(C)]
#[derive(Default)]
struct MesaCreateBlob { blob_mem: u32, blob_flags: u32, bo_handle: u32, res_handle: u32, size: u64,
    pad: u32, cmd_size: u32, cmd: u64, blob_id: u64 }
const WINDOW_PA: u64 = 0x10_0000_0000;

#[derive(Default)]
struct Log { contexts: Vec<(u32, u32)>, blobs: Vec<VirtgpuBlobParams>, attached: Vec<(u32, u32, bool)>,
    submits: Vec<(u32, u32, usize)>, released: u32 }
static LOG: Spinlock<Option<Log>, TaskList> = Spinlock::new(None);
fn log<R>(f: impl FnOnce(&mut Log) -> R) -> R { f(LOG.lock().get_or_insert_with(Log::default)) }

struct Window { size: u64 }
impl VirtgpuVram for Window {
    fn wait_mapped(&self) -> Option<(u64, u64, VramCache)> { Some((WINDOW_PA, self.size, VramCache::Cached)) }
}
impl Drop for Window { fn drop(&mut self) { log(|l| l.released += 1); } }

struct VenusDrv;
impl crate::DrmDriver for VenusDrv {
    fn name(&self) -> &'static str { "virtio_gpu" }
    fn version(&self) -> (u32, u32, u32) { (0, 1, 0) }
    fn date(&self) -> &'static str { "0" }
    fn desc(&self) -> &'static str { "venus" }
    fn unique(&self) -> &str { "pci:0000:00:02.0" }
    fn resource_counts(&self) -> (u32, u32, u32, u32) { (0, 0, 0, 0) }
    fn dim_bounds(&self) -> (u32, u32, u32, u32) { (0, 0, 0, 0) }
    fn cap(&self, cap: u64) -> u64 { crate::default_cap(cap) }
    fn virtgpu_getparam(&self, param: u64) -> Option<crate::KResult<u64>> {
        Some(match param {
            crate::VIRTGPU_PARAM_3D_FEATURES | crate::VIRTGPU_PARAM_CAPSET_QUERY_FIX
            | crate::VIRTGPU_PARAM_RESOURCE_BLOB | crate::VIRTGPU_PARAM_HOST_VISIBLE
            | crate::VIRTGPU_PARAM_CONTEXT_INIT => Ok(1),
            crate::VIRTGPU_PARAM_CROSS_DEVICE => Ok(0),
            crate::VIRTGPU_PARAM_SUPPORTED_CAPSET_IDS => Ok(1 << VENUS_CAPSET),
            _ => Err(crate::Error::Inval),
        })
    }
    fn virtgpu_get_caps(&self, _arg: u64) -> Option<VirtgpuCaps> { Some(VirtgpuCaps::Available) }
    fn virtgpu_capset(&self, id: u32, version: u32) -> Option<Vec<u8>> {
        (id == VENUS_CAPSET && version == 0).then(|| alloc::vec![7u8; 160])
    }
    fn virtgpu_context_init(&self, capset_id: u32, num_rings: u32, _name: &[u8]) -> Option<u32> {
        log(|l| l.contexts.push((capset_id, num_rings)));
        Some(5)
    }
    fn virtgpu_context_destroy(&self, _context_id: u32) -> bool { true }
    fn virtgpu_blob_caps(&self) -> Option<VirtgpuBlobCaps> {
        Some(VirtgpuBlobCaps { resource_blob: true, virgl_3d: true, resource_uuid: false, blob_alignment: 0, max_command_bytes: 3072 })
    }
    fn virtgpu_resource_create_blob(&self, params: &VirtgpuBlobParams) -> crate::KResult<VirtgpuBlob> {
        log(|l| l.blobs.push(params.clone()));
        Ok(VirtgpuBlob { resource_id: 9, vram: Some(Arc::new(Window { size: params.size })) })
    }
    fn virtgpu_context_resource(&self, context_id: u32, resource_id: u32, attach: bool) -> bool {
        log(|l| l.attached.push((context_id, resource_id, attach)));
        true
    }
    fn virtgpu_submit(&self, context_id: u32, ring_idx: u32, command: &[u8], _resources: &[u32],
        _fence: Option<crate::VirtgpuFence>) -> bool {
        log(|l| l.submits.push((context_id, ring_idx, command.len())));
        true
    }
}

fn ioctl(file: &File, req: u64, arg: u64) -> i64 { handle_drm_ioctl(file, req, arg).unwrap() }

#[test]
fn venus_first_contact_reaches_a_mapped_ring_and_a_submission() {
    let _guard = crate::TEST_LOCK.lock();
    *LOG.lock() = None;
    crate::registry::clear_cards_for_tests();
    unregister_all();
    let card_id = crate::register(Arc::new(VenusDrv));
    let render = make_render_inode(card_id);
    let file = open_file(render.clone());
    for param in [crate::VIRTGPU_PARAM_3D_FEATURES, crate::VIRTGPU_PARAM_CAPSET_QUERY_FIX,
        crate::VIRTGPU_PARAM_RESOURCE_BLOB, crate::VIRTGPU_PARAM_CONTEXT_INIT, crate::VIRTGPU_PARAM_HOST_VISIBLE] {
        // Mesa reads a 64-bit slot pre-zeroed; the answer is a 4-byte int.
        let mut value = u64::MAX << 32;
        let mut req = [param, (&mut value as *mut u64) as u64];
        assert_eq!(ioctl(&file, crate::DRM_IOCTL_VIRTGPU_GETPARAM, req.as_mut_ptr() as u64), 0, "param {param}");
        assert_eq!(value & 0xffff_ffff, 1);
    }
    let mut capset = [0u8; 160];
    let mut caps = DrmVirtgpuGetCaps { cap_set_id: VENUS_CAPSET, cap_set_ver: 0, addr: capset.as_mut_ptr() as u64, size: 160, pad: 0 };
    assert_eq!(ioctl(&file, crate::DRM_IOCTL_VIRTGPU_GET_CAPS, (&mut caps as *mut DrmVirtgpuGetCaps) as u64), 0);
    assert_eq!(capset[0], 7);
    let mut params = [
        DrmVirtgpuContextSetParam { param: crate::VIRTGPU_CONTEXT_PARAM_CAPSET_ID, value: VENUS_CAPSET as u64 },
        DrmVirtgpuContextSetParam { param: crate::VIRTGPU_CONTEXT_PARAM_NUM_RINGS, value: 64 },
        DrmVirtgpuContextSetParam { param: crate::VIRTGPU_CONTEXT_PARAM_POLL_RINGS_MASK, value: 0 },
    ];
    let mut init = DrmVirtgpuContextInit { num_params: 3, pad: 0, ctx_set_params: params.as_mut_ptr() as u64 };
    assert_eq!(ioctl(&file, crate::DRM_IOCTL_VIRTGPU_CONTEXT_INIT, (&mut init as *mut DrmVirtgpuContextInit) as u64), 0);
    // Ring shmem: host3d, mappable, blob id 0, a size that is not a page multiple.
    // The guard word after the 48-byte struct must survive the ioctl.
    let mut blob = (MesaCreateBlob { blob_mem: crate::VIRTGPU_BLOB_MEM_HOST3D,
        blob_flags: crate::VIRTGPU_BLOB_FLAG_USE_MAPPABLE, size: 0x2_0040, ..Default::default() }, u64::MAX);
    assert_eq!(core::mem::size_of::<MesaCreateBlob>(), 48);
    assert_eq!(ioctl(&file, MESA_CREATE_BLOB, (&mut blob.0 as *mut MesaCreateBlob) as u64), 0);
    assert_eq!(blob.1, u64::MAX);
    let blob = blob.0;
    assert_eq!(blob.res_handle, 9);
    assert_ne!(blob.bo_handle, 0);
    let mut map = DrmVirtgpuMap { handle: blob.bo_handle, ..Default::default() };
    assert_eq!(ioctl(&file, crate::DRM_IOCTL_VIRTGPU_MAP, (&mut map as *mut DrmVirtgpuMap) as u64), 0);
    let window = vram_mmap_backing(&render, map.offset).expect("host3d blob resolves").expect("mapped");
    assert_eq!((window.pa, window.size, window.cache), (WINDOW_PA, 0x2_1000, VramCache::Cached));
    let handles = [blob.bo_handle];
    let command = [0u8; 16];
    let mut exec = DrmVirtgpuExecbuffer { flags: crate::VIRTGPU_EXECBUF_RING_IDX, size: 16, command: command.as_ptr() as u64,
        bo_handles: handles.as_ptr() as u64, num_bo_handles: 1, ring_idx: 0, ..Default::default() };
    assert_eq!(ioctl(&file, crate::DRM_IOCTL_VIRTGPU_EXECBUFFER, (&mut exec as *mut DrmVirtgpuExecbuffer) as u64), 0);
    let mut close = [blob.bo_handle, 0u32];
    assert_eq!(ioctl(&file, crate::DRM_IOCTL_GEM_CLOSE, close.as_mut_ptr() as u64), 0);
    log(|l| {
        assert_eq!(l.contexts, [(VENUS_CAPSET, 64)]);
        assert_eq!((l.blobs[0].ctx_id, l.blobs[0].size, l.blobs[0].blob_id), (5, 0x2_1000, 0));
        assert_eq!(l.attached, [(5, 9, true), (5, 9, false)]);
        assert_eq!(l.submits, [(5, 0, 16)]);
        // The mapping still holds the object after the handle closed.
        assert_eq!(l.released, 0);
    });
    drop(window);
    log(|l| assert_eq!(l.released, 1));
    drop(file);
    assert!(crate::unregister(card_id));
    unregister_all();
}
