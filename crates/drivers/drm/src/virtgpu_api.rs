// virtio-gpu object contract between the DRM node (ioctl owner) and the
// virtio-gpu driver (device owner): blob parameters, host-visible objects,
// and the RESOURCE_CREATE_BLOB validation ladder.

use alloc::{sync::Arc, vec::Vec};

use crate::{
    Error, KResult, VIRTGPU_BLOB_FLAG_USE_CROSS_DEVICE, VIRTGPU_BLOB_FLAG_USE_MASK,
    VIRTGPU_BLOB_MEM_GUEST, VIRTGPU_BLOB_MEM_HOST3D, VIRTGPU_BLOB_MEM_HOST3D_GUEST,
};

/// Driver name and timeline name of a virtio-gpu submission fence.
pub const VIRTGPU_FENCE_DRIVER: &str = "virtio_gpu";
pub const VIRTGPU_FENCE_TIMELINE: &str = "controlq";

/// Completion fence attached to one SUBMIT_3D. `ring_info`: the fence
/// belongs to a per-file ring context, so the command header names the
/// ring (`VIRTIO_GPU_FLAG_INFO_RING_IDX`).
#[derive(Clone)]
pub struct VirtgpuFence { pub fence: Arc<dma_buf::DmaFence>, pub ring_info: bool }

/// One `RESOURCE_CREATE`: the host resource description, passed through
/// unchanged (`format` is a virtio-gpu format), and its guest backing.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct VirtgpuResourceParams {
    pub target: u32, pub format: u32, pub bind: u32, pub width: u32, pub height: u32, pub depth: u32,
    pub array_size: u32, pub last_level: u32, pub nr_samples: u32, pub flags: u32,
    /// 3D resource (`RESOURCE_CREATE_3D`) rather than a 2D one.
    pub virgl: bool,
    pub pa: u64,
    pub size: u64,
}

/// One transfer between a resource's guest backing and its host copy.
/// `ctx_id` is the submitting file's context (0 for a 2D device).
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct VirtgpuTransfer {
    pub to_host: bool, pub ctx_id: u32, pub resource_id: u32,
    pub bx: crate::DrmVirtgpu3dBox, pub offset: u64, pub level: u32, pub stride: u32, pub layer_stride: u32,
}

/// Driver facts the blob validation ladder reads.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct VirtgpuBlobCaps {
    pub resource_blob: bool,
    pub virgl_3d: bool,
    pub resource_uuid: bool,
    /// Required size alignment; 0 = the device states none.
    pub blob_alignment: u64,
    /// Largest command stream one submission carries to the device.
    pub max_command_bytes: u32,
}

/// One validated blob request (`RESOURCE_CREATE_BLOB` after `verify_blob`).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct VirtgpuBlobParams {
    pub blob_mem: u32,
    pub blob_flags: u32,
    pub blob_hints: u32,
    pub blob_id: u64,
    pub size: u64,
    /// Context the host allocates a host3d blob in; 0 for guest blobs.
    pub ctx_id: u32,
    /// Guest backing for guest / host3d-guest blobs; 0 for host3d.
    pub guest_pa: u64,
    /// Context command stream submitted before the create (`cmd`/`cmd_size`).
    pub cmd: Vec<u8>,
}

impl VirtgpuBlobParams {
    /// Blob carries guest pages. # C: O(1)
    pub fn guest_blob(&self) -> bool {
        matches!(self.blob_mem, VIRTGPU_BLOB_MEM_GUEST | VIRTGPU_BLOB_MEM_HOST3D_GUEST)
    }
    /// Blob is allocated by the host 3D context. # C: O(1)
    pub fn host3d_blob(&self) -> bool {
        matches!(self.blob_mem, VIRTGPU_BLOB_MEM_HOST3D | VIRTGPU_BLOB_MEM_HOST3D_GUEST)
    }
}

/// Validate one `drm_virtgpu_resource_create_blob` in the UAPI's decision
/// order; every rejection is `EINVAL`. `ctx_id` is the file's context.
/// # C: O(1)
pub fn verify_blob(caps: VirtgpuBlobCaps, ctx_id: u32, blob_mem: u32, blob_flags: u32,
    blob_id: u64, cmd_size: u32, size: u64, blob_hints: u32) -> KResult<VirtgpuBlobParams>
{
    if !caps.resource_blob { return Err(Error::Inval); }
    if blob_flags & !VIRTGPU_BLOB_FLAG_USE_MASK != 0 { return Err(Error::Inval); }
    if blob_flags & VIRTGPU_BLOB_FLAG_USE_CROSS_DEVICE != 0 && !caps.resource_uuid {
        return Err(Error::Inval);
    }
    let host3d = match blob_mem {
        VIRTGPU_BLOB_MEM_GUEST => false,
        VIRTGPU_BLOB_MEM_HOST3D | VIRTGPU_BLOB_MEM_HOST3D_GUEST => true,
        _ => return Err(Error::Inval),
    };
    let mut params = VirtgpuBlobParams { blob_mem, blob_flags, blob_hints, size, ..Default::default() };
    if host3d {
        if !caps.virgl_3d || cmd_size % 4 != 0 { return Err(Error::Inval); }
        params.ctx_id = ctx_id;
        params.blob_id = blob_id;
    } else if blob_id != 0 || cmd_size != 0 {
        return Err(Error::Inval);
    }
    if caps.blob_alignment != 0 && size % caps.blob_alignment != 0 { return Err(Error::Inval); }
    Ok(params)
}

/// How userspace maps a host-visible blob, as the host answered `MAP_BLOB`.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum VramCache { Cached, Uncached, WriteCombine }

/// One host-visible blob placed in the device's host-visible window. The
/// object is reference counted like a GEM object: the DRM handle holds one
/// reference and every mapping VMA holds another, and the driver unmaps the
/// window and releases the host resource when the last reference drops.
pub trait VirtgpuVram: Send + Sync {
    /// Wait until the host answered the window mapping; the physical range
    /// and caching userspace maps, or `None` when the host refused it.
    /// # Sleeps: y # Ctx: process
    fn wait_mapped(&self) -> Option<(u64, u64, VramCache)>;
}

/// Result of one admitted blob create.
pub struct VirtgpuBlob {
    pub resource_id: u32,
    /// Host-visible window object for a mappable host3d blob.
    pub vram: Option<Arc<dyn VirtgpuVram>>,
}

/// Decode `RESP_OK_MAP_INFO.map_info`: only WC and UNCACHED change the user
/// page protection; every other value maps with the default (cached) one.
/// # C: O(1)
pub fn vram_cache_from_map_info(map_info: u32) -> VramCache {
    match map_info & crate::VIRTIO_GPU_MAP_CACHE_MASK {
        crate::VIRTIO_GPU_MAP_CACHE_WC => VramCache::WriteCombine,
        crate::VIRTIO_GPU_MAP_CACHE_UNCACHED => VramCache::Uncached,
        _ => VramCache::Cached,
    }
}
