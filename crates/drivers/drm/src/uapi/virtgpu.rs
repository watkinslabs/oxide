// virtio-gpu driver-private DRM UAPI: ioctl numbers, wire structs, params.
// ioctl numbers sit at DRM_COMMAND_BASE=0x40.
// A device without VIRTIO_GPU_F_VIRGL answers VIRTGPU_PARAM_3D_FEATURES=0 so
// Mesa falls back to llvmpipe over the KMS dumb-buffer scanout.
pub const DRM_IOCTL_VIRTGPU_MAP: u64 = 0xc0106441; // _IOWR('d',0x41,drm_virtgpu_map[16])
pub const DRM_IOCTL_VIRTGPU_GETPARAM: u64 = 0xc0106443; // _IOWR('d',0x43,drm_virtgpu_getparam[16])
pub const DRM_IOCTL_VIRTGPU_GET_CAPS: u64 = 0xc0186449; // _IOWR('d',0x49,drm_virtgpu_get_caps[24])
pub const DRM_IOCTL_VIRTGPU_EXECBUFFER: u64 = 0xc0406442; // _IOWR('d',0x42,drm_virtgpu_execbuffer[64])
pub const DRM_IOCTL_VIRTGPU_CONTEXT_INIT: u64 = 0xc010644b; // _IOWR('d',0x4b,drm_virtgpu_context_init[16])
pub const DRM_IOCTL_VIRTGPU_RESOURCE_CREATE: u64 = 0xc0386444; // _IOWR('d',0x44,drm_virtgpu_resource_create[56])
pub const DRM_IOCTL_VIRTGPU_RESOURCE_INFO: u64 = 0xc0106445; // _IOWR('d',0x45,drm_virtgpu_resource_info[16])
pub const DRM_IOCTL_VIRTGPU_RESOURCE_CREATE_BLOB: u64 = 0xc038644a; // _IOWR('d',0x4a,drm_virtgpu_resource_create_blob[56])
pub const DRM_IOCTL_VIRTGPU_TRANSFER_FROM_HOST: u64 = 0xc02c6446; // _IOWR('d',0x46,drm_virtgpu_3d_transfer_from_host[44])
pub const DRM_IOCTL_VIRTGPU_TRANSFER_TO_HOST: u64 = 0xc02c6447; // _IOWR('d',0x47,drm_virtgpu_3d_transfer_to_host[44])
pub const DRM_IOCTL_VIRTGPU_WAIT: u64 = 0xc0086448; // _IOWR('d',0x48,drm_virtgpu_3d_wait[8])

/// `VIRTGPU_WAIT` flag: report busy instead of sleeping.
pub const VIRTGPU_WAIT_NOWAIT: u32 = 1;

/// `struct drm_virtgpu_3d_box`.
#[repr(C)]
#[derive(Copy, Clone, Default, Debug, Eq, PartialEq)]
pub struct DrmVirtgpu3dBox { pub x: u32, pub y: u32, pub z: u32, pub w: u32, pub h: u32, pub d: u32 }

/// `struct drm_virtgpu_3d_transfer_to_host` / `_from_host` (same layout).
#[repr(C)]
#[derive(Copy, Clone, Default, Debug, Eq, PartialEq)]
pub struct DrmVirtgpu3dTransfer {
    pub bo_handle: u32, pub bx: DrmVirtgpu3dBox, pub level: u32, pub offset: u32, pub stride: u32, pub layer_stride: u32,
}

/// `struct drm_virtgpu_3d_wait`.
#[repr(C)]
#[derive(Copy, Clone, Default, Debug, Eq, PartialEq)]
pub struct DrmVirtgpu3dWait { pub handle: u32, pub flags: u32 }

/// `struct drm_virtgpu_get_caps` from the virtio-gpu UAPI.  `addr` points to
/// the caller's writable capset blob; it is deliberately represented as an
/// integer so the DRM node can pass it through fault-recoverable uaccess.
#[repr(C)]
#[derive(Copy, Clone, Default, Debug, Eq, PartialEq)]
pub struct DrmVirtgpuGetCaps {
    pub cap_set_id: u32,
    pub cap_set_ver: u32,
    pub addr: u64,
    pub size: u32,
    pub pad: u32,
}

pub const VIRTGPU_EXECBUF_FENCE_FD_IN: u32 = 0x01;
pub const VIRTGPU_EXECBUF_FENCE_FD_OUT: u32 = 0x02;
pub const VIRTGPU_EXECBUF_RING_IDX: u32 = 0x04;
pub const VIRTGPU_EXECBUF_FLAGS: u32 = VIRTGPU_EXECBUF_FENCE_FD_IN | VIRTGPU_EXECBUF_FENCE_FD_OUT
    | VIRTGPU_EXECBUF_RING_IDX;
/// In-syncobj flag: reset the syncobj once the submission consumed it.
pub const VIRTGPU_EXECBUF_SYNCOBJ_RESET: u32 = 0x01;
pub const VIRTGPU_EXECBUF_SYNCOBJ_FLAGS: u32 = VIRTGPU_EXECBUF_SYNCOBJ_RESET;

/// One `drm_virtgpu_execbuffer_syncobj` entry; entries are `syncobj_stride`
/// bytes apart and a shorter stride zero-extends.
#[repr(C)]
#[derive(Copy, Clone, Default, Debug, Eq, PartialEq)]
pub struct DrmVirtgpuExecbufferSyncobj { pub handle: u32, pub flags: u32, pub point: u64 }
pub const VIRTGPU_CONTEXT_PARAM_CAPSET_ID: u64 = 0x0001;
pub const VIRTGPU_CONTEXT_PARAM_NUM_RINGS: u64 = 0x0002;
pub const VIRTGPU_CONTEXT_PARAM_POLL_RINGS_MASK: u64 = 0x0003;
pub const VIRTGPU_CONTEXT_PARAM_DEBUG_NAME: u64 = 0x0004;

#[repr(C)]
#[derive(Copy, Clone, Default, Debug, Eq, PartialEq)]
pub struct DrmVirtgpuExecbuffer {
    pub flags: u32,
    pub size: u32,
    pub command: u64,
    pub bo_handles: u64,
    pub num_bo_handles: u32,
    pub fence_fd: i32,
    pub ring_idx: u32,
    pub syncobj_stride: u32,
    pub num_in_syncobjs: u32,
    pub num_out_syncobjs: u32,
    pub in_syncobjs: u64,
    pub out_syncobjs: u64,
}

#[repr(C)]
#[derive(Copy, Clone, Default, Debug, Eq, PartialEq)]
pub struct DrmVirtgpuContextSetParam { pub param: u64, pub value: u64 }

#[repr(C)]
#[derive(Copy, Clone, Default, Debug, Eq, PartialEq)]
pub struct DrmVirtgpuContextInit { pub num_params: u32, pub pad: u32, pub ctx_set_params: u64 }

#[repr(C)]
#[derive(Copy, Clone, Default, Debug, Eq, PartialEq)]
pub struct DrmVirtgpuResourceCreate {
    pub target: u32, pub format: u32, pub bind: u32, pub width: u32,
    pub height: u32, pub depth: u32, pub array_size: u32, pub last_level: u32,
    pub nr_samples: u32, pub flags: u32, pub bo_handle: u32, pub res_handle: u32,
    pub size: u32, pub stride: u32,
}

#[repr(C)]
#[derive(Copy, Clone, Default, Debug, Eq, PartialEq)]
pub struct DrmVirtgpuResourceInfo { pub bo_handle: u32, pub res_handle: u32, pub size: u32, pub blob_mem: u32 }

pub const VIRTGPU_BLOB_MEM_GUEST: u32 = 1;
pub const VIRTGPU_BLOB_MEM_HOST3D: u32 = 2;
pub const VIRTGPU_BLOB_MEM_HOST3D_GUEST: u32 = 3;
pub const VIRTGPU_BLOB_FLAG_USE_MAPPABLE: u32 = 1;
pub const VIRTGPU_BLOB_FLAG_USE_SHAREABLE: u32 = 2;
pub const VIRTGPU_BLOB_FLAG_USE_CROSS_DEVICE: u32 = 4;
pub const VIRTGPU_BLOB_FLAG_USE_MASK: u32 = VIRTGPU_BLOB_FLAG_USE_MAPPABLE
    | VIRTGPU_BLOB_FLAG_USE_SHAREABLE | VIRTGPU_BLOB_FLAG_USE_CROSS_DEVICE;
pub const VIRTGPU_BLOB_FLAG_HINT_DEFER_MAPPING: u32 = 1;
/// Host-visible shared-memory id a virtio-gpu device publishes for mappable blobs.
pub const VIRTIO_GPU_SHM_ID_HOST_VISIBLE: u32 = 1;
/// Host-requested caching of one mapped blob (`RESP_OK_MAP_INFO.map_info`).
pub const VIRTIO_GPU_MAP_CACHE_MASK: u32 = 0x0f;
pub const VIRTIO_GPU_MAP_CACHE_NONE: u32 = 0x00;
pub const VIRTIO_GPU_MAP_CACHE_CACHED: u32 = 0x01;
pub const VIRTIO_GPU_MAP_CACHE_UNCACHED: u32 = 0x02;
pub const VIRTIO_GPU_MAP_CACHE_WC: u32 = 0x03;

/// `_IOC` size field of an ioctl request.
pub const IOC_SIZE_SHIFT: u32 = 16;
pub const IOC_SIZE_MASK: u64 = 0x3fff;

/// Size the caller encoded in `req`. # C: O(1)
pub const fn ioc_size(req: u64) -> usize { ((req >> IOC_SIZE_SHIFT) & IOC_SIZE_MASK) as usize }

/// `struct drm_virtgpu_map`: `offset` is the mmap offset returned for `handle`.
#[repr(C)]
#[derive(Copy, Clone, Default, Debug, Eq, PartialEq)]
pub struct DrmVirtgpuMap { pub offset: u64, pub handle: u32, pub pad: u32 }

#[repr(C)]
#[derive(Copy, Clone, Default, Debug, Eq, PartialEq)]
pub struct DrmVirtgpuResourceCreateBlob {
    pub blob_mem: u32, pub blob_flags: u32, pub bo_handle: u32, pub res_handle: u32,
    pub size: u64, pub pad: u32, pub cmd_size: u32, pub cmd: u64, pub blob_id: u64,
    pub blob_hints: u32, pub pad2: u32,
}

// VIRTGPU_GETPARAM param ids (the virtio-gpu driver-specific UAPI).
pub const VIRTGPU_PARAM_3D_FEATURES:       u64 = 1;
pub const VIRTGPU_PARAM_CAPSET_QUERY_FIX:  u64 = 2;
pub const VIRTGPU_PARAM_RESOURCE_BLOB:     u64 = 3;
pub const VIRTGPU_PARAM_HOST_VISIBLE:      u64 = 4;
pub const VIRTGPU_PARAM_CROSS_DEVICE:      u64 = 5;
pub const VIRTGPU_PARAM_CONTEXT_INIT:      u64 = 6;
pub const VIRTGPU_PARAM_SUPPORTED_CAPSET_IDS: u64 = 7;
pub const VIRTGPU_PARAM_EXPLICIT_DEBUG_NAME: u64 = 8;
pub const VIRTGPU_PARAM_BLOB_ALIGNMENT:    u64 = 9;
