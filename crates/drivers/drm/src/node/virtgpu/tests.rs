use super::ioctl::FileContext;
use super::submit::{execbuffer_admission, Timeline};

const MAX: u32 = 3072;
use crate::{
    verify_blob, vram_cache_from_map_info, DrmVirtgpuExecbuffer, Error, VirtgpuBlobCaps, VramCache,
    VIRTGPU_BLOB_FLAG_USE_CROSS_DEVICE, VIRTGPU_BLOB_FLAG_USE_MAPPABLE, VIRTGPU_BLOB_MEM_GUEST,
    VIRTGPU_BLOB_MEM_HOST3D, VIRTGPU_BLOB_MEM_HOST3D_GUEST, VIRTGPU_EXECBUF_FENCE_FD_OUT,
    VIRTGPU_EXECBUF_RING_IDX, VIRTIO_GPU_MAP_CACHE_CACHED, VIRTIO_GPU_MAP_CACHE_NONE,
    VIRTIO_GPU_MAP_CACHE_UNCACHED, VIRTIO_GPU_MAP_CACHE_WC,
};
use syscall::errno::Errno;

const VENUS: VirtgpuBlobCaps = VirtgpuBlobCaps {
    resource_blob: true, virgl_3d: true, resource_uuid: false, blob_alignment: 0, max_command_bytes: MAX,
};

#[test]
fn host3d_blob_carries_context_and_blob_id() {
    let p = verify_blob(VENUS, 7, VIRTGPU_BLOB_MEM_HOST3D, VIRTGPU_BLOB_FLAG_USE_MAPPABLE, 42, 8, 4096, 0).unwrap();
    assert_eq!((p.ctx_id, p.blob_id, p.size), (7, 42, 4096));
    assert!(p.host3d_blob() && !p.guest_blob());
    let hg = verify_blob(VENUS, 7, VIRTGPU_BLOB_MEM_HOST3D_GUEST, 0, 1, 0, 4096, 0).unwrap();
    assert!(hg.host3d_blob() && hg.guest_blob());
}

#[test]
fn guest_blob_rejects_host_fields_and_drops_context() {
    let p = verify_blob(VENUS, 7, VIRTGPU_BLOB_MEM_GUEST, 0, 0, 0, 4096, 0).unwrap();
    assert_eq!((p.ctx_id, p.blob_id), (0, 0));
    assert_eq!(verify_blob(VENUS, 7, VIRTGPU_BLOB_MEM_GUEST, 0, 1, 0, 4096, 0), Err(Error::Inval));
    assert_eq!(verify_blob(VENUS, 7, VIRTGPU_BLOB_MEM_GUEST, 0, 0, 4, 4096, 0), Err(Error::Inval));
}

#[test]
fn blob_ladder_rejects_in_uapi_order() {
    let no_blob = VirtgpuBlobCaps { resource_blob: false, ..VENUS };
    assert_eq!(verify_blob(no_blob, 1, VIRTGPU_BLOB_MEM_GUEST, 0, 0, 0, 4096, 0), Err(Error::Inval));
    assert_eq!(verify_blob(VENUS, 1, VIRTGPU_BLOB_MEM_HOST3D, 0x8, 0, 0, 4096, 0), Err(Error::Inval));
    assert_eq!(verify_blob(VENUS, 1, VIRTGPU_BLOB_MEM_HOST3D, VIRTGPU_BLOB_FLAG_USE_CROSS_DEVICE, 0, 0, 4096, 0),
        Err(Error::Inval));
    assert_eq!(verify_blob(VENUS, 1, 0, 0, 0, 0, 4096, 0), Err(Error::Inval));
    assert_eq!(verify_blob(VENUS, 1, VIRTGPU_BLOB_MEM_HOST3D, 0, 0, 6, 4096, 0), Err(Error::Inval));
    let no_3d = VirtgpuBlobCaps { virgl_3d: false, ..VENUS };
    assert_eq!(verify_blob(no_3d, 1, VIRTGPU_BLOB_MEM_HOST3D, 0, 0, 0, 4096, 0), Err(Error::Inval));
    let aligned = VirtgpuBlobCaps { blob_alignment: 0x10000, ..VENUS };
    assert_eq!(verify_blob(aligned, 1, VIRTGPU_BLOB_MEM_HOST3D, 0, 0, 0, 4096, 0), Err(Error::Inval));
}

fn exbuf(flags: u32, size: u32, ring_idx: u32) -> DrmVirtgpuExecbuffer {
    DrmVirtgpuExecbuffer { flags, size, ring_idx, ..Default::default() }
}

const DEVICE_CTX: u64 = 40;

fn ctx(num_rings: u32, base_fence_ctx: u64, ring_mask: u64) -> FileContext {
    FileContext { card_id: 0, token: 1, context_id: 3, num_rings, ring_mask, base_fence_ctx }
}

fn admit(r: DrmVirtgpuExecbuffer, c: FileContext) -> Result<Timeline, Errno> {
    execbuffer_admission(&r, &c, DEVICE_CTX, MAX)
}

#[test]
fn ring_index_is_bounded_by_ring_count_not_the_poll_mask() {
    // Venus initialises 64 rings with an empty poll mask and submits on ring 1.
    assert_eq!(admit(exbuf(VIRTGPU_EXECBUF_RING_IDX, 16, 1), ctx(64, 100, 0)),
        Ok(Timeline { context: 101, ring_idx: 1, ring_info: true }));
    assert_eq!(admit(exbuf(VIRTGPU_EXECBUF_RING_IDX, 16, 64), ctx(64, 100, 0)), Err(Errno::Einval));
    assert_eq!(admit(exbuf(VIRTGPU_EXECBUF_RING_IDX, 16, 0), ctx(0, 100, 0)), Err(Errno::Einval));
}

#[test]
fn ring_submission_needs_the_files_fence_contexts() {
    assert_eq!(admit(exbuf(VIRTGPU_EXECBUF_RING_IDX, 0, 0), ctx(1, 0, 0)), Err(Errno::Einval));
}

#[test]
fn ringless_submission_completes_on_the_device_context() {
    assert_eq!(admit(exbuf(VIRTGPU_EXECBUF_FENCE_FD_OUT, 0, 5), ctx(0, 0, 0)),
        Ok(Timeline { context: DEVICE_CTX, ring_idx: 0, ring_info: false }));
}

#[test]
fn empty_stream_is_a_valid_submission() {
    assert!(admit(exbuf(0, 0, 0), ctx(0, 0, 0)).is_ok());
    // A stream longer than the one device buffer the driver can allocate is
    // an allocation failure, not a malformed request.
    assert_eq!(admit(exbuf(0, MAX + 4, 0), ctx(0, 0, 0)), Err(Errno::Enomem));
    assert_eq!(admit(exbuf(0x80, 0, 0), ctx(0, 0, 0)), Err(Errno::Einval));
}

#[test]
fn polled_ring_fence_events_are_refused_not_dropped() {
    assert_eq!(admit(exbuf(VIRTGPU_EXECBUF_RING_IDX, 0, 2), ctx(4, 100, 0b100)), Err(Errno::Enotsupp));
    assert!(admit(exbuf(VIRTGPU_EXECBUF_RING_IDX, 0, 1), ctx(4, 100, 0b100)).is_ok());
}

#[test]
fn only_wc_and_uncached_change_the_user_protection() {
    assert_eq!(vram_cache_from_map_info(VIRTIO_GPU_MAP_CACHE_CACHED), VramCache::Cached);
    assert_eq!(vram_cache_from_map_info(VIRTIO_GPU_MAP_CACHE_NONE), VramCache::Cached);
    assert_eq!(vram_cache_from_map_info(VIRTIO_GPU_MAP_CACHE_UNCACHED), VramCache::Uncached);
    assert_eq!(vram_cache_from_map_info(VIRTIO_GPU_MAP_CACHE_WC | 0x10), VramCache::WriteCombine);
}
