// 3D context, submit and blob command encoders, and the map-info reply.

use crate::{
    encode_hdr_only, read_u32_le, write_u32_le, write_u64_le, Error, KResult,
    VIRTIO_GPU_CMD_CTX_ATTACH_RESOURCE, VIRTIO_GPU_CMD_CTX_CREATE, VIRTIO_GPU_CMD_CTX_DESTROY,
    VIRTIO_GPU_CMD_CTX_DETACH_RESOURCE, VIRTIO_GPU_CMD_RESOURCE_CREATE_3D,
    VIRTIO_GPU_CMD_RESOURCE_CREATE_BLOB, VIRTIO_GPU_CMD_RESOURCE_MAP_BLOB,
    VIRTIO_GPU_CMD_RESOURCE_UNMAP_BLOB, VIRTIO_GPU_CMD_SUBMIT_3D, VIRTIO_GPU_RESP_OK_MAP_INFO,
    VIRTIO_GPU_CMD_TRANSFER_FROM_HOST_3D, VIRTIO_GPU_CMD_TRANSFER_TO_HOST_3D,
    HDR_FENCE_ID_OFF, HDR_FLAGS_OFF, HDR_RING_IDX_OFF, VIRTIO_GPU_FLAG_FENCE, VIRTIO_GPU_FLAG_INFO_RING_IDX,
};

/// Encode the fixed virtio context-create command and bounded debug name.
/// # C: O(name length)
pub fn encode_ctx_create(buf: &mut [u8], context_id: u32, context_init: u32, name: &[u8]) -> usize {
    encode_hdr_only(buf, VIRTIO_GPU_CMD_CTX_CREATE, 0, context_id);
    write_u32_le(buf, 24, name.len().min(64) as u32);
    write_u32_le(buf, 28, context_init);
    for (index, byte) in name.iter().take(64).enumerate() { buf[32 + index] = *byte; }
    96
}

/// Encode a context resource attach (`attach`) or detach command. # C: O(1)
pub fn encode_ctx_resource(buf: &mut [u8], context_id: u32, resource_id: u32, attach: bool) -> usize {
    let ty = if attach { VIRTIO_GPU_CMD_CTX_ATTACH_RESOURCE } else { VIRTIO_GPU_CMD_CTX_DETACH_RESOURCE };
    encode_hdr_only(buf, ty, 0, context_id);
    write_u32_le(buf, 24, resource_id);
    write_u32_le(buf, 28, 0);
    32
}

/// Encode a context-destroy command. # C: O(1)
pub fn encode_ctx_destroy(buf: &mut [u8], context_id: u32) -> usize {
    encode_hdr_only(buf, VIRTIO_GPU_CMD_CTX_DESTROY, 0, context_id)
}

/// Fence fields of a fenced command header: the fence id, and the ring the
/// fence belongs to when it is a per-context ring fence.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct SubmitFenceInfo { pub fence_id: u64, pub ring_idx: Option<u8> }

/// Encode a `SUBMIT_3D` command header; the command stream is a second
/// segment. A fence sets `VIRTIO_GPU_FLAG_FENCE` and its id, plus
/// `VIRTIO_GPU_FLAG_INFO_RING_IDX` and the ring for a ring fence.
/// # C: O(1)
pub fn encode_submit_3d(buf: &mut [u8], context_id: u32, command_bytes: u32, fence: Option<SubmitFenceInfo>) -> usize {
    encode_hdr_only(buf, VIRTIO_GPU_CMD_SUBMIT_3D, 0, context_id);
    set_fence(buf, fence);
    write_u32_le(buf, 24, command_bytes);
    write_u32_le(buf, 28, 0);
    32
}

/// Mark an encoded header fenced: `VIRTIO_GPU_FLAG_FENCE` and the fence id,
/// plus `VIRTIO_GPU_FLAG_INFO_RING_IDX` and the ring for a ring fence.
/// # C: O(1)
pub fn set_fence(buf: &mut [u8], fence: Option<SubmitFenceInfo>) {
    let Some(f) = fence else { return };
    let ring_flag = if f.ring_idx.is_some() { VIRTIO_GPU_FLAG_INFO_RING_IDX } else { 0 };
    write_u32_le(buf, HDR_FLAGS_OFF, VIRTIO_GPU_FLAG_FENCE | ring_flag);
    write_u64_le(buf, HDR_FENCE_ID_OFF, f.fence_id);
    buf[HDR_RING_IDX_OFF] = f.ring_idx.unwrap_or(0);
}

/// Encode `TRANSFER_TO_HOST_3D` (`to_host`) or `TRANSFER_FROM_HOST_3D` in
/// context `ctx_id`: box, backing offset, level and strides. Writes 72
/// bytes. # C: O(1)
pub fn encode_transfer_3d(buf: &mut [u8], to_host: bool, ctx_id: u32, res_id: u32, bx: [u32; 6],
    offset: u64, level: u32, stride: u32, layer_stride: u32) -> usize {
    let ty = if to_host { VIRTIO_GPU_CMD_TRANSFER_TO_HOST_3D } else { VIRTIO_GPU_CMD_TRANSFER_FROM_HOST_3D };
    encode_hdr_only(buf, ty, 0, ctx_id);
    for (index, value) in bx.iter().enumerate() { write_u32_le(buf, 24 + index * 4, *value); }
    write_u64_le(buf, 48, offset);
    write_u32_le(buf, 56, res_id);
    write_u32_le(buf, 60, level);
    write_u32_le(buf, 64, stride);
    write_u32_le(buf, 68, layer_stride);
    72
}

/// Encode `RESOURCE_CREATE_BLOB`: `ctx_id` names the allocating context of a
/// host3d blob; a guest blob's single backing entry follows the fixed part.
/// Writes 56 bytes, or 72 with an entry. # C: O(1)
pub fn encode_resource_create_blob(buf: &mut [u8], ctx_id: u32, res_id: u32, blob_mem: u32,
    blob_flags: u32, blob_id: u64, size: u64, entry: Option<(u64, u32)>) -> usize {
    encode_hdr_only(buf, VIRTIO_GPU_CMD_RESOURCE_CREATE_BLOB, 0, ctx_id);
    write_u32_le(buf, 24, res_id);
    write_u32_le(buf, 28, blob_mem);
    write_u32_le(buf, 32, blob_flags);
    write_u32_le(buf, 36, entry.is_some() as u32);
    write_u64_le(buf, 40, blob_id);
    write_u64_le(buf, 48, size);
    let Some((addr, len)) = entry else { return 56 };
    write_u64_le(buf, 56, addr);
    write_u32_le(buf, 64, len);
    write_u32_le(buf, 68, 0);
    72
}

/// Encode `CMD_RESOURCE_CREATE_3D`: the host resource description as the
/// guest driver named it. # C: O(1)
pub fn encode_resource_create_3d(buf: &mut [u8], res_id: u32, target: u32,
    fmt: u32, bind: u32, w: u32, h: u32, depth: u32, array_size: u32,
    last_level: u32, nr_samples: u32, flags: u32) -> usize {
    encode_hdr_only(buf, VIRTIO_GPU_CMD_RESOURCE_CREATE_3D, 0, 0);
    for (offset, value) in [(24, res_id), (28, target), (32, fmt), (36, bind),
        (40, w), (44, h), (48, depth), (52, array_size), (56, last_level),
        (60, nr_samples), (64, flags), (68, 0)] {
        write_u32_le(buf, offset, value);
    }
    72
}

/// Encode `RESOURCE_MAP_BLOB`: place `res_id` at `offset` inside the
/// host-visible region. Writes 40 bytes. # C: O(1)
pub fn encode_resource_map_blob(buf: &mut [u8], res_id: u32, offset: u64) -> usize {
    encode_hdr_only(buf, VIRTIO_GPU_CMD_RESOURCE_MAP_BLOB, 0, 0);
    write_u32_le(buf, 24, res_id);
    write_u32_le(buf, 28, 0);
    write_u64_le(buf, 32, offset);
    40
}

/// Encode `RESOURCE_UNMAP_BLOB`. Writes 32 bytes. # C: O(1)
pub fn encode_resource_unmap_blob(buf: &mut [u8], res_id: u32) -> usize {
    encode_hdr_only(buf, VIRTIO_GPU_CMD_RESOURCE_UNMAP_BLOB, 0, 0);
    write_u32_le(buf, 24, res_id);
    write_u32_le(buf, 28, 0);
    32
}

/// Largest SUBMIT_3D command stream this driver carries in one request: one
/// physically contiguous device-readable run.
pub const MAX_COMMAND_BYTES: u32 = 16 << 20;

/// Bytes of a `RESP_OK_MAP_INFO` reply.
pub const MAP_INFO_RESP_LEN: usize = 32;

/// `map_info` of a `RESP_OK_MAP_INFO`; any other reply type refuses the map.
/// # C: O(1)
pub fn parse_map_info(resp: &[u8]) -> KResult<u32> {
    if resp.len() < MAP_INFO_RESP_LEN { return Err(Error::Inval); }
    let ty = read_u32_le(resp, 0);
    if ty != VIRTIO_GPU_RESP_OK_MAP_INFO { return Err(Error::BadResp(ty)); }
    Ok(read_u32_le(resp, 24))
}
