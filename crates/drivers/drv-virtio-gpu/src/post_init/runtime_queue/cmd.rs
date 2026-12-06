//! Runtime commands: wire encoding, reply delivery and abort.

use alloc::{sync::Arc, vec::Vec};

/// Completion fence a SUBMIT_3D carries. Equality is object identity.
#[derive(Clone)]
pub(in crate::post_init) struct SubmitFence(pub(in crate::post_init) drm::VirtgpuFence);
impl PartialEq for SubmitFence {
    fn eq(&self, other: &Self) -> bool { Arc::ptr_eq(&self.0.fence, &other.0.fence) }
}
impl Eq for SubmitFence {}
impl core::fmt::Debug for SubmitFence {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "SubmitFence(ctx={} seqno={})", self.0.fence.context(), self.0.fence.seqno())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(in crate::post_init) enum RuntimeCmd {
    ContextCreate { context_id: u32, context_init: u32, nlen: u32, name: [u8; 64] },
    ContextDestroy { context_id: u32 },
    ContextResource { context_id: u32, resource_id: u32, attach: bool },
    /// The stream travels as a second, device-readable descriptor; a fence
    /// is ordered on the device timeline at admission and signaled by the
    /// device's answer.
    Submit3d { context_id: u32, ring_idx: u32, payload: Arc<Vec<u8>>, fence: Option<SubmitFence> },
    Create2d { res_id: u32, fmt: u32, w: u32, h: u32, fence: Option<SubmitFence> },
    /// Fenced like a submission: the fence completes when the device
    /// answered the create.
    Create3d { res_id: u32, params: drm::VirtgpuResourceParams, fence: Option<SubmitFence> },
    /// Fenced 3D transfer in the submitting file's context.
    Transfer3d { res_id: u32, transfer: drm::VirtgpuTransfer, fence: Option<SubmitFence> },
    CreateBlob { ctx_id: u32, res_id: u32, blob_mem: u32, blob_flags: u32, blob_id: u64,
        bytes: u64, entry: Option<(u64, u32)> },
    MapBlob { res_id: u32, offset: u64, reply: crate::post_init::vram::MapReplyRef },
    UnmapBlob { res_id: u32 },
    AttachBacking { res_id: u32, dma: u64, bytes: u32 },
    Unref { res_id: u32 },
    Transfer { res_id: u32, x: u32, y: u32, w: u32, h: u32, off: u64 },
    SetScanout { res_id: u32, w: u32, h: u32 },
    Flush { res_id: u32, x: u32, y: u32, w: u32, h: u32 },
    QueueCursorUpdate { res_id: u32, w: u32, h: u32, x: i32, y: i32, hot_x: i32, hot_y: i32 },
    UpdateCursor { res_id: u32, w: u32, h: u32, x: i32, y: i32, hot_x: i32, hot_y: i32 },
    MoveCursor { x: i32, y: i32 },
}

impl RuntimeCmd {
    pub(super) fn ctrl(&self) -> bool {
        !matches!(self, Self::UpdateCursor { .. } | Self::MoveCursor { .. })
    }

    pub(in crate::post_init) fn encode_ctrl(&self, buf: &mut [u8]) -> usize {
        match self.clone() {
            Self::ContextCreate { context_id, context_init, nlen, name } =>
                crate::encode_ctx_create(buf, context_id, context_init, &name[..(nlen as usize).min(64)]),
            Self::ContextDestroy { context_id } =>
                crate::encode_ctx_destroy(buf, context_id),
            Self::ContextResource { context_id, resource_id, attach } =>
                crate::encode_ctx_resource(buf, context_id, resource_id, attach),
            Self::Submit3d { context_id, ring_idx, payload, fence } =>
                crate::encode_submit_3d(buf, context_id, payload.len() as u32, fence.map(|f| crate::SubmitFenceInfo {
                    fence_id: f.0.fence.seqno(), ring_idx: f.0.ring_info.then_some(ring_idx as u8) })),
            Self::Create2d { res_id, fmt, w, h, fence } => {
                let n = crate::encode_resource_create_2d(buf, res_id, fmt, w, h);
                crate::set_fence(buf, fence.map(|f| crate::SubmitFenceInfo { fence_id: f.0.fence.seqno(), ring_idx: None }));
                n
            }
            Self::Create3d { res_id, params: p, fence } => {
                let n = crate::encode_resource_create_3d(buf, res_id, p.target, p.format, p.bind, p.width, p.height,
                    p.depth, p.array_size, p.last_level, p.nr_samples, p.flags);
                crate::set_fence(buf, fence.map(|f| crate::SubmitFenceInfo { fence_id: f.0.fence.seqno(), ring_idx: None }));
                n
            }
            Self::Transfer3d { res_id, transfer: t, fence } => {
                let b = t.bx;
                let n = crate::encode_transfer_3d(buf, t.to_host, t.ctx_id, res_id, [b.x, b.y, b.z, b.w, b.h, b.d],
                    t.offset, t.level, t.stride, t.layer_stride);
                crate::set_fence(buf, fence.map(|f| crate::SubmitFenceInfo { fence_id: f.0.fence.seqno(), ring_idx: None }));
                n
            }
            Self::CreateBlob { ctx_id, res_id, blob_mem, blob_flags, blob_id, bytes, entry } =>
                crate::encode_resource_create_blob(buf, ctx_id, res_id, blob_mem, blob_flags, blob_id, bytes, entry),
            Self::MapBlob { res_id, offset, .. } => crate::encode_resource_map_blob(buf, res_id, offset),
            Self::UnmapBlob { res_id } => crate::encode_resource_unmap_blob(buf, res_id),
            Self::AttachBacking { res_id, dma, bytes } => crate::encode_resource_attach_backing_one(buf, res_id, dma, bytes),
            Self::Unref { res_id } => crate::encode_resource_unref(buf, res_id),
            Self::Transfer { res_id, x, y, w, h, off } => crate::encode_transfer_to_host_2d(buf, res_id, x, y, w, h, off),
            Self::SetScanout { res_id, w, h } => crate::encode_set_scanout(buf, 0, res_id, 0, 0, w, h),
            Self::Flush { res_id, x, y, w, h } => crate::encode_resource_flush(buf, res_id, x, y, w, h),
            Self::QueueCursorUpdate { .. } | Self::UpdateCursor { .. } | Self::MoveCursor { .. } => 0,
        }
    }

    pub(in crate::post_init) fn encode_cursor(&self, buf: &mut [u8]) -> usize {
        match self.clone() {
            Self::UpdateCursor { res_id, w, h, x, y, hot_x, hot_y } =>
                crate::encode_update_cursor(buf, res_id, w, h, x, y, hot_x, hot_y),
            Self::MoveCursor { x, y } => crate::encode_move_cursor(buf, x, y),
            _ => 0,
        }
    }

    /// Device-readable payload that follows the command header.
    pub(in crate::post_init) fn data(&self) -> &[u8] {
        match self { Self::Submit3d { payload, .. } => payload.as_slice(), _ => &[] }
    }

    /// Bytes the device writes back for this command.
    pub(in crate::post_init) fn resp_len(&self) -> usize {
        match self { Self::MapBlob { .. } => crate::MAP_INFO_RESP_LEN, _ => super::layout::NODATA_RESP_LEN }
    }

    /// Completion fence the command carries.
    pub(super) fn fence(&self) -> Option<&SubmitFence> {
        match self {
            Self::Submit3d { fence, .. } | Self::Create2d { fence, .. } | Self::Create3d { fence, .. }
            | Self::Transfer3d { fence, .. } => fence.as_ref(),
            _ => None,
        }
    }

    /// Deliver the device's reply to a waiting owner. Error replies are
    /// reported and retired like any other: a refused command fails only its
    /// own object, never the device. # C: O(1)
    pub(super) fn retire(&self, response: &[u8]) {
        #[cfg(feature = "debug-present-lat")]
        match self {
            Self::Flush { res_id, .. } => klog::latwin::emit(b"FLD", b"", *res_id as u64, 0),
            Self::Submit3d { context_id, fence: Some(f), .. } =>
                klog::latwin::emit(b"S3D", b"", *context_id as u64, f.0.fence.seqno()),
            _ => {}
        }
        // The answer to a fenced command is the fence's completion.
        if let Some(f) = self.fence() { f.0.fence.signal(); }
        if let Self::MapBlob { reply, .. } = self {
            reply.0.complete(crate::parse_map_info(response).ok());
            return;
        }
        if crate::parse_nodata_resp(response).is_err() {
            klog::write_raw(b"[virtio-gpu] command ");
            klog::write_hex_u64(crate::read_u32_le(response, 0) as u64);
            klog::write_raw(b" refused\n");
        }
    }

    /// A command dropped unsubmitted (cancel/quiesce) fails its waiter; a
    /// fence completes in error, as the device that would answer is gone.
    pub(super) fn abort(&self) {
        if let Self::MapBlob { reply, .. } = self { reply.0.complete(None); }
        if let Some(f) = self.fence() {
            f.0.fence.set_error(-(syscall::errno::Errno::Enodev.as_i32()));
            f.0.fence.signal();
        }
    }

    /// A ctrl barrier: never sent itself; once every ctrl command admitted
    /// before it was answered, it yields the cursor command it stands for.
    pub(super) fn after_ctrl(&self) -> Option<Self> {
        match self.clone() {
            Self::QueueCursorUpdate { res_id, w, h, x, y, hot_x, hot_y } =>
                Some(Self::UpdateCursor { res_id, w, h, x, y, hot_x, hot_y }),
            _ => None,
        }
    }
}
