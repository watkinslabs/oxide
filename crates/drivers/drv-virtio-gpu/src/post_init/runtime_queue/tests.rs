use super::*;

fn flush(id: u32) -> RuntimeCmd { RuntimeCmd::Flush { res_id: id, x: 0, y: 0, w: 1, h: 1 } }

#[test]
fn context_commands_use_control_queue_and_exact_wire_sizes() {
    let mut name = [0u8; 64];
    name[..4].copy_from_slice(b"test");
    let cmds = [
        RuntimeCmd::ContextCreate { context_id: 3, context_init: 1, nlen: 4, name },
        RuntimeCmd::ContextDestroy { context_id: 3 },
        RuntimeCmd::ContextResource { context_id: 3, resource_id: 7, attach: true },
        RuntimeCmd::ContextResource { context_id: 3, resource_id: 7, attach: false },
    ];
    let mut buf = [0u8; 128];
    assert!(cmds.iter().all(|cmd| cmd.ctrl()));
    assert_eq!(cmds[0].encode_ctrl(&mut buf), 96);
    assert_eq!(crate::read_u32_le(&buf, 0), crate::VIRTIO_GPU_CMD_CTX_CREATE);
    assert_eq!(cmds[1].encode_ctrl(&mut buf), 24);
    assert_eq!(crate::read_u32_le(&buf, 0), crate::VIRTIO_GPU_CMD_CTX_DESTROY);
    assert_eq!(cmds[2].encode_ctrl(&mut buf), 32);
    assert_eq!(crate::read_u32_le(&buf, 0), crate::VIRTIO_GPU_CMD_CTX_ATTACH_RESOURCE);
    assert_eq!(cmds[3].encode_ctrl(&mut buf), 32);
    assert_eq!(crate::read_u32_le(&buf, 0), crate::VIRTIO_GPU_CMD_CTX_DETACH_RESOURCE);
}

#[test]
fn submit_3d_header_names_the_payload_descriptor_length() {
    let cmd = RuntimeCmd::Submit3d { context_id: 9, ring_idx: 0,
        payload: Arc::new(alloc::vec![0xde, 0xad, 0xbe, 0xef]), fence: None };
    let mut buf = [0u8; 256];
    assert!(cmd.ctrl());
    assert_eq!(cmd.encode_ctrl(&mut buf), 32);
    assert_eq!(crate::read_u32_le(&buf, 0), crate::VIRTIO_GPU_CMD_SUBMIT_3D);
    assert_eq!(crate::read_u32_le(&buf, 16), 9);
    assert_eq!(crate::read_u32_le(&buf, 24), 4);
    assert_eq!(cmd.data(), &[0xde, 0xad, 0xbe, 0xef]);
    assert_eq!(cmd.resp_len(), NODATA_RESP_LEN);
}

#[test]
fn map_blob_waiter_gets_the_reply_or_the_abort() {
    let reply = alloc::sync::Arc::new(super::super::vram::MapReply::new_for_test());
    let cmd = RuntimeCmd::MapBlob { res_id: 4, offset: 0x1000, reply: super::super::vram::MapReplyRef(reply.clone()) };
    assert_eq!(cmd.resp_len(), crate::MAP_INFO_RESP_LEN);
    let mut resp = [0u8; 32];
    resp[..4].copy_from_slice(&crate::VIRTIO_GPU_RESP_OK_MAP_INFO.to_le_bytes());
    resp[24..28].copy_from_slice(&drm::VIRTIO_GPU_MAP_CACHE_WC.to_le_bytes());
    cmd.retire(&resp);
    assert_eq!(reply.answer(), Some(Some(drm::VIRTIO_GPU_MAP_CACHE_WC)));
    let aborted = alloc::sync::Arc::new(super::super::vram::MapReply::new_for_test());
    let mut ring = CommandRing::new();
    ring.push(&[RuntimeCmd::MapBlob { res_id: 5, offset: 0, reply: super::super::vram::MapReplyRef(aborted.clone()) }]);
    ring.clear();
    assert_eq!(aborted.answer(), Some(None));
}

#[test]
fn an_error_reply_retires_without_failing_the_queue() {
    // Only transport failures quiesce the device; a refused command is
    // reported and retired like the reference driver does.
    let cmd = RuntimeCmd::ContextResource { context_id: 1, resource_id: 2, attach: true };
    let mut resp = [0u8; 24];
    resp[..4].copy_from_slice(&crate::VIRTIO_GPU_RESP_ERR_INVALID_RESOURCE_ID.to_le_bytes());
    cmd.retire(&resp);
}

#[test]
fn command_ring_keeps_fifo_order_without_allocation_on_retirement() {
    let mut ring = CommandRing::new();
    ring.push(&[flush(1), flush(2), flush(3)]);
    assert_eq!(ring.pop(), Some(flush(1)));
    assert_eq!(ring.pop(), Some(flush(2)));
    assert_eq!(ring.pop(), Some(flush(3)));
    assert_eq!(ring.pop(), None);
}

#[test]
fn command_ring_refuses_a_batch_before_any_partial_enqueue() {
    let mut ring = CommandRing::new();
    for id in 0..(COMMAND_CAPACITY - 1) as u32 { assert!(ring.push_if_space(&[flush(id)])); }
    assert!(!ring.push_if_space(&[flush(COMMAND_CAPACITY as u32), flush(COMMAND_CAPACITY as u32 + 1)]));
    assert_eq!(ring.len, COMMAND_CAPACITY - 1);
    assert_eq!(ring.pop(), Some(flush(0)));
}

#[test]
fn ctrl_barrier_emits_the_exact_cursor_command_after_retirement() {
    let barrier = RuntimeCmd::QueueCursorUpdate {
        res_id: 7, w: 64, h: 32, x: -3, y: 9, hot_x: 2, hot_y: 4,
    };
    assert_eq!(barrier.after_ctrl(), Some(RuntimeCmd::UpdateCursor {
        res_id: 7, w: 64, h: 32, x: -3, y: 9, hot_x: 2, hot_y: 4,
    }));
}

#[test]
fn ctrl_owner_remembers_a_committed_binding_before_the_next_plan() {
    let mut ring = CommandRing::new();
    let rect = present::Rect::full(8, 4);
    let (first, n, bound) = ring.present_plan(7, 8, 4, rect, true);
    assert_eq!(&first[..n], &[
        RuntimeCmd::Transfer { res_id: 7, x: 0, y: 0, w: 8, h: 4, off: 0 },
        RuntimeCmd::SetScanout { res_id: 7, w: 8, h: 4 },
        RuntimeCmd::Flush { res_id: 7, x: 0, y: 0, w: 8, h: 4 },
    ]);
    ring.bound = bound;
    let (same, n, bound) = ring.present_plan(7, 8, 4, rect, true);
    assert_eq!(&same[..n], &[
        RuntimeCmd::Transfer { res_id: 7, x: 0, y: 0, w: 8, h: 4, off: 0 },
        RuntimeCmd::Flush { res_id: 7, x: 0, y: 0, w: 8, h: 4 },
    ]);
    assert_eq!(bound, None);
}

fn fenced(ring_idx: u32, ring_info: bool) -> (RuntimeCmd, Arc<dma_buf::DmaFence>) {
    let fence = dma_buf::DmaFence::new(77, 0, drm::VIRTGPU_FENCE_DRIVER, drm::VIRTGPU_FENCE_TIMELINE);
    let cmd = RuntimeCmd::Submit3d { context_id: 9, ring_idx, payload: Arc::new(alloc::vec![0; 4]),
        fence: Some(SubmitFence(drm::VirtgpuFence { fence: fence.clone(), ring_info })) };
    (cmd, fence)
}

#[test]
fn fence_ids_follow_admission_order_and_reach_the_header() {
    let mut ring = CommandRing::new();
    let (a, fa) = fenced(3, true);
    let (b, fb) = fenced(0, false);
    assert!(ring.push_if_space(&[a.clone(), flush(1), b.clone()]));
    assert_eq!((fa.seqno(), fb.seqno()), (1, 2));
    let mut buf = [0u8; 64];
    assert_eq!(a.encode_ctrl(&mut buf), 32);
    assert_eq!(crate::read_u32_le(&buf, crate::HDR_FLAGS_OFF),
        crate::VIRTIO_GPU_FLAG_FENCE | crate::VIRTIO_GPU_FLAG_INFO_RING_IDX);
    assert_eq!(crate::read_u64_le(&buf, crate::HDR_FENCE_ID_OFF), 1);
    assert_eq!(buf[crate::HDR_RING_IDX_OFF], 3);
    b.encode_ctrl(&mut buf);
    assert_eq!(crate::read_u32_le(&buf, crate::HDR_FLAGS_OFF), crate::VIRTIO_GPU_FLAG_FENCE,
        "a device-context fence names no ring");
    assert_eq!(buf[crate::HDR_RING_IDX_OFF], 0);
}

#[test]
fn refused_batch_assigns_no_fence_id() {
    let mut ring = CommandRing::new();
    let fill: alloc::vec::Vec<_> = (0..COMMAND_CAPACITY as u32).map(flush).collect();
    assert!(ring.push_if_space(&fill));
    let (a, fa) = fenced(0, false);
    assert!(!ring.push_if_space(&[a]));
    assert_eq!(fa.seqno(), 0);
}

#[test]
fn answer_signals_the_fence_and_abort_fails_it() {
    let (a, fa) = fenced(1, true);
    let mut ok = [0u8; 24];
    crate::write_u32_le(&mut ok, 0, crate::VIRTIO_GPU_RESP_OK_NODATA);
    assert!(!fa.is_signaled());
    a.retire(&ok);
    assert_eq!(fa.status(), 1);
    let (b, fb) = fenced(1, true);
    b.abort();
    assert_eq!(fb.status(), -(syscall::errno::Errno::Enodev.as_i32()));
}

#[test]
fn unfenced_header_keeps_flags_clear() {
    let cmd = RuntimeCmd::Submit3d { context_id: 9, ring_idx: 5, payload: Arc::new(alloc::vec![0; 4]), fence: None };
    let mut buf = [0xffu8; 64];
    cmd.encode_ctrl(&mut buf);
    assert_eq!(crate::read_u32_le(&buf, crate::HDR_FLAGS_OFF), 0);
    assert_eq!(buf[crate::HDR_RING_IDX_OFF], 0);
}
