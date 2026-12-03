//! EXECBUFFER fence flow on a render node: the out fence's timeline, its
//! sync_file and out-syncobj publication, in-syncobj reset, in-fences on
//! the submitting ring, and the old 16-byte syncobj handle struct.

use super::*;
use crate::{
    DrmSyncobjCreate, DrmSyncobjHandle, DrmVirtgpuContextInit, DrmVirtgpuContextSetParam,
    DrmVirtgpuExecbuffer, DrmVirtgpuExecbufferSyncobj, VirtgpuBlobCaps, VirtgpuFence,
};
use alloc::vec::Vec;
use dma_buf::sync_file;
use sync::{Spinlock, TaskList};
use vfs::FdTable;

const DEVICE_FENCE_CTX: u64 = 900;
static SUBMITTED: Spinlock<Vec<(u32, Option<VirtgpuFence>)>, TaskList> = Spinlock::new(Vec::new());

struct FenceDrv;
impl crate::DrmDriver for FenceDrv {
    fn name(&self) -> &'static str { "virtio_gpu" }
    fn version(&self) -> (u32, u32, u32) { (0, 1, 0) }
    fn date(&self) -> &'static str { "0" }
    fn desc(&self) -> &'static str { "fences" }
    fn unique(&self) -> &str { "pci:0000:00:02.0" }
    fn resource_counts(&self) -> (u32, u32, u32, u32) { (0, 0, 0, 0) }
    fn dim_bounds(&self) -> (u32, u32, u32, u32) { (0, 0, 0, 0) }
    fn cap(&self, cap: u64) -> u64 { crate::default_cap(cap) }
    fn supports_syncobj(&self) -> bool { true }
    fn supports_syncobj_timeline(&self) -> bool { true }
    // CONTEXT_INIT exists only on a device that negotiated it, for a capset
    // the device lists.
    fn virtgpu_getparam(&self, param: u64) -> Option<crate::KResult<u64>> {
        Some(match param {
            crate::VIRTGPU_PARAM_CONTEXT_INIT => Ok(1),
            crate::VIRTGPU_PARAM_SUPPORTED_CAPSET_IDS => Ok(1 << 4),
            _ => Err(crate::Error::Inval),
        })
    }
    fn virtgpu_context_init(&self, _capset_id: u32, _num_rings: u32, _name: &[u8]) -> Option<u32> { Some(5) }
    fn virtgpu_context_destroy(&self, _context_id: u32) -> bool { true }
    fn virtgpu_blob_caps(&self) -> Option<VirtgpuBlobCaps> {
        Some(VirtgpuBlobCaps { resource_blob: true, virgl_3d: true, resource_uuid: false, blob_alignment: 0, max_command_bytes: 3072 })
    }
    fn virtgpu_fence_context(&self) -> u64 { DEVICE_FENCE_CTX }
    fn virtgpu_submit(&self, _context_id: u32, ring_idx: u32, _command: &[u8], _resources: &[u32],
        fence: Option<VirtgpuFence>) -> bool {
        SUBMITTED.lock().push((ring_idx, fence));
        true
    }
}

fn ioctl(file: &File, req: u64, arg: u64) -> i64 { handle_drm_ioctl(file, req, arg).unwrap() }
fn ptr<T>(v: &mut T) -> u64 { v as *mut T as u64 }

struct Setup { card_id: u32, file: vfs::FileRef, fdt: Arc<FdTable> }

fn setup(num_rings: u64) -> Setup {
    crate::registry::clear_cards_for_tests();
    unregister_all();
    SUBMITTED.lock().clear();
    let card_id = crate::register(Arc::new(FenceDrv));
    let render = make_render_inode(card_id);
    let file = File::new(render.clone(), Dentry::new_anon(render), OpenFlags::O_RDWR);
    let mut params = [
        DrmVirtgpuContextSetParam { param: crate::VIRTGPU_CONTEXT_PARAM_CAPSET_ID, value: 4 },
        DrmVirtgpuContextSetParam { param: crate::VIRTGPU_CONTEXT_PARAM_NUM_RINGS, value: num_rings },
    ];
    let mut init = DrmVirtgpuContextInit { num_params: 2, pad: 0, ctx_set_params: params.as_mut_ptr() as u64 };
    assert_eq!(ioctl(&file, crate::DRM_IOCTL_VIRTGPU_CONTEXT_INIT, ptr(&mut init)), 0);
    let fdt = Arc::new(FdTable::new());
    crate::set_current_for_tests(Some((Arc::clone(&fdt), 1024)));
    Setup { card_id, file, fdt }
}

fn teardown(s: Setup) {
    crate::set_current_for_tests(None);
    drop(s.file);
    assert!(crate::unregister(s.card_id));
    unregister_all();
}

fn syncobj(file: &File) -> u32 {
    let mut c = DrmSyncobjCreate::default();
    assert_eq!(ioctl(file, crate::DRM_IOCTL_SYNCOBJ_CREATE, ptr(&mut c)), 0);
    c.handle
}

#[test]
fn out_fence_rides_the_ring_timeline_and_publishes_everywhere() {
    let _guard = crate::TEST_LOCK.lock();
    let s = setup(4);
    let out_obj = syncobj(&s.file);
    let mut outs = [DrmVirtgpuExecbufferSyncobj { handle: out_obj, flags: 0, point: 0 }];
    let mut exec = DrmVirtgpuExecbuffer { flags: crate::VIRTGPU_EXECBUF_RING_IDX | crate::VIRTGPU_EXECBUF_FENCE_FD_OUT,
        ring_idx: 2, num_out_syncobjs: 1, syncobj_stride: 16, out_syncobjs: outs.as_mut_ptr() as u64,
        fence_fd: -1, ..Default::default() };
    assert_eq!(ioctl(&s.file, crate::DRM_IOCTL_VIRTGPU_EXECBUFFER, ptr(&mut exec)), 0);
    let (ring, fence) = SUBMITTED.lock().pop().expect("submitted");
    let fence = fence.expect("an out fence is attached");
    assert_eq!(ring, 2);
    assert!(fence.ring_info);
    let exported = sync_file::fence_from_fd(&s.fdt, exec.fence_fd).expect("fence_fd is a sync_file");
    assert!(Arc::ptr_eq(&exported, &fence.fence));
    assert!(s.fdt.cloexec(exec.fence_fd).unwrap(), "the sync_file is close-on-exec");
    let obj = crate::syncobj::find(s.card_id, super::super::auth::file_token(&s.file), out_obj).unwrap();
    assert!(Arc::ptr_eq(&obj.fence().unwrap(), &fence.fence));
    // A second ring-2 submit lands on the same fence context; ring 3 does not.
    let mut again = DrmVirtgpuExecbuffer { flags: crate::VIRTGPU_EXECBUF_RING_IDX | crate::VIRTGPU_EXECBUF_FENCE_FD_OUT,
        ring_idx: 3, fence_fd: -1, ..Default::default() };
    assert_eq!(ioctl(&s.file, crate::DRM_IOCTL_VIRTGPU_EXECBUFFER, ptr(&mut again)), 0);
    let ring3 = SUBMITTED.lock().pop().unwrap().1.unwrap();
    assert_eq!(ring3.fence.context(), fence.fence.context() + 1);
    teardown(s);
}

#[test]
fn ringless_fence_uses_the_device_context_and_no_fence_without_a_consumer() {
    let _guard = crate::TEST_LOCK.lock();
    let s = setup(0);
    let mut exec = DrmVirtgpuExecbuffer { flags: crate::VIRTGPU_EXECBUF_FENCE_FD_OUT, fence_fd: -1, ..Default::default() };
    assert_eq!(ioctl(&s.file, crate::DRM_IOCTL_VIRTGPU_EXECBUFFER, ptr(&mut exec)), 0);
    let f = SUBMITTED.lock().pop().unwrap().1.unwrap();
    assert_eq!((f.fence.context(), f.ring_info), (DEVICE_FENCE_CTX, false));
    let mut plain = DrmVirtgpuExecbuffer::default();
    assert_eq!(ioctl(&s.file, crate::DRM_IOCTL_VIRTGPU_EXECBUFFER, ptr(&mut plain)), 0);
    assert!(SUBMITTED.lock().pop().unwrap().1.is_none());
    teardown(s);
}

#[test]
fn in_syncobj_is_consumed_and_reset_and_in_fence_on_own_ring_does_not_block() {
    let _guard = crate::TEST_LOCK.lock();
    let s = setup(2);
    let first = DrmVirtgpuExecbuffer { flags: crate::VIRTGPU_EXECBUF_RING_IDX | crate::VIRTGPU_EXECBUF_FENCE_FD_OUT,
        ring_idx: 1, fence_fd: -1, ..Default::default() };
    let mut first = first;
    assert_eq!(ioctl(&s.file, crate::DRM_IOCTL_VIRTGPU_EXECBUFFER, ptr(&mut first)), 0);
    let pending = SUBMITTED.lock().pop().unwrap().1.unwrap().fence;
    assert!(!pending.is_signaled());
    // Import the pending sync_file into a syncobj, then consume it with RESET
    // on the same ring: same-context fences are ordered by the ring itself.
    let in_obj = syncobj(&s.file);
    let mut imp = DrmSyncobjHandle { handle: in_obj, flags: crate::DRM_SYNCOBJ_FD_TO_HANDLE_FLAGS_IMPORT_SYNC_FILE,
        fd: first.fence_fd, ..Default::default() };
    assert_eq!(ioctl(&s.file, crate::DRM_IOCTL_SYNCOBJ_FD_TO_HANDLE, ptr(&mut imp)), 0);
    let ins = [DrmVirtgpuExecbufferSyncobj { handle: in_obj, flags: crate::VIRTGPU_EXECBUF_SYNCOBJ_RESET, point: 0 }];
    let mut second = DrmVirtgpuExecbuffer { flags: crate::VIRTGPU_EXECBUF_RING_IDX | crate::VIRTGPU_EXECBUF_FENCE_FD_IN,
        ring_idx: 1, fence_fd: first.fence_fd, num_in_syncobjs: 1, syncobj_stride: 16,
        in_syncobjs: ins.as_ptr() as u64, ..Default::default() };
    assert_eq!(ioctl(&s.file, crate::DRM_IOCTL_VIRTGPU_EXECBUFFER, ptr(&mut second)), 0);
    let token = super::super::auth::file_token(&s.file);
    assert!(crate::syncobj::find(s.card_id, token, in_obj).unwrap().fence().is_none(), "RESET consumed the syncobj");
    // An in-fd that is not a sync_file is EINVAL.
    let mut bad = DrmVirtgpuExecbuffer { flags: crate::VIRTGPU_EXECBUF_FENCE_FD_IN, fence_fd: 99, ..Default::default() };
    assert_eq!(ioctl(&s.file, crate::DRM_IOCTL_VIRTGPU_EXECBUFFER, ptr(&mut bad)), -(syscall::errno::Errno::Einval.as_i32() as i64));
    teardown(s);
}

#[test]
fn bad_syncobj_descriptors_fail_before_submission() {
    let _guard = crate::TEST_LOCK.lock();
    let s = setup(1);
    let einval = -(syscall::errno::Errno::Einval.as_i32() as i64);
    let outs = [DrmVirtgpuExecbufferSyncobj { handle: 77, flags: 0, point: 0 }];
    let mut exec = DrmVirtgpuExecbuffer { num_out_syncobjs: 1, syncobj_stride: 16, out_syncobjs: outs.as_ptr() as u64,
        ..Default::default() };
    assert_eq!(ioctl(&s.file, crate::DRM_IOCTL_VIRTGPU_EXECBUFFER, ptr(&mut exec)), einval);
    let h = syncobj(&s.file);
    let flagged = [DrmVirtgpuExecbufferSyncobj { handle: h, flags: 2, point: 0 }];
    let mut exec = DrmVirtgpuExecbuffer { num_in_syncobjs: 1, syncobj_stride: 16, in_syncobjs: flagged.as_ptr() as u64,
        ..Default::default() };
    assert_eq!(ioctl(&s.file, crate::DRM_IOCTL_VIRTGPU_EXECBUFFER, ptr(&mut exec)), einval);
    // A fenceless in-syncobj is EINVAL (nothing to wait on, not WAIT_FOR_SUBMIT).
    let empty = [DrmVirtgpuExecbufferSyncobj { handle: h, flags: 0, point: 0 }];
    let mut exec = DrmVirtgpuExecbuffer { num_in_syncobjs: 1, syncobj_stride: 16, in_syncobjs: empty.as_ptr() as u64,
        ..Default::default() };
    assert_eq!(ioctl(&s.file, crate::DRM_IOCTL_VIRTGPU_EXECBUFFER, ptr(&mut exec)), einval);
    assert!(SUBMITTED.lock().is_empty(), "no failed submission reached the device");
    assert_eq!(s.fdt.count(), 0, "no descriptor leaked");
    teardown(s);
}

#[test]
fn caps_follow_driver_features_and_old_handle_struct_is_served() {
    let _guard = crate::TEST_LOCK.lock();
    let s = setup(0);
    for cap in [crate::DRM_CAP_SYNCOBJ, crate::DRM_CAP_SYNCOBJ_TIMELINE] {
        let mut req = [cap, 0u64];
        assert_eq!(ioctl(&s.file, crate::DRM_IOCTL_GET_CAP, req.as_mut_ptr() as u64), 0);
        assert_eq!(req[1], 1);
    }
    // libdrm built before `point` passes the 16-byte struct (size 0x10).
    const OLD_HANDLE_TO_FD: u64 = 0xc010_64c1;
    let h = syncobj(&s.file);
    let mut old = ([h, 0u32, u32::MAX, 0u32], u64::MAX);
    assert_eq!(ioctl(&s.file, OLD_HANDLE_TO_FD, old.0.as_mut_ptr() as u64), 0);
    assert!(s.fdt.get(old.0[2] as i32).is_ok(), "fd written into the short struct");
    assert_eq!(old.1, u64::MAX, "nothing written past the caller's 16 bytes");
    teardown(s);
}
