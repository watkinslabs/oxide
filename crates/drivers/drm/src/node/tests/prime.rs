//! PRIME between a Wayland client's render node and the compositor's card
//! node: export reuses one dma-buf, re-import in the exporter returns its
//! handle, the importer gets a handle on the same object, and the object
//! outlives every handle while a dma-buf descriptor holds it.

use super::*;
use super::virgl::{create, device_answers, ioctl, log, ptr, setup, wait, PIPE_TEXTURE_2D, VIRGL2_CAPSET,
    VIRGL_BIND_SCANOUT, VIRGL_FORMAT_B8G8R8X8_UNORM};
use crate::{DrmVirtgpuContextInit, DrmVirtgpuContextSetParam, DrmVirtgpuExecbuffer, DrmVirtgpuResourceInfo};
use dma_buf::buffer;
use vfs::FdTable;

const EINVAL: i64 = -(syscall::errno::Errno::Einval as i64);
const EBADF: i64 = -(syscall::errno::Errno::Ebadf as i64);
const DRM_CLOEXEC: u32 = 0o2_000_000;
const DRM_RDWR: u32 = 2;

fn to_fd(file: &File, handle: u32, flags: u32) -> (i64, i32) {
    let mut req = DrmPrimeHandle { handle, flags, fd: -1 };
    (ioctl(file, crate::DRM_IOCTL_PRIME_HANDLE_TO_FD, ptr(&mut req)), req.fd)
}

fn to_handle(file: &File, fd: i32) -> (i64, u32) {
    let mut req = DrmPrimeHandle { fd, ..Default::default() };
    (ioctl(file, crate::DRM_IOCTL_PRIME_FD_TO_HANDLE, ptr(&mut req)), req.handle)
}

fn init_context(file: &File) {
    let mut set = DrmVirtgpuContextSetParam { param: crate::VIRTGPU_CONTEXT_PARAM_CAPSET_ID, value: VIRGL2_CAPSET as u64 };
    let mut init = DrmVirtgpuContextInit { num_params: 1, pad: 0, ctx_set_params: ptr(&mut set) };
    assert_eq!(ioctl(file, crate::DRM_IOCTL_VIRTGPU_CONTEXT_INIT, ptr(&mut init)), 0);
}

#[test]
fn client_buffer_reaches_the_compositor_through_one_dma_buf() {
    let _guard = crate::TEST_LOCK.lock();
    let (card_id, card) = setup();
    let fdt = Arc::new(FdTable::new());
    crate::set_current_for_tests(Some((Arc::clone(&fdt), 1024)));
    let mut cap = [crate::DRM_CAP_PRIME, 0];
    let compositor = open_file(card);
    assert_eq!(ioctl(&compositor, crate::DRM_IOCTL_GET_CAP, cap.as_mut_ptr() as u64), 0);
    assert_eq!(cap[1], crate::DRM_PRIME_CAP_IMPORT | crate::DRM_PRIME_CAP_EXPORT);
    let client = open_file(make_render_inode(card_id));
    init_context(&client);
    init_context(&compositor);
    let tex = create(&client, PIPE_TEXTURE_2D, VIRGL_FORMAT_B8G8R8X8_UNORM, VIRGL_BIND_SCANOUT, 32, 32, 4096);
    device_answers();
    assert_eq!(to_fd(&client, tex.bo_handle, 0x40).0, EINVAL, "only CLOEXEC and RDWR are export flags");
    let (rv, fd) = to_fd(&client, tex.bo_handle, DRM_CLOEXEC | DRM_RDWR);
    assert_eq!(rv, 0);
    let (rv, fd2) = to_fd(&client, tex.bo_handle, DRM_CLOEXEC);
    assert_eq!(rv, 0);
    let (a, b) = (fdt.get(fd).unwrap(), fdt.get(fd2).unwrap());
    assert!(Arc::ptr_eq(a.inode(), b.inode()), "one object exports one dma-buf");
    assert_eq!(buffer::dma_buf_of(&a).map(|d| d.size()), Some(4096));
    assert_eq!(to_handle(&client, fd), (0, tex.bo_handle), "the exporter's PRIME handle comes back");
    let (rv, imported) = to_handle(&compositor, fd);
    assert_eq!(rv, 0);
    assert_ne!(imported, tex.bo_handle);
    assert_eq!(to_handle(&compositor, fd2), (0, imported), "one PRIME handle per file and object");
    let mut info = DrmVirtgpuResourceInfo { bo_handle: imported, ..Default::default() };
    assert_eq!(ioctl(&compositor, crate::DRM_IOCTL_VIRTGPU_RESOURCE_INFO, ptr(&mut info)), 0);
    assert_eq!(info.res_handle, tex.res_handle);
    // The client's render is visible as implicit sync on the shared buffer.
    let stream = [0u8; 64];
    let handles = [tex.bo_handle];
    let mut exec = DrmVirtgpuExecbuffer { size: 64, command: stream.as_ptr() as u64,
        bo_handles: handles.as_ptr() as u64, num_bo_handles: 1, ..Default::default() };
    assert_eq!(ioctl(&client, crate::DRM_IOCTL_VIRTGPU_EXECBUFFER, ptr(&mut exec)), 0);
    let resv = Arc::clone(buffer::dma_buf_of(&a).unwrap().resv());
    assert_eq!(buffer::poll_mask(&resv), 0);
    assert_eq!(wait(&compositor, imported, crate::VIRTGPU_WAIT_NOWAIT), -(syscall::errno::Errno::Ebusy as i64));
    device_answers();
    assert_eq!(buffer::poll_mask(&resv), vfs::POLL_IN | vfs::POLL_OUT);
    // Descriptors that are not this device's dma-bufs.
    assert_eq!(to_handle(&compositor, 999).0, EBADF);
    let other = fdt.get_unused_fd_flags(vfs::OpenFlags::empty(), 1024).unwrap();
    fdt.fd_install(other, dma_buf::sync_file::create_file(dma_buf::DmaFence::stub(), [0; 32]));
    assert_eq!(to_handle(&compositor, other).0, EINVAL);
    // Every handle closes; the dma-buf descriptors keep the object.
    for (file, h) in [(&client, tex.bo_handle), (&compositor, imported)] {
        let mut close = [h, 0u32];
        assert_eq!(ioctl(file, crate::DRM_IOCTL_GEM_CLOSE, close.as_mut_ptr() as u64), 0);
    }
    drop((a, b));
    assert!(log(|l| l.destroyed.is_empty()));
    fdt.close_sync(fd).unwrap();
    assert!(log(|l| l.destroyed.is_empty()));
    fdt.close_sync(fd2).unwrap();
    log(|l| {
        assert_eq!(l.destroyed, [tex.res_handle], "the last dma-buf reference releases the object");
        assert!(l.attached.contains(&(12, tex.res_handle, true)), "import attaches to the importer's context");
    });
    crate::set_current_for_tests(None);
    drop((client, compositor));
    assert!(crate::unregister(card_id));
    unregister_all();
}
