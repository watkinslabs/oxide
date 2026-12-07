//! PRIME: GEM objects shared as dma-buf files. Export reuses the object's
//! live dma-buf; importing one of this device's own dma-bufs names the same
//! object, returning the file's existing PRIME handle when it has one.

use alloc::sync::Arc;
use core::any::Any;

use dma_buf::buffer::{self, DmaBufExporter};
use syscall::errno::Errno;
use vfs::OpenFlags;

use crate::dumb::{alloc_dumb_handle, release_object, TABLES};
use crate::DrmDriver;

/// `struct drm_prime_handle`.
#[repr(C)]
#[derive(Copy, Clone, Default, Debug, Eq, PartialEq)]
pub struct DrmPrimeHandle { pub handle: u32, pub flags: u32, pub fd: i32 }

/// Export flags PRIME_HANDLE_TO_FD accepts (`DRM_CLOEXEC | DRM_RDWR`).
const PRIME_FLAGS: u32 = (OpenFlags::O_CLOEXEC.bits() | OpenFlags::O_RDWR.bits()) as u32;

fn neg(e: Errno) -> i64 { -(e.as_i32() as i64) }

/// The exported GEM object: one object reference, dropped with the dma-buf.
pub(crate) struct GemExport { pub(crate) card_id: u32, pub(crate) obj: u32 }

impl DmaBufExporter for GemExport {
    fn as_any(&self) -> &dyn Any { self }
}

impl Drop for GemExport {
    /// Runs at the dma-buf's final release, in process context with no DRM
    /// lock held.
    fn drop(&mut self) {
        let freed = TABLES.lock().unref_handle(self.card_id, self.obj);
        if let Some(obj) = freed { release_object(self.card_id, obj); }
    }
}

/// `DRM_IOCTL_PRIME_HANDLE_TO_FD`. # C: O(handles)
pub(super) fn handle_to_fd(card_id: u32, token: u64, arg: u64) -> i64 {
    let Ok(mut req) = crate::uarg::read_arg::<DrmPrimeHandle>(arg) else { return neg(Errno::Efault) };
    if req.flags & !PRIME_FLAGS != 0 { return neg(Errno::Einval); }
    let Ok((fdt, limit)) = crate::fdenv::current() else { return neg(Errno::Ebadf) };
    let cloexec = if req.flags & OpenFlags::O_CLOEXEC.bits() as u32 != 0 { OpenFlags::O_CLOEXEC } else { OpenFlags::empty() };
    let Ok(fd) = fdt.get_unused_fd_flags(cloexec, limit) else { return neg(Errno::Emfile) };
    let Some(file) = export(card_id, token, req.handle) else {
        fdt.put_unused_fd(fd);
        return neg(Errno::Enoent);
    };
    fdt.fd_install(fd, file);
    req.fd = fd;
    if crate::uarg::write_arg(arg, req).is_err() { return neg(Errno::Efault); }
    0
}

/// The dma-buf of file `token`'s handle `h`: the object's live export, or a
/// new one holding an object reference. The handle becomes the file's PRIME
/// handle for it. # C: O(handles)
pub(crate) fn export(card_id: u32, token: u64, h: u32) -> Option<vfs::FileRef> {
    let mut t = TABLES.lock();
    let obj = t.handle_entry(card_id, token, h)?.obj;
    t.set_prime(card_id, token, h);
    let live = t.find_buf_object(card_id, obj)?.dma_buf.as_ref().and_then(|w| w.upgrade());
    if let Some(file) = live { return Some(file); }
    if !t.ref_handle(card_id, obj) { return None; }
    let b = t.find_buf_object(card_id, obj)?;
    let file = buffer::export(Arc::new(GemExport { card_id, obj }), b.size, Arc::clone(&b.resv));
    t.set_export(card_id, obj, vfs::FileRef::downgrade(&file));
    Some(file)
}

/// `DRM_IOCTL_PRIME_FD_TO_HANDLE`. A dma-buf another device exported has no
/// importer here and is EINVAL. # Sleeps: y (context attach) # C: O(handles)
pub(super) fn fd_to_handle(driver: Option<Arc<dyn DrmDriver>>, card_id: u32, token: u64, arg: u64) -> i64 {
    let Ok(mut req) = crate::uarg::read_arg::<DrmPrimeHandle>(arg) else { return neg(Errno::Efault) };
    let Ok((fdt, _)) = crate::fdenv::current() else { return neg(Errno::Ebadf) };
    let Ok(file) = fdt.get(req.fd) else { return neg(Errno::Ebadf) };
    let Some(buf) = buffer::dma_buf_of(&file) else { return neg(Errno::Einval) };
    let Some(exporter) = buf.exporter() else { return neg(Errno::Einval) };
    let Some(obj) = exporter.as_any().downcast_ref::<GemExport>().filter(|e| e.card_id == card_id).map(|e| e.obj)
        else { return neg(Errno::Einval) };
    drop(exporter);
    let Some((handle, opened)) = import(card_id, token, obj, &file) else { return neg(Errno::Enoent) };
    // A new handle opens the object in the file, as GEM open does.
    if let (Some(resource_id), Some(driver)) = (opened, driver.as_ref()) {
        super::virtgpu::gem_open(driver, card_id, token, resource_id);
    }
    req.handle = handle;
    if crate::uarg::write_arg(arg, req).is_err() { return neg(Errno::Efault); }
    0
}

/// File `token`'s handle for object `obj`: its PRIME handle, or a new one
/// (then the object's resource is returned for the GEM open).
/// # C: O(handles)
pub(crate) fn import(card_id: u32, token: u64, obj: u32, file: &vfs::FileRef) -> Option<(u32, Option<u32>)> {
    let mut t = TABLES.lock();
    if let Some(h) = t.prime_handle(card_id, token, obj) { return Some((h, None)); }
    let h = alloc_dumb_handle();
    if !t.open_handle(card_id, token, obj, h, true) { return None; }
    let b = t.find_buf_object(card_id, obj)?;
    // Counted, never upgraded: a strong reference dropped here could be the
    // dma-buf's last and release the object under this lock.
    let (resource_id, cached) = (b.resource_id, b.dma_buf.as_ref().is_some_and(|w| w.strong_count() != 0));
    if !cached { t.set_export(card_id, obj, vfs::FileRef::downgrade(file)); }
    Some((h, Some(resource_id)))
}
