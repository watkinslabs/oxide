// Module manifest: virtio-gpu driver-private DRM UAPI.
//   ioctl  — dispatch, GETPARAM/GET_CAPS, CONTEXT_INIT, RESOURCE_CREATE/INFO
//   submit — EXECBUFFER: admission, in/out fences, sync_file and syncobj publication
//   blob  — RESOURCE_CREATE_BLOB, MAP, handle open/close in a 3D context, host-visible mmap

mod ioctl;
pub(super) use ioctl::{canonical_request, ioctl, release_file};

mod submit;

mod blob;
pub(super) use blob::{gem_close, vram_mmap};
pub use blob::VramMmap;

#[cfg(test)]
mod tests;
