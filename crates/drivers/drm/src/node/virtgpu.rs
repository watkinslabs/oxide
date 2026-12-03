// Module manifest: virtio-gpu driver-private DRM UAPI.
//   ioctl  — dispatch, GETPARAM/GET_CAPS, CONTEXT_INIT, the per-file context
//   resource — RESOURCE_CREATE/INFO, TRANSFER_TO/FROM_HOST, WAIT over object reservations
//   submit — EXECBUFFER: admission, in/out fences, sync_file and syncobj publication
//   blob  — RESOURCE_CREATE_BLOB, MAP, handle open/close in a 3D context, host-visible mmap

mod ioctl;
pub(super) use ioctl::{canonical_request, ioctl, is_virtgpu_ioctl, release_file};

mod resource;

mod submit;

mod blob;
pub(super) use blob::{gem_close, open_handle as gem_open, vram_mmap};
pub use blob::VramMmap;

#[cfg(test)]
mod tests;
