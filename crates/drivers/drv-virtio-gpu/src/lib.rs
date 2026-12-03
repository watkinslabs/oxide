// virtio-gpu driver per `45`. Owns the wire protocol (CTRLQ +
// CURSORQ command-completion ring service), feature negotiation,
// scanout / resource management. Consumed by `47` DRM/KMS for
// userspace UAPI exposure.

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]

extern crate alloc;

mod wire;
pub use wire::*;

mod wire3d;
pub use wire3d::*;

mod drm_driver;
pub use drm_driver::{context_admissible, VirtioGpuDrm};

mod resource_id;
pub use resource_id::{alloc_resource_id, BOOT_SCANOUT_RES_ID};

mod host_visible;
pub use host_visible::{HostVisible, HostVisibleMm};

mod edid;
pub use edid::*;

mod device;
pub use device::*;

#[cfg(test)]
mod tests;

#[cfg(any(target_os = "oxide-kernel", test))]
pub mod post_init;
