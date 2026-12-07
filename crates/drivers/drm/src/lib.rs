#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]

extern crate alloc;

/// Fault-recoverable transfer of ioctl argument structs to and from user memory.
mod uarg;
mod core_api;
mod virtgpu_api;
mod ids;
mod registry;
/// Calling task's descriptor table for ioctls that create descriptors.
mod fdenv;
#[cfg(not(target_os = "oxide-kernel"))]
pub use fdenv::set_current_for_tests;

pub use core_api::{
    dpi_from_geometry, fixed_mode_dimensions_valid, mode_from_rect, ConnectorInfo, CrtcInfo, DrmDriver, EncoderInfo, Error, KResult, PlaneInfo,
    DEFAULT_SCREEN_DPI,
    VirtgpuCaps,
};
pub use virtgpu_api::{
    verify_blob, vram_cache_from_map_info, VirtgpuBlob, VirtgpuBlobCaps, VirtgpuBlobParams,
    VirtgpuFence, VirtgpuResourceParams, VirtgpuTransfer, VirtgpuVram, VramCache, VIRTGPU_FENCE_DRIVER,
    VIRTGPU_FENCE_TIMELINE,
};
pub use ids::{
    connector_id_for, connector_idx_of, crtc_id_for, crtc_idx_of, encoder_id_for, encoder_idx_of,
    plane_id_for, plane_idx_of, DRM_CONNECTOR_ID_BASE, DRM_CRTC_ID_BASE, DRM_ENCODER_ID_BASE,
    DRM_PLANE_ID_BASE, DRM_PLANE_ID_END,
};
pub use registry::{
    advertised_cap, alloc_handle, card, card_count, cards, default_cap, format_depth,
    is_master_only,
    primary_adapter_luid, primary_card, primary_refresh_hz, primary_system_dpi, register, register_with_parent, unregister,
};

#[cfg(test)]
pub(crate) static TEST_LOCK: sync::Spinlock<(), sync::TaskList> = sync::Spinlock::new(());

pub mod uapi;
pub use uapi::*;

#[cfg(test)]
mod tests;

pub mod crtc;
pub mod cursor_plan;
pub mod damage;
pub mod diag;
pub mod atomic;
pub mod edid;
pub mod dumb;
pub mod kms_ext;
#[cfg(feature = "debug-present-lat")]
pub mod present_lat;
pub mod modeset;
pub mod std_modes;
pub mod node;
pub mod syncobj;
pub mod vblank;
