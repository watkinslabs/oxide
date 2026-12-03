// DRM driver face of one virtio-gpu device: KMS enumeration over enabled
// scanouts and the virtgpu 3D/blob UAPI answered from negotiated features.

use alloc::{string::String, sync::Arc, vec::Vec};

use pci::Bdf;

use crate::{
    DisplayInfo, VirtioGpuRect, VirtioGpuCapsetInfo, VIRTIO_GPU_F_CONTEXT_INIT,
    VIRTIO_GPU_F_RESOURCE_BLOB, VIRTIO_GPU_F_VIRGL,
};
#[cfg(target_os = "oxide-kernel")]
use crate::{post_init, device::DEVICES, device::NEXT_CONTEXT_ID};
#[cfg(target_os = "oxide-kernel")]
use core::sync::atomic::Ordering;

/// `47` DrmDriver impl over a `VirtioGpuDev` snapshot. Registered
/// at install() time so MODE_GETRESOURCES sees real CRTC counts.
pub struct VirtioGpuDrm {
    pub display:             DisplayInfo,
    pub features_negotiated: u64,
    pub bdf:                 Bdf,
    pub unique:              String,
    /// EDID of the primary scanout's display, as fetched at probe.
    pub edid:                Option<Vec<u8>>,
    pub capsets:             Vec<VirtioGpuCapsetInfo>,
    /// Host-visible window mappable blobs are placed in.
    pub host_visible:        Option<Arc<crate::HostVisible>>,
    /// Fence context of submissions that name no ring.
    pub fence_context:       u64,
    /// The virtio child whose runtime owner releases this card's objects.
    pub device_key:          virtio::VirtioChildDeviceKey,
}

impl drm::DrmDriver for VirtioGpuDrm {
    fn name(&self) -> &'static str { "virtio_gpu" }
    fn version(&self) -> (u32, u32, u32) { (0, 1, 0) }
    fn date(&self) -> &'static str { "20260509" }
    fn desc(&self) -> &'static str { "virtio GPU" }
    fn unique(&self) -> &str { self.unique.as_str() }
    /// (count_fbs, count_crtcs, count_connectors, count_encoders).
    /// V1 maps each enabled scanout to a (CRTC, connector, encoder)
    /// triple; framebuffers are allocated dynamically via
    /// `MODE_CREATE_DUMB` so count_fbs starts at 0.
    fn resource_counts(&self) -> (u32, u32, u32, u32) {
        let n = self.display.count_enabled;
        (0, n, n, n)
    }
    fn dim_bounds(&self) -> (u32, u32, u32, u32) {
        // QEMU virtio-gpu accepts up to 4096×2160; min 1×1.
        (1, 4096, 1, 2160)
    }
    // This device names no cursor size, no preferred depth and no shadow
    // preference of its own, so every capability is the core's answer — the
    // core already reports the 64x64 cursor this device's cursor plane uses.
    fn cap(&self, c: u64) -> u64 { drm::default_cap(c) }

    /// VIRTGPU_GETPARAM. Values reflect negotiated features and discovered
    /// capsets; capabilities whose object/VMA ownership is not implemented
    /// remain explicitly clear rather than being advertised optimistically.
    /// # C: O(1)
    fn virtgpu_getparam(&self, param: u64) -> Option<drm::KResult<u64>> {
        Some(match param {
            drm::VIRTGPU_PARAM_3D_FEATURES      => Ok((self.features_negotiated & (1u64 << VIRTIO_GPU_F_VIRGL) != 0) as u64),
            drm::VIRTGPU_PARAM_CAPSET_QUERY_FIX => Ok(1),
            drm::VIRTGPU_PARAM_RESOURCE_BLOB => Ok((self.features_negotiated & (1u64 << VIRTIO_GPU_F_RESOURCE_BLOB) != 0) as u64),
            drm::VIRTGPU_PARAM_HOST_VISIBLE => Ok(self.host_visible.is_some() as u64),
            drm::VIRTGPU_PARAM_CROSS_DEVICE => Ok(0),
            drm::VIRTGPU_PARAM_CONTEXT_INIT => Ok((self.features_negotiated & (1u64 << VIRTIO_GPU_F_CONTEXT_INIT) != 0) as u64),
            drm::VIRTGPU_PARAM_SUPPORTED_CAPSET_IDS => Ok(self.capsets.iter().fold(0u64, |mask, c| {
                if c.id < 64 { mask | (1u64 << c.id) } else { mask }
            })),
            drm::VIRTGPU_PARAM_EXPLICIT_DEBUG_NAME => Ok((self.features_negotiated & (1u64 << VIRTIO_GPU_F_CONTEXT_INIT) != 0) as u64),
            drm::VIRTGPU_PARAM_BLOB_ALIGNMENT => Err(drm::Error::NoEnt),
            _ => Err(drm::Error::Inval),
        })
    }

    fn virtgpu_get_caps(&self, _arg: u64) -> Option<drm::VirtgpuCaps> {
        // Linux virtio_gpu_get_caps_ioctl returns ENOSYS before validating the
        // request when the device has no host capsets.  The QEMU 2D device did
        // not negotiate VIRGL, so reporting EINVAL here misclassifies absence
        // of the driver facility as a malformed userspace request.
        if self.capsets.is_empty() { Some(drm::VirtgpuCaps::NoCapsets) } else { Some(drm::VirtgpuCaps::Available) }
    }

    fn virtgpu_capset(&self, id: u32, version: u32) -> Option<Vec<u8>> {
        self.capsets.iter().find(|capset| capset.id == id && version <= capset.max_version)
            .map(|capset| capset.blob.clone())
    }

    fn virtgpu_context_init(&self, capset_id: u32, num_rings: u32, name: &[u8]) -> Option<u32> {
        if !context_admissible(self.features_negotiated, &self.capsets, capset_id, num_rings) { return None; }
        #[cfg(target_os = "oxide-kernel")]
        {
            let key = DEVICES.lock().iter().find(|d| d.bdf == self.bdf).map(|d| d.device_key)?;
            let id = NEXT_CONTEXT_ID.fetch_add(1, Ordering::AcqRel).max(1);
            post_init::create_context_for_key(key, id, capset_id, name).then_some(id)
        }
        #[cfg(not(target_os = "oxide-kernel"))]
        { let _ = (capset_id, num_rings, name); None }
    }

    fn virtgpu_context_destroy(&self, context_id: u32) -> bool {
        if context_id == 0 { return false; }
        #[cfg(target_os = "oxide-kernel")]
        {
            let Some(key) = DEVICES.lock().iter().find(|d| d.bdf == self.bdf).map(|d| d.device_key) else { return false };
            post_init::destroy_context_for_key(key, context_id)
        }
        #[cfg(not(target_os = "oxide-kernel"))]
        { let _ = context_id; false }
    }

    /// The format and every 3D parameter pass through unchanged: the host
    /// owns their meaning.
    fn virtgpu_resource_create(&self, params: &drm::VirtgpuResourceParams,
        fence: Option<drm::VirtgpuFence>) -> Option<u32> {
        #[cfg(target_os = "oxide-kernel")]
        {
            let key = DEVICES.lock().iter().find(|d| d.bdf == self.bdf).map(|d| d.device_key)?;
            let id = crate::alloc_resource_id();
            let ok = if params.virgl && self.features_negotiated & (1u64 << VIRTIO_GPU_F_VIRGL) != 0 {
                post_init::create_resource_3d_for_key(key, id, *params, fence)
            } else {
                post_init::create_resource_for_key(key, id, *params, fence)
            };
            ok.then_some(id)
        }
        #[cfg(not(target_os = "oxide-kernel"))]
        { let _ = (params, fence); None }
    }

    fn virtgpu_transfer(&self, transfer: &drm::VirtgpuTransfer, fence: Option<drm::VirtgpuFence>) -> bool {
        #[cfg(target_os = "oxide-kernel")]
        {
            let Some(key) = DEVICES.lock().iter().find(|d| d.bdf == self.bdf).map(|d| d.device_key) else { return false };
            let virgl = self.features_negotiated & (1u64 << VIRTIO_GPU_F_VIRGL) != 0;
            post_init::transfer_for_key(key, virgl, *transfer, fence)
        }
        #[cfg(not(target_os = "oxide-kernel"))]
        { let _ = (transfer, fence); false }
    }

    fn virtgpu_release(&self, resource_id: u32, pages: Option<drm::dumb::GuestPages>) {
        #[cfg(target_os = "oxide-kernel")]
        {
            // Keyed by the child, not the device list: hot removal drops the
            // list entry before the reset, and the runtime owner keeps the
            // pages until then.
            post_init::release_resource_for_key(self.device_key, resource_id, pages)
        }
        #[cfg(not(target_os = "oxide-kernel"))]
        { let _ = resource_id; drop(pages); }
    }

    fn virtgpu_blob_caps(&self) -> Option<drm::VirtgpuBlobCaps> {
        Some(drm::VirtgpuBlobCaps {
            resource_blob: self.features_negotiated & (1u64 << VIRTIO_GPU_F_RESOURCE_BLOB) != 0,
            virgl_3d: self.features_negotiated & (1u64 << VIRTIO_GPU_F_VIRGL) != 0,
            // RESOURCE_ASSIGN_UUID has no command owner yet, so cross-device
            // blobs are refused rather than created without a UUID.
            resource_uuid: false,
            blob_alignment: 0,
            max_command_bytes: crate::MAX_COMMAND_BYTES,
        })
    }

    fn virtgpu_resource_create_blob(&self, params: &drm::VirtgpuBlobParams) -> drm::KResult<drm::VirtgpuBlob> {
        #[cfg(target_os = "oxide-kernel")]
        {
            let key = DEVICES.lock().iter().find(|d| d.bdf == self.bdf).map(|d| d.device_key)
                .ok_or(drm::Error::Inval)?;
            let resource_id = crate::alloc_resource_id();
            if params.blob_mem == drm::VIRTGPU_BLOB_MEM_HOST3D {
                let obj = post_init::create_host3d_blob(key, resource_id, params, self.host_visible.as_ref())?;
                return Ok(drm::VirtgpuBlob { resource_id, vram: Some(Arc::new(obj)) });
            }
            if !post_init::create_guest_blob(key, resource_id, params) { return Err(drm::Error::NoMem); }
            Ok(drm::VirtgpuBlob { resource_id, vram: None })
        }
        #[cfg(not(target_os = "oxide-kernel"))]
        { let _ = params; Err(drm::Error::OpNotSupp) }
    }

    fn virtgpu_context_resource(&self, context_id: u32, resource_id: u32, attach: bool) -> bool {
        if context_id == 0 || resource_id == 0 { return false; }
        #[cfg(target_os = "oxide-kernel")]
        {
            let Some(key) = DEVICES.lock().iter().find(|d| d.bdf == self.bdf).map(|d| d.device_key) else { return false };
            post_init::context_resource_for_key(key, context_id, resource_id, attach)
        }
        #[cfg(not(target_os = "oxide-kernel"))]
        { let _ = attach; false }
    }

    /// Resources named by the submission were attached when their handles
    /// opened in this context; the list only proves the caller owns them.
    fn virtgpu_submit(&self, context_id: u32, ring_idx: u32, command: &[u8], _resources: &[u32],
        fence: Option<drm::VirtgpuFence>) -> bool {
        if self.features_negotiated & (1u64 << VIRTIO_GPU_F_VIRGL) == 0 || ring_idx >= 64 { return false; }
        #[cfg(target_os = "oxide-kernel")]
        {
            let Some(key) = DEVICES.lock().iter().find(|d| d.bdf == self.bdf).map(|d| d.device_key) else { return false };
            post_init::submit_3d_for_key(key, context_id, ring_idx, command, fence)
        }
        #[cfg(not(target_os = "oxide-kernel"))]
        { let _ = (context_id, ring_idx, command, fence); false }
    }

    fn virtgpu_fence_context(&self) -> u64 { self.fence_context }

    // Linux virtio-gpu declares DRIVER_SYNCOBJ and DRIVER_SYNCOBJ_TIMELINE
    // on every device, 2D or 3D.
    fn supports_syncobj(&self) -> bool { true }
    fn supports_syncobj_timeline(&self) -> bool { true }

    // ---- D5a read-only modeset enumeration over enabled scanouts ----
    fn crtc_ids(&self) -> alloc::vec::Vec<u32> {
        (0..self.display.count_enabled as usize).map(drm::crtc_id_for).collect()
    }
    fn connector_ids(&self) -> alloc::vec::Vec<u32> {
        (0..self.display.count_enabled as usize).map(drm::connector_id_for).collect()
    }
    fn encoder_ids(&self) -> alloc::vec::Vec<u32> {
        (0..self.display.count_enabled as usize).map(drm::encoder_id_for).collect()
    }
    fn plane_ids(&self) -> alloc::vec::Vec<u32> {
        (0..self.display.count_enabled as usize * 2).map(drm::plane_id_for).collect()
    }
    fn mode_for(&self, idx: usize) -> drm::DrmModeModeinfo {
        match self.enabled_rect(idx) {
            Some(r) => drm::mode_from_rect(r.width.max(1), r.height.max(1)),
            None    => drm::DrmModeModeinfo::default(),
        }
    }
    /// The display's own preferred timing heads the list when its EDID names a
    /// usable one; otherwise the scanout's current rect does. The standard
    /// table supplies the alternatives — without them a compositor is pinned to
    /// whatever size the device powered on with, because a connector that
    /// reports one mode offers no choice. # C: O(modes)
    fn modes_for(&self, idx: usize) -> alloc::vec::Vec<drm::DrmModeModeinfo> {
        let Some(r) = self.enabled_rect(idx) else { return alloc::vec::Vec::new() };
        let (min_w, max_w, min_h, max_h) = self.dim_bounds();
        drm::std_modes::list_with_edid(self.edid_for(idx), r.width, r.height,
            min_w, max_w, min_h, max_h)
    }
    fn edid_blob(&self, idx: usize) -> Option<Vec<u8>> {
        self.edid_for(idx).map(Vec::from)
    }
    fn connector_info(&self, idx: usize) -> Option<drm::ConnectorInfo> {
        self.enabled_rect(idx)?;
        Some(drm::ConnectorInfo {
            connection:     drm::DRM_MODE_CONNECTED,
            connector_type: drm::DRM_MODE_CONNECTOR_VIRTUAL,
            encoder_id:     drm::encoder_id_for(idx),
            // A virtual scanout has no physical panel measurement. Keep the
            // dimensions unknown; DRM consumers choose their explicit
            // default density instead of inheriting fabricated geometry.
            mm_width:       0,
            mm_height:      0,
        })
    }
    fn crtc_info(&self, idx: usize) -> Option<drm::CrtcInfo> {
        let r = self.enabled_rect(idx)?;
        Some(drm::CrtcInfo {
            mode_valid: 1,
            fb_id:      0,
            x:          0,
            y:          0,
            gamma_size: 256,
            mode:       drm::mode_from_rect(r.width.max(1), r.height.max(1)),
        })
    }
    fn encoder_info(&self, idx: usize) -> Option<drm::EncoderInfo> {
        self.enabled_rect(idx)?;
        Some(drm::EncoderInfo {
            encoder_type:    drm::DRM_MODE_ENCODER_VIRTUAL,
            crtc_id:         drm::crtc_id_for(idx),
            possible_crtcs:  1 << idx,
            possible_clones: 0,
        })
    }
    fn plane_info(&self, idx: usize) -> Option<drm::PlaneInfo> {
        let scanout = idx / 2;
        self.enabled_rect(scanout)?;
        Some(drm::PlaneInfo {
            crtc_id:        drm::crtc_id_for(scanout),
            fb_id:          0,
            possible_crtcs: 1 << scanout,
        })
    }
}

impl VirtioGpuDrm {
    /// EDID of the display behind the `idx`-th enabled scanout. Only the
    /// primary scanout's display is interrogated at probe, so every other
    /// connector reports none rather than repeating the primary's identity.
    /// # C: O(1)
    fn edid_for(&self, idx: usize) -> Option<&[u8]> {
        if idx != crate::PRIMARY_SCANOUT as usize { return None; }
        self.edid.as_deref()
    }

    /// Resolve the `idx`-th ENABLED scanout to its rectangle.
    /// DisplayInfo.modes has gaps (disabled slots), so we walk the
    /// array counting enabled entries. # C: O(VIRTIO_GPU_MAX_SCANOUTS)
    fn enabled_rect(&self, idx: usize) -> Option<VirtioGpuRect> {
        let mut seen = 0usize;
        for m in self.display.modes.iter() {
            if m.enabled != 0 {
                if seen == idx { return Some(m.r); }
                seen += 1;
            }
        }
        None
    }
}

/// A context the device can create: a 3D device; capset 0 is the default
/// context a 3D ioctl creates without CONTEXT_INIT, any other capset needs
/// CONTEXT_INIT and a capset the device listed. # C: O(capsets)
pub fn context_admissible(features: u64, capsets: &[VirtioGpuCapsetInfo], capset_id: u32, num_rings: u32) -> bool {
    if features & (1u64 << VIRTIO_GPU_F_VIRGL) == 0 || num_rings > 64 { return false; }
    capset_id == 0
        || (features & (1u64 << VIRTIO_GPU_F_CONTEXT_INIT) != 0 && capsets.iter().any(|c| c.id == capset_id))
}
