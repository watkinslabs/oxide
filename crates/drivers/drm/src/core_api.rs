use crate::uapi::{
    DrmModeModeinfo, DRM_MODE_FLAG_PHSYNC, DRM_MODE_FLAG_PVSYNC, DRM_MODE_TYPE_DRIVER,
    DRM_MODE_TYPE_PREFERRED,
};
use alloc::vec::Vec;

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Error {
    Inval,
    NoMem,
    Busy,
    NoSpc,
    OpNotSupp,
    Perm,
    NoEnt,
}

pub type KResult<T> = core::result::Result<T, Error>;

#[derive(Copy, Clone, Debug)]
pub struct ConnectorInfo {
    pub connection: u32,
    pub connector_type: u32,
    pub encoder_id: u32,
    pub mm_width: u32,
    pub mm_height: u32,
}

#[derive(Copy, Clone, Debug)]
pub struct CrtcInfo {
    pub mode_valid: u32,
    pub fb_id: u32,
    pub x: u32,
    pub y: u32,
    pub gamma_size: u32,
    pub mode: DrmModeModeinfo,
}

#[derive(Copy, Clone, Debug)]
pub struct EncoderInfo {
    pub encoder_type: u32,
    pub crtc_id: u32,
    pub possible_crtcs: u32,
    pub possible_clones: u32,
}

#[derive(Copy, Clone, Debug)]
pub struct PlaneInfo {
    pub crtc_id: u32,
    pub fb_id: u32,
    pub possible_crtcs: u32,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum VirtgpuCaps { NoCapsets, Available }

pub trait DrmDriver: Send + Sync {
    fn name(&self) -> &'static str;
    fn version(&self) -> (u32, u32, u32);
    fn date(&self) -> &'static str;
    fn desc(&self) -> &'static str;
    fn unique(&self) -> &str;
    fn resource_counts(&self) -> (u32, u32, u32, u32);
    fn dim_bounds(&self) -> (u32, u32, u32, u32);
    fn cap(&self, cap: u64) -> u64;

    /// Whether this driver advertises Linux's `DRIVER_RENDER` capability.
    /// Simple firmware framebuffers expose KMS only; render minors are
    /// allocated independently for drivers that can actually accept render
    /// clients. # C: O(1)
    fn supports_render_node(&self) -> bool { true }

    /// Linux `DRIVER_SYNCOBJ`: SYNCOBJ_* ioctls and `DRM_CAP_SYNCOBJ`. # C: O(1)
    fn supports_syncobj(&self) -> bool { false }

    /// Linux `DRIVER_SYNCOBJ_TIMELINE`: timeline syncobj ioctls and
    /// `DRM_CAP_SYNCOBJ_TIMELINE`. # C: O(1)
    fn supports_syncobj_timeline(&self) -> bool { false }

    /// VIRTGPU_GETPARAM: `Some(value)` if this is a virtio-gpu driver answering
    /// `param`; `None` → not a virtgpu driver (caller returns ENOTTY, matching
    /// Linux where non-virtgpu cards lack the ioctl). # C: O(1)
    fn virtgpu_getparam(&self, _param: u64) -> Option<KResult<u64>> { None }

    /// VIRTGPU_GET_CAPS. `None` means this is not a virtio-gpu driver; the
    /// caller returns ENOTTY just as DRM core does for an unregistered ioctl.
    /// # C: O(1)
    fn virtgpu_get_caps(&self, _arg: u64) -> Option<VirtgpuCaps> { None }

    /// Return one validated, driver-owned capset payload for the DRM node to
    /// copy to userspace. The node owns pointer validation and truncation.
    /// # C: O(capset bytes)
    fn virtgpu_capset(&self, _id: u32, _version: u32) -> Option<Vec<u8>> { None }

    /// Allocate and admit one virtio-gpu context for this DRM file. `None`
    /// means the driver has no context UAPI or cannot submit its create
    /// command; the node must not publish ownership in that case.
    fn virtgpu_context_init(&self, _capset_id: u32, _num_rings: u32, _name: &[u8]) -> Option<u32> { None }

    /// Destroy a context previously returned by `virtgpu_context_init`.
    fn virtgpu_context_destroy(&self, _context_id: u32) -> bool { false }

    /// Create one host resource over a DRM-owned guest backing; `fence`
    /// completes when the device answered the create. # Sleeps: y
    fn virtgpu_resource_create(&self, _params: &crate::VirtgpuResourceParams,
        _fence: Option<crate::VirtgpuFence>) -> Option<u32> { None }

    /// Admit one transfer between a resource's guest backing and its host
    /// copy; `fence` completes when the device answered it. # Sleeps: y
    fn virtgpu_transfer(&self, _transfer: &crate::VirtgpuTransfer,
        _fence: Option<crate::VirtgpuFence>) -> bool { false }

    /// An object's last reference dropped: retire its host resource
    /// (`resource_id` 0 = none) and own `pages` until the device can no longer
    /// reach them. A driver whose device never names guest pages drops them
    /// at once. # Sleeps: n # C: O(1)
    fn virtgpu_release(&self, _resource_id: u32, pages: Option<crate::dumb::GuestPages>) { drop(pages); }
    /// Facts `verify_blob` decides on; `None` → not a virtio-gpu driver. # C: O(1)
    fn virtgpu_blob_caps(&self) -> Option<crate::VirtgpuBlobCaps> { None }

    /// Admit one validated blob: the context command stream first, then the
    /// create, then (mappable host3d) the host-visible window mapping.
    /// # C: O(cmd bytes)
    fn virtgpu_resource_create_blob(&self, _params: &crate::VirtgpuBlobParams)
        -> KResult<crate::VirtgpuBlob> { Err(Error::Inval) }

    /// Make `resource_id` visible to `context_id` (a handle opened in that
    /// context's file), or withdraw it when `attach` is false. # C: O(1)
    fn virtgpu_context_resource(&self, _context_id: u32, _resource_id: u32,
        _attach: bool) -> bool { false }

    /// Admit one validated 3D command stream and its owned resource list.
    /// A `fence` is ordered on the device timeline at admission and signaled
    /// when the device answers the command. # C: O(command bytes + resources)
    fn virtgpu_submit(&self, _context_id: u32, _ring_idx: u32,
        _command: &[u8], _resources: &[u32], _fence: Option<crate::VirtgpuFence>) -> bool { false }

    /// Fence context of submissions that name no ring (`fence_drv.context`).
    /// # C: O(1)
    fn virtgpu_fence_context(&self) -> u64 { 0 }

    fn crtc_ids(&self) -> Vec<u32> { Vec::new() }
    fn connector_ids(&self) -> Vec<u32> { Vec::new() }
    fn encoder_ids(&self) -> Vec<u32> { Vec::new() }
    fn plane_ids(&self) -> Vec<u32> { Vec::new() }
    /// Formats accepted by every primary scanout plane, in driver preference
    /// order. The KMS object and its IN_FORMATS blob are derived from this one
    /// driver-owned list.
    /// # C: O(formats)
    fn scanout_formats(&self) -> Vec<u32> {
        alloc::vec![crate::DRM_FORMAT_XRGB8888, crate::DRM_FORMAT_ARGB8888]
    }
    fn mode_for(&self, _idx: usize) -> DrmModeModeinfo { DrmModeModeinfo::default() }
    /// Validate a requested CRTC mode before a modeset commits it. The
    /// default implements the mode-config dimensions contract; fixed-output
    /// drivers override it with their one hardware geometry.
    /// # C: O(1)
    fn mode_valid(&self, _crtc_idx: usize, mode: &DrmModeModeinfo) -> bool {
        let (min_w, max_w, min_h, max_h) = self.dim_bounds();
        let (width, height) = (u32::from(mode.hdisplay), u32::from(mode.vdisplay));
        width >= min_w && width <= max_w && height >= min_h && height <= max_h
    }
    /// Every mode the connector offers, preferred one first. Drivers with a
    /// real mode table override this; the default publishes only the current
    /// mode, which is what a connector with no alternatives reports.
    /// # C: O(modes)
    fn modes_for(&self, idx: usize) -> alloc::vec::Vec<DrmModeModeinfo> {
        alloc::vec![self.mode_for(idx)]
    }
    /// The raw EDID the display behind connector `idx` published, or `None`
    /// when it published none. Backs the connector's immutable EDID property;
    /// a driver whose display cannot be interrogated leaves it unimplemented,
    /// exactly as a connector with no EDID reports a zero blob id.
    /// # C: O(EDID bytes)
    fn edid_blob(&self, _idx: usize) -> Option<Vec<u8>> { None }

    fn connector_info(&self, _idx: usize) -> Option<ConnectorInfo> { None }
    fn crtc_info(&self, _idx: usize) -> Option<CrtcInfo> { None }
    fn encoder_info(&self, _idx: usize) -> Option<EncoderInfo> { None }
    fn plane_info(&self, _idx: usize) -> Option<PlaneInfo> { None }
}

pub fn mode_from_rect(w: u32, h: u32) -> DrmModeModeinfo {
    mode_from_rect_at(w, h, DEFAULT_REFRESH_HZ)
}

/// Refresh rate a synthesised mode carries when none was asserted.
pub const DEFAULT_REFRESH_HZ: u32 = 60;
/// Windows' default screen density when the display does not publish a
/// physical size. # C: O(1)
pub const DEFAULT_SCREEN_DPI: u32 = 96;

/// Derive the system density from one display's pixel and physical geometry.
/// A missing physical dimension cannot produce a measurement and therefore
/// uses the platform default rather than dividing by zero. # C: O(1)
pub fn dpi_from_geometry(width: u32, height: u32, mm_width: u32, mm_height: u32) -> u32 {
    if width == 0 || height == 0 || mm_width == 0 || mm_height == 0 { return DEFAULT_SCREEN_DPI; }
    let x = width as u64 * 254 / (mm_width as u64 * 10);
    let y = height as u64 * 254 / (mm_height as u64 * 10);
    ((x + y) / 2).clamp(1, u32::MAX as u64) as u32
}

/// Validate dimensions against a fixed scanout geometry. Timing values are
/// deliberately not compared: fixed-output KMS validation constrains the
/// display size while preserving the mode's timing metadata.
/// # C: O(1)
pub fn fixed_mode_dimensions_valid(mode: &DrmModeModeinfo, width: u32, height: u32) -> bool {
    u32::from(mode.hdisplay) == width && u32::from(mode.vdisplay) == height
}

/// A mode of the given size at the given refresh rate, with blanking and sync
/// in the usual proportions. For sizes asserted without timings — a standard
/// timing entry names a size and a rate and nothing else. # C: O(1)
pub fn mode_from_rect_at(w: u32, h: u32, refresh_hz: u32) -> DrmModeModeinfo {
    let w16 = w as u16;
    let h16 = h as u16;
    let hsync_start = w16.saturating_add(w16 / 20);
    let hsync_end = w16.saturating_add(w16 / 10);
    let htotal = w16.saturating_add(w16 / 4);
    let vsync_start = h16.saturating_add(3);
    let vsync_end = h16.saturating_add(9);
    let vtotal = h16.saturating_add(h16 / 40).saturating_add(20);
    let refresh = refresh_hz.max(1);
    let clock = ((htotal as u64) * (vtotal as u64) * refresh as u64 / 1000) as u32;
    let mut name = [0u8; 32];
    write_mode_name(&mut name, w, h);
    DrmModeModeinfo {
        clock,
        hdisplay: w16, hsync_start, hsync_end, htotal, hskew: 0,
        vdisplay: h16, vsync_start, vsync_end, vtotal, vscan: 0,
        vrefresh: refresh,
        flags: DRM_MODE_FLAG_PHSYNC | DRM_MODE_FLAG_PVSYNC,
        ty: DRM_MODE_TYPE_DRIVER | DRM_MODE_TYPE_PREFERRED,
        name,
    }
}

pub(crate) fn write_mode_name(out: &mut [u8; 32], w: u32, h: u32) {
    let mut p = 0usize;
    p += write_dec(&mut out[p..], w);
    if p < 31 {
        out[p] = b'x';
        p += 1;
    }
    let _ = write_dec(&mut out[p..], h);
}

fn write_dec(out: &mut [u8], mut v: u32) -> usize {
    let mut tmp = [0u8; 10];
    let mut n = 0;
    if v == 0 {
        tmp[n] = b'0';
        n += 1;
    }
    while v > 0 {
        tmp[n] = b'0' + (v % 10) as u8;
        v /= 10;
        n += 1;
    }
    let mut w = 0;
    while w < n && w < out.len() {
        out[w] = tmp[n - 1 - w];
        w += 1;
    }
    w
}
