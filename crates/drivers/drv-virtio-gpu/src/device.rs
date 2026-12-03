use alloc::{format, string::String, vec::Vec};
use core::sync::atomic::{AtomicU64, Ordering};

use pci::Bdf;
use sync::{Spinlock, TaskList as DriverLockClass};

use crate::{
    DisplayInfo, Error, KResult, VirtioGpuDrm, VirtioGpuRespCapsetInfo,
    VIRTIO_F_NOTIFICATION_DATA, VIRTIO_F_RING_RESET, VIRTIO_F_VERSION_1,
    VIRTIO_GPU_F_CONTEXT_INIT, VIRTIO_GPU_F_EDID, VIRTIO_GPU_F_RESOURCE_BLOB,
    VIRTIO_GPU_F_RESOURCE_UUID, VIRTIO_GPU_F_VIRGL, VIRTIO_GPU_FORMAT_A8B8G8R8_UNORM,
    VIRTIO_GPU_FORMAT_A8R8G8B8_UNORM, VIRTIO_GPU_FORMAT_B8G8R8A8_UNORM,
    VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM, VIRTIO_GPU_FORMAT_R8G8B8A8_UNORM,
    VIRTIO_GPU_FORMAT_R8G8B8X8_UNORM, VIRTIO_GPU_FORMAT_X8B8G8R8_UNORM,
    VIRTIO_GPU_FORMAT_X8R8G8B8_UNORM,
};

#[cfg(target_os = "oxide-kernel")]
use crate::post_init;

pub(crate) type DeviceKey = virtio::VirtioChildDeviceKey;

pub struct VirtioGpuDev {
    pub device_key:           DeviceKey,
    pub bdf:                  Bdf,
    pub card_id:              u32,
    pub cfg_va:               u64,
    pub ctrlq:                virtio::VirtQueueResource,
    pub cursorq:              virtio::VirtQueueResource,
    pub features_negotiated:  u64,
    pub display:              DisplayInfo,
    /// Raw EDID the primary scanout's display published via `CMD_GET_EDID`,
    /// trimmed to the byte count the device reported valid. `None` when the
    /// EDID feature was not negotiated or the device answered with none.
    pub edid:                 Option<Vec<u8>>,
    pub blob_uuid_alloc:      AtomicU64,
    /// Validated capset descriptors discovered from the device config and
    /// `CMD_GET_CAPSET_INFO`; absent when VIRGL was not negotiated.
    pub capsets:              Vec<VirtioGpuCapsetInfo>,
    /// Host-visible shared-memory window, when the transport published one.
    pub host_visible:         Option<virtio::VirtioSharedMemoryRegion>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VirtioGpuCapsetInfo {
    pub id: u32,
    pub max_version: u32,
    pub max_size: u32,
    pub blob: Vec<u8>,
}

impl From<VirtioGpuRespCapsetInfo> for VirtioGpuCapsetInfo {
    fn from(value: VirtioGpuRespCapsetInfo) -> Self {
        Self { id: value.capset_id, max_version: value.capset_max_version,
            max_size: value.capset_max_size, blob: Vec::new() }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HotRemoveResult {
    pub device_removed:  bool,
    pub scanout_removed: bool,
}

impl VirtioGpuDev {
    /// Allocate a fresh blob UUID for `RESOURCE_CREATE_BLOB`.
    /// # C: O(1)
    pub fn next_blob_uuid(&self) -> u64 {
        self.blob_uuid_alloc.fetch_add(1, Ordering::AcqRel)
    }

    /// Pixel-bytes for a virtio_gpu format constant. Matches the
    /// fixed bpp the host expects per virtio 1.2 §5.7.6.
    /// # C: O(1)
    pub fn bytes_per_pixel(format: u32) -> u32 {
        match format {
            VIRTIO_GPU_FORMAT_B8G8R8A8_UNORM
            | VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM
            | VIRTIO_GPU_FORMAT_A8R8G8B8_UNORM
            | VIRTIO_GPU_FORMAT_X8R8G8B8_UNORM
            | VIRTIO_GPU_FORMAT_R8G8B8A8_UNORM
            | VIRTIO_GPU_FORMAT_X8B8G8R8_UNORM
            | VIRTIO_GPU_FORMAT_A8B8G8R8_UNORM
            | VIRTIO_GPU_FORMAT_R8G8B8X8_UNORM => 4,
            _ => 0,
        }
    }
}

pub(crate) static DEVICES: Spinlock<Vec<VirtioGpuDev>, DriverLockClass> = Spinlock::new(Vec::new());
#[cfg(target_os = "oxide-kernel")]
pub(crate) static NEXT_CONTEXT_ID: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(1);

/// Surface for the kernel to install a fully-initialised device
/// after running modern-transport bring-up + GET_DISPLAY_INFO.
/// # C: O(N)
pub fn install(dev: VirtioGpuDev) -> KResult<()> {
    let mut devices = DEVICES.lock();
    if devices
        .iter()
        .any(|installed| installed.device_key == dev.device_key)
    {
        return Err(Error::Busy);
    }
    devices.push(dev);
    Ok(())
}

/// Snapshot the cached display info for the named virtio-gpu device.
/// # C: O(N)
pub fn display_info_for_bdf(bdf: Bdf) -> Option<DisplayInfo> {
    DEVICES
        .lock()
        .iter()
        .find(|d| d.bdf == bdf)
        .map(|d| d.display)
}

/// Returns true once at least one virtio-gpu device has been
/// installed by the kernel-side bring-up.
/// # C: O(1)
pub fn is_present() -> bool {
    !DEVICES.lock().is_empty()
}

/// Negotiated feature mask for the named virtio-gpu device.
/// # C: O(N)
pub fn negotiated_features_for_bdf(bdf: Bdf) -> Option<u64> {
    DEVICES
        .lock()
        .iter()
        .find(|d| d.bdf == bdf)
        .map(|d| d.features_negotiated)
}


/// Stable DRM unique string derived from PCI BDF.
/// # C: O(1)
pub(crate) fn drm_unique_from_bdf(bdf: Bdf) -> String {
    format!("pci:{segment:04x}:{bus:02x}:{device:02x}.{function:x}",
        segment = bdf.segment, bus = bdf.bus, device = bdf.device, function = bdf.function)
}

/// Install + register with the DRM core (`47`).
/// # C: O(1)
pub fn install_with_drm(dev: VirtioGpuDev) -> KResult<u32> {
    install_with_drm_parent(dev, None)
}

/// Install and register a DRM model device with an optional parent edge.
/// # C: O(1)
pub fn install_with_drm_parent(
    mut dev: VirtioGpuDev,
    parent: Option<&alloc::sync::Arc<drv::Device>>,
) -> KResult<u32> {
    let device_key = dev.device_key;
    let bdf = dev.bdf;
    let display = dev.display;
    let features_negotiated = dev.features_negotiated;
    let edid = dev.edid.clone();
    let capsets = dev.capsets.clone();
    let host_visible = dev.host_visible
        .map(|region| alloc::sync::Arc::new(crate::HostVisible::new(region.base_pa, region.size_bytes)));
    dev.card_id = u32::MAX;
    install(dev)?;

    let drm_dev = alloc::sync::Arc::new(VirtioGpuDrm {
        display,
        features_negotiated,
        bdf,
        unique: drm_unique_from_bdf(bdf),
        edid,
        capsets,
        host_visible,
        fence_context: dma_buf::context_alloc(1),
        device_key,
    });
    let card_id = drm::register_with_parent(drm_dev, parent);
    if card_id == u32::MAX {
        let _ = uninstall(device_key);
        return Err(Error::NoDevice);
    }

    let mut devices = DEVICES.lock();
    match devices
        .iter_mut()
        .find(|dev| dev.device_key == device_key)
    {
        Some(dev) => {
            dev.card_id = card_id;
        }
        _ => {
            drop(devices);
            let _ = drm::unregister(card_id);
            return Err(Error::NoDevice);
        }
    }
    drop(devices);

    // Wire the runtime SETCRTC/PAGE_FLIP/restore hooks into the DRM
    // core (kernel target only; the hosted unit tests don't link the
    // post_init queue plumbing). No crate cycle: drm exposes the hook
    // setter, this crate fills it.
    #[cfg(target_os = "oxide-kernel")]
    post_init::register_drm_hooks(card_id, device_key);
    Ok(card_id)
}

/// Remove an installed virtio-gpu device and unregister its DRM backend.
/// Returns the removed device when the key matched a live child device.
/// # C: O(1)
pub fn uninstall(device_key: DeviceKey) -> Option<VirtioGpuDev> {
    let dev = {
        let mut devices = DEVICES.lock();
        match devices
            .iter()
            .position(|dev| dev.device_key == device_key)
        {
            Some(idx) => Some(devices.remove(idx)),
            None => None,
        }
    };
    match dev {
        Some(dev) => {
            #[cfg(target_os = "oxide-kernel")]
            {
                post_init::unregister_drm_hooks(dev.card_id);
                post_init::unpublish_console_scanout(dev.device_key);
            }
            let _ = drm::unregister(dev.card_id);
            Some(dev)
        }
        None => None,
    }
}

/// Hot-remove an installed virtio-gpu child and its scanout backing.
/// Each teardown path is attempted independently so stale partial state from
/// failed or repeated remove does not block later cleanup.
/// # C: O(N)
pub fn hot_remove(device_key: DeviceKey) -> HotRemoveResult {
    let device_removed = uninstall(device_key).is_some();
    #[cfg(any(target_os = "oxide-kernel", test))]
    let scanout_removed = crate::post_init::uninstall_scanout(device_key);
    #[cfg(not(any(target_os = "oxide-kernel", test)))]
    let scanout_removed = false;
    HotRemoveResult { device_removed, scanout_removed }
}

/// Quiesce the installed virtio-gpu device for terminal system shutdown.
///
/// This is not hot-remove: keep the DRM/fbdev-visible model state installed,
/// but reset the device and stop future scanout queue submissions.
/// # C: O(1)
pub fn shutdown(device_key: DeviceKey) -> bool {
    #[cfg(target_os = "oxide-kernel")]
    let scanout_shutdown = post_init::shutdown_scanout(device_key);
    #[cfg(not(target_os = "oxide-kernel"))]
    let scanout_shutdown = false;
    let cfg_va = {
        let devices = DEVICES.lock();
        let Some(dev) = devices.iter().find(|dev| dev.device_key == device_key) else {
            return scanout_shutdown;
        };
        dev.cfg_va
    };
    // SAFETY: DEVICES was unlocked before the terminal transport reset.
    let _ = unsafe { virtio::reset_device_sleepable(cfg_va) };
    true
}

/// Default driver feature set (everything `45§3` advertises).
/// # C: O(1)
pub fn default_driver_features() -> u64 {
    (1u64 << VIRTIO_GPU_F_VIRGL)
    | (1u64 << VIRTIO_GPU_F_EDID)
    | (1u64 << VIRTIO_GPU_F_RESOURCE_UUID)
    | (1u64 << VIRTIO_GPU_F_RESOURCE_BLOB)
    | (1u64 << VIRTIO_GPU_F_CONTEXT_INIT)
    | (1u64 << VIRTIO_F_VERSION_1)
    | (1u64 << VIRTIO_F_NOTIFICATION_DATA)
    | (1u64 << VIRTIO_F_RING_RESET)
}

/// Feature policy for the virtio-gpu child driver. The PCI transport owns the
/// common-cfg negotiation sequence; this child driver owns the GPU feature
/// bits it is prepared to consume.
/// # C: O(1)
pub fn wanted_features() -> u64 {
    default_driver_features()
}

/// Transport contract for the virtio-gpu child driver. The virtio bus
/// consumes this profile; the PCI transport only executes it.
/// # C: O(1)
pub fn transport_profile() -> virtio::VirtioTransportProfile {
    virtio::VirtioTransportProfile::q0_q1(wanted_features(), None).with_ring_event_idx()
}

/// Per-instance GPU transport profile: each queue IRQ carries the child key
/// needed to wake exactly that device's completion waiters.
/// # C: O(1)
#[cfg(any(target_os = "oxide-kernel", test))]
pub fn transport_profile_for(device_key: DeviceKey) -> virtio::VirtioTransportProfile {
    transport_profile()
        .with_q0_context_handler(crate::post_init::ctrlq_irq, device_key.raw() as usize)
        .with_queue_context_handler(1, crate::post_init::cursorq_irq, device_key.raw() as usize)
}

#[cfg(not(any(target_os = "oxide-kernel", test)))]
pub fn transport_profile_for(_device_key: DeviceKey) -> virtio::VirtioTransportProfile {
    transport_profile()
}
