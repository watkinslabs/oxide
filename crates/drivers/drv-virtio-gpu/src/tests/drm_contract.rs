use super::super::*;
use drm::DrmDriver;
use pci::Bdf;

const FIRST_MODE_WIDTH: u32 = 800;
const FIRST_MODE_HEIGHT: u32 = 600;
const SECOND_MODE_WIDTH: u32 = 1024;
const SECOND_MODE_HEIGHT: u32 = 768;
const ENABLED_SCANOUT_COUNT: u32 = 2;
const TEST_XRGB8888_FOURCC: u32 = 0x3432_5258;
const TEST_ARGB8888_FOURCC: u32 = 0x3432_5241;
const UNSUPPORTED_FOURCC: u32 = 0xdead_beef;
const FIRST_TEST_BDF: Bdf = Bdf { segment: 0, bus: 0x10, device: 0, function: 0 };
const SECOND_TEST_BDF: Bdf = Bdf { segment: 7, bus: 1, device: 2, function: 3 };
const FIRST_TEST_UNIQUE: &str = "pci:0000:10:00.0";
const SECOND_TEST_UNIQUE: &str = "pci:0007:01:02.3";

#[test]
fn drm_accessors_skip_disabled_scanouts() {
    let mut modes = [VirtioGpuDisplayOne::default(); VIRTIO_GPU_MAX_SCANOUTS];
    modes[1] = VirtioGpuDisplayOne {
        r: VirtioGpuRect {
            x: 0,
            y: 0,
            width: FIRST_MODE_WIDTH,
            height: FIRST_MODE_HEIGHT,
        },
        enabled: 1,
        flags: 0,
    };
    modes[3] = VirtioGpuDisplayOne {
        r: VirtioGpuRect {
            x: 0,
            y: 0,
            width: SECOND_MODE_WIDTH,
            height: SECOND_MODE_HEIGHT,
        },
        enabled: 1,
        flags: 0,
    };
    let driver = VirtioGpuDrm {
        display: DisplayInfo {
            modes,
            count_enabled: ENABLED_SCANOUT_COUNT,
        },
        features_negotiated: 0,
        bdf: Bdf { segment: 0, bus: 0, device: 0, function: 0 },
        unique: drm_unique_from_bdf(Bdf { segment: 0, bus: 0, device: 0, function: 0 }),
        edid: None,
        capsets: alloc::vec::Vec::new(),
        host_visible: None,
        fence_context: 1,
        device_key: virtio::VirtioChildDeviceKey::from_raw(0),
    };
    assert_eq!(
        driver.crtc_ids(),
        alloc::vec![drm::crtc_id_for(0), drm::crtc_id_for(1)]
    );
    assert_eq!(
        driver.connector_ids(),
        alloc::vec![drm::connector_id_for(0), drm::connector_id_for(1)]
    );
    assert_eq!(
        driver.encoder_ids(),
        alloc::vec![drm::encoder_id_for(0), drm::encoder_id_for(1)]
    );
    assert_eq!(
        driver.plane_ids(),
        alloc::vec![
            drm::plane_id_for(0),
            drm::plane_id_for(1),
            drm::plane_id_for(2),
            drm::plane_id_for(3),
        ]
    );
    let first_mode = driver.mode_for(0);
    assert_eq!(u32::from(first_mode.hdisplay), FIRST_MODE_WIDTH);
    assert_eq!(u32::from(first_mode.vdisplay), FIRST_MODE_HEIGHT);
    let second_mode = driver.mode_for(1);
    assert_eq!(u32::from(second_mode.hdisplay), SECOND_MODE_WIDTH);
    assert_eq!(u32::from(second_mode.vdisplay), SECOND_MODE_HEIGHT);

    let connector = driver.connector_info(1).unwrap();
    assert_eq!(connector.connection, drm::DRM_MODE_CONNECTED);
    assert_eq!(connector.encoder_id, drm::encoder_id_for(1));
    // The connector publishes a real mode list: its current rect preferred and
    // first, plus the standard alternatives a compositor can switch to.
    let modes = driver.modes_for(1);
    assert_eq!(u32::from(modes[0].hdisplay), SECOND_MODE_WIDTH);
    assert_eq!(u32::from(modes[0].vdisplay), SECOND_MODE_HEIGHT);
    assert_ne!(modes[0].ty & drm::DRM_MODE_TYPE_PREFERRED, 0);
    assert!(modes.len() > 1, "one mode leaves the compositor no choice");
    assert!(modes.iter().any(|m| u32::from(m.hdisplay) == 1920 && u32::from(m.vdisplay) == 1080));
    let crtc = driver.crtc_info(1).unwrap();
    assert_eq!(crtc.mode_valid, 1);
    assert_eq!(crtc.fb_id, 0);
    assert_eq!(
        driver.virtgpu_get_caps(0),
        Some(drm::VirtgpuCaps::NoCapsets)
    );
    assert_eq!(u32::from(crtc.mode.hdisplay), SECOND_MODE_WIDTH);
    let encoder = driver.encoder_info(1).unwrap();
    assert_eq!(encoder.crtc_id, drm::crtc_id_for(1));
    assert_eq!(encoder.possible_crtcs, 1 << 1);
    let plane = driver.plane_info(0).unwrap();
    assert_eq!(plane.crtc_id, drm::crtc_id_for(0));
    assert_eq!(
        driver.plane_info(1).unwrap().crtc_id,
        drm::crtc_id_for(0)
    );
    assert_eq!(
        driver.plane_info(2).unwrap().crtc_id,
        drm::crtc_id_for(1)
    );
    assert!(driver.connector_info(2).is_none());
    assert!(driver.crtc_info(2).is_none());
}

#[test]
fn drm_fourcc_mapping() {
    assert_eq!(
        drm_fourcc_to_virtio(TEST_XRGB8888_FOURCC),
        Some(VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM)
    );
    assert_eq!(
        drm_fourcc_to_virtio(TEST_ARGB8888_FOURCC),
        Some(VIRTIO_GPU_FORMAT_B8G8R8A8_UNORM)
    );
    assert_eq!(
        drm_fourcc_to_virtio(drm::DRM_FORMAT_XRGB8888),
        Some(VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM)
    );
    assert_eq!(
        drm_fourcc_to_virtio(drm::DRM_FORMAT_ARGB8888),
        Some(VIRTIO_GPU_FORMAT_B8G8R8A8_UNORM)
    );
    assert_eq!(drm_fourcc_to_virtio(UNSUPPORTED_FOURCC), None);
}

#[test]
fn drm_unique_uses_pci_bdf_bus_id() {
    assert_eq!(drm_unique_from_bdf(FIRST_TEST_BDF), FIRST_TEST_UNIQUE);
    assert_eq!(drm_unique_from_bdf(SECOND_TEST_BDF), SECOND_TEST_UNIQUE);
}

#[test]
fn resource_ids_are_unique_and_never_the_boot_console() {
    let first = crate::alloc_resource_id();
    let second = crate::alloc_resource_id();
    assert_ne!(first, second);
    assert!(first != 0 && first != crate::BOOT_SCANOUT_RES_ID);
    assert!(second != 0 && second != crate::BOOT_SCANOUT_RES_ID);
}

fn venus_driver(features: u64, host_visible: bool) -> VirtioGpuDrm {
    VirtioGpuDrm {
        display: DisplayInfo::default(),
        features_negotiated: features,
        bdf: FIRST_TEST_BDF,
        unique: drm_unique_from_bdf(FIRST_TEST_BDF),
        edid: None,
        capsets: alloc::vec![VirtioGpuCapsetInfo { id: 4, max_version: 0, max_size: 4, blob: alloc::vec![1, 2, 3, 4] }],
        host_visible: host_visible.then(|| alloc::sync::Arc::new(HostVisible::new(0x10_0000_0000, 1 << 30))),
        fence_context: 1,
        device_key: virtio::VirtioChildDeviceKey::from_raw(0),
    }
}

#[test]
fn venus_capset_answers_version_zero_and_refuses_a_newer_version() {
    let driver = venus_driver(0, false);
    assert_eq!(driver.virtgpu_capset(4, 0), Some(alloc::vec![1, 2, 3, 4]));
    assert_eq!(driver.virtgpu_capset(4, 1), None);
    assert_eq!(driver.virtgpu_capset(1, 0), None);
}

#[test]
fn host_visible_param_follows_the_discovered_window() {
    let all = (1u64 << VIRTIO_GPU_F_VIRGL) | (1u64 << VIRTIO_GPU_F_RESOURCE_BLOB) | (1u64 << VIRTIO_GPU_F_CONTEXT_INIT);
    assert_eq!(venus_driver(all, true).virtgpu_getparam(drm::VIRTGPU_PARAM_HOST_VISIBLE), Some(Ok(1)));
    assert_eq!(venus_driver(all, false).virtgpu_getparam(drm::VIRTGPU_PARAM_HOST_VISIBLE), Some(Ok(0)));
    let caps = venus_driver(all, true).virtgpu_blob_caps().unwrap();
    assert!(caps.resource_blob && caps.virgl_3d && !caps.resource_uuid);
    assert_eq!(venus_driver(all, true).virtgpu_getparam(drm::VIRTGPU_PARAM_SUPPORTED_CAPSET_IDS), Some(Ok(1 << 4)));
}

#[test]
fn default_context_needs_3d_only_and_named_capsets_need_context_init() {
    use crate::{context_admissible, VirtioGpuCapsetInfo, VIRTIO_GPU_F_CONTEXT_INIT, VIRTIO_GPU_F_VIRGL};
    let caps = [VirtioGpuCapsetInfo { id: 2, max_version: 2, max_size: 0, blob: alloc::vec::Vec::new() }];
    let virgl = 1u64 << VIRTIO_GPU_F_VIRGL;
    let init = virgl | (1u64 << VIRTIO_GPU_F_CONTEXT_INIT);
    assert!(context_admissible(virgl, &caps, 0, 0), "default context on a device without CONTEXT_INIT");
    assert!(context_admissible(init, &caps, 0, 0));
    assert!(!context_admissible(0, &caps, 0, 0), "no 3D, no context");
    assert!(context_admissible(init, &caps, 2, 4));
    assert!(!context_admissible(virgl, &caps, 2, 0), "a named capset needs CONTEXT_INIT");
    assert!(!context_admissible(init, &caps, 4, 0), "unlisted capset");
    assert!(!context_admissible(init, &caps, 2, 65));
}
