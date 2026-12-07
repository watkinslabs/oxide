use alloc::{sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicU32, Ordering};
use sync::{Spinlock, TaskList as DriverLockClass};

use crate::{crtc, dumb, node, DrmDriver};
use crate::uapi::*;

static CARDS: Spinlock<Vec<Option<Arc<dyn DrmDriver>>>, DriverLockClass> = Spinlock::new(Vec::new());
static NEXT_HANDLE: AtomicU32 = AtomicU32::new(1);

pub fn register(driver: Arc<dyn DrmDriver>) -> u32 {
    register_with_parent(driver, None)
}

pub fn register_with_parent(
    driver: Arc<dyn DrmDriver>,
    parent: Option<&Arc<drv::Device>>,
) -> u32 {
    let supports_render = driver.supports_render_node();
    let mut driver = Some(driver);
    let card_id = {
        let mut g = CARDS.lock();
        if let Some(idx) = g.iter().position(|slot| slot.is_none()) {
            g[idx] = Some(driver.take().expect("DRM driver consumed once"));
            idx as u32
        } else {
            g.push(Some(driver.take().expect("DRM driver consumed once")));
            (g.len() - 1) as u32
        }
    };
    if !node::register_with_render(card_id, parent, supports_render) {
        let mut g = CARDS.lock();
        if let Some(slot) = g.get_mut(card_id as usize) {
            *slot = None;
        }
        while matches!(g.last(), Some(None)) {
            g.pop();
        }
        return u32::MAX;
    }
    card_id
}

pub fn card(card_id: u32) -> Option<Arc<dyn DrmDriver>> {
    CARDS.lock().get(card_id as usize).and_then(|slot| slot.as_ref().cloned())
}

pub fn primary_card() -> Option<Arc<dyn DrmDriver>> {
    CARDS.lock().iter().find_map(|slot| slot.as_ref().cloned())
}

/// Return the primary display's measured system density for Win32 clients.
/// The DRM driver owns display geometry; callers must not maintain a second
/// resolution or physical-size table. # C: O(1)
pub fn primary_system_dpi() -> u32 {
    let Some(card) = primary_card() else { return crate::DEFAULT_SCREEN_DPI; };
    let mode = card.mode_for(0);
    let Some(info) = card.connector_info(0) else { return crate::DEFAULT_SCREEN_DPI; };
    crate::dpi_from_geometry(mode.hdisplay as u32, mode.vdisplay as u32, info.mm_width, info.mm_height)
}

/// The primary display adapter's locally unique identifier. Adapter identity
/// belongs to the card registry; callers must not mint a second one. The value
/// is zero when no card is registered. # C: O(N_cards)
pub fn primary_adapter_luid() -> u64 {
    CARDS.lock().iter().position(|slot| slot.is_some()).map_or(0, |index| index as u64 + 1)
}

/// Return the primary display's vertical refresh in whole hertz, or zero when
/// no card names one. The DRM driver owns the mode; callers must not keep a
/// second frequency table. # C: O(1)
pub fn primary_refresh_hz() -> u32 {
    primary_card().map(|card| card.mode_for(0).vrefresh).unwrap_or(0)
}

pub fn cards() -> Vec<Arc<dyn DrmDriver>> {
    CARDS.lock().iter().filter_map(|slot| slot.as_ref().cloned()).collect()
}

pub fn unregister(card_id: u32) -> bool {
    let mut g = CARDS.lock();
    let idx = card_id as usize;
    let Some(driver) = g.get_mut(idx).and_then(Option::take) else { return false };
    while matches!(g.last(), Some(None)) {
        g.pop();
    }
    drop(g);
    crtc::clear_card_state(card_id);
    crate::kms_ext::clear_cursor_state(card_id, Some(&driver));
    dumb::clear_card_state(card_id, Some(&driver));
    node::unregister(card_id);
    true
}

pub fn card_count() -> usize {
    CARDS.lock().iter().filter(|slot| slot.is_some()).count()
}

pub fn alloc_handle() -> u32 {
    NEXT_HANDLE.fetch_add(1, Ordering::AcqRel)
}

/// Colour depth of a scanout format — the value a driver reports as its
/// preferred depth. It is the number of colour bits, not the pixel's size:
/// XRGB8888 is 32 bits per pixel carrying a depth of 24, because its fourth
/// byte is padding rather than colour. A format we do not scan out has no
/// preferred depth to report. # C: O(1)
pub fn format_depth(fourcc: u32) -> u32 {
    match fourcc {
        DRM_FORMAT_XRGB8888 => 24,
        DRM_FORMAT_ARGB8888 => 32,
        _ => 0,
    }
}

pub fn default_cap(cap: u64) -> u64 {
    match cap {
        DRM_CAP_DUMB_BUFFER => 1,
        // The vblank core answers both for every modeset device: WAIT_VBLANK
        // accepts the high-crtc pipe bits, and vblank/flip events carry crtc_id.
        DRM_CAP_VBLANK_HIGH_CRTC => 1,
        // The preferred depth is the DRIVER's, and a driver that names none
        // reports zero — it is a depth (24 for XRGB8888), never a bit count.
        DRM_CAP_DUMB_PREFERRED_DEPTH => 0,
        DRM_CAP_DUMB_PREFER_SHADOW => 0,
        // Every GEM device imports and exports dma-bufs.
        DRM_CAP_PRIME => DRM_PRIME_CAP_IMPORT | DRM_PRIME_CAP_EXPORT,
        DRM_CAP_TIMESTAMP_MONOTONIC => 1,
        DRM_CAP_ASYNC_PAGE_FLIP => 0,
        // 64x64 is what the core answers for EVERY device that does not name a
        // cursor size of its own — including devices with no cursor plane at
        // all. It is not a claim of hardware support: a display server sizes
        // its cursor buffer object from these two numbers before it discovers
        // whether the cursor ioctls work, and a zero pair makes it ask for a
        // 0x0 buffer, which the dumb-buffer ABI rejects.
        DRM_CAP_CURSOR_WIDTH => 64,
        DRM_CAP_CURSOR_HEIGHT => 64,
        DRM_CAP_ADDFB2_MODIFIERS => 0,
        DRM_CAP_PAGE_FLIP_TARGET => 0,
        DRM_CAP_CRTC_IN_VBLANK_EVENT => 1,
        DRM_CAP_SYNCOBJ => 0,
        DRM_CAP_SYNCOBJ_TIMELINE => 0,
        _ => 0,
    }
}

pub fn advertised_cap(cap: u64, val: u64) -> u64 {
    match cap {
        DRM_CAP_PRIME => DRM_PRIME_CAP_IMPORT | DRM_PRIME_CAP_EXPORT,
        DRM_CAP_VBLANK_HIGH_CRTC | DRM_CAP_CRTC_IN_VBLANK_EVENT => 1,
        DRM_CAP_ASYNC_PAGE_FLIP
        | DRM_CAP_ADDFB2_MODIFIERS
        | DRM_CAP_PAGE_FLIP_TARGET => 0,
        _ => val,
    }
}

pub fn is_master_only(req: u64) -> bool {
    matches!(req,
        DRM_IOCTL_MODE_SETCRTC | DRM_IOCTL_MODE_PAGE_FLIP
        | DRM_IOCTL_MODE_ATOMIC | DRM_IOCTL_SET_MASTER | DRM_IOCTL_DROP_MASTER
        | DRM_IOCTL_MODE_SETPLANE | DRM_IOCTL_MODE_DIRTYFB
        | DRM_IOCTL_MODE_OBJ_SETPROPERTY | DRM_IOCTL_MODE_SETPROPERTY
        | DRM_IOCTL_MODE_CURSOR | DRM_IOCTL_MODE_CURSOR2
    )
}

#[cfg(test)]
pub(crate) fn clear_cards_for_tests() {
    CARDS.lock().clear();
}
