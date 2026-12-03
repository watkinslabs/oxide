//! The display's copy of a top level's icons (`31gd§Icons`). A display driver
//! is handed the large and the small icon when an icon is installed on a top
//! level and when a top level is first shown; each is resolved through the
//! window's own icon, its WM_GETICON answer, then its class icon, the large
//! one finally the stock window logo. Their colour and mask bitmaps are read
//! back as ARGB images and published as one Icon record. A child window
//! publishes nothing and the display holds no icons for it. The source
//! order is `icon_choice`'s.
use alloc::vec::Vec;
use ipc::win32_window::def_proc::effects::{IMAGE_ICON, LR_DEFAULTSIZE, LR_SHARED};
use ipc::win32_window::def_proc::uapi::WM_GETICON;
use ipc::win32_window::{GCLP_HICON, ICON_BIG, ICON_SMALL, WindowId};
use super::icon_choice;
use syscall::nt_compositor::icon::{self, Image};
use super::owner::{with_state, with_state_mut};

/// The stock window-logo icon's integer resource name.
const IDI_WINLOGO: u64 = 32517;
/// A class long read at pointer width.
const CLASS_LONG_PTR: usize = 8;

/// After WM_SETICON installed an icon: a top level hands the display its
/// icons, a child records that the display holds none.
/// # C: O(N_windows) plus the sends, callbacks and readback; # Sleeps: yes
pub(crate) fn installed_current(hwnd: u64) {
    let Some(id) = super::valid_window(hwnd) else { return; };
    let Some(child) = with_state(|state| state.get(id).map(|record| record.parent.is_some())).flatten() else { return; };
    let _ = with_state_mut(|state| state.set_icons_published(id, !child));
    if !child { publish(hwnd, id); }
}

/// A top level was shown: the first showing hands the display its icons.
/// # C: O(N_windows) plus the sends, callbacks and readback; # Sleeps: yes
pub(crate) fn shown_current(hwnd: u64) {
    let Some(id) = super::valid_window(hwnd) else { return; };
    let claimed = with_state_mut(|state| state.get(id).is_some_and(|record| record.parent.is_none() && record.is_visible())
        && state.claim_icon_publication(id)).unwrap_or(false);
    if claimed { publish(hwnd, id); }
}

/// Resolve, read back and publish both icons. # Sleeps: yes
fn publish(hwnd: u64, id: WindowId) {
    let Some(icons) = with_state(|state| state.window_icons(id)) else { return; };
    let small = if icons.small2 != 0 { icons.small2 } else { icons.small };
    let Some(big) = image(resolve(hwnd, id, ICON_BIG, icons.big)) else { return; };
    let small = image(resolve(hwnd, id, ICON_SMALL, small));
    let Ok(payload) = icon::encode(&icon::window_images(big, small)) else { return; };
    let _ = super::bridge::publish_icon_current(hwnd, payload);
}

/// The icon one kind resolves to, or 0. # C: O(N_windows) plus the send; # Sleeps: yes
fn resolve(hwnd: u64, id: WindowId, kind: u64, icon: u64) -> u64 {
    icon_choice::resolve(kind, icon, |icon| icon != 0 && super::user_input::icon_info_for_current(icon).is_some(),
        || super::send::send_current(hwnd, WM_GETICON, kind, 0).unwrap_or(0),
        || with_state(|state| state.class_long(id, GCLP_HICON, CLASS_LONG_PTR).unwrap_or(0)).unwrap_or(0),
        || super::user_input::load_image_for_current(0, IDI_WINLOGO, IMAGE_ICON, (0, 0), LR_SHARED | LR_DEFAULTSIZE))
}

/// One icon's ARGB image; a monochrome icon, which has no colour bitmap, or
/// one larger than the wire carries, has none. # C: O(width*height)
fn image(icon: u64) -> Option<Image> {
    let info = super::user_input::icon_info_for_current(icon)?;
    let (color, mask) = (u32::try_from(info.color).ok()?, u32::try_from(info.mask).ok()?);
    if color == 0 { return None; }
    let (width, height, argb): (u32, u32, Vec<u32>) = crate::nt_gdi::with_gdi(|gdi| gdi.icon_argb(color, mask)).ok()?;
    (width <= icon::MAX_DIMENSION && height <= icon::MAX_DIMENSION).then_some(Image { width, height, argb })
}
