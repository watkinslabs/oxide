//! Records the default procedure's effects build or read, and the decisions
//! inside an effect that need a record from the caller's memory.
use super::super::styles::{WS_CAPTION, WS_HSCROLL, WS_THICKFRAME, WS_VSCROLL};
use super::super::{SWP_FRAMECHANGED, SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOSIZE, SWP_NOZORDER};

/// `HELPINFO` on the 64-bit ABI.
pub const HELPINFO_BYTES: usize = 40;
pub const HELPINFO_WINDOW: i32 = 1;
pub const HELPINFO_MENUITEM: i32 = 2;

/// What WM_KEYF1 tells WM_HELP: the window, or the active menu's item.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct HelpInfo { pub context_type: i32, pub ctrl_id: i32, pub item: u64, pub context_id: u64, pub mouse: (i32, i32) }

impl HelpInfo {
    /// # C: O(1)
    pub fn encode(&self) -> [u8; HELPINFO_BYTES] {
        let mut bytes = [0u8; HELPINFO_BYTES];
        bytes[0..4].copy_from_slice(&(HELPINFO_BYTES as u32).to_le_bytes());
        bytes[4..8].copy_from_slice(&self.context_type.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.ctrl_id.to_le_bytes());
        bytes[16..24].copy_from_slice(&self.item.to_le_bytes());
        bytes[24..32].copy_from_slice(&self.context_id.to_le_bytes());
        bytes[32..36].copy_from_slice(&self.mouse.0.to_le_bytes());
        bytes[36..40].copy_from_slice(&self.mouse.1.to_le_bytes());
        bytes
    }
}

/// `STYLESTRUCT`: the old style, then the new one.
pub const STYLESTRUCT_BYTES: usize = 8;
const SWP_NOCLIENTSIZE: u32 = 0x0800;
const SWP_NOCLIENTMOVE: u32 = 0x1000;
/// The SetWindowPos flags a layered window's frame recalculation uses.
pub const LAYERED_FRAME_FLAGS: u32 = SWP_FRAMECHANGED | SWP_NOACTIVATE | SWP_NOZORDER | SWP_NOSIZE | SWP_NOMOVE
    | SWP_NOCLIENTSIZE | SWP_NOCLIENTMOVE;

/// A layered window's frame is recomputed when its caption, sizing border or
/// scroll bars change. # C: O(1)
pub const fn layered_frame_changed(old: u32, new: u32) -> bool { (old ^ new) & (WS_CAPTION | WS_THICKFRAME | WS_VSCROLL | WS_HSCROLL) != 0 }

/// The image callbacks' kind and flags.
pub const IMAGE_ICON: u32 = 1;
pub const LR_DEFAULTSIZE: u32 = 0x0040;
pub const LR_SHARED: u32 = 0x8000;
/// The stock application icon's integer resource name.
pub const IDI_APPLICATION: u64 = 32512;
/// WM_QUERYDRAGICON tries these integer icon resources of the instance in turn.
pub const DRAG_ICON_RESOURCES: core::ops::Range<u64> = 1..64;
/// `SM_CXSMICON` / `SM_CYSMICON`: a derived small icon's size.
pub const SM_CXSMICON: u32 = 49;
pub const SM_CYSMICON: u32 = 50;

/// The load-image callback's argument record. # C: O(1)
pub fn load_image_params(instance: u64, name: u64, kind: u32, size: (i32, i32), flags: u32) -> [u8; 32] {
    let mut bytes = [0u8; 32];
    bytes[0..8].copy_from_slice(&instance.to_le_bytes());
    bytes[8..16].copy_from_slice(&name.to_le_bytes());
    bytes[16..20].copy_from_slice(&kind.to_le_bytes());
    bytes[20..24].copy_from_slice(&size.0.to_le_bytes());
    bytes[24..28].copy_from_slice(&size.1.to_le_bytes());
    bytes[28..32].copy_from_slice(&flags.to_le_bytes());
    bytes
}

/// The copy-image callback's argument record. # C: O(1)
pub fn copy_image_params(handle: u64, kind: u32, size: (i32, i32), flags: u32) -> [u8; 24] {
    let mut bytes = [0u8; 24];
    bytes[0..8].copy_from_slice(&handle.to_le_bytes());
    bytes[8..12].copy_from_slice(&kind.to_le_bytes());
    bytes[12..16].copy_from_slice(&size.0.to_le_bytes());
    bytes[16..20].copy_from_slice(&size.1.to_le_bytes());
    bytes[20..24].copy_from_slice(&flags.to_le_bytes());
    bytes
}

/// A system menu's close item permits a double click to close: present and
/// neither disabled nor grayed. `state` is GetMenuState's answer. # C: O(1)
pub const fn close_item_enabled(state: u32) -> bool {
    const MF_GRAYED: u32 = 0x0001;
    const MF_DISABLED: u32 = 0x0002;
    state != u32::MAX && state & (MF_DISABLED | MF_GRAYED) == 0
}

/// A top-level WM_CONTEXTMENU opens the system menu over the caption or the
/// system-menu box only. # C: O(1)
pub const fn context_opens_system_menu(hit: i64) -> bool {
    hit == super::super::hardware::HTCAPTION as i64 || hit == super::super::nonclient_menu::HTSYSMENU as i64
}

/// The message range a nonclient right press waits over for its release.
pub const NC_RIGHT_PRESS_FILTER: (u32, u32) = (super::super::hardware::WM_MOUSEMOVE, super::super::hardware::WM_MOUSELAST);

/// How a nonclient right press's wait ends.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RightPressEnd {
    /// The right button came up over `hit`, at this screen point.
    Released { hit: i64, point: (i32, i32) },
    /// The wait retrieved WM_QUIT; the press's own hit stands.
    Quit { point: (i32, i32) },
    /// The wait was interrupted before any release: nothing is sent.
    Interrupted,
}

/// Whether one retrieved message ends a nonclient right press's wait.
/// # C: O(1)
pub const fn right_press_released(message: u32) -> bool { message == super::super::WM_RBUTTONUP }

/// The WM_CONTEXTMENU screen point a nonclient right press over `press_hit`
/// ends in, if any: the release must still be over the caption or the
/// system-menu box; a quit keeps the press's own hit. # C: O(1)
pub const fn right_press_context(press_hit: i64, end: RightPressEnd) -> Option<(i32, i32)> {
    match end {
        RightPressEnd::Released { hit, point } => if context_opens_system_menu(hit) { Some(point) } else { None },
        RightPressEnd::Quit { point } => if context_opens_system_menu(press_hit) { Some(point) } else { None },
        RightPressEnd::Interrupted => None,
    }
}
