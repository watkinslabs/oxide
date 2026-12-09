//! Style-bit edits and the two calls whose whole contract is one such edit.
use super::*;

impl WindowManager {
    /// Set and clear style bits in one step, answering the previous style.
    /// The set wins over the clear where a bit appears in both.
    /// # C: O(N_windows)
    pub fn set_style_bits(&mut self, id: WindowId, set: u32, clear: u32) -> Result<u32, WindowError> {
        let entry = self.windows.iter_mut().find(|(window, _)| *window == id).ok_or(WindowError::NoSuchWindow)?;
        let old = entry.1.record.style;
        entry.1.record.style = (old & !clear) | set;
        Ok(old)
    }

    /// Set and clear extended-style bits, answering the previous value.
    /// # C: O(N_windows)
    pub fn set_ex_style_bits(&mut self, id: WindowId, set: u32, clear: u32) -> Result<u32, WindowError> {
        let entry = self.windows.iter_mut().find(|(window, _)| *window == id).ok_or(WindowError::NoSuchWindow)?;
        let old = entry.1.record.ex_style;
        entry.1.record.ex_style = (old & !clear) | set;
        Ok(old)
    }

    /// AlterWindowStyle: apply `style` through `mask`, restricted to the bits
    /// this call is allowed to reach. Answers whether the window exists, which
    /// is what the call reports. # C: O(N_windows)
    pub fn alter_style(&mut self, id: WindowId, mask: u32, style: u32) -> Result<bool, WindowError> {
        let mask = mask & (WS_TABSTOP | WS_VSCROLL | WS_HSCROLL | ALTERABLE_LOW_STYLE);
        self.set_style_bits(id, style & mask, mask & !style)?;
        Ok(true)
    }

    /// EnableWindow: toggle WS_DISABLED and report what the transition owes.
    /// # C: O(N_windows)
    pub fn enable_window(&mut self, id: WindowId, enable: bool) -> Result<EnableOutcome, WindowError> {
        let old = if enable { self.set_style_bits(id, 0, WS_DISABLED)? } else { self.set_style_bits(id, WS_DISABLED, 0)? };
        let previously_disabled = old & WS_DISABLED != 0;
        let changed = previously_disabled == enable;
        // The caller clears the focus through SetFocus(0), which sends.
        let clear_focus = changed && !enable && self.focused() == Some(id);
        Ok(EnableOutcome { previously_disabled, changed, clear_focus })
    }

    /// SetWindowLong(GWL_STYLE / GWL_EXSTYLE) commit of an already-fixed
    /// value (`style_long_value` / `ex_style_long_value`), answering the
    /// previous one. A new style refits WS_EX_WINDOWEDGE. # C: O(N_windows)
    pub fn commit_style_long(&mut self, id: WindowId, ex: bool, value: u32) -> Result<u32, WindowError> {
        let record = &mut self.windows.iter_mut().find(|(window, _)| *window == id).ok_or(WindowError::NoSuchWindow)?.1.record;
        if ex { let old = record.ex_style; record.ex_style = value; return Ok(old); }
        let old = record.style;
        record.style = value;
        record.ex_style = fix_ex_style(value, record.ex_style);
        Ok(old)
    }

    /// Whether a window accepts input. # C: O(N_windows)
    pub fn is_enabled(&self, id: WindowId) -> bool {
        self.get(id).is_some_and(|record| record.style & WS_DISABLED == 0)
    }
}

/// WS_EX_WINDOWEDGE follows the frame: on for a modal-dialog frame, or a
/// dialog/thick frame without a static edge; off otherwise. # C: O(1)
pub const fn fix_ex_style(style: u32, ex_style: u32) -> u32 {
    if ex_style & WS_EX_DLGMODALFRAME != 0 || (ex_style & WS_EX_STATICEDGE == 0 && style & (WS_DLGFRAME | WS_THICKFRAME) != 0) {
        ex_style | WS_EX_WINDOWEDGE
    } else { ex_style & !WS_EX_WINDOWEDGE }
}

/// Styles a new window's record holds, from the creation's `style` and its
/// already fitted `ex_style` (`fix_ex_style`, which the CREATESTRUCT carries):
/// WS_VISIBLE waits for the creation show; a window that is not a child clips
/// its siblings, and one that is not a popup either has a caption; a top-level
/// dialog or thick frame keeps its window edge. # C: O(1)
pub const fn creation_record_styles(style: u32, ex_style: u32) -> (u32, u32) {
    let mut style = style & !WS_VISIBLE;
    if style & (WS_CHILD | WS_POPUP) != WS_CHILD {
        style |= WS_CLIPSIBLINGS;
        if style & WS_POPUP == 0 { style |= WS_CAPTION; }
    }
    let edge = style & (WS_DLGFRAME | WS_THICKFRAME) != 0 && style & (WS_CHILD | WS_POPUP) == 0;
    (style, if edge { ex_style | WS_EX_WINDOWEDGE } else { ex_style })
}

/// GWL_STYLE value stored after WM_STYLECHANGING: a top-level window keeps
/// WS_CLIPSIBLINGS and a minimized one keeps WS_MINIMIZE. # C: O(1)
pub const fn style_long_value(requested: u32, current: u32, top_level: bool) -> u32 {
    let value = if top_level { requested | WS_CLIPSIBLINGS } else { requested };
    value | (current & WS_MINIMIZE)
}

/// GWL_EXSTYLE value stored after WM_STYLECHANGING: WS_EX_TOPMOST changes only
/// through the z-order, and the window edge follows the frame. # C: O(1)
pub const fn ex_style_long_value(requested: u32, current_ex: u32, style: u32) -> u32 {
    fix_ex_style(style, (requested & !WS_EX_TOPMOST) | (current_ex & WS_EX_TOPMOST))
}

/// Low style bits AlterWindowStyle may reach beyond the three named ones.
const ALTERABLE_LOW_STYLE: u32 = 0x0000_023f;
