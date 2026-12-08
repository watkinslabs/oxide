//! Class-long get/set over the canonical class record: the negative WNDCLASSEX
//! offsets name one field each, non-negative offsets index the class extra
//! bytes. Ordering and the values a caller may not change mirror Win32.
use super::{LongPtrError, WindowId, WindowManager, MAX_CLASS_EXTRA};

pub const GCLP_MENUNAME: i32 = -8;
pub const GCL_MENUNAME: i32 = GCLP_MENUNAME;
pub const GCLP_HBRBACKGROUND: i32 = -10;
pub const GCLP_HCURSOR: i32 = -12;
pub const GCLP_HICON: i32 = -14;
pub const GCLP_HMODULE: i32 = -16;
pub const GCL_CBWNDEXTRA: i32 = -18;
pub const GCL_CBCLSEXTRA: i32 = -20;
pub const GCLP_WNDPROC: i32 = -24;
pub const GCL_STYLE: i32 = -26;
pub const GCW_ATOM: i32 = -32;
pub const GCLP_HICONSM: i32 = -34;

/// Widths a class long accepts; anything else is a caller defect. # C: O(1)
pub const fn valid_width(width: usize) -> bool { matches!(width, 2 | 4 | 8) }

impl WindowManager {
    /// Read one class long of the class a window carries, reporting the menu
    /// name of the caller's own width. # C: O(N_windows + N_classes)
    pub fn class_long(&self, window: WindowId, offset: i32, width: usize) -> Result<u64, LongPtrError> {
        self.class_long_for(window, offset, width)
    }
    /// Read one class long. GCLP_MENUNAME answers the one opaque client
    /// menu-name handle whatever the caller's character width: the ANSI half
    /// of a client's own record is the client's to derive.
    /// # C: O(N_windows + N_classes)
    pub fn class_long_for(&self, window: WindowId, offset: i32, width: usize) -> Result<u64, LongPtrError> {
        self.class_long_as(window, offset, width, false)
    }
    /// Read one class long as a caller of one flavour: GCLP_WNDPROC answers
    /// that flavour of the class procedure. # C: O(N_windows + N_classes)
    pub fn class_long_as(&self, window: WindowId, offset: i32, width: usize, ansi: bool) -> Result<u64, LongPtrError> {
        if !valid_width(width) { return Err(LongPtrError::InvalidSize); }
        let class = self.window_class(window).ok_or(LongPtrError::InvalidWindow)?;
        let value = match offset {
            GCW_ATOM => class.info_atom as u64,
            GCL_STYLE => class.style as u64,
            GCL_CBWNDEXTRA => class.cb_wnd_extra as u64,
            GCL_CBCLSEXTRA => class.extra.len() as u64,
            GCLP_HMODULE => class.module,
            GCLP_HBRBACKGROUND => class.background,
            GCLP_HCURSOR => class.cursor,
            GCLP_HICON => class.icon,
            GCLP_HICONSM => class.reported_icon_sm(),
            GCLP_WNDPROC => self.get_winproc(class.wndproc, ansi),
            GCLP_MENUNAME => class.menu_name,
            _ => return class.extra.read(offset, width, false),
        };
        Ok(truncate(value, width))
    }
    /// Replace one class long and answer its previous value. # C: O(N_windows + N_classes)
    pub fn set_class_long(&mut self, window: WindowId, offset: i32, value: u64, width: usize) -> Result<u64, LongPtrError> {
        self.set_class_long_as(window, offset, value, width, false)
    }
    /// Replace one class long as a caller of one flavour. GCLP_WNDPROC stores
    /// the procedure's handle, takes the caller's flavour as the class's, and
    /// answers the previous procedure in that flavour. # C: O(N_windows + N_classes + N_winprocs)
    pub fn set_class_long_as(&mut self, window: WindowId, offset: i32, value: u64, width: usize, ansi: bool) -> Result<u64, LongPtrError> {
        if !valid_width(width) { return Err(LongPtrError::InvalidSize); }
        self.class_writable(window)?;
        if offset == GCLP_WNDPROC {
            if self.window_class(window).is_none() { return Err(LongPtrError::InvalidWindow); }
            let handle = self.alloc_winproc(value, ansi);
            let class = self.window_class_mut(window).ok_or(LongPtrError::InvalidWindow)?;
            let previous = core::mem::replace(&mut class.wndproc, handle);
            class.unicode = !ansi;
            return Ok(truncate(self.get_winproc(previous, ansi), width));
        }
        let class = self.window_class_mut(window).ok_or(LongPtrError::InvalidWindow)?;
        let previous = match offset {
            GCLP_HBRBACKGROUND => core::mem::replace(&mut class.background, value),
            GCLP_HCURSOR => core::mem::replace(&mut class.cursor, value),
            GCLP_HICON => core::mem::replace(&mut class.icon, value),
            GCLP_HICONSM => core::mem::replace(&mut class.icon_sm, value),
            GCLP_HMODULE => core::mem::replace(&mut class.module, value),
            GCL_STYLE => core::mem::replace(&mut class.style, value as u32) as u64,
            GCL_CBWNDEXTRA if value > MAX_CLASS_EXTRA as u64 => return Err(LongPtrError::InvalidParameter),
            GCL_CBWNDEXTRA => core::mem::replace(&mut class.cb_wnd_extra, value as u32) as u64,
            // The class extra size is fixed at registration; Win32 rejects the
            // change rather than reallocating storage other windows share.
            GCL_CBCLSEXTRA => return Err(LongPtrError::InvalidSize),
            // A menu name is exchanged as the client's own handle, which the
            // caller frees once it holds the previous one back; the exchange
            // itself is `exchange_class_menu_name`.
            GCLP_MENUNAME => 0,
            _ => return class.extra.write(offset, width, value, false),
        };
        Ok(truncate(previous, width))
    }
    /// Install the caller's menu-name handle on the class a window carries and
    /// hand back the one it replaces, which the caller then frees.
    /// # C: O(N_windows + N_classes)
    pub fn exchange_class_menu_name(&mut self, window: WindowId, menu_name: u64) -> Result<u64, LongPtrError> {
        self.class_writable(window)?;
        let class = self.window_class_mut(window).ok_or(LongPtrError::InvalidWindow)?;
        Ok(core::mem::replace(&mut class.menu_name, menu_name))
    }
    /// A class is written only by its own process: another process's window
    /// names a class this caller may read but not change. # C: O(N_windows)
    fn class_writable(&self, window: WindowId) -> Result<(), LongPtrError> {
        let record = self.get(window).ok_or(LongPtrError::InvalidWindow)?;
        if record.process != 0 && record.process != self.process_key() { return Err(LongPtrError::AccessDenied); }
        Ok(())
    }
    /// After GCLP_HICON or GCLP_HICONSM changed: detach the class's derived
    /// small icon, answering it for the caller to destroy and the large icon
    /// a fresh one is to be derived from (zero when a small icon is
    /// registered or there is no large icon). # C: O(N_windows + N_classes)
    pub fn retire_internal_icon(&mut self, window: WindowId) -> Result<(u64, u64), LongPtrError> {
        self.class_writable(window)?;
        let class = self.window_class_mut(window).ok_or(LongPtrError::InvalidWindow)?;
        let retired = core::mem::replace(&mut class.icon_internal, 0);
        Ok((retired, super::small_icon_source(class.icon, class.icon_sm)))
    }
    /// Install a freshly derived small icon on the class a window carries,
    /// answering whatever it displaced for the caller to destroy.
    /// # C: O(N_windows + N_classes)
    pub fn set_internal_icon(&mut self, window: WindowId, icon: u64) -> Result<u64, LongPtrError> {
        self.class_writable(window)?;
        let class = self.window_class_mut(window).ok_or(LongPtrError::InvalidWindow)?;
        Ok(core::mem::replace(&mut class.icon_internal, icon))
    }
    /// Class cursor of the class a window carries; zero when none. # C: O(N_windows + N_classes)
    pub fn class_cursor(&self, window: WindowId) -> Option<u64> {
        self.window_class(window).map(|class| class.cursor)
    }
}

const fn truncate(value: u64, width: usize) -> u64 {
    match width { 2 => value & 0xffff, 4 => value & 0xffff_ffff, _ => value }
}

#[cfg(test)]
#[path = "tests/class_long.rs"]
mod tests;
#[cfg(test)]
#[path = "tests/class_icon.rs"]
mod icon_tests;
