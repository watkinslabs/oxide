//! Per-thread active keyboard layout, and the dead-key accent a thread's last
//! translation left held.
//!
//! A thread that never activated a layout reports the layout the display has
//! in effect, or with no display layout the one derived from the default user
//! locale, with the locale in both halves of the handle.

use alloc::vec::Vec;
use super::{WindowManager, WindowId};

/// Default user locale: the layout every thread starts on.
pub const DEFAULT_LOCALE: u32 = 0x0409;
/// Characters in a layout name, including the terminator.
pub const KL_NAMELENGTH: usize = 9;
const HKL_PREV: u64 = 0;
const HKL_NEXT: u64 = 1;
const LANG_INVARIANT: u32 = 0x7f;
const SUBLANG_DEFAULT: u32 = 0x01;
/// Language id that names no locale, which a layout handle may carry.
const INVARIANT_LANGID: u32 = (SUBLANG_DEFAULT << 10) | LANG_INVARIANT;
const WM_INPUTLANGCHANGE: u32 = 0x0051;

/// Layout handle derived from one locale. # C: O(1)
pub const fn locale_layout(locale: u32) -> u64 { ((locale << 16) | (locale & 0xffff)) as u64 }

/// High-word bits that mark a layout id rather than a language.
const LAYOUT_ID: u32 = 0xf000;

/// Layout name: the eight hexadecimal digits of the layout's language, or of
/// the whole handle when its high word is a layout id. # C: O(1)
pub fn layout_name(layout: u64) -> Vec<u16> {
    let id = layout as u32;
    let id = if (id >> 16) & LAYOUT_ID == 0 { id >> 16 } else { id };
    let mut name = Vec::new();
    for shift in (0..8).rev() {
        let digit = (id >> (shift * 4)) & 0xf;
        name.push(if digit < 10 { b'0' as u16 + digit as u16 } else { b'A' as u16 + (digit - 10) as u16 });
    }
    name
}

/// Why a layout activation was refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LayoutError {
    /// Relative activation, and changing the user locale, are not layouts this
    /// owner can select.
    NotImplemented,
}

/// Decide one activation. Answers the layout to install; a request naming a
/// locale other than the user's, or a relative step, is refused. # C: O(1)
pub fn activate_layout(layout: u64, locale: u32) -> Result<u64, LayoutError> {
    if layout == HKL_NEXT || layout == HKL_PREV { return Err(LayoutError::NotImplemented); }
    let low = layout as u32 & 0xffff;
    if low != INVARIANT_LANGID && low != locale { return Err(LayoutError::NotImplemented); }
    Ok(layout)
}

impl WindowManager {
    /// Active layout of one thread, `default` when it activated none.
    /// # C: O(N_layouts)
    pub fn keyboard_layout_or(&self, tid: u64, default: u64) -> u64 {
        self.layouts.iter().find(|(owner, _)| *owner == tid).map_or(default, |(_, layout)| *layout)
    }

    /// Active layout of one thread on a desktop with no display layout.
    /// # C: O(N_layouts)
    pub fn keyboard_layout(&self, tid: u64) -> u64 { self.keyboard_layout_or(tid, locale_layout(DEFAULT_LOCALE)) }

    /// `activate_keyboard_layout_or` on a desktop with no display layout.
    /// # C: O(N_layouts + N_windows)
    pub fn activate_keyboard_layout(&mut self, tid: u64, layout: u64) -> Result<u64, LayoutError> {
        self.activate_keyboard_layout_or(tid, layout, locale_layout(DEFAULT_LOCALE))
    }

    /// Install one thread's layout and answer the previous one. A thread that
    /// had none reports `default`, the layout it was typing with. The focused
    /// window of the calling thread is told with WM_INPUTLANGCHANGE when the
    /// layout actually changes. # C: O(N_layouts + N_windows)
    pub fn activate_keyboard_layout_or(&mut self, tid: u64, layout: u64, default: u64) -> Result<u64, LayoutError> {
        let installed = activate_layout(layout, DEFAULT_LOCALE)?;
        let stored = self.layouts.iter().position(|(owner, _)| *owner == tid);
        let previous = stored.map(|index| self.layouts[index].1);
        if previous != Some(installed) {
            if let Some(index) = stored { self.layouts[index].1 = installed; }
            else {
                if self.layouts.try_reserve(1).is_err() { return Err(LayoutError::NotImplemented); }
                self.layouts.push((tid, installed));
            }
            self.notify_layout_change(tid, installed);
        }
        Ok(previous.unwrap_or(default))
    }

    /// Record a thread's layout as a WM_INPUTLANGCHANGE reports it, with no
    /// activation and no notice. # C: O(N_layouts)
    pub fn record_keyboard_layout(&mut self, tid: u64, layout: u64) {
        match self.layouts.iter_mut().find(|(owner, _)| *owner == tid) {
            Some(slot) => slot.1 = layout,
            None => { if self.layouts.try_reserve(1).is_ok() { self.layouts.push((tid, layout)); } }
        }
    }

    /// # C: O(N_windows + N_queues)
    fn notify_layout_change(&mut self, tid: u64, layout: u64) {
        let Some(focus) = self.focus_window().filter(|id| self.get(*id).is_some_and(|record| record.owner_tid == tid)) else { return; };
        let message = super::WinMessage { hwnd: Some(focus), message: WM_INPUTLANGCHANGE, wparam: 0, lparam: layout as i64 };
        let _ = self.post_to_window(focus, message);
    }

    /// Layouts the desktop offers: the locale layout, the display's layouts
    /// in keymap order, then any other a thread activated. # C: O(N_layouts)
    pub fn keyboard_layout_list_with(&self, display: &[u64]) -> Vec<u64> {
        let mut list = alloc::vec![locale_layout(DEFAULT_LOCALE)];
        for layout in display.iter().chain(self.layouts.iter().map(|(_, layout)| layout)) { if !list.contains(layout) { list.push(*layout); } }
        list
    }

    /// Layouts on a desktop with no display layout. # C: O(N_layouts)
    pub fn keyboard_layout_list(&self) -> Vec<u64> { self.keyboard_layout_list_with(&[]) }

    /// The accent a thread's last dead key left held, released to the caller:
    /// the translation that reads it puts back whatever it leaves held.
    /// # C: O(N_held)
    pub fn take_held_accent(&mut self, tid: u64) -> u16 {
        let Some(index) = self.held_accents.iter().position(|(owner, _)| *owner == tid) else { return 0; };
        self.held_accents.swap_remove(index).1
    }

    /// Hold one accent for a thread; zero holds none. # C: O(N_held)
    pub fn hold_accent(&mut self, tid: u64, accent: u16) {
        self.held_accents.retain(|(owner, _)| *owner != tid);
        if accent != 0 && self.held_accents.try_reserve(1).is_ok() { self.held_accents.push((tid, accent)); }
    }

    /// # C: O(N_windows)
    fn focus_window(&self) -> Option<WindowId> { self.focus }
}

#[cfg(test)]
#[path = "tests/kbd_state.rs"]
mod tests;
