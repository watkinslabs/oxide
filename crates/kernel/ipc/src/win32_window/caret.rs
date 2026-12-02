//! Canonical thread-owned caret state.

use super::WindowId;

use alloc::vec::Vec;

/// Shape a caret inverts with: a white fill, a gray fill (bitmap handle 1),
/// or the queue's private bitmap copy stamped with the commit that created it.
#[derive(Copy,Clone,Debug,Eq,PartialEq)]
pub enum CaretPattern { Solid, Gray, Bitmap { serial: u64 } }

/// XOR value of the white fill an ordinary caret inverts with.
pub const CARET_SOLID_XOR: u32 = 0x00ff_ffff;
/// XOR value of the stock gray brush fill a gray caret inverts with.
pub const CARET_GRAY_XOR: u32 = 0x0080_8080;

/// Private XRGB copy of a caret bitmap, row-major, taken at creation.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CaretImage { pub serial: u64, pub width: i32, pub height: i32, pub pixels: Vec<u32> }

impl CaretPattern {
    /// XOR value at bitmap-origin offset `(x, y)`; a bitmap pattern needs its
    /// matching image and answers none outside it. # C: O(1)
    pub fn xor_at(self, image: Option<&CaretImage>, x: i32, y: i32) -> Option<u32> {
        match self {
            Self::Solid => Some(CARET_SOLID_XOR),
            Self::Gray => Some(CARET_GRAY_XOR),
            Self::Bitmap { serial } => {
                let image = image.filter(|image| image.serial == serial)?;
                if x < 0 || y < 0 || x >= image.width || y >= image.height { return None; }
                image.pixels.get(y as usize * image.width as usize + x as usize).copied()
            }
        }
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct CaretState {
    pub hwnd: Option<WindowId>,
    pub pattern: CaretPattern,
    pub width: i32,
    pub height: i32,
    pub x: i32,
    pub y: i32,
    pub hide_depth: u32,
    pub on: bool,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct CaretTransition {
    pub old_hwnd: Option<WindowId>,
    pub hwnd: Option<WindowId>,
    pub pattern: CaretPattern,
    pub old_visible: bool,
    pub new_visible: bool,
    pub old_rect: (i32, i32, i32, i32),
    pub new_rect: (i32, i32, i32, i32),
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum CaretError { InvalidWindow, WrongThread, NoCaret, NoQueue, InvalidImage }

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct CaretCommit { pub transition: CaretTransition, pub generation: u64 }

impl Default for CaretState { fn default() -> Self { Self::new() } }

impl CaretState {
    pub const fn new() -> Self { Self { hwnd: None, pattern: CaretPattern::Solid, width: 0, height: 0, x: 0, y: 0, hide_depth: 0, on: false } }
    pub const fn visible(self) -> bool { self.hwnd.is_some() && self.hide_depth == 0 && self.on }
    fn rect(self) -> (i32, i32, i32, i32) { (self.x, self.y, self.x.saturating_add(self.width), self.y.saturating_add(self.height)) }
    fn transition(old: Self, new: Self) -> CaretTransition { CaretTransition { old_hwnd: old.hwnd, hwnd: new.hwnd.or(old.hwnd), old_visible: old.visible(), new_visible: new.visible(), old_rect: old.rect(), new_rect: new.rect(), pattern: new.pattern } }
    pub fn create(&mut self, hwnd: WindowId, width: i32, height: i32) -> CaretTransition { self.create_pattern(hwnd,width,height,CaretPattern::Solid) }
    /// Replace geometry and pattern together; retain position only for the same HWND. # C: O(1)
    pub fn create_pattern(&mut self, hwnd: WindowId, width: i32, height: i32, pattern: CaretPattern) -> CaretTransition { let old = *self; let (x, y) = if old.hwnd == Some(hwnd) { (old.x, old.y) } else { (0, 0) }; *self = Self { hwnd: Some(hwnd), pattern, width, height, x, y, hide_depth: 1, on: false }; Self::transition(old, *self) }
    pub fn destroy(&mut self) -> Option<CaretTransition> { if self.hwnd.is_none() { return None; } let old = *self; *self = Self::new(); Some(Self::transition(old, *self)) }
    pub fn set_pos(&mut self, x: i32, y: i32) -> Option<CaretTransition> { if self.hwnd.is_none() { return None; } let old = *self; if old.x != x || old.y != y { self.x = x; self.y = y; self.on = true; } Some(Self::transition(old, *self)) }
    fn matches(&self, hwnd: Option<WindowId>) -> bool { hwnd.map_or(self.hwnd.is_some(), |hwnd| self.hwnd == Some(hwnd)) }
    pub fn show(&mut self, hwnd: Option<WindowId>) -> Option<CaretTransition> { if !self.matches(hwnd) { return None; } let old = *self; self.hide_depth = self.hide_depth.saturating_sub(1); self.on = true; Some(Self::transition(old, *self)) }
    pub fn hide(&mut self, hwnd: Option<WindowId>) -> Option<CaretTransition> { if !self.matches(hwnd) { return None; } let old = *self; self.hide_depth = self.hide_depth.saturating_add(1); self.on = false; Some(Self::transition(old, *self)) }
}

#[path = "caret/owner.rs"]
pub(crate) mod owner;

#[cfg(test)]
#[path = "caret/tests.rs"]
mod tests;
