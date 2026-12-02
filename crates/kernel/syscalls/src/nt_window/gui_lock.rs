//! GUI entry table lock.
use super::{GuiEntry, GuiLockClass};
use alloc::vec::Vec;
use sync::Spinlock;

/// The GUI entry table. Every release republishes the native key routing
/// decision, so the decision has one writer and is never stale against it.
pub(super) struct Gui(Spinlock<Vec<GuiEntry>, GuiLockClass>);
pub(super) struct GuiGuard<'a>(sync::Guard<'a, Vec<GuiEntry>, GuiLockClass>);
impl Gui {
    /// # C: O(1) # Lk: GUI
    pub(super) fn lock(&self) -> GuiGuard<'_> { GuiGuard(self.0.lock()) }
}
impl core::ops::Deref for GuiGuard<'_> { type Target = Vec<GuiEntry>; fn deref(&self) -> &Vec<GuiEntry> { &self.0 } }
impl core::ops::DerefMut for GuiGuard<'_> { fn deref_mut(&mut self) -> &mut Vec<GuiEntry> { &mut self.0 } }
impl Drop for GuiGuard<'_> { fn drop(&mut self) { super::native_input::publish(&self.0); } }
pub(super) static GUI: Gui = Gui(Spinlock::new(Vec::new()));
