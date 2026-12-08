//! GUI entry table lock.
use super::{GuiEntry, GuiLockClass};
use alloc::{sync::Arc, vec::Vec};
use core::mem::ManuallyDrop;
use sync::Spinlock;

/// The GUI entry table. Every window-state mutation runs under it, so its
/// release is the one point that wakes the thread queues a mutation
/// signalled (`ipc::win32_window::queue_wait`): each signalled queue's own
/// list, after the lock is dropped. Every release also republishes the
/// native key routing decision, so that decision has one writer and is never
/// stale against it.
pub(super) struct Gui(Spinlock<Vec<GuiEntry>, GuiLockClass>);
pub(super) struct GuiGuard<'a>(ManuallyDrop<sync::Guard<'a, Vec<GuiEntry>, GuiLockClass>>);
impl Gui {
    /// # C: O(1) # Lk: GUI
    pub(super) fn lock(&self) -> GuiGuard<'_> { GuiGuard(ManuallyDrop::new(self.0.lock())) }
}
impl core::ops::Deref for GuiGuard<'_> { type Target = Vec<GuiEntry>; fn deref(&self) -> &Vec<GuiEntry> { &self.0 } }
impl core::ops::DerefMut for GuiGuard<'_> { fn deref_mut(&mut self) -> &mut Vec<GuiEntry> { &mut self.0 } }

/// Signal each thread given sent work on its queue, then take the lists of
/// every queue signalled under this hold. # C: O(N_processes + N_queues) # Lk: GUI held
fn signalled(entries: &mut [GuiEntry]) -> Vec<Arc<sched::live::WaitList>> {
    for entry in entries.iter_mut().filter(|entry| entry.sent.has_signalled()) { entry.sent.signal_into(&mut entry.windows.lock()); }
    if !ipc::win32_window::queue_wait::take_pending() { return Vec::new(); }
    let mut lists = Vec::new();
    for entry in entries.iter() { lists.extend(entry.windows.lock().take_signalled()); }
    lists
}

impl Drop for GuiGuard<'_> {
    fn drop(&mut self) {
        super::native_input::publish(&self.0);
        let lists = signalled(&mut self.0);
        // SAFETY: GuiGuard::drop releases the GUI table guard exactly once,
        // here, and never touches the field again.
        unsafe { ManuallyDrop::drop(&mut self.0); }
        for list in lists { list.wake_all(); }
    }
}
pub(super) static GUI: Gui = Gui(Spinlock::new(Vec::new()));
