//! The desktop process (`31fl§6`): which process runs a desktop's window and
//! when the desktop is closed under it.
//!
//! The desktop window exists with the desktop's window state, thread-less;
//! a process whose thread creates a parentless desktop-class window adopts
//! it. Once that owner is the desktop's only attached process, the desktop is
//! closed after a grace period that any new attachment cancels.
use alloc::sync::{Arc, Weak};
use crate::thread_group::ThreadGroup;
use super::{DesktopRoot, NtDesktop};

/// The desktop's window and its desktop-process state, under one lock.
#[derive(Default)]
pub(super) struct DesktopProcess {
    pub(super) root: Option<DesktopRoot>,
    /// The process whose thread adopted the desktop's window.
    owner: Option<Weak<ThreadGroup>>,
    /// Armed close generation; zero when no close is pending.
    close: u64,
    generation: u64,
}

impl NtDesktop {
    /// `owner`'s thread adopted `hwnd`, this desktop's thread-less window:
    /// it is now the desktop process. False when `hwnd` is not the desktop's
    /// window or a process already owns it. # C: O(1)
    pub fn adopt_root(&self, hwnd: u32, owner: &Arc<ThreadGroup>) -> bool {
        let mut process = self.process.lock();
        if !process.root.is_some_and(|root| root.hwnd() == hwnd) { return false; }
        if process.owner.as_ref().is_some_and(|owner| owner.strong_count() != 0) { return false; }
        process.owner = Some(Arc::downgrade(owner));
        true
    }
    /// The process running this desktop's window, while it exists. # C: O(1)
    pub fn root_owner(&self) -> Option<Arc<ThreadGroup>> { self.process.lock().owner.as_ref().and_then(Weak::upgrade) }
    /// A process attached: any pending close is cancelled. # C: O(1)
    pub fn user_joined(&self) { self.process.lock().close = 0; }
    /// A process detached, leaving `remaining` attached, `owner_attached`
    /// saying whether the root owner is one of them. Arms and answers a close
    /// generation when the owner is all that remains and none is pending.
    /// # C: O(1)
    pub fn user_left(&self, remaining: usize, owner_attached: bool) -> Option<u64> {
        let mut process = self.process.lock();
        if remaining != 1 || !owner_attached || process.close != 0 || process.owner.is_none() { return None; }
        process.generation = process.generation.wrapping_add(1).max(1);
        process.close = process.generation;
        Some(process.close)
    }
    /// The grace period of close `generation` ended: true, consuming it, when
    /// no attachment cancelled it. # C: O(1)
    pub fn close_due(&self, generation: u64) -> bool {
        let mut process = self.process.lock();
        if generation == 0 || process.close != generation { return false; }
        process.close = 0; true
    }
}

/// Close decision for one detaching process, taken with no membership lock
/// held: the desktop it left, its root owner's current default desktop, and
/// the count still attached. # C: O(1)
pub fn close_after_detach(desktop: &NtDesktop, left: &Arc<super::NtObject>, leaving: &Arc<ThreadGroup>) -> Option<u64> {
    let owner = desktop.root_owner()?;
    if Arc::ptr_eq(&owner, leaving) { return None; }
    let attached = owner.nt_default_desktop.lock().object().is_some_and(|object| Arc::ptr_eq(&object, left));
    desktop.user_left(desktop.users(), attached)
}

#[cfg(test)]
#[path = "desktop_process_tests.rs"]
mod tests;
