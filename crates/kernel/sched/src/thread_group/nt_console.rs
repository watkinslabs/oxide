//! A process's console attachment. Attaching takes one console reference
//! for the process; closing its connection or the process ending drops it,
//! and the console's last reference ends the session's host link.

use alloc::sync::Arc;
use crate::nt_object::condrv::ConDrvConsole;
use super::ThreadGroup;

impl ThreadGroup {
    /// Console this process is attached to. # C: O(1)
    pub fn nt_console(&self) -> Option<Arc<ConDrvConsole>> { self.nt_console.lock().clone() }

    /// Attach to `console`; false when already attached. # C: O(1)
    pub fn attach_nt_console(&self, console: Arc<ConDrvConsole>) -> bool {
        let mut slot = self.nt_console.lock();
        if slot.is_some() { return false; }
        *slot = Some(console);
        true
    }

    /// Detach, returning the reference for the caller to drop outside
    /// any lock it holds. # C: O(1)
    pub fn detach_nt_console(&self) -> Option<Arc<ConDrvConsole>> { self.nt_console.lock().take() }
}
