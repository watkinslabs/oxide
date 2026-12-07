use core::sync::atomic::Ordering;

use crate::Task;

impl Task {
    /// Publish the execution personality at the PE task commit point.
    /// # C: O(1)
    /// A thread entering the Windows personality starts with that ABI's data
    /// selectors (`data_selectors::initial`).
    pub fn set_nt_personality(&self, enabled: bool) {
        self.security.nt_personality.store(enabled, Ordering::Release);
        crate::exit_to_user::assign(self, crate::exit_to_user::work::NT, enabled);
        #[cfg(target_arch = "x86_64")]
        if enabled { crate::data_selectors::start_image(self, true); }
    }

    /// Read the execution personality selected for this task.
    /// # C: O(1)
    pub fn is_nt_personality(&self) -> bool {
        self.security.nt_personality.load(Ordering::Acquire)
    }

    /// Publish the PEB address created by the NT PE environment builder. # C: O(1)
    pub fn set_nt_peb(&self, peb: u64) { self.core.nt_peb.store(peb, Ordering::Release); }

    /// Read the task-owned PEB address for native process queries. # C: O(1)
    pub fn nt_peb(&self) -> u64 { self.core.nt_peb.load(Ordering::Acquire) }

    /// Publish the TEB address created for this NT thread. # C: O(1)
    pub fn set_nt_teb(&self, teb: u64) { self.core.nt_teb.store(teb, Ordering::Release); }

    /// Read the task-owned TEB address for native thread queries. # C: O(1)
    pub fn nt_teb(&self) -> u64 { self.core.nt_teb.load(Ordering::Acquire) }

    /// Publish the Win32 entry address used to start this NT thread. # C: O(1)
    pub fn set_nt_start_address(&self, entry: u64) { self.core.nt_start_address.store(entry, Ordering::Release); }

    /// Read the task-owned Win32 entry address. # C: O(1)
    pub fn nt_start_address(&self) -> u64 { self.core.nt_start_address.load(Ordering::Acquire) }

}
