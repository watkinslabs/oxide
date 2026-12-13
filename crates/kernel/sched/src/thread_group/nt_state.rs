use alloc::sync::Arc;
use core::sync::atomic::Ordering;

use sync::Spinlock;

use super::ThreadGroup;
use crate::Task;

impl ThreadGroup {
    /// Read the process-wide NT affinity requested for this group. # C: O(words)
    pub fn nt_process_affinity(&self) -> cpu::CpuMask {
        self.nt_process_affinity.load(Ordering::Acquire)
    }
    /// Publish the process-wide NT affinity after all member threads accept it. # C: O(words)
    pub fn set_nt_process_affinity(&self, mask: cpu::CpuMask) {
        self.nt_process_affinity.store(mask, Ordering::Release);
    }
    /// Access this process's native object table. # C: O(1)
    pub fn nt_handles(&self) -> &crate::nt_object::NtHandleTable { &self.nt_handles }
    pub(crate) fn with_nt_sched<R>(&self,
        f: impl FnOnce(&mut crate::nt::NtProcessState) -> R) -> R {
        f(&mut self.nt_sched.lock())
    }
    pub fn nt_sched_config(&self) -> crate::nt::NtProcessSchedConfig {
        self.nt_sched.lock().config
    }
    pub(crate) fn register_nt_sched_member(&self, task: &Arc<Task>) {
        self.nt_sched.lock().register(task);
    }
    /// Return the runtime-owned PE catalog for this NT process, if installed.
    /// # C: O(1)
    pub fn nt_module_catalog(&self) -> Option<Arc<pe::catalog::ModuleCatalog>> {
        self.nt_module_catalog.lock().as_ref().map(|store| Arc::new(store.lock().clone()))
    }
    /// Install the runtime-owned PE catalog used by later child images. # C: O(1)
    pub fn set_nt_module_catalog(&self, catalog: Arc<pe::catalog::ModuleCatalog>) {
        *self.nt_module_catalog.lock() = Some(Arc::new(Spinlock::new((*catalog).clone())));
    }
    /// Return the process's Wine ELF module search order. # C: O(1)
    pub fn nt_unixlib_search(&self) -> Option<Arc<elf::UnixlibSearch>> { self.nt_unixlib_search.lock().clone() }
    /// Install or clear the search order used by later native loader calls. # C: O(1)
    pub fn set_nt_unixlib_search(&self, search: Option<Arc<elf::UnixlibSearch>>) { *self.nt_unixlib_search.lock() = search; }
    /// Return the immutable bootstrap admitted for this NT process. # C: O(1)
    pub fn nt_bootstrap(&self) -> Option<Arc<crate::nt_bootstrap::NtBootstrap>> { self.nt_bootstrap.lock().clone() }
    /// Install or clear the bootstrap used by later NT children. # C: O(1)
    pub fn set_nt_bootstrap(&self, bootstrap: Option<Arc<crate::nt_bootstrap::NtBootstrap>>) { *self.nt_bootstrap.lock() = bootstrap; }
    /// Return this process's registry connection. # C: O(1)
    pub fn nt_registry_endpoint(&self) -> Option<Arc<crate::nt_object::NtRegistryEndpoint>> { self.nt_registry_endpoint.lock().clone() }
    /// Install or clear the endpoint admitted for later children. # C: O(1)
    pub fn set_nt_registry_endpoint(&self, endpoint: Option<Arc<crate::nt_object::NtRegistryEndpoint>>) {
        *self.nt_registry_endpoint.lock() = endpoint;
    }
}
