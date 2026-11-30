use alloc::sync::Arc;
use core::sync::atomic::Ordering;

use network_namespace::{NetworkNamespaceId, NetworkNamespaceRef};

use super::Task;

impl Task {
    /// Clone the task's current network namespace owner atomically.
    /// # C: O(1)
    /// # Ctx: caller holds no lock ranked `Namespace` or higher
    /// # Lk: takes `Namespace` (rank 75)
    /// # Sleeps: no
    pub fn network_namespace_snapshot(&self) -> Option<NetworkNamespaceRef> {
        self.security.net_namespace.lock().as_ref().map(Arc::clone)
    }

    /// Read the stable identity of the task's current network namespace.
    /// # C: O(1)
    /// # Ctx: caller holds no lock ranked `Namespace` or higher
    /// # Lk: takes `Namespace` (rank 75)
    /// # Sleeps: no
    pub fn network_namespace_id(&self) -> Option<NetworkNamespaceId> {
        self.security.net_namespace.lock().as_ref().map(|namespace| namespace.id())
    }

    /// Replace network namespace membership and drop the old owner unlocked.
    /// # C: O(1) + final-owner drop
    /// # Ctx: caller holds no lock ranked `Namespace` or higher
    /// # Lk: takes `Namespace` (rank 75)
    /// # Sleeps: no
    pub fn replace_network_namespace(&self, namespace: NetworkNamespaceRef)
        -> Result<(), NetworkNamespaceRef>
    {
        let old = {
            let mut slot = self.security.net_namespace.lock();
            if slot.is_none() { return Err(namespace); }
            slot.replace(namespace)
        };
        drop(old);
        Ok(())
    }

    /// Release network namespace membership and drop the owner unlocked.
    /// # C: O(1) + final-owner drop
    /// # Ctx: caller holds no lock ranked `Namespace` or higher
    /// # Lk: takes `Namespace` (rank 75)
    /// # Sleeps: no
    pub fn release_network_namespace(&self) {
        let old = {
            let mut slot = self.security.net_namespace.lock();
            slot.take()
        };
        drop(old);
    }

    /// Release this task's executable write deny and namespace owners before
    /// closing exit task work. Namespace destruction can retire mounts.
    /// # C: O(namespaces + removed mounts)
    pub fn release_exit_namespaces(&self) {
        // Linux `exe_file_allow_write_access` when the mm goes away. Without
        // this the exec-time deny leaks and the binary stays permanently
        // unwritable — every exited program would make its own file ETXTBSY
        // forever, which is worse than the bug this fixes.
        self.clear_exe_inode();
        // Linux `__exit_signal`: the task's `RLIMIT_NPROC` charge is released
        // as it dies. Before the namespace teardown below, because the charge
        // is keyed on the user namespace this task was charged in.
        crate::ucounts::uncharge_task(self);
        self.release_network_namespace();
        self.release_namespaces();
    }

    /// Release task resources before publishing terminal task state.
    /// # C: O(1) + final-owner teardown
    /// # Ctx: sleepable process or kthread context, IRQs enabled, no caller locks
    /// # Lk: releases the fs slot lock before path puts and terminal publication
    /// # Sleeps: yes, final root or pwd dput may evict an inode
    pub fn mark_done(&self) {
        self.exit_fs();
        // Native NT process/thread handles wait on the task-owned terminal
        // completion before the task's namespaces and scheduler ownership are
        // released. The task Arc retained by the handle keeps this predicate
        // valid through zombie reaping.
        self.nt_termination.complete();
        self.release_exit_namespaces();
        // Linux `do_task_dead()` publishes PF_NOFREEZE before the terminal
        // schedule. A Zombie can remain in the task table until its parent
        // reaps it, but it has no execution path left on which to acknowledge
        // a later freezer request and therefore must not count as outstanding.
        self.nofreeze.store(true, Ordering::Release);
        #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
        crate::live::runqueue::mark_terminal(self);
        #[cfg(not(any(target_os = "oxide-kernel", test, feature = "hosted")))]
        {
            let _pi = self.pi_lock.lock();
            hal::kassert!(!self.on_rq.load(Ordering::Acquire)
                && !self.on_cpu.load(Ordering::Acquire)
                && !self.on_wake_list.load(Ordering::Acquire),
                "non-live terminal task has scheduler ownership");
            self.set_state(super::TaskState::Zombie);
            crate::deadline::live::leave_class(self);
        }
        crate::registry::publish_pidfd_exit(self);
    }
}
