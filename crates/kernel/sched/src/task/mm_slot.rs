//! The task's user address-space slot: reading it, pinning it, and replacing
//! it.
//!
//! Lives apart from the signal machinery it used to share a file with because
//! its correctness question is its own: `mm_pin_lock` is a spinlock, and the
//! address space it guards is released by a teardown that SLEEPS. The split
//! between what runs under the pin and what runs after it is the whole point
//! of this module.

use alloc::sync::Arc;

use vmm::AddressSpace;

use super::Task;
use sync::IrqGate;

/// A displaced task-owned mm_users reference. Exec keeps it until its commit
/// locks are released. Exit consumes it before publishing the child's status.
#[must_use = "release the old mm in sleepable context after exec commit locks"]
pub struct DepartingMm(Option<Arc<AddressSpace>>);

impl Drop for DepartingMm {
    fn drop(&mut self) {
        if let Some(old) = self.0.take() {
            hal::kassert!(!crate::preempt::in_atomic() && !crate::preempt::irqs_disabled(),
                "departing mm released outside sleepable task context");
            AddressSpace::mmput(old);
        }
    }
}

impl Task {
    /// Borrow `mm` (the `Arc<AddressSpace>` if set). Read-only;
    /// callers must observe the single-mutator invariant per the
    /// `mm` field doc.
    /// # SAFETY: caller is in IRQ-off / preempt-off context, OR
    /// holds a guarantee that no concurrent execve runs against
    /// this task on another CPU.
    /// # C: O(1)
    pub unsafe fn mm_ref(&self) -> Option<&Arc<AddressSpace>> {
        self.debug_check_canary("mm_ref");
        // SAFETY: caller asserts no concurrent writer; UnsafeCell::get is the supported deref pattern for shared interior mutability under documented external synchronization.
        unsafe { (&*self.mm.get()).as_ref() }
    }

    /// Pin this task's current user mm for a cross-task observer. The pin lock
    /// closes concurrent exec/exit replacement before cloning the Arc, so the
    /// returned mm remains valid after the task resumes or exits.
    /// # C: O(1); # Lk: TaskList
    pub fn clone_mm(&self) -> Option<Arc<AddressSpace>> {
        let _pin = self.mm_pin_lock.lock();
        // SAFETY: mm_pin_lock serializes this observer with replace_mm below.
        unsafe { (&*self.mm.get()).as_ref().map(Arc::clone) }
    }

    /// OOM compatibility spelling for [`Self::clone_mm`].
    /// # C: O(1); # Lk: TaskList
    pub fn clone_mm_for_oom(&self) -> Option<Arc<AddressSpace>> { self.clone_mm() }

    /// Replace an owned user mm and synchronously retire the departing user.
    /// # Safety
    /// The caller is the running task, or exclusively owns an unscheduled
    /// task. It may sleep and holds no exec or filesystem locks.
    /// # C: O(VMAs + page tables) on last user
    pub unsafe fn replace_mm(&self, new: Option<Arc<AddressSpace>>) {
        // SAFETY: the caller supplies exclusive mutation and a sleepable put.
        drop(unsafe { self.replace_mm_with(new, || {}) });
    }

    /// Install a task-owned mm and return the old user for a sleepable put.
    /// The activation callback sees the old slot. Local IRQs stay masked from
    /// activation through the slot/CPU residency handoff.
    /// # Safety
    /// The caller is the running task or exclusively owns an unscheduled
    /// task. Activation must not sleep. Drop the return value outside exec
    /// locks in process context.
    /// # C: O(log N) for the task registry
    pub unsafe fn replace_mm_with(&self, new: Option<Arc<AddressSpace>>,
                                  activate: impl FnOnce()) -> DepartingMm {
        use core::sync::atomic::Ordering;
        let old_user = !self.kernel_thread.load(Ordering::Acquire);
        if let Some(mm) = new.as_ref() { mm.mmget(); }
        let installs_user = new.is_some();
        // SAFETY: caller owns the slot and supplies a nonblocking activation.
        let old = unsafe { self.switch_mm_slot(new, || {
            activate();
            if installs_user {
                self.kernel_thread.store(false, Ordering::Release);
                self.nofreeze.store(false, Ordering::Release);
            }
        }) };
        if let Some(m) = &old {
            crate::rusage_charge::latch_hiwater_rss(self, m.accounting_snapshot().hiwater_rss_pages);
        }
        DepartingMm(if old_user { old } else { None })
    }

    /// Install or clear the structural mm borrow of a kernel thread.
    /// # Safety
    /// The caller is the running borrower or exclusively owns the unscheduled
    /// task. It must hold the lender's lifetime guarantee across active use.
    /// # C: O(log N) for the task registry
    pub unsafe fn replace_borrowed_mm(&self, new: Option<Arc<AddressSpace>>) {
        // SAFETY: the caller exclusively controls this task's borrowed slot.
        drop(unsafe { self.switch_mm_slot(new, || {}) });
    }

    pub(crate) unsafe fn switch_mm_slot(&self, new: Option<Arc<AddressSpace>>,
                             activate: impl FnOnce()) -> Option<Arc<AddressSpace>> {
        use crate::registry::RegIrq;
        self.debug_check_canary("replace_mm");
        // SAFETY: no sleeping operation occurs until the matching restore.
        let flags = unsafe { RegIrq::save_disable() };
        activate();
        let detaches = new.is_none();
        // SAFETY: IRQ masking pins this running task across slot replacement.
        let old = unsafe { self.swap_mm_slot(new) };
        // A detached task keeps running on the old root in lazy-TLB mode.
        // Exec's callback has already installed its new root.
        #[cfg(target_os = "oxide-kernel")]
        if detaches {
            if let Some(mm) = &old {
                // The next switch sees an empty task slot. Retire an outgoing
                // x86 LDT now, while its mm is still identifiable.
                crate::ldt::switch_ldt(Some(mm), None);
                crate::live::schedule::park_active_mm(Arc::clone(mm));
            }
        }
        #[cfg(not(target_os = "oxide-kernel"))]
        let _ = detaches;
        // SAFETY: the task slot and active root now agree, on this same CPU.
        unsafe { RegIrq::restore(flags); }
        old
    }

    /// Swap the mm slot and hand the departing address space BACK to the
    /// caller, still alive.
    ///
    /// The pin covers the slot and the registry membership either side of it,
    /// and nothing else. It deliberately does NOT cover the departing mm's
    /// release: that release is the last reference in the `execve` case, and
    /// the last reference runs a full address-space teardown which walks the
    /// page table and SLEEPS. Sleeping under this spinlock stopped the machine
    /// — a task in `execve` reporting `scheduling while atomic` forever, with
    /// this exact acquisition named as the lock it held.
    ///
    /// Returning the Arc rather than dropping it is what makes that
    /// structural: the release cannot move back inside the pinned section
    /// without changing this signature.
    /// # SAFETY: caller is the running task on its own CPU with preempt off,
    /// so the mm slot has a single mutator across the swap.
    /// # C: O(1)
    unsafe fn swap_mm_slot(&self, new: Option<Arc<AddressSpace>>) -> Option<Arc<AddressSpace>> {
        let _pin = self.mm_pin_lock.lock();
        // Publish before changing the slot. A concurrent reader sees this
        // candidate either before it shares `new` (and filters it out during
        // revalidation) or after the swap; it cannot miss an existing sharer.
        if let Some(mm) = new.as_ref() { crate::registry::track_mm_before_replace(self, mm); }
        // SAFETY: `mm_pin_lock` held above serializes this read with every
        // replacement, so it is a stable comparison with the incoming Arc.
        let keeps_old_membership = unsafe {
            (&*self.mm.get()).as_ref().is_some_and(|old| new.as_ref().is_some_and(|next| Arc::ptr_eq(old, next)))
        };
        // SAFETY: see fn-level contract; single-mutator on this CPU.
        let old = unsafe { core::mem::replace(&mut *self.mm.get(), new) };
        // Now the authoritative slot no longer names `old`, so dropping that
        // bucket membership cannot hide a current sharer. Keeping this inside
        // the same pin closes the interval in the other direction too.
        if !keeps_old_membership {
            if let Some(mm) = old.as_ref() { crate::registry::untrack_mm_after_replace(self, mm); }
        }
        old
    }


}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{SchedClass, Task};

    fn task() -> Task { Task::new(2234, "mm-slot", SchedClass::Normal { weight: 1024 }) }

    #[test]
    fn last_user_exit_drains_mappings_before_zombie_publication() {
        let mm = AddressSpace::new(0).expect("address space");
        let address = hal::UserVirtAddr::new(0x10000).unwrap();
        mm.mmap(Some(address), 4096, vmm::VmaProt::READ,
            vmm::VmaFlags::PRIVATE | vmm::VmaFlags::ANONYMOUS,
            vmm::VmaBacking::Anonymous, false).expect("map one page");
        let child = Task::new_user(2235, "dying", SchedClass::Normal { weight: 1024 },
            Arc::clone(&mm));
        // SAFETY: this unscheduled task has no other slot writer.
        unsafe { child.replace_mm(None); }
        crate::live::mark_done(&child);
        assert_eq!(mm.vma_count(), 0, "exit published before last-user VMA retirement");
    }

    /// The property that keeps the machine alive: the departing address space
    /// comes back OUT of the pinned section, still alive, so its release — a
    /// page-table walk that sleeps — runs with the spinlock dropped.
    ///
    /// A task in `execve` released the old mm inside the pin and reported
    /// `scheduling while atomic` forever, naming this lock. The reference
    /// stashes the departing mm during the swap and releases it in a separate
    /// step outside the exec locks.
    #[test]
    fn the_departing_mm_leaves_the_pinned_section_alive() {
        let t = task();
        let old = vmm::AddressSpace::new(0).expect("hosted address space");
        let keep = Arc::clone(&old);
        // SAFETY: hosted single-threaded test; this task is not scheduled.
        unsafe { t.replace_mm(Some(old)); }

        let new = vmm::AddressSpace::new(0).expect("hosted address space");
        new.mmget(); // direct swap bypasses the public method's user acquisition
        // SAFETY: hosted single-threaded test; `t` is not on any runqueue, so the
        // swap has no concurrent mm reader to race.
        let returned = unsafe { t.swap_mm_slot(Some(new)) };
        let returned = returned.expect("the swap must hand the old mm back, not drop it");
        assert!(Arc::ptr_eq(&returned, &keep), "a different address space came back");
        assert!(Arc::strong_count(&returned) >= 2, "the caller and this test both hold it");
        AddressSpace::mmput(returned);
    }

    /// ...and the pin really is free by then, so the release cannot deadlock
    /// or sleep under it. `try_lock` succeeding is the whole assertion: it
    /// fails if the guard is still alive anywhere up the call chain.
    #[test]
    fn the_pin_is_released_before_the_caller_touches_the_departing_mm() {
        let t = task();
        let old = vmm::AddressSpace::new(0).expect("hosted address space");
        // SAFETY: hosted single-threaded test; this task is not scheduled.
        unsafe { t.replace_mm(Some(old)); }

        let new = vmm::AddressSpace::new(0).expect("hosted address space");
        new.mmget(); // direct swap bypasses the public method's user acquisition
        // SAFETY: hosted single-threaded test; the only reference to `t`'s mm slot
        // is this thread, so nothing observes the departing mm mid-swap.
        let returned = unsafe { t.swap_mm_slot(Some(new)) };
        assert!(t.mm_pin_lock.try_lock().is_some(),
            "mm_pin_lock still held while the caller owns the departing mm");
        AddressSpace::mmput(returned.expect("departing mm"));
    }

    /// Replacing with the SAME address space keeps its registry membership and
    /// still hands the Arc back — the identity path must not become a special
    /// case that releases under the pin.
    #[test]
    fn replacing_an_mm_with_itself_still_returns_it() {
        let t = task();
        let mm = vmm::AddressSpace::new(0).expect("hosted address space");
        // SAFETY: hosted single-threaded test; this task is not scheduled.
        unsafe { t.replace_mm(Some(Arc::clone(&mm))); }
        mm.mmget(); // direct swap bypasses the public method's user acquisition
        // SAFETY: hosted single-threaded test replacing the slot with the same mm;
        // `t` is unscheduled, so no concurrent reader can see the identity swap.
        let returned = unsafe { t.swap_mm_slot(Some(Arc::clone(&mm))) };
        let returned = returned.expect("same mm handed back");
        assert!(Arc::ptr_eq(&returned, &mm));
        assert!(t.mm_pin_lock.try_lock().is_some());
        AddressSpace::mmput(returned);
    }
}
