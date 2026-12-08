// Local interrupt masking for the two printk critical sections.
//
// Both the record store (`logbuf`) and the console owner (`lock` + `flush`)
// run with local interrupts masked, which on this kernel also excludes
// preemption: a holder can be neither descheduled nor re-entered by an IRQ on
// its own CPU, so every other CPU that finds the section busy is waiting on a
// RUNNING holder. A holder preempted mid-section is what turned console
// ownership into a guest-wide wedge (KI-2078).
//
// klog has no dependencies (`hal` depends on klog), so the arch save/restore
// pair arrives as installed thunks, the same pattern as the cpu-id and clock
// thunks. Before installation the kernel is still single-CPU with interrupts
// off, and hosted builds have no interrupts; the guard is then a no-op.

use core::sync::atomic::{AtomicPtr, Ordering};

/// Mask local interrupts, returning the previous state word.
pub type IrqSaveFn = fn() -> u64;
/// Restore a state word returned by the paired `IrqSaveFn` on this CPU.
pub type IrqRestoreFn = fn(u64);

static SAVE: AtomicPtr<()> = AtomicPtr::new(core::ptr::null_mut());
static RESTORE: AtomicPtr<()> = AtomicPtr::new(core::ptr::null_mut());

/// Install the arch interrupt save/restore pair. `restore` is published
/// first so a guard that observed `save` always finds its partner.
/// # C: O(1)
pub fn set_irq_fns(save: IrqSaveFn, restore: IrqRestoreFn) {
    RESTORE.store(restore as *mut (), Ordering::Release);
    SAVE.store(save as *mut (), Ordering::Release);
}

/// Detach the interrupt thunks (hosted teardown). A guard taken before the
/// clear still restores through the thunk it captured.
/// # C: O(1)
pub fn clear_irq_fns() {
    SAVE.store(core::ptr::null_mut(), Ordering::Release);
}

/// Interrupts masked on this CPU until drop.
pub(crate) struct IrqOff {
    restore: *mut (),
    flags: u64,
}

/// Mask local interrupts until the returned guard drops. # C: O(1)
pub(crate) fn disable() -> IrqOff {
    let save = SAVE.load(Ordering::Acquire);
    if save.is_null() { return IrqOff { restore: core::ptr::null_mut(), flags: 0 }; }
    let restore = RESTORE.load(Ordering::Acquire);
    // SAFETY: SAVE is written only by set_irq_fns, which casts a valid
    // IrqSaveFn through `as *mut ()`; the reverse cast restores the identical
    // signature, which carries no unsafe contract.
    let f: IrqSaveFn = unsafe { core::mem::transmute::<*mut (), IrqSaveFn>(save) };
    IrqOff { restore, flags: f() }
}

impl Drop for IrqOff {
    fn drop(&mut self) {
        if self.restore.is_null() { return; }
        // SAFETY: `restore` was loaded from RESTORE after observing a non-null
        // SAVE; set_irq_fns publishes RESTORE first, so it is a valid
        // IrqRestoreFn cast through `as *mut ()`, restored to its signature.
        let f: IrqRestoreFn = unsafe { core::mem::transmute::<*mut (), IrqRestoreFn>(self.restore) };
        f(self.flags);
    }
}
