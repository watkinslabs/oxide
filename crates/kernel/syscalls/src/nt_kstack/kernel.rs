//! The window-system conversion (`31fd§8`): give the running entry a `Large`
//! stack from the one stack allocator and restart the entry on it.
use sched::kstack::StackSize;
use sync::IrqGate;

/// Run before any service decode, with IRQs on and nothing owned on the
/// stack above the dispatcher. Converts the entry stack when `super::on_entry`
/// says so and then never returns; `Err(STATUS_NO_MEMORY)` answers the
/// syscall when the stack cannot be had. A task already running on a
/// replacement frees the stack it left.
/// # C: O(1), O(stack pages) on conversion; # Sleeps: frame allocation
/// # Ctx: syscall dispatch entry, IRQs on, no lock held
#[inline]
pub(crate) fn on_entry(nr: u64, claimed: fn() -> bool) -> Result<(), u64> {
    if !super::is_window_service(nr) { return Ok(()); }
    window_entry(nr, claimed)
}

/// Out of line: the dispatcher's frame, live for every syscall, stays as it was.
#[inline(never)]
fn window_entry(nr: u64, claimed: fn() -> bool) -> Result<(), u64> {
    let Some(task) = sched::current() else { return Ok(()); };
    match super::on_entry(nr, task.is_nt_personality(), task.entry_stack_size(), claimed) {
        super::Entry::Proceed => { task.reap_retired_stack(); Ok(()) }
        super::Entry::Convert => Err(convert(task)),
    }
}

/// Allocate, charge, swap and restart; returns only the failure status.
#[inline(never)]
fn convert(task: &sched::Task) -> u64 {
    let Some(stack) = sched::kstack::alloc(StackSize::Large) else { return super::STATUS_NO_MEMORY; };
    if !task.charge_entry_stack_growth(&stack) { return super::STATUS_NO_MEMORY; }
    // SAFETY: syscall process context, no lock held; never restored — the
    // restarted entry starts masked, as from `syscall`.
    let _ = unsafe { hal_x86_64::X86IrqGate::save_disable() };
    // SAFETY: current task at the dispatch entry with nothing owned above
    // this call; IRQs masked until the restart below.
    let frame = unsafe { task.replace_entry_stack(stack, hal_x86_64::PT_REGS_BYTES) };
    let top = task.entry_top.load(core::sync::atomic::Ordering::Acquire) as u64;
    // SAFETY: IRQs masked; `top` is the stack this task just installed, and
    // `frame` is the copy of this entry's user frame at its top.
    unsafe {
        hal_x86_64::publish_entry_stack(top);
        hal_x86_64::restart_syscall_on(frame as *mut hal_x86_64::PtRegs)
    }
}
