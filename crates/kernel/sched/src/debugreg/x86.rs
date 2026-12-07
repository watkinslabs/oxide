// HAL bridge for the per-task debug-register shadow: convert between
// `Task::debugregs` and the HAL's `DebugRegs` value, validate a ptrace DR7 or
// address write through the architecture's ladder, and install the incoming
// task's state on a context switch.
//
// x86_64 only. aarch64 exposes hardware breakpoints through the
// `NT_ARM_HW_BREAK` / `NT_ARM_HW_WATCH` regsets instead of a `struct user`
// debug-register window, so it has no counterpart here.

use hal_x86_64::debugreg::{dr6, dr7, DebugRegs, Dr7Error};

use crate::Task;
use super::{CONTROL, NR_ADDR, STATUS};

/// Snapshot a task's shadow as the HAL value type. # C: O(1)
pub fn snapshot(t: &Task) -> DebugRegs {
    DebugRegs {
        addr: super::addrs(t),
        dr6:  super::get(t, super::STATUS_IDX),
        dr7:  super::get(t, super::CONTROL_IDX),
    }
}

/// `ptrace_set_debugreg(n, data)` for a breakpoint address slot.
///
/// The address is validated before it is stored, not when DR7 later arms it: a
/// slot holding a kernel address is a kernel breakpoint the moment any DR7
/// write enables it, and Linux refuses the address at the point it is offered.
/// # C: O(1)
pub fn set_addr(t: &Task, slot: usize, addr: u64) -> Result<(), Dr7Error> {
    if slot >= NR_ADDR { return Err(Dr7Error::KernelAddress { slot }); }
    let mut regs = snapshot(t);
    regs.set_addr(slot, addr)?;
    super::put(t, slot, addr);
    Ok(())
}

/// `ptrace_set_debugreg(7, data)` — the full DR7 ladder against the addresses
/// the task currently holds. Nothing is stored unless every armed slot passes.
/// # C: O(NR_ADDR)
pub fn set_control(t: &Task, dr7: u64) -> Result<(), Dr7Error> {
    let mut regs = snapshot(t);
    regs.set_dr7(dr7)?;
    super::put(t, CONTROL, regs.dr7);
    Ok(())
}

/// `ptrace_set_debugreg(6, data)`. The status a tracer writes is a VIRTUAL
/// DR6 kept per task and never loaded into hardware, so the write always
/// succeeds and round-trips verbatim: the value is stored in positive polarity
/// (`raw ^ reserved-ones`) and flipped back on read. Masking it to the cause
/// bits — which is what this used to do — silently dropped part of a value a
/// tracer is entitled to read back unchanged.
/// # C: O(1)
pub fn set_status(t: &Task, dr6: u64) {
    super::put(t, STATUS, dr6::normalize(dr6));
}

/// `ptrace_get_debugreg(6)` — the virtual DR6 flipped back to architectural
/// polarity, which is the form userspace expects.
/// # C: O(1)
pub fn status(t: &Task) -> u64 { dr6::normalize(super::get(t, super::STATUS_IDX)) }

/// Install `t`'s breakpoints on this CPU. Skips every privileged write when
/// neither the outgoing nor the incoming task has a slot armed, which is every
/// switch on a machine with no debugger attached.
/// # SAFETY: caller is the context switch at CPL=0 with this CPU's debug
/// registers owned by the scheduler for the duration.
/// # C: O(1)
#[cfg(target_os = "oxide-kernel")]
#[inline(never)]
pub unsafe fn switch_to(prev: &Task, next: &Task) {
    // `#[inline(never)]`: this runs inside `schedule`, which sits on the
    // deepest syscall chain the stack gate measures, and the common case
    // returns without materialising either snapshot.
    if !super::armed(prev) && !super::armed(next) { return; }
    let (p, n) = (snapshot(prev), snapshot(next));
    // SAFETY: forwarded contract — context switch, CPL=0, this CPU's debug
    // registers are the scheduler's for the duration of the switch.
    unsafe { hal_x86_64::debugreg::hw::switch(&p, &n); }
}

/// Read and clear the hardware DR6 after a #DB, fold its cause bits into the
/// task's shadow, and report the `si_code` the SIGTRAP must carry —
/// `TRAP_TRACE` for a single-step, `TRAP_HWBKPT` for a breakpoint hit.
/// # SAFETY: caller is the #DB fault path at CPL=0 with interrupts masked, so
/// this CPU is the sole debug-register reader.
/// # C: O(1)
#[cfg(target_os = "oxide-kernel")]
pub unsafe fn take_trap(t: &Task) -> i32 {
    // SAFETY: forwarded contract — #DB dispatch, CPL=0, IRQs masked, sole
    // reader of this CPU's DR6.
    let raw = unsafe { hal_x86_64::debugreg::hw::store_dr6() };
    let cause = dr6::normalize(raw) & dr6::DR6_CAUSE_MASK;
    super::record_status(t, trap_status(cause, super::get(t, super::CONTROL_IDX)));
    dr6::si_code_for(cause)
}

/// The virtual status one user #DB leaves: the single-step bit, plus the hit
/// bit of each slot the task's DR7 enables. Hardware also reports matches of
/// disabled slots; no breakpoint of the task's fired there. # C: O(NR_ADDR)
pub fn trap_status(cause: u64, dr7: u64) -> u64 {
    let mut keep = dr6::DR6_BS;
    let mut slot = 0;
    while slot < NR_ADDR {
        if dr7 & (0b11 << (2 * slot)) != 0 { keep |= dr6::DR6_B0 << slot; }
        slot += 1;
    }
    cause & keep
}

/// A thread's debug registers in `CONTEXT` order (`Dr0`..`Dr3`, `Dr6`,
/// `Dr7`). `Dr6` is the virtual status as the thread holds it — zero for a
/// thread no trap or context write touched, the cause bits after a #DB, a
/// context write's value verbatim — not the architectural image with its
/// reserved ones that `ptrace` reports (`status`). # C: O(1)
pub fn context_values(t: &Task) -> [u64; 6] {
    let a = super::addrs(t);
    [a[0], a[1], a[2], a[3], super::get(t, super::STATUS_IDX), super::get(t, super::CONTROL_IDX)]
}

/// Set every debug register from `CONTEXT` order values: DR7 disabled first,
/// then the addresses and the status, DR7 last, so no slot is ever enabled
/// against an address it was not validated with. A refused write leaves the
/// slots disabled. # C: O(NR_ADDR)
pub fn set_context_values(t: &Task, values: &[u64; 6]) -> Result<(), Dr7Error> {
    // Resuming an exception context hands back the values it was given.
    if context_values(t) == *values { return Ok(()); }
    set_control(t, empty_control())?;
    for (slot, addr) in values[..NR_ADDR].iter().copied().enumerate() { set_addr(t, slot, addr)?; }
    super::put(t, STATUS, values[4]);
    set_control(t, values[5])
}

/// Load the running task's debug registers into this CPU after it changed
/// them itself; a later switch reloads them from the same shadow.
/// # SAFETY: `t` is the task running on this CPU, at CPL=0.
/// # C: O(1)
#[cfg(target_os = "oxide-kernel")]
pub unsafe fn install_current(t: &Task) {
    let _pinned = crate::preempt::PreemptGuard::new();
    let regs = snapshot(t);
    // SAFETY: preemption is off, so no switch interleaves; `t` runs here
    // and its shadow is what the next switch would install.
    unsafe { hal_x86_64::debugreg::hw::load(&regs); }
}

/// The DR7 value a task with no breakpoints holds. Exposed so the shadow's
/// "unarmed" encoding is the architecture's reset value rather than a bare
/// zero invented here.
/// # C: O(1)
pub const fn empty_control() -> u64 { dr7::DR7_EMPTY }
