//! NT kernel-stack policy (`31fd§8`): when a thread's entry stack becomes the
//! large window-system stack, and the stack-margin refusals of the callback
//! owner and of a kernel-run window procedure. Stack sizes are
//! `sched::kstack::StackSize`'s.
//!
//! Module manifest: this file holds the ungated decisions; `kernel.rs`
//! performs the conversion (allocate, swap, restart the entry) on x86-64.
#![cfg_attr(not(target_arch = "x86_64"), allow(dead_code, reason = "the NT personality runs on x86-64 only; the conversion has no aarch64 caller"))]
use sched::kstack::StackSize;

/// Conversion failure: the large stack or its charge could not be had.
pub(crate) const STATUS_NO_MEMORY: u64 = 0xc000_0017;
/// A callback refused for want of stack (`31fd§2`, `31fd§8`).
pub(crate) const STATUS_STACK_OVERFLOW: u64 = 0xc000_00fd;
const STATUS_INVALID_PARAMETER: u64 = 0xc000_000d;
const PAGE: usize = hal::PAGE_SIZE_BYTES as usize;

/// A kernel-run window procedure needs this much stack left, else the send
/// answers 0 without running it.
pub(crate) const SERVER_PROC_RESERVE: usize = PAGE;
/// The callback owner needs this much stack left below its admission point
/// for its own frames on the waiting stack (`call` -> `prepare`, `park`,
/// the enter stub), pinned by the stack-chain gate `nt-callout-reserve`.
pub(crate) const CALLOUT_RESERVE: usize = PAGE;

/// What a syscall entry does before its service runs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Entry {
    /// Run the service on the current entry stack.
    Proceed,
    /// Replace the entry stack with a `Large` one and restart the entry.
    Convert,
}

/// Whether `nr` names the window-system service table. # C: O(1)
pub(crate) const fn is_window_service(nr: u64) -> bool { syscall::nt::ordinals::is_window_ordinal(nr) }

/// The first window-system service an NT thread makes on a `Thread`-size
/// entry stack converts that stack; everything else proceeds. `claimed`
/// (the raw-ordinal origin check) is asked last, only for a candidate.
/// # C: O(1) plus `claimed`
pub(crate) fn on_entry(nr: u64, nt: bool, entry: StackSize, claimed: impl FnOnce() -> bool) -> Entry {
    if !is_window_service(nr) || !nt || entry == StackSize::Large || !claimed() { return Entry::Proceed; }
    Entry::Convert
}

/// Callback admission, in order: a thread that is not NT is refused first
/// (`STATUS_INVALID_PARAMETER`), then one with less than `CALLOUT_RESERVE`
/// stack left (`STATUS_STACK_OVERFLOW`). # C: O(1)
pub(crate) fn admit_callout(nt: bool, remaining: usize) -> Result<(), u64> {
    if !nt { return Err(STATUS_INVALID_PARAMETER); }
    if remaining < CALLOUT_RESERVE { return Err(STATUS_STACK_OVERFLOW); }
    Ok(())
}

/// Whether a kernel-run window procedure may run with `remaining` stack.
/// # C: O(1)
pub(crate) const fn admits_server_proc(remaining: usize) -> bool { remaining >= SERVER_PROC_RESERVE }

#[cfg(all(target_os = "oxide-kernel", target_arch = "x86_64"))]
#[path = "nt_kstack/kernel.rs"]
pub(crate) mod kernel;

#[cfg(test)]
#[path = "nt_kstack/tests/policy.rs"]
mod tests;
