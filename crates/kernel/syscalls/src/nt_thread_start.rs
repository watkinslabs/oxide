//! Where every created NT thread begins.
//!
//! A thread enters the runtime's initialization thunk with a startup context
//! on its own stack. The thunk runs the loader's thread initialization
//! (thread-attach notifications unless the TEB's skip bits say otherwise) and
//! resumes the context: the runtime's thread-start routine with the caller's
//! start routine and argument, which calls the routine and exits the thread
//! with its return value. Both creation paths — the kernel-built child and the
//! native factory's attached child — take their entry here, from the entries
//! recorded when the process image was committed; no path enters a start
//! routine directly. Ungated so the decision is testable.

use elf_load::pe_runtime_loader::startup_stack::{self, ThreadEntry};
use pe::nt_context::{RuntimeThreadStart, UserSelectors};

pub(crate) const STATUS_INVALID_PARAMETER: u64 = 0xc000_000d;

/// The ring-3 selector pair every resumed AMD64 context carries.
#[cfg(target_arch = "x86_64")]
const SELECTORS: Option<UserSelectors> = Some(UserSelectors {
    cs: hal_x86_64::USER_CS_SELECTOR as u16, ss: hal_x86_64::USER_SS_SELECTOR as u16 });
/// No ARM64 startup record is built: no aarch64 process is handed to a runtime
/// module, so none records thread-start entries either.
#[cfg(not(target_arch = "x86_64"))]
const SELECTORS: Option<UserSelectors> = None;

/// The entry of a thread running `start(parameter)` on `[stack_base,
/// stack_top)`, `stack_top` being the stack base its TEB names. A process with
/// no recorded runtime entries starts no thread. # C: O(CONTEXT_BYTES)
pub(crate) fn entry(runtime: Option<RuntimeThreadStart>, start: u64, parameter: u64, stack_base: u64,
    stack_top: u64) -> Result<ThreadEntry, u64> {
    decide(runtime, SELECTORS, start, parameter, stack_base, stack_top)
}

fn decide(runtime: Option<RuntimeThreadStart>, selectors: Option<UserSelectors>, start: u64, parameter: u64,
    stack_base: u64, stack_top: u64) -> Result<ThreadEntry, u64> {
    let (Some(runtime), Some(selectors)) = (runtime, selectors) else { return Err(STATUS_INVALID_PARAMETER); };
    if start == 0 { return Err(STATUS_INVALID_PARAMETER); }
    startup_stack::thread_entry(runtime, start, parameter, stack_base, stack_top, selectors).ok_or(STATUS_INVALID_PARAMETER)
}

#[cfg(test)]
#[path = "tests/nt_thread_start.rs"]
mod tests;
