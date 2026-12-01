// Synchronous NT user-callback switch (`31fd§1`, `31fd§2`; checklist `54`).
//
// `oxide_nt_callback_enter(saved_sp, frame)`: store the AAPCS64 callee-saved
// set (x19-x30) on the waiting stack, park its SP in `*saved_sp`, move to
// `frame` (an `SvcFrame` at the top of the level's own stack) and leave
// through `oxide_sync_exit_to_user`, which runs the return-to-user work loop
// and erets from the frame. `oxide_nt_callback_resume(saved_sp, value)`
// reloads the parked SP; the loads mirror the stores and `ret` hands `value`
// back in x0.
//
// Register audit (`54§1`): every user register comes from `frame`, written in
// full by the caller; the stubs touch only the kernel callee-saved set and x9
// as scratch after that set is stored. TPIDR_EL1 untouched (`54§1.3`). The
// kernel is soft-float, so no FP register is live across the switch.
#[cfg(all(target_arch = "aarch64", target_os = "oxide-kernel"))]
use crate::vbar::SvcFrame;

#[cfg(all(target_arch = "aarch64", target_os = "oxide-kernel"))]
core::arch::global_asm!(
    ".section .text",
    ".globl oxide_nt_callback_enter",
    ".type  oxide_nt_callback_enter, %function",
    "oxide_nt_callback_enter:",
    "    stp  x29, x30, [sp, #-96]!",
    "    stp  x19, x20, [sp, #16]",
    "    stp  x21, x22, [sp, #32]",
    "    stp  x23, x24, [sp, #48]",
    "    stp  x25, x26, [sp, #64]",
    "    stp  x27, x28, [sp, #80]",
    "    mov  x9, sp",
    "    str  x9, [x0]",
    "    mov  sp, x1",
    "    b    oxide_sync_exit_to_user",
    ".size oxide_nt_callback_enter, . - oxide_nt_callback_enter",
    ".globl oxide_nt_callback_resume",
    ".type  oxide_nt_callback_resume, %function",
    "oxide_nt_callback_resume:",
    "    mov  sp, x0",
    "    mov  x0, x1",
    "    ldp  x19, x20, [sp, #16]",
    "    ldp  x21, x22, [sp, #32]",
    "    ldp  x23, x24, [sp, #48]",
    "    ldp  x25, x26, [sp, #64]",
    "    ldp  x27, x28, [sp, #80]",
    "    ldp  x29, x30, [sp], #96",
    "    ret",
    ".size oxide_nt_callback_resume, . - oxide_nt_callback_resume",
);

#[cfg(all(target_arch = "aarch64", target_os = "oxide-kernel"))]
extern "C" {
    fn oxide_nt_callback_enter(saved_sp: *mut u64, frame: *mut SvcFrame) -> u64;
    fn oxide_nt_callback_resume(saved_sp: u64, value: u64) -> !;
}

/// Enter EL0 from `frame` and wait for the matching resume.
/// # SAFETY: IRQs masked; `frame` is a complete user frame at the top of a
/// kernel stack this task owns and whose top is already published as the
/// entry stack; `saved_sp` stays valid until resumed; no lock is held.
/// # C: O(1) plus the callback; # Sleeps: yes
#[cfg(all(target_arch = "aarch64", target_os = "oxide-kernel"))]
pub unsafe fn nt_callback_enter(saved_sp: *mut u64, frame: *mut SvcFrame) -> u64 {
    // SAFETY: forwarded caller contract.
    unsafe { oxide_nt_callback_enter(saved_sp, frame) }
}

/// Resume the frame parked at `saved_sp`, whose enter returns `value`.
/// # SAFETY: IRQs masked; `saved_sp` was parked by `nt_callback_enter` on
/// this task and not yet resumed; the waiting stack's top is republished.
/// # C: O(1)
#[cfg(all(target_arch = "aarch64", target_os = "oxide-kernel"))]
pub unsafe fn nt_callback_resume(saved_sp: u64, value: u64) -> ! {
    // SAFETY: forwarded caller contract.
    unsafe { oxide_nt_callback_resume(saved_sp, value) }
}

/// Make `top` the stack every EL0 entry on this CPU lands on; it is also the
/// EL1 bad-stack bound.
/// # SAFETY: `top` is the 16-aligned top of a live kernel stack owned by the
/// running task; IRQs masked or preemption off.
/// # C: O(1)
pub unsafe fn publish_entry_stack(top: u64) { crate::vbar::set_current_kstack_top(top); }
