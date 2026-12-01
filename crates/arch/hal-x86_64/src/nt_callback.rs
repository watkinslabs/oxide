// Synchronous NT user-callback switch (`31fd§1`, `31fd§2`; checklist `54`).
//
// `oxide_nt_callback_enter(saved_sp, frame)`: push the SysV callee-saved
// set on the waiting stack, park its SP in `*saved_sp`, move to `frame` (a
// `PtRegs` at the top of the level's own stack), run the return-to-user work
// loop on it, and leave through the syscall IRETQ tail. It "returns" only when
// `oxide_nt_callback_resume(saved_sp, value)` reloads the parked SP: the pops
// mirror the pushes and `ret` hands `value` back in rax.
//
// Register audit (`54§1`): every user register comes from `frame`, written in
// full by the caller; the stubs touch only the kernel SysV set. GS: entered
// and left in kernel mode on the kernel base; the IRETQ tail owns the exit
// swap (`54§8.2`). IRQs: the caller masks them before enter; the work loop
// and the tail keep the syscall-return rules.
#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
use crate::pt_regs::PtRegs;

#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
core::arch::global_asm!(
    ".section .text",
    ".globl oxide_nt_callback_enter",
    ".type  oxide_nt_callback_enter, @function",
    "oxide_nt_callback_enter:",
    "    push rbp",
    "    push rbx",
    "    push r12",
    "    push r13",
    "    push r14",
    "    push r15",
    "    mov  [rdi], rsp",
    // The level stack top is 16-aligned and `PtRegs` is 0xb0 bytes, so the
    // frame base is 16-aligned for the call below.
    "    mov  rsp, rsi",
    "    mov  rdi, rsp",
    "    call oxide_nt_callback_exit_work",
    "    jmp  oxide_syscall_iret_tail",
    ".size oxide_nt_callback_enter, . - oxide_nt_callback_enter",
    ".globl oxide_nt_callback_resume",
    ".type  oxide_nt_callback_resume, @function",
    "oxide_nt_callback_resume:",
    "    mov  rsp, rdi",
    "    mov  rax, rsi",
    "    pop  r15",
    "    pop  r14",
    "    pop  r13",
    "    pop  r12",
    "    pop  rbx",
    "    pop  rbp",
    "    ret",
    ".size oxide_nt_callback_resume, . - oxide_nt_callback_resume",
);

#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
extern "C" {
    fn oxide_nt_callback_enter(saved_sp: *mut u64, frame: *mut PtRegs) -> u64;
    fn oxide_nt_callback_resume(saved_sp: u64, value: u64) -> !;
}

/// Enter user mode from `frame` and wait for the matching resume.
/// # SAFETY: IRQs masked; `frame` is a complete user frame at the top of a
/// kernel stack this task owns and whose top is already published as the
/// entry stack; `saved_sp` stays valid until resumed; no lock is held.
/// # C: O(1) plus the callback; # Sleeps: yes
#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
pub unsafe fn nt_callback_enter(saved_sp: *mut u64, frame: *mut PtRegs) -> u64 {
    // SAFETY: forwarded caller contract.
    unsafe { oxide_nt_callback_enter(saved_sp, frame) }
}

/// Resume the frame parked at `saved_sp`, whose enter returns `value`.
/// # SAFETY: IRQs masked; `saved_sp` was parked by `nt_callback_enter` on
/// this task and not yet resumed; the waiting stack's top is republished.
/// # C: O(1)
#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
pub unsafe fn nt_callback_resume(saved_sp: u64, value: u64) -> ! {
    // SAFETY: forwarded caller contract.
    unsafe { oxide_nt_callback_resume(saved_sp, value) }
}

/// Make `top` the stack every ring-3 entry on this CPU lands on: TSS RSP0
/// for interrupts and exceptions, the per-CPU slot for `syscall`.
/// # SAFETY: `top` is the 16-aligned top of a live kernel stack owned by the
/// running task; IRQs masked or preemption off.
/// # C: O(1)
pub unsafe fn publish_entry_stack(top: u64) {
    // SAFETY: forwarded caller contract.
    unsafe { crate::tss::set_rsp0(top); crate::syscall::set_syscall_kstack(top); }
}
