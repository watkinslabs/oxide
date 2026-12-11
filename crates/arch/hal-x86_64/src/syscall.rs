// Syscall entry + sysretq return path per `20§7`. P2-01 landed the
// MSR setup + entry stub (halting dispatcher); P2-02 wires the
// sysretq epilogue and the GDT descriptors at sel 0x20/0x28/0x30
// that sysretq's selector arithmetic requires.
//
// `syscall` semantics (Intel SDM Vol. 2 + AMD APM Vol. 3):
//   - User RIP saved in rcx, user RFLAGS saved in r11.
//   - CS/SS loaded from STAR[47:32] (kernel CS) + STAR[47:32]+8.
//   - RFLAGS bits in IA32_FMASK cleared (we mask IF + DF + AC).
//   - RSP unchanged → kernel must switch stacks manually.
//
// Stack switch strategy v1: a single static scratch stack pointed at
// by `OXIDE_SYSCALL_KSTACK`. Set once at boot. Per-task RSP0 lands
// with the runqueue-wire PR (P1-84b).
//
// Argument shuffle: `syscall` ABI passes args in (rdi, rsi, rdx, r10,
// r8, r9) with nr in rax -- `r10` substitutes for `rcx` because the
// instruction itself clobbers rcx with the user RIP. The Rust
// dispatcher `oxide_syscall_dispatch(nr, a0..a4)` takes 6 SysV args
// in (rdi, rsi, rdx, rcx, r8, r9). The entry stub saves every user
// register into a `PtRegs` (`pt_regs.rs` — the SAME frame the fault
// and IRQ stubs build) and then loads the dispatcher's argument
// registers FROM that frame, so the shuffle has no clobber hazard and
// a5 stays readable from the saved registers.

use core::cell::UnsafeCell;

// Consumed by the `global_asm!` entry stub (kernel target only) and by the
// selector-pairing test in `syscall/tests.rs`.
#[cfg(any(all(target_arch = "x86_64", target_os = "oxide-kernel"), test))]
use crate::gdt::{USER_CS_SELECTOR, USER_SS_SELECTOR};
use crate::pt_regs::{PtRegs, PT_REGS_BYTES, PT_REGS_VECTOR_SYSCALL};

/// `PT_REGS_VECTOR_SYSCALL` in the only form `push imm` accepts: a
/// sign-extended `-1`. `push 18446744073709551615` is not encodable, so the
/// asm operand carries the signed spelling and this assert pins the two to
/// the same bit pattern.
const PT_REGS_VECTOR_SYSCALL_IMM: i64 = -1;
const _: () = assert!(PT_REGS_VECTOR_SYSCALL_IMM as u64 == PT_REGS_VECTOR_SYSCALL);

// MSR numbers are written only by `install_syscall_msrs`, whose body is
// kernel-target-only; the two RFLAGS/EFER bit values below are additionally
// pinned by the host unit tests in `syscall/tests.rs`.
#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
use crate::msr::{IA32_CSTAR, IA32_EFER, IA32_FMASK, IA32_LSTAR, IA32_STAR};

#[cfg(any(test, all(target_arch = "x86_64", target_os = "oxide-kernel")))]
const EFER_SCE: u64 = 1 << 0;

/// SFMASK bits cleared in RFLAGS on syscall entry. IF (bit 9) keeps
/// IRQs masked through the entry critical section; DF (bit 10) so
/// `rep`/string ops have a known direction; AC (bit 18) for SMAP
/// safety once it's enabled.
#[cfg(any(test, all(target_arch = "x86_64", target_os = "oxide-kernel")))]
const SFMASK_BITS: u64 = (1 << 9) | (1 << 10) | (1 << 18);

#[cfg(any(test, all(target_arch = "x86_64", target_os = "oxide-kernel")))]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
struct SyscallMsrImage {
    star: u64,
    lstar: u64,
    cstar: Option<u64>,
    sfmask: u64,
}

#[cfg(any(test, all(target_arch = "x86_64", target_os = "oxide-kernel")))]
/// Build the syscall-entry MSR image owned by the running kernel.
/// # C: O(1)
fn syscall_msr_image(lstar: u64, cstar: u64, intel: bool) -> SyscallMsrImage {
    SyscallMsrImage {
        star: ((crate::idt::KERNEL_CS as u64) << 32) | ((crate::gdt::USER_CS32 as u64) << 48),
        lstar,
        // Intel ignores CSTAR, and a write can raise #VE in a TDX guest.
        // AMD uses it for compatibility-mode SYSCALL, which this kernel
        // deliberately answers with ENOSYS.
        cstar: if intel { None } else { Some(cstar) },
        sfmask: SFMASK_BITS,
    }
}

/// Static scratch kernel stack for syscall entry. 4 KiB, BSS,
/// 16-byte aligned.
#[repr(C, align(16))]
struct SyscallKStack(UnsafeCell<[u8; 4096]>);

// SAFETY: Single-CPU v1; the only mutator is the syscall entry stub
// which serializes its own writes via the user→kernel transition.
unsafe impl Sync for SyscallKStack {}

static SYSCALL_KSTACK: SyscallKStack = SyscallKStack(UnsafeCell::new([0u8; 4096]));

// B3.3 per-CPU syscall slots. The syscall entry/exit asm + the Rust frame
// readers reach these through the per-CPU area. GS base is the kernel
// per-CPU area for the whole of kernel mode — the entry paths `swapgs` in
// and the exit paths `swapgs` out, so every kernel-side `gs:[…]` (here,
// `current_cpu`, the hardirq-stack slot) sees the same base regardless of
// which ring it was entered from. Offsets within the 4 KiB per-CPU page; 0 is
// `cpu_id`, 8/16 were freed when Phase A removed the IRQ-tail ctx staging.
//   gs:[8]  — this CPU's per-task syscall kstack top (set by
//             `set_syscall_kstack` on every switch; was OXIDE_SYSCALL_KSTACK)
//   gs:[16] — transient user-RSP scratch within entry (was
//             OXIDE_SYSCALL_USER_RSP_SAVE)
pub(crate) const PERCPU_SYSCALL_KSTACK_OFF: usize = 8;
const PERCPU_SYSCALL_USER_RSP_OFF: usize = 16;
#[path = "syscall/current_task.rs"]
mod current_task;
#[cfg(all(target_os = "oxide-kernel", target_arch = "x86_64"))]
pub use current_task::linux_current_task;
pub use current_task::{set_linux_current_task, LINUX_CURRENT_TASK_OFFSET};
// Pin the offsets consumed by the assembly entry and module ABI.
const _: () = assert!(PERCPU_SYSCALL_KSTACK_OFF == 8 && PERCPU_SYSCALL_USER_RSP_OFF == 16
    && LINUX_CURRENT_TASK_OFFSET == 32);

/// Read this CPU's syscall kstack top (gs:[8]). Host build → 0.
/// # C: O(1)
#[inline]
fn percpu_syscall_kstack() -> u64 {
    #[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
    {
        let v: u64;
        // SAFETY: kernel mode runs with the kernel per-CPU GS base (entry
        // swapgs); offset 8 is the per-task kstack slot. Read-only.
        unsafe { core::arch::asm!("mov {v}, gs:[8]", v = out(reg) v, options(nostack, preserves_flags, readonly)); }
        v
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "oxide-kernel")))]
    { 0 }
}

/// Top of the boot CPU's syscall scratch stack — the defensive initial
/// value for the BSP's `gs:[8]`, set after `set_percpu_base` (kmain). Real
/// per-task tops overwrite it on the first switch-to-user.
/// # C: O(1)
pub fn boot_syscall_kstack_top() -> u64 {
    SYSCALL_KSTACK.0.get() as u64 + 4096
}

#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
core::arch::global_asm!(
    ".section .text",
    ".globl oxide_syscall_entry",
    ".type  oxide_syscall_entry, @function",
    "oxide_syscall_entry:",
    // `syscall` leaves GS base holding the USER base (arch_prctl ARCH_SET_GS,
    // or 0). `swapgs` exchanges it with IA32_KERNEL_GS_BASE, which the kernel
    // parked the per-CPU base in on the way out — so every `gs:[…]` below
    // resolves against this CPU's per-CPU area. IF is already clear here
    // (IA32_FMASK), so no maskable interrupt can observe the swap window; the
    // four IST-routed vectors that can (#DB/NMI/#DF/#MC) go through the
    // paranoid entry, which tests the live GS base instead of the saved CS.
    "    swapgs",
    // P5-10: stash user RSP via a PER-CPU slot (gs:[16]) instead of r12
    // (the prior `mov r12, rsp` clobbered user r12). B3.3: per-CPU via the
    // gs-relative per-CPU area (kernel per-CPU base, live from the swapgs
    // above) so an AP syscalling concurrently with the BSP never clobbers the
    // shared scratch. gs:[8] = this CPU's per-task syscall kstack top
    // (set by set_syscall_kstack on every switch); gs:[16] = user-RSP scratch.
    "    mov  gs:[16], rsp",
    "    mov  rsp, gs:[8]",                    // switch to this CPU's kernel syscall stack
    // Build the SAME `PtRegs` the fault and IRQ stubs build (`pt_regs.rs`),
    // so one frame type serves every x86_64 entry. `syscall`/`sysretq` push
    // nothing, so the whole IRETQ-shaped tail is synthesized here:
    //   rip    <- rcx  (the insn parks the return address there)
    //   rflags <- r11  (ditto for RFLAGS)
    //   rsp    <- gs:[16] (the user RSP stashed above)
    //   cs/ss  <- the fixed ring-3 selectors `sysretq` will reload
    //   error  <- 0            (no CPU error code on a syscall)
    //   vector <- PT_REGS_VECTOR_SYSCALL (Linux tests `orig_ax != -1`)
    // Pushes run in REVERSE field order so the resulting image is
    // r15 @ +0x00 … ss @ +0xa8, size 0xb0.
    "    push {user_ss}",                      // +0xa8 ss
    "    push qword ptr gs:[16]",              // +0xa0 rsp  (user RSP)
    "    push r11",                            // +0x98 rflags
    "    push {user_cs}",                      // +0x90 cs
    "    push rcx",                            // +0x88 rip
    "    push 0",                              // +0x80 error
    "    push {vec_syscall}",                  // +0x78 vector
    "    push rax",                            // +0x70 rax (syscall nr; Linux orig_ax)
    "    push rcx",                            // +0x68 rcx (clobbered by the insn)
    "    push rdx",                            // +0x60 rdx (a2)
    "    push rsi",                            // +0x58 rsi (a1)
    "    push rdi",                            // +0x50 rdi (a0)
    "    push r8",                             // +0x48 r8  (a4)
    "    push r9",                             // +0x40 r9  (a5)
    "    push r10",                            // +0x38 r10 (a3)
    "    push r11",                            // +0x30 r11 (clobbered by the insn)
    "    push rbx",                            // +0x28
    "    push rbp",                            // +0x20
    "    push r12",                            // +0x18
    "    push r13",                            // +0x10
    "    push r14",                            // +0x08
    "    push r15",                            // +0x00
    // The frame is complete. A window-system conversion restarts the entry
    // here on a copy of it at the top of the replacement stack
    // (`oxide_syscall_restart`, `31fd§8`).
    // Assembler-local label: a symbol here would split the entry function
    // for every stack-depth tool that walks it.
    ".Loxide_syscall_entry_frame:",
    // Move SysV-arg regs into target order WITHOUT consuming the saved
    // slots. Linux x86_64 preserves the user's rdi/rsi/rdx/r10/r8/r9 across
    // a syscall (only rax/rcx/r11 are clobbered), so the epilogue restores
    // them from this frame. Per docs/15§1.3. Sources are memory, so the
    // shuffle has no register-clobber hazard.
    "    mov  rdi, [rsp + 0x70]",              // nr <- rax
    "    mov  rsi, [rsp + 0x50]",              // a0 <- rdi
    "    mov  rdx, [rsp + 0x58]",              // a1 <- rsi
    "    mov  rcx, [rsp + 0x60]",              // a2 <- rdx
    "    mov  r8,  [rsp + 0x38]",              // a3 <- r10
    "    mov  r9,  [rsp + 0x48]",              // a4 <- r8
    // a5 (the frame's r9 slot) exceeds the 6 SysV register args and is read
    // back out of the frame by syscall dispatch.
    // SysV wants rsp 16-aligned AT the `call`. Entry rsp = gs:[8], a
    // 16-aligned kstack top; 22 pushes = 0xb0 ≡ 0 (mod 16) — no pad needed.
    "    call oxide_syscall_dispatch",         // returns u64 retval in rax
    // F50: arm RFLAGS.TF for PTRACE_SINGLESTEP if the current task has
    // Task.singlestep set. Called BEFORE the GPR restore below, so the
    // SysV-clobbered set needs no save/restore dance — only the dispatch
    // retval in rax has to survive (the second push is the 16-align pad,
    // since rsp is ≡ 0 (mod 16) here and the `call` needs the same).
    "    push rax",                            // dispatch retval
    "    push rax",                            // 16-align pad
    "    lea  rdi, [rsp + 0x10 + 0x98]",       // &frame.rflags (past both pushes)
    "    call oxide_x86_arm_singlestep",
    "    pop  rax",                            // drop pad
    "    pop  rax",                            // dispatch retval back
    // SYSRET-eligibility, exactly Linux's: `do_syscall_64` runs the same
    // checks in C and returns a bool its asm caller branches on
    // ("Try to use SYSRET instead of IRET if
    // we're returning to a completely clean 64-bit userspace context").
    // `SYSRETQ` forces RIP := RCX and RFLAGS := R11, so it CANNOT return a
    // frame whose rcx/r11 are an independent interrupted context —
    // `rt_sigreturn`, `ptrace` and `execve` all install exactly that. Same
    // rax-preserving shape as the singlestep call above.
    "    push rax",                            // dispatch retval
    "    push rax",                            // 16-align pad
    "    lea  rdi, [rsp + 0x10]",              // &frame (past both pushes)
    "    call oxide_x86_sysret_ok",            // -> bool in al
    "    test al, al",
    "    pop  rcx",                            // drop pad (rcx is reloaded below)
    "    pop  rax",                            // dispatch retval back
    "    jz   3f",                             // not SYSRET-able -> IRETQ path
    // Restore the user GPRs from the frame. rax is NOT restored: it carries
    // the dispatch return value, and the frame's rax slot keeps the original
    // syscall nr for the whole dispatch (Linux `orig_ax`). rcx/r11 are not
    // restored either — on THIS path `oxide_x86_sysret_ok` has just proved
    // they equal the user RIP/RFLAGS, which is also what the x86_64 syscall
    // ABI says userspace may assume about them (clobbered).
    "    mov  r15, [rsp + 0x00]",
    "    mov  r14, [rsp + 0x08]",
    "    mov  r13, [rsp + 0x10]",
    "    mov  r12, [rsp + 0x18]",
    "    mov  rbp, [rsp + 0x20]",
    "    mov  rbx, [rsp + 0x28]",
    "    mov  r10, [rsp + 0x38]",
    "    mov  r9,  [rsp + 0x40]",
    "    mov  r8,  [rsp + 0x48]",
    "    mov  rdi, [rsp + 0x50]",
    "    mov  rsi, [rsp + 0x58]",
    "    mov  rdx, [rsp + 0x60]",
    // Return to user through the frame's IRETQ image. `execve` (P2-21) and
    // signal delivery rewrite exactly these slots via `current_pt_regs()`, so
    // `sysretq` lands wherever they point.
    "    mov  rcx, [rsp + 0x88]",              // user RIP
    "    mov  r11, [rsp + 0x98]",              // user RFLAGS (TF possibly set above)
    "    mov  rsp, [rsp + 0xa0]",              // user RSP (last write per sysretq spec)
    // The frame itself is abandoned below the kernel rsp we just dropped;
    // the next syscall starts fresh from the kstack top.
    // Hand GS back to user. `cli` first: the dispatch above may have run with
    // IRQs on, and an IRQ taken between the `swapgs` and the return would
    // enter through `oxide_irq_common`, which reads the SAVED CS — kernel —
    // and would therefore skip its own swapgs and run the handler on the user
    // GS base. `sysretq` reloads RFLAGS from r11, so clearing IF here costs
    // the returning thread nothing. No `gs:[…]` access may follow.
    "    cli",
    "    swapgs",
    "    sysretq",
    // ---- IRETQ return (Linux `swapgs_restore_regs_and_return_to_usermode`) --
    // The full-fidelity exit: restores rcx and r11 as ordinary registers and
    // takes RIP/CS/RFLAGS/RSP/SS from the frame's IRETQ image, which is the
    // top five quadwords of `PtRegs` by construction — so the whole return is
    // "restore the GPRs, drop to the image, iretq", the same shape as
    // `oxide_irq_resume_user`.
    "3:",
    // Also the return leg of a synchronous NT user callback entering user
    // mode from a frame on its own level stack (`31fd§3`): rsp = frame,
    // rax = value for user rax, kernel GS base live.
    ".globl oxide_syscall_iret_tail",
    "oxide_syscall_iret_tail:",
    "    mov  r15, [rsp + 0x00]",
    "    mov  r14, [rsp + 0x08]",
    "    mov  r13, [rsp + 0x10]",
    "    mov  r12, [rsp + 0x18]",
    "    mov  rbp, [rsp + 0x20]",
    "    mov  rbx, [rsp + 0x28]",
    "    mov  r11, [rsp + 0x30]",
    "    mov  r10, [rsp + 0x38]",
    "    mov  r9,  [rsp + 0x40]",
    "    mov  r8,  [rsp + 0x48]",
    "    mov  rdi, [rsp + 0x50]",
    "    mov  rsi, [rsp + 0x58]",
    "    mov  rdx, [rsp + 0x60]",
    "    mov  rcx, [rsp + 0x68]",
    // Drop the 15 GPR slots plus `vector`/`error`, leaving rsp on the frame's
    // rip/cs/rflags/rsp/ss image. rax still holds the dispatch retval.
    "    add  rsp, 0x88",
    // Unconditional, unlike the fault/IRQ tails: this path is only reachable
    // from a `syscall`, so the interrupted context is always ring 3. Same
    // `cli`-then-`swapgs` window rule as the SYSRET tail above.
    "    cli",
    "    swapgs",
    "    iretq",
    ".size oxide_syscall_entry, . - oxide_syscall_entry",
    // Restart a syscall entry on `rdi`, a complete `PtRegs` frame at the top
    // of the published entry stack: the dispatch runs again from the start,
    // as if the `syscall` had landed there. IRQs masked, kernel GS live.
    ".globl oxide_syscall_restart",
    ".type  oxide_syscall_restart, @function",
    "oxide_syscall_restart:",
    "    mov  rsp, rdi",
    "    jmp  .Loxide_syscall_entry_frame",
    ".size oxide_syscall_restart, . - oxide_syscall_restart",
    // There is no 32-bit syscall table. AMD cannot disable compatibility-mode
    // SYSCALL, so give CSTAR Linux's safe refusal shape instead of leaving a
    // firmware or pre-suspend address installed.
    ".globl oxide_syscall32_ignore",
    ".type  oxide_syscall32_ignore, @function",
    "oxide_syscall32_ignore:",
    "    mov rax, {enosys}",
    "    sysret",
    ".size oxide_syscall32_ignore, . - oxide_syscall32_ignore",
    user_cs = const USER_CS_SELECTOR,
    user_ss = const USER_SS_SELECTOR,
    vec_syscall = const PT_REGS_VECTOR_SYSCALL_IMM,
    enosys = const -(syscall::Errno::Enosys.as_i32()),
);

#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
extern "C" {
    fn oxide_syscall_entry();
    fn oxide_syscall32_ignore();
    fn oxide_syscall_restart(frame: *mut PtRegs) -> !;
}

/// Run the current syscall entry again from the start on `frame`, abandoning
/// every kernel frame above the caller (`31fd§8`).
/// # SAFETY: IRQs masked; `frame` is a complete copy of this entry's user
/// frame at the top of a kernel stack the task owns, already published as
/// the entry stack (`publish_entry_stack`); nothing on the abandoned stack
/// is owned (no lock, guard or allocation awaits a drop).
/// # C: O(1)
#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
pub unsafe fn restart_syscall_on(frame: *mut PtRegs) -> ! {
    // SAFETY: forwarded caller contract.
    unsafe { oxide_syscall_restart(frame) }
}

/// Asm-callable mirror of the tail of Linux's `do_syscall_64()`,
/// which likewise runs these checks in C and
/// hands its asm caller a bool: may this return use `SYSRETQ`, or must it take
/// the slower full-fidelity `IRETQ` path?
///
/// The rules themselves live in `hal::uregs::x86_64::sysret_ok` — ungated and
/// host-unit-tested, since getting them wrong is either a silently corrupted
/// user context (`rt_sigreturn` losing rcx/r11) or a `#GP` at CPL0 with the
/// user's stack loaded.
///
/// # SAFETY: caller is the syscall epilogue; `regs` is the live entry frame on
/// this CPU's per-task syscall kstack.
/// # C: O(1)
/// # Ctx: syscall-return tail, IRQs masked
#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
#[no_mangle]
pub unsafe extern "C" fn oxide_x86_sysret_ok(regs: *const crate::PtRegs) -> bool {
    if regs.is_null() { return false; }
    // SAFETY: per fn contract — `regs` is the live syscall entry frame, owned
    // by this CPU until the epilogue consumes it.
    let r = unsafe { &*regs };
    let result = hal::uregs::x86_64::sysret_ok(
        r.rcx, r.rip, r.r11, r.rflags, r.cs, r.ss,
        crate::gdt::USER_CS_SELECTOR, crate::gdt::USER_SS_SELECTOR, hal::USER_VA_END);
    #[cfg(feature = "debug-faultdiag")]
    if (0x1400_0000_0..0x2000_0000_0).contains(&r.rip) {
        klog::write_raw(b"[WINDOWS-PE-SYSCALL-RETURN] rip=");
        klog::write_hex_u64(r.rip);
        klog::write_raw(b" rcx=");
        klog::write_hex_u64(r.rcx);
        klog::write_raw(b" r11=");
        klog::write_hex_u64(r.r11);
        klog::write_raw(b" rflags=");
        klog::write_hex_u64(r.rflags);
        klog::write_raw(if result { b" path=sysret\n" } else { b" path=iret\n" });
    }
    result
}

/// The active task's saved `PtRegs` per `13§5` — the frame
/// `oxide_syscall_entry` pushed at the top of this CPU's per-task syscall
/// kernel stack, and the frame its epilogue returns through. Null before
/// the per-CPU kstack slot is armed (boot-only kthread path).
///
/// Used by `sys_fork` (read the parent's user state to build the child's
/// resume frame), `sys_execve` (rewrite rip/rsp/rflags so `sysretq` lands
/// in the new program without returning to the caller) and signal
/// delivery/restore. Editing the frame in place IS "return from this
/// syscall as if the user had been in that state all along".
///
/// # SAFETY (for callers dereferencing it): caller is
/// `oxide_syscall_dispatch` running on the active task's per-task kernel
/// stack, so the frame is live and singly-owned per `13§5`.
/// # C: O(1)
pub fn current_pt_regs() -> *mut PtRegs {
    let top = percpu_syscall_kstack();
    if top == 0 { return core::ptr::null_mut(); }
    (top - PT_REGS_BYTES as u64) as *mut PtRegs
}

/// Top of the active task's per-task syscall kernel stack — the value the
/// entry asm loads from `gs:[8]`, and the high end of the `PtRegs` frame
/// `current_pt_regs` derives. `0` when the slot has not been armed yet.
/// # C: O(1)
pub fn current_kstack_top() -> u64 {
    percpu_syscall_kstack()
}

// `oxide_syscall_dispatch` is defined in the kernel crate; the asm
// stub above references it by symbol. See `kernel/src/syscall_glue.rs`.

/// Update `OXIDE_SYSCALL_KSTACK` to `top` -- the next syscall from
/// user mode will switch to this stack via the asm prologue. The
/// scheduler calls this on every task-switch in tandem with
/// `set_rsp0` so each user task syscalls onto its own kernel
/// stack (per-task isolation per `13§5`). Without this, two
/// user tasks sharing a single boot-time scratch stack would
/// clobber each other's syscall state if one ctx-switches mid-
/// syscall.
/// # SAFETY: caller holds the runqueue invariant for the task
/// owning this stack; preempt-off; single-CPU UP.
/// # C: O(1)
pub unsafe fn set_syscall_kstack(top: u64) {
    // Write THIS CPU's per-task kstack slot (gs:[8]). Called from schedule()
    // on every switch (after set_percpu_base, so gs is valid). The next
    // syscall on this CPU loads it via the entry stub.
    #[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
    // SAFETY: kernel mode runs with the kernel per-CPU GS base (entry
    // swapgs); offset 8 is the per-task syscall-kstack slot in that page.
    unsafe { core::arch::asm!("mov gs:[8], {v}", v = in(reg) top, options(nostack, preserves_flags)); }
    #[cfg(not(all(target_arch = "x86_64", target_os = "oxide-kernel")))]
    { let _ = top; }
}

/// Initialise THIS CPU's syscall-kstack slot (gs:[8]) to a known stack —
/// called from kmain right AFTER `set_percpu_base` (gs valid). Defensive:
/// the first switch-to-user overwrites it via `set_syscall_kstack`, but
/// this guards against any syscall before the first schedule. The BSP
/// passes `boot_syscall_kstack_top()`; an AP passes its own scratch top.
/// # SAFETY: gs must already point at this CPU's per-CPU area.
/// # C: O(1)
pub unsafe fn init_percpu_syscall_kstack(top: u64) {
    // SAFETY: per fn contract — gs is the per-CPU area; same slot as set_syscall_kstack.
    unsafe { set_syscall_kstack(top); }
}

/// Rebuild IA32_STAR/LSTAR/CSTAR/FMASK + EFER.SCE for `syscall` entry.
/// Called at boot, on AP bring-up, and after S3 resume, always after the
/// kernel-owned GDT is in place (STAR's selector pair is keyed to
/// KERNEL_CS=0x10 / KERNEL_DS=0x18). Values come from the running kernel,
/// never from firmware or the pre-suspend MSR image.
///
/// # SAFETY: caller runs at CPL0 with IRQs masked after loading the
/// kernel-owned GDT. MSR values agree with that GDT layout.
/// # C: O(1)
/// # Ctx: IRQ-off, current CPU exclusively owned by boot/AP/resume path
pub unsafe fn install_syscall_msrs() {
    #[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
    {
        // Do not touch gs:[8] here. The boot caller has not installed GS yet,
        // and AP/resume callers must preserve the stack slot they already own.

        // SAFETY: privileged MSR writes at CPL=0; values are constructed
        // from kernel-controlled constants and entry symbols matching the GDT.
        unsafe {
            use crate::cpu::{rdmsr, wrmsr};
            let efer = rdmsr(IA32_EFER);
            wrmsr(IA32_EFER, efer | EFER_SCE);

            let image = syscall_msr_image(
                oxide_syscall_entry as *const () as usize as u64,
                oxide_syscall32_ignore as *const () as usize as u64,
                crate::cpucaps::ident().vendor == crate::cpucaps::Vendor::Intel,
            );
            wrmsr(IA32_STAR, image.star);
            wrmsr(IA32_LSTAR, image.lstar);
            if let Some(cstar) = image.cstar { wrmsr(IA32_CSTAR, cstar); }
            wrmsr(IA32_FMASK, image.sfmask);
        }
    }
}

#[cfg(test)]
#[path = "syscall/tests.rs"]
mod tests;
