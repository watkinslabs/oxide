// Privileged-control-register reads per `20§7`.
//
// These return whatever the bootloader programmed; the kernel logs
// them before any subsystem touches paging so the VMM bring-up has
// a known-good baseline to work from.

#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
use core::arch::asm;

/// DIAG: arm DR0 as an 8-byte WRITE data-watchpoint at `va`. A guest user
/// (or kernel) write to those 8 bytes raises #DB (trap-type, after the store).
/// DR7: L0=1 (enable DR0), R/W0=01 (write), LEN0=10 (8 bytes). `va` must be
/// 8-aligned. # SAFETY: privileged; legal at CPL=0.
/// # C: O(1)
#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
pub unsafe fn set_data_watchpoint(va: u64) {
    let dr7 = dr7_dr0_write_8();
    // SAFETY: mov to dr0/dr7 is privileged, legal at CPL=0; no memory effects.
    unsafe {
        asm!("mov dr0, {}", in(reg) va,  options(nostack, preserves_flags));
        asm!("mov dr7, {}", in(reg) dr7, options(nostack, preserves_flags));
    }
}

// DR7 bit-field constants live in `debugreg::dr7`, the crate's single owner of
// the debug-control layout (`07§5`). The diagnostic watchpoints below and the
// per-task ptrace layer both name them from there.
#[cfg(any(test, all(target_arch = "x86_64", target_os = "oxide-kernel")))]
use crate::debugreg::dr7::{
    len_shift, rw_shift, DR7_GE, DR7_L0, DR7_LEN_8, DR7_RESERVED_ONE, DR7_RW_WRITE,
};
#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel", feature = "debug-hw-watchpoint"))]
use crate::debugreg::dr7::DR7_L1;

#[cfg(any(test, all(target_arch = "x86_64", target_os = "oxide-kernel")))]
const fn dr7_dr0_write_8() -> u64 {
    DR7_L0 | DR7_GE | DR7_RESERVED_ONE
        | (DR7_RW_WRITE << rw_shift(0))
        | (DR7_LEN_8 << len_shift(0))
}

/// DIAG (`debug-hw-watchpoint`): arm DR0+DR1 as 8-byte WRITE data
/// watchpoints covering a whole 16-byte `HoleHdr` at `base` — DR0 over
/// `[base, base+8)` (the `size` field) and DR1 over `[base+8, base+16)`
/// (the `next` field). A CPL=0 (or CPL=3) write to any of those 16 bytes
/// raises #DB (trap-type, after the store) so the kalloc corruption hunt's
/// in-kernel #DB handler can print the writer's `rip`. `base` must be
/// 8-aligned (every `HoleHdr` is, `MIN_HOLE_ALIGN == 8`). Re-arming
/// replaces whatever block was previously watched (single most-recently-
/// freed block, per the v1 diagnostic scope).
/// # SAFETY: privileged DR0/DR1/DR7 writes; legal at CPL=0; no mem effects.
/// # C: O(1)
#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel", feature = "debug-hw-watchpoint"))]
pub unsafe fn arm_hole_watchpoint(base: u64) {
    let dr7 = dr7_dr0_write_8() | DR7_L1
        | (DR7_RW_WRITE << rw_shift(1)) | (DR7_LEN_8 << len_shift(1));
    // SAFETY: mov to dr0/dr1/dr7 is privileged, legal at CPL=0; no memory
    // effects. DR0/DR1 hold the watched HoleHdr word addresses; DR7 enables
    // both as 8-byte write watchpoints per the field constants above.
    unsafe {
        asm!("mov dr0, {}", in(reg) base,           options(nostack, preserves_flags));
        asm!("mov dr1, {}", in(reg) base + 8,       options(nostack, preserves_flags));
        asm!("mov dr7, {}", in(reg) dr7,            options(nostack, preserves_flags));
    }
}

/// DIAG (`debug-hw-watchpoint`): clear DR7's L0/L1 local-enable bits,
/// disarming both `arm_hole_watchpoint` watchpoints. Called when kalloc's
/// own `alloc()` legitimately reclaims the watched block — proof the write
/// that follows is expected reuse, not a stale-pointer UAF, so the
/// watchpoint should go quiet instead of flagging the new owner's normal
/// writes into memory it validly just received.
/// # SAFETY: privileged DR7 write; legal at CPL=0; no memory effects.
/// # C: O(1)
#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel", feature = "debug-hw-watchpoint"))]
pub unsafe fn disarm_hole_watchpoint() {
    // SAFETY: mov to dr7 is privileged, legal at CPL=0; no memory effects.
    // Clearing to 0 disables all four DRn local-enable bits at once.
    unsafe {
        asm!("mov dr7, {}", in(reg) 0u64, options(nostack, preserves_flags));
    }
}

/// DIAG (`debug-hw-watchpoint`): read back the DR0 and DR1 watch addresses
/// so the #DB handler can name which HoleHdr word a trap hit.
/// # SAFETY: privileged DR reads; legal at CPL=0.
/// # C: O(1)
#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel", feature = "debug-hw-watchpoint"))]
pub unsafe fn read_dr0_dr1() -> (u64, u64) {
    let (a, b): (u64, u64);
    // SAFETY: mov from dr0/dr1 is privileged, legal at CPL=0; pure reads.
    unsafe {
        asm!("mov {}, dr0", out(reg) a, options(nostack, preserves_flags));
        asm!("mov {}, dr1", out(reg) b, options(nostack, preserves_flags));
    }
    (a, b)
}

/// DIAG: read DR6 (debug status) and clear it (write 0). Bit 0 set ⇒ DR0 hit.
/// # SAFETY: privileged; legal at CPL=0.
/// # C: O(1)
#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
pub unsafe fn read_clear_dr6() -> u64 {
    let v: u64;
    // SAFETY: mov from/to dr6 is privileged, legal at CPL=0.
    unsafe {
        asm!("mov {}, dr6", out(reg) v, options(nostack, preserves_flags));
        asm!("mov dr6, {}", in(reg) 0u64, options(nostack, preserves_flags));
    }
    v
}

/// Read CR3 — page-table base + PCID per Intel SDM Vol. 3 §4.5.
/// # SAFETY: privileged read; legal at CPL=0.
/// # C: O(1)
pub fn read_cr3() -> u64 {
    #[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
    {
        let v: u64;
        // SAFETY: `mov r, cr3` is privileged but legal at CPL=0
        // with no memory effects.
        unsafe {
            asm!("mov {}, cr3", out(reg) v, options(nomem, nostack, preserves_flags));
        }
        return v;
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "oxide-kernel")))]
    { 0 }
}

/// Read CR0.
/// # C: O(1)
pub fn read_cr0() -> u64 {
    #[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
    {
        let v: u64;
        // SAFETY: `mov r, cr0` is privileged but legal at CPL=0.
        unsafe {
            asm!("mov {}, cr0", out(reg) v, options(nomem, nostack, preserves_flags));
        }
        return v;
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "oxide-kernel")))]
    { 0 }
}

/// Read CR4.
/// # C: O(1)
pub fn read_cr4() -> u64 {
    #[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
    {
        let v: u64;
        // SAFETY: `mov r, cr4` is privileged but legal at CPL=0.
        unsafe {
            asm!("mov {}, cr4", out(reg) v, options(nomem, nostack, preserves_flags));
        }
        return v;
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "oxide-kernel")))]
    { 0 }
}

/// Force `CR4.FSGSBASE` off on THIS CPU.
///
/// Must run on every CPU before it can execute ring-3 code, and before
/// anything installs a GS base. With the bit set, unprivileged `wrgsbase`
/// replaces the base that ring 0 reads for every per-CPU access — the next
/// kernel entry writes and pivots through an attacker-chosen pointer — and
/// the paranoid exception entry loses its only GS-independent way to tell a
/// kernel GS base from a user one (`msr::gs_base_is_kernel`).
///
/// # SAFETY: privileged CR4 write, legal at CPL=0. CR4 is per-CPU and the
/// calling CPU is its own sole writer during bring-up.
/// # C: O(1)
/// # Ctx: pre-init, per CPU, IRQ-off
pub unsafe fn clear_cr4_fsgsbase() {
    #[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
    // SAFETY: per fn-level contract — privileged CR4 read/write at CPL=0 during this CPU's own bring-up; no other CPU writes this CR4.
    unsafe {
        let mut cr4: u64;
        asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags));
        cr4 = crate::msr::cr4_without_fsgsbase(cr4);
        asm!("mov cr4, {}", in(reg) cr4, options(nomem, nostack, preserves_flags));
    }
}

/// Enable CR4 bits required to let user code execute SSE/SSE2
/// instructions: OSFXSR (bit 9, FXSAVE/FXRSTOR enable +
/// SSE-via-XMM legal) and OSXMMEXCPT (bit 10, allow #XF). Also
/// clears CR0.EM (bit 2 — emulate-x87) so SSE doesn't redirect
/// to #UD/#NM, and sets CR0.MP (bit 1 — task-switched FPU is
/// monitored). musl's libc startup uses `movq %rbx, %xmm0` and
/// similar SSE2 instructions; without this they raise #UD.
/// Also sets CR0.WP (bit 16) so CPL=0 writes honor the user-PTE
/// read-only bit: kernel writes into a COW-shared user page fault
/// into do_wp_page instead of silently mutating the shared frame.
/// # SAFETY: privileged CR0/CR4 writes legal at CPL=0; called once
/// per CPU at boot (BSP `_start_rust` + each AP `ap_main_x86`) before
/// that CPU runs user code. CR0/CR4 are per-CPU registers.
/// # C: O(1)
pub unsafe fn enable_sse(is_bsp: bool) {
    #[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
    // SAFETY: per fn-level contract — privileged CR0/CR4 reads/writes legal at CPL=0; called once per CPU pre-userspace; CR0/CR4 are per-CPU so each CPU is the sole writer of its own.
    unsafe {
        let mut cr0: u64;
        asm!("mov {}, cr0", out(reg) cr0, options(nomem, nostack, preserves_flags));
        cr0 &= !(1u64 << 2); // clear EM
        cr0 |=  1u64 << 1; // set MP
        cr0 |=  1u64 << 16; // set WP — CPL=0 honors user PTE RO so kernel writes to COW-shared user pages take #PF into do_wp_page instead of silently mutating the shared frame (Linux X86_CR0_WP)
        asm!("mov cr0, {}", in(reg) cr0, options(nomem, nostack, preserves_flags));
        let mut cr4: u64;
        asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags));
        cr4 |= (1u64 << 9) | (1u64 << 10);
        asm!("mov cr4, {}", in(reg) cr4, options(nomem, nostack, preserves_flags));
        // Enable full extended-state (AVX/AVX512) context-switching on this
        // CPU: CR4.OSXSAVE + XCR0 so fpu_save/restore use XSAVE, not the
        // FXSAVE that drops YMM/ZMM. Must follow OSFXSR above. No-op on a
        // CPU without XSAVE (keeps the FXSAVE fallback). SAFETY: same
        // per-CPU-pre-userspace contract as this fn; CR4/XCR0 per-CPU.
        crate::fpu::xstate_init(is_bsp);
        // Linux `fpu__init_system_mxcsr()`: cache this CPU's implemented MXCSR
        // bits. `rt_sigreturn` rejects a user MXCSR outside them, because
        // `fxrstor`/`xrstor64` #GP on a reserved MXCSR bit and that fault
        // would land in the kernel. Must follow OSFXSR — it runs `fxsave`.
        // SAFETY: same per-CPU-pre-userspace contract as this fn; CR0.TS is
        // clear here so the `fxsave` cannot #NM.
        crate::fpu::mxcsr_mask_init();
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "oxide-kernel")))]
    { let _ = is_bsp; }
}

/// Per-CPU architectural enablement that must run on the BSP and on every AP,
/// in that order. [`enable_sse`] does the unconditional part; this adds the
/// features whose availability the BSP decides once and every AP then follows.
///
/// `is_bsp` is what makes the follow work: the BSP builds the capability
/// record (`20§2.2`) and every optional-feature decision reads it; an AP only
/// enforces the floor and intersects its own CPUID into the record.
///
/// # SAFETY: privileged CR0/CR4 writes, legal at CPL=0; called once per CPU
/// before that CPU runs user code, and the control registers are per-CPU.
/// # C: O(1)
pub unsafe fn enable_cpu_features(is_bsp: bool) {
    // SAFETY: per fn-level contract — each call is this CPU's own single pre-userspace enablement.
    unsafe {
        if is_bsp { crate::cpucaps::init_boot(); } else { crate::cpucaps::init_secondary(); }
        enable_sse(is_bsp);
        crate::pkru::setup_pku(is_bsp);
        setup_smep();
    }
}

/// CR4 with SMEP set when the record has it (`20§2.2`): ring 0 then faults
/// on fetching from a user page. Pure for the hosted check. # C: O(1)
pub const fn cr4_with_smep(cr4: u64, smep: bool) -> u64 { if smep { cr4 | crate::msr::CR4_SMEP } else { cr4 } }

/// Enable SMEP on this CPU when every CPU so far has it.
/// # SAFETY: privileged CR4 write at CPL=0, per-CPU, pre-userspace.
/// # C: O(1)
unsafe fn setup_smep() {
    #[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
    // SAFETY: per fn contract — CR4 is this CPU's own register; SMEP only restricts ring-0 instruction fetch from user pages, which the kernel never performs.
    unsafe {
        let cr4: u64;
        asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags));
        let next = cr4_with_smep(cr4, crate::cpucaps::has(crate::cpucaps::feature::SMEP));
        if next != cr4 { asm!("mov cr4, {}", in(reg) next, options(nomem, nostack, preserves_flags)); }
    }
}

/// Read IA32_EFER MSR (long-mode + NX enable).
/// # C: O(1)
pub fn read_efer() -> u64 {
    #[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
    {
        let lo: u32; let hi: u32;
        // SAFETY: `rdmsr` is privileged but legal at CPL=0; ECX
        // selects the MSR (0xC0000080 = IA32_EFER).
        unsafe {
            asm!(
                "rdmsr",
                in("ecx") 0xc000_0080u32,
                out("eax") lo,
                out("edx") hi,
                options(nomem, nostack, preserves_flags),
            );
        }
        return ((hi as u64) << 32) | (lo as u64);
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "oxide-kernel")))]
    { 0 }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_fallback_returns_zero() {
        assert_eq!(read_cr0(), 0);
        assert_eq!(read_cr3(), 0);
        assert_eq!(read_cr4(), 0);
        assert_eq!(read_efer(), 0);
    }

    #[test]
    fn dr0_write_watchpoint_uses_named_dr7_fields() {
        assert_eq!(dr7_dr0_write_8(), 0x0009_0601);
    }
}
