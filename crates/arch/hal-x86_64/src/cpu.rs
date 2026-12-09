use hal::CpuOps;

#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
use crate::msr;

/// Write the 64-bit value `val` to MSR `sel`.
/// # SAFETY: `wrmsr` is privileged at CPL=0; the caller owns the meaning of
/// whichever architectural register `sel` names.
/// # C: O(1)
#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
#[inline]
pub unsafe fn wrmsr(sel: u32, val: u64) {
    // SAFETY: per fn contract — `wrmsr` is legal at CPL=0; ECX selects the
    // register, EDX:EAX carry the value; no memory effect.
    unsafe {
        core::arch::asm!(
            "wrmsr",
            in("ecx") sel,
            in("eax") val as u32,
            in("edx") (val >> 32) as u32,
            options(nomem, nostack, preserves_flags),
        );
    }
}

/// Read the 64-bit value of MSR `sel`.
/// # SAFETY: `rdmsr` is privileged at CPL=0; reads only.
/// # C: O(1)
#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
#[inline]
pub unsafe fn rdmsr(sel: u32) -> u64 {
    let lo: u32; let hi: u32;
    // SAFETY: per fn contract — `rdmsr` is legal at CPL=0; ECX selects the
    // register; no memory effect.
    unsafe {
        core::arch::asm!(
            "rdmsr",
            in("ecx") sel,
            out("eax") lo, out("edx") hi,
            options(nomem, nostack, preserves_flags),
        );
    }
    ((hi as u64) << 32) | (lo as u64)
}

/// `rdmsr` that returns `None` instead of dying when the MSR is not
/// implemented. The `__ex_table` entry points the #GP at the `3:` label,
/// where `edx:eax` are zeroed and the carry-style flag register reports the
/// fault — the same recovery shape `oxide_raw_copy_from_user` uses.
///
/// # SAFETY: privileged instruction, legal at CPL=0. Reads no memory. A #GP
/// from an unimplemented MSR is recovered by the fixup, so the only
/// requirement on the caller is that a fault here is acceptable.
/// # C: O(1)
#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
pub unsafe fn rdmsr_safe(msr: u32) -> Option<u64> {
    let lo: u32; let hi: u32; let ok: u32;
    // SAFETY: per fn contract — the `__ex_table` entry recovers the #GP an
    // unimplemented `msr` raises, landing at `3:` with ok = 0.
    unsafe {
        core::arch::asm!(
            "mov {ok:e}, 1",
            "2: rdmsr",
            "   jmp 4f",
            "3: xor eax, eax",
            "   xor edx, edx",
            "   mov {ok:e}, 0",
            "4:",
            ".pushsection __ex_table,\"a\"",
            ".balign 8",
            ".long 2b - .",
            ".long 3b - .",
            ".popsection",
            ok = out(reg) ok,
            in("ecx") msr, out("eax") lo, out("edx") hi,
            options(nostack),
        );
    }
    if ok == 0 { None } else { Some(((hi as u64) << 32) | (lo as u64)) }
}

/// `wrmsr` that returns `false` instead of dying when the MSR (or the
/// value) is rejected with #GP; recovery as in [`rdmsr_safe`].
///
/// # SAFETY: privileged instruction, legal at CPL=0. The caller owns the
/// meaning of the write; a #GP is recovered by the `__ex_table` fixup.
/// # C: O(1)
#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
pub unsafe fn wrmsr_safe(msr: u32, val: u64) -> bool {
    let ok: u32;
    // SAFETY: per fn contract — the `__ex_table` entry recovers the #GP a
    // rejected write raises, landing at `3:` with ok = 0.
    unsafe {
        core::arch::asm!(
            "mov {ok:e}, 1",
            "2: wrmsr",
            "   jmp 4f",
            "3: mov {ok:e}, 0",
            "4:",
            ".pushsection __ex_table,\"a\"",
            ".balign 8",
            ".long 2b - .",
            ".long 3b - .",
            ".popsection",
            ok = out(reg) ok,
            in("ecx") msr, in("eax") val as u32, in("edx") (val >> 32) as u32,
            options(nostack),
        );
    }
    ok != 0
}

/// Write IA32_FS_BASE MSR (0xC000_0100) — the per-thread FS-segment
/// base used by user-space TLS (`fs:0x...`). Single-CPU v1; the
/// caller (typically `sys_arch_prctl(ARCH_SET_FS, va)`) owns the
/// invariant that the value is a valid user VA.
///
/// # SAFETY: `wrmsr` is privileged at CPL=0; `va` becomes the next
/// user-mode FS_BASE on this CPU. Caller validates `va` is canonical
/// and below `USER_VA_END` if user-supplied.
/// # C: O(1)
/// # Ctx: syscall process context, IRQs enabled
pub unsafe fn set_user_fs_base(va: u64) {
    #[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
    // SAFETY: per fn contract — privileged write of the architectural FS_BASE register with a caller-validated user VA.
    unsafe { wrmsr(msr::IA32_FS_BASE, va); }
    #[cfg(not(all(target_arch = "x86_64", target_os = "oxide-kernel")))]
    { let _ = va; }
}

/// Read IA32_FS_BASE MSR (0xC000_0100). Inverse of `set_user_fs_base`;
/// `arch_prctl(ARCH_GET_FS, &out)` plumbs through this.
/// # SAFETY: `rdmsr` is privileged at CPL=0; reads only.
/// # C: O(1)
pub unsafe fn get_user_fs_base() -> u64 {
    #[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
    // SAFETY: per fn contract — privileged read of the architectural FS_BASE register; no memory effect.
    unsafe { rdmsr(msr::IA32_FS_BASE) }
    #[cfg(not(all(target_arch = "x86_64", target_os = "oxide-kernel")))]
    { 0 }
}

/// Write this thread's USER GS base.
///
/// The value goes to `IA32_KERNEL_GS_BASE`, not `IA32_GS_BASE`: kernel mode
/// runs with the per-CPU area in the live GS base, and the shadow register is
/// what the exit-path `swapgs` promotes on the way to ring 3. Writing
/// `IA32_GS_BASE` here would replace this CPU's per-CPU base — the exact
/// takeover `clear_cr4_fsgsbase` exists to prevent ring 3 from performing.
///
/// # SAFETY: `wrmsr` is privileged at CPL=0. Caller validates `va` is below
/// `TASK_SIZE_MAX` if user-supplied (`arch_prctl` answers EPERM otherwise),
/// which keeps it canonical AND keeps bit 63 clear — the paranoid exception
/// entry's kernel-vs-user GS test depends on that.
/// # C: O(1)
/// # Ctx: syscall context
pub unsafe fn set_user_gs_base(va: u64) {
    #[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
    // SAFETY: per fn contract — privileged write of the shadow GS base with a caller-validated user VA; the live per-CPU GS base is untouched.
    unsafe { wrmsr(msr::IA32_KERNEL_GS_BASE, va); }
    #[cfg(not(all(target_arch = "x86_64", target_os = "oxide-kernel")))]
    { let _ = va; }
}

/// Read this thread's USER GS base. Inverse of `set_user_gs_base`; valid only
/// in kernel mode, where the user base is the shadow register.
/// # SAFETY: `rdmsr` is privileged at CPL=0; reads only.
/// # C: O(1)
pub unsafe fn get_user_gs_base() -> u64 {
    #[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
    // SAFETY: per fn contract — privileged read of the shadow GS base; no memory effect.
    unsafe { rdmsr(msr::IA32_KERNEL_GS_BASE) }
    #[cfg(not(all(target_arch = "x86_64", target_os = "oxide-kernel")))]
    { 0 }
}

/// Halt this CPU until the next IRQ. `hlt` per `20§4`. On host fallback,
/// returns immediately so hosted unit tests can exercise call sites.
/// # C: O(1)
/// # Ctx: idle path
pub fn halt() {
    #[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
    {
        // SAFETY: `hlt` is a privileged instruction; in kernel mode
        // (CPL=0) it parks the core until the next IRQ — no memory
        // effects beyond architectural state.
        unsafe { core::arch::asm!("hlt", options(nomem, nostack, preserves_flags)) };
    }
}

/// Enable interrupts and park — Linux `native_safe_halt`, `sti; hlt`.
///
/// `sti` opens an interrupt shadow that covers exactly the following
/// instruction, so the core is guaranteed to be halted before the first
/// interrupt it just unmasked can be delivered. Writing the two as separate
/// statements loses that guarantee in one direction (a wakeup consumed before
/// the halt) and writing `hlt` alone loses it in the other, far worse one: the
/// core parks with the mask closed and only a non-maskable interrupt can
/// disturb it again — no tick, no IPI, no device.
/// # C: O(1)
/// # Ctx: idle path, entered with interrupts masked
pub fn safe_halt() {
    #[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
    {
        // SAFETY: `sti; hlt` at CPL=0 unmasks interrupts and parks the core
        // until one arrives; `preserves_flags` is deliberately absent because
        // this writes IF.
        unsafe { core::arch::asm!("sti; hlt", options(nomem, nostack)) };
    }
}

/// Enable interrupts and enter the firmware-selected monitor-wait state.
/// The probe tied the hint to CPUID leaf five before this path was published,
/// and `sti` is adjacent to `mwait` so a wakeup cannot land in between.
/// # C: O(sleep)
/// # Ctx: idle path, entered with interrupts masked
pub fn acpi_mwait(hint: u32) {
    #[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
    {
        // SAFETY: the ACPI C-state provider admitted this CPUID-supported
        // hint; at CPL0 `sti; mwait` atomically opens the interrupt wake path.
        unsafe { core::arch::asm!("sti; mwait", in("eax") hint, in("ecx") 1u32, options(nostack)); }
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "oxide-kernel")))]
    { let _ = hint; }
}

/// Write back and invalidate the local cache before a C3 entry on a platform
/// whose fixed table explicitly authorises that operation. # C: O(1)
/// # Ctx: idle path, interrupts masked
pub fn writeback_invalidate_cache() {
    #[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
    {
        // SAFETY: this is a privileged architectural cache operation; the
        // C-state provider only calls it after firmware declared it usable.
        unsafe { core::arch::asm!("wbinvd", options(nostack)); }
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "oxide-kernel")))]
    { core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst); }
}

/// Memory barrier ordering MMIO writes per `06§2`.
/// # C: O(1)
pub fn mmio_barrier() {
    #[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
    {
        // SAFETY: `mfence` is unprivileged; orders all loads + stores
        // before any subsequent loads + stores per Intel SDM 8.2.5.
        unsafe { core::arch::asm!("mfence", options(nomem, nostack, preserves_flags)) };
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "oxide-kernel")))]
    {
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
    }
}

/// Order prior stores before an x2APIC ICR MSR write. That WRMSR is not
/// serializing and MFENCE does not order it, so LFENCE follows; parts that
/// clear `APIC_MSRS_FENCE` (AMD, Hygon) need neither.
/// # C: O(1)
#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
pub fn weak_wrmsr_fence() {
    if !crate::cpucaps::has(crate::cpucaps::feature::APIC_MSRS_FENCE) { return; }
    // SAFETY: `mfence; lfence` are unprivileged ordering instructions with no other effect.
    unsafe { core::arch::asm!("mfence", "lfence", options(nostack, preserves_flags)) };
}

// ---------------------------------------------------------------------------
// CpuOps (`20§7`)
// ---------------------------------------------------------------------------

/// `current_cpu` reads `gs:0` — the per-CPU area's first word holds
/// `cpu_id`. Boot path (kernel's `_start`) writes `GS_BASE` via
/// `set_percpu_base` after carving the area out of the BSS per-CPU
/// table. Until SMP support lands, `cpu_count` returns 1 and the
/// boot CPU writes `cpu_id = 0` so the read returns 0 even when the
/// HAL is wired up.
pub struct X86CpuOps;

/// `AT_HWCAP2` bit 0: ring-3 MONITOR/MWAIT enabled.
pub const HWCAP2_RING3MWAIT: u64 = 1 << 0;

impl CpuOps for X86CpuOps {
    /// `AT_HWCAP`: the common CPUID.1 EDX capability word (`20§2.3`).
    /// # C: O(1)
    fn cpu_hwcap() -> u64 { crate::cpucaps::words()[crate::cpucaps::feature::W_1_EDX] as u64 }

    /// `AT_HWCAP2`: ring-3 MWAIT when enabled; FSGSBASE stays clear
    /// (`20§2.3`). # C: O(1)
    fn cpu_hwcap2() -> u64 { if crate::cpucaps::has(crate::cpucaps::feature::RING3MWAIT) { HWCAP2_RING3MWAIT } else { 0 } }

    /// # C: O(1)
    fn cpu_min_sigstksz() -> u64 { crate::min_sigstksz() as u64 }

    /// # C: O(1)
    fn current_cpu() -> u32 {
        #[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
        {
            let id: u32;
            // SAFETY: `mov %gs:0, %eax` reads the 32-bit word at
            // `GS_BASE + 0`. Boot path guarantees GS_BASE is set
            // (see `set_percpu_base`) and that offset 0 of the
            // per-CPU area holds the CPU id.
            unsafe {
                core::arch::asm!(
                    "mov {id:e}, gs:[0]",
                    id = out(reg) id,
                    options(nomem, nostack, preserves_flags),
                );
            }
            id
        }
        #[cfg(not(all(target_arch = "x86_64", target_os = "oxide-kernel")))]
        { 0 }
    }

    /// v1 single-CPU; SMP enumeration lands with the APIC bring-up.
    /// # C: O(1)
    fn cpu_count() -> u32 { 1 }

    /// # C: O(1)
    fn halt() { halt(); }

    /// # C: O(1)
    fn safe_halt() { safe_halt(); }

    /// # C: O(1)
    fn mmio_barrier() { mmio_barrier(); }

    /// Installs the per-CPU base by `wrmsr(IA32_GS_BASE)` — deliberately NOT
    /// `wrgsbase`, which would require `CR4.FSGSBASE`. That bit also hands
    /// ring 3 `wrgsbase`, and ring 3 rewriting the base ring 0 reads for
    /// `gs:[…]` is an arbitrary kernel write plus a stack pivot on the next
    /// kernel entry. `clear_cr4_fsgsbase` keeps the bit off; this MSR write
    /// is what works without it.
    /// # SAFETY: caller asserts `base` points to a valid per-CPU
    /// area whose first word is the cpu_id.
    /// # C: O(1)
    unsafe fn set_percpu_base(base: *mut u8) {
        #[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
        // SAFETY: privileged write of the architectural GS_BASE register; `base` is this CPU's own per-CPU area per fn contract.
        unsafe { wrmsr(msr::IA32_GS_BASE, base as u64); }
        #[cfg(not(all(target_arch = "x86_64", target_os = "oxide-kernel")))]
        { let _ = base; }
    }
}
