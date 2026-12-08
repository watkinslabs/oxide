// Model-specific-register numbers and the CR4 feature bits this HAL
// programs. Hardware IDs, not policy: nothing here reads or writes a
// register — call sites in `cpu.rs`, `context.rs`, `regs.rs` and
// `syscall.rs` do. Ungated on purpose so the numbers are unit-testable
// (a wrong MSR selector is a silent `#GP` or a silent wrong-register
// write on the kernel target only).

/// `IA32_FS_BASE` — the 64-bit FS segment base in long mode.
pub const IA32_FS_BASE: u32 = 0xC000_0100;

/// `IA32_GS_BASE` — the ACTIVE GS segment base.
pub const IA32_GS_BASE: u32 = 0xC000_0101;

/// `IA32_KERNEL_GS_BASE` — the inactive GS base `swapgs` exchanges with
/// `IA32_GS_BASE`. Holds the USER GS base while the CPU is in kernel mode
/// and the kernel per-CPU base while the CPU is in user mode.
pub const IA32_KERNEL_GS_BASE: u32 = 0xC000_0102;

/// `IA32_CR_PAT` — eight 8-bit page-attribute entries.
pub const IA32_CR_PAT: u32 = 0x0000_0277;

/// `IA32_EFER` — long-mode enable, NX enable, `syscall` enable.
pub const IA32_EFER: u32 = 0xC000_0080;

/// `IA32_STAR` — the `syscall`/`sysret` CS/SS selector pair.
pub const IA32_STAR: u32 = 0xC000_0081;

/// `IA32_LSTAR` — the 64-bit `syscall` entry point.
pub const IA32_LSTAR: u32 = 0xC000_0082;

/// `IA32_CSTAR` — the compatibility-mode `syscall` entry point.
pub const IA32_CSTAR: u32 = 0xC000_0083;

/// `IA32_FMASK` — RFLAGS bits cleared on `syscall` entry.
pub const IA32_FMASK: u32 = 0xC000_0084;

/// `CR4.FSGSBASE` (bit 16) — enables the unprivileged `rdfsbase`,
/// `wrfsbase`, `rdgsbase`, `wrgsbase` instructions at ALL privilege levels.
///
/// Held CLEAR by this port. Two consequences, both load-bearing:
///  * ring 3 cannot write a GS base, so the only GS bases the CPU ever sees
///    are the ones the kernel installs by `wrmsr` or exchanges by `swapgs`;
///  * therefore a negative (bit-63-set) `IA32_GS_BASE` proves the kernel
///    per-CPU base is live, which is what the paranoid exception entry
///    tests to decide whether it must `swapgs`.
/// Enabling the bit invalidates that test and would require a per-CPU base
/// lookup that does not go through GS at all.
pub const CR4_FSGSBASE: u64 = 1 << 16;

/// `CR4.SMEP` (bit 20) — supervisor-mode execution prevention.
pub const CR4_SMEP: u64 = 1 << 20;

/// CR4 with the FSGSBASE bit forced off. # C: O(1)
pub const fn cr4_without_fsgsbase(cr4: u64) -> u64 { cr4 & !CR4_FSGSBASE }

/// Does `gs_base` name a kernel address (bit 63 set)?
///
/// The rule the paranoid exception entry encodes in asm: with
/// [`CR4_FSGSBASE`] clear, user GS bases are bounded by `TASK_SIZE_MAX` and
/// so always have bit 63 clear, while every kernel per-CPU area lives in the
/// upper canonical half.
/// # C: O(1)
pub const fn gs_base_is_kernel(gs_base: u64) -> bool { (gs_base as i64) < 0 }

/// Microcode revision: Intel `IA32_BIOS_SIGN_ID` (revision in the high
/// half after a zero write + CPUID.1), AMD patch level (low half).
pub const UCODE_REV: u32 = 0x0000_008B;
/// `IA32_ARCH_CAPABILITIES` — speculation-immunity enumeration.
pub const IA32_ARCH_CAPABILITIES: u32 = 0x0000_010A;
/// `IA32_MISC_ENABLE`; bit 0 = fast-string enable, bits 11/12 = BTS/PEBS
/// unavailable.
pub const IA32_MISC_ENABLE: u32 = 0x0000_01A0;
pub const MISC_ENABLE_FAST_STRING: u64 = 1 << 0;
pub const MISC_ENABLE_BTS_UNAVAIL: u64 = 1 << 11;
pub const MISC_ENABLE_PEBS_UNAVAIL: u64 = 1 << 12;
/// `IA32_TSC_ADJUST`: per-CPU offset added to the TSC.
pub const IA32_TSC_ADJUST: u32 = 0x0000_003B;
/// `TSX_FORCE_ABORT`; bit 1 hides TSX from CPUID.
pub const TSX_FORCE_ABORT: u32 = 0x0000_010F;
pub const TFA_TSX_CPUID_CLEAR: u64 = 1 << 1;
/// `IA32_TSX_CTRL`: bit 0 aborts every RTM transaction, bit 1 hides TSX
/// from CPUID.
pub const IA32_TSX_CTRL: u32 = 0x0000_0122;
pub const TSX_CTRL_RTM_DISABLE: u64 = 1 << 0;
pub const TSX_CTRL_CPUID_CLEAR: u64 = 1 << 1;
/// `IA32_MCU_OPT_CTRL`; bit 1 = TSX development mode (RTM allowed).
pub const IA32_MCU_OPT_CTRL: u32 = 0x0000_0123;
pub const MCU_OPT_CTRL_RTM_ALLOW: u64 = 1 << 1;
/// VIA/Centaur feature control: bit 28 enables the ACE unit.
pub const VIA_FCR: u32 = 0x0000_1107;
pub const VIA_FCR_ACE: u64 = 1 << 28;
/// VIA/Centaur RNG control: bit 6 enables the RNG unit.
pub const VIA_RNG: u32 = 0x0000_110B;
pub const VIA_RNG_ENABLE: u64 = 1 << 6;
/// Zhaoxin feature control 57: bit 7 enables ACE, bit 8 the RNG.
pub const ZHAOXIN_FCR57: u32 = 0x0000_1257;
pub const ZHAOXIN_FCR57_ACE: u64 = 1 << 7;
pub const ZHAOXIN_FCR57_RNG: u64 = 1 << 8;
/// Atom `FSB_FREQ`: bus-clock index for the TSC frequency table.
pub const MSR_FSB_FREQ: u32 = 0x0000_00CD;
/// `PLATFORM_INFO`: bits 15:8 max non-turbo ratio; bit 31 CPUID faulting.
pub const MSR_PLATFORM_INFO: u32 = 0x0000_00CE;
pub const PLATFORM_INFO_CPUID_FAULT: u64 = 1 << 31;
/// `MISC_FEATURES_ENABLES`; bit 0 arms CPUID faulting, bit 1 ring-3
/// MONITOR/MWAIT (Xeon Phi).
pub const MISC_FEATURES_ENABLES: u32 = 0x0000_0140;
pub const MISC_FEATURES_ENABLES_CPUID_FAULT: u64 = 1 << 0;
pub const MISC_FEATURES_ENABLES_RING3MWAIT: u64 = 1 << 1;
/// `IA32_PERF_STATUS`; bits 44:40 the Atom bus ratio.
pub const MSR_IA32_PERF_STATUS: u32 = 0x0000_0198;
/// `IA32_PERF_CTL`: Enhanced SpeedStep target P-state.
pub const IA32_PERF_CTL: u32 = 0x0000_0199;
/// `IA32_TSC_DEADLINE`: absolute TSC compare for the LAPIC deadline timer.
pub const IA32_TSC_DEADLINE: u32 = 0x0000_06E0;
/// AMD `PERF_CTL`: hardware P-state control.
pub const AMD_PERF_CTL: u32 = 0xC001_0062;
/// AMD machine-check bank 4 mask; bit 10 masks GART table-walk errors.
pub const AMD64_MC4_MASK: u32 = 0xC001_0048;
pub const AMD64_MC4_MASK_GART_TLB_WALK_BIT: u32 = 10;
/// AMD `HWCR`: bit 6 TLB flush filter disable, bit 30 IRPERF enable,
/// bit 35 ring-3 CPUID disable.
pub const K7_HWCR: u32 = 0xC001_0015;
pub const K7_HWCR_FFDIS_BIT: u32 = 6;
pub const K7_HWCR_IRPERF_EN_BIT: u32 = 30;
pub const K7_HWCR_CPUID_USER_DIS: u64 = 1 << 35;
/// AMD `VM_CR`; bit 4 = SVM disabled by firmware.
pub const AMD_VM_CR: u32 = 0xC001_0114;
pub const VM_CR_SVM_DIS: u64 = 1 << 4;
/// AMD CPUID override for leaf 7 EBX (bit 18 = RDSEED) and leaf 1 ECX
/// (high half; bit 62 = RDRAND).
pub const AMD64_CPUID_FN_7: u32 = 0xC001_1002;
pub const CPUID_FN_7_RDSEED_BIT: u32 = 18;
pub const AMD64_CPUID_FN_1: u32 = 0xC001_1004;
pub const CPUID_FN_1_RDRAND_BIT: u32 = 62;
/// AMD family 15h CPUID extended-feature override; bit 54 = TopologyExtensions.
pub const AMD64_CPUID_EXT_FEAT: u32 = 0xC001_1005;
pub const CPUID_EXT_FEAT_TOPOEXT_BIT: u32 = 54;
/// AMD family 10h node id: bits 2:0 node, 5:3 nodes per package − 1.
pub const FAM10H_NODE_ID: u32 = 0xC001_100C;
/// K8 CPUID override (bit 32 = LAHF/SAHF in 64-bit mode).
pub const K8_CPUID_EXT_FEATURES: u32 = 0xC001_100D;
pub const K8_CPUID_LAHF_LM_BIT: u32 = 32;
/// AMD `LS_CFG`; bit 15 = family 16h erratum 793 fix.
pub const AMD64_LS_CFG: u32 = 0xC001_1020;
pub const LS_CFG_F16H_E793_BIT: u32 = 15;
/// AMD family 15h `IC_CFG`; bits 1..4 disable the way access filter.
pub const F15H_IC_CFG: u32 = 0xC001_1021;
pub const F15H_IC_CFG_WAY_FILTER_OFF: u64 = 0x1E;
/// AMD `FP_CFG`; bit 9 = Zen1 denormal fix.
pub const AMD64_FP_CFG: u32 = 0xC001_1028;
pub const FP_CFG_ZEN1_DENORM_FIX_BIT: u32 = 9;
/// AMD `DE_CFG`: bit 1 LFENCE serializing, bit 9 Zen2 FP backup fix
/// (Zenbleed), bit 31 family 12h erratum 665 fix.
pub const AMD64_DE_CFG: u32 = 0xC001_1029;
pub const DE_CFG_LFENCE_SERIALIZE_BIT: u32 = 1;
pub const DE_CFG_ZEN2_FP_BACKUP_FIX_BIT: u32 = 9;
pub const DE_CFG_F12H_E665_BIT: u32 = 31;
/// AMD `BU_CFG2`; bit 24 converts WC+ to CD on family 10h when set.
pub const AMD64_BU_CFG2: u32 = 0xC001_102A;
pub const BU_CFG2_WCPLUS_DIS_BIT: u32 = 24;
/// AMD Zen `BP_CFG`: bit 5 Zen4 shared-BTB fix, bit 33 Zen2 bug fix.
pub const ZEN_BP_CFG: u32 = 0xC001_102E;
pub const BP_CFG_ZEN4_SHARED_BTB_FIX_BIT: u32 = 5;
pub const BP_CFG_ZEN2_BUG_FIX_BIT: u32 = 33;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn msr_selectors_are_the_architectural_numbers() {
        assert_eq!(IA32_FS_BASE, 0xC000_0100);
        assert_eq!(IA32_GS_BASE, 0xC000_0101);
        assert_eq!(IA32_KERNEL_GS_BASE, 0xC000_0102);
        // The three are consecutive; an off-by-one silently writes the wrong
        // segment base instead of faulting.
        assert_eq!(IA32_GS_BASE, IA32_FS_BASE + 1);
        assert_eq!(IA32_KERNEL_GS_BASE, IA32_GS_BASE + 1);
        assert_eq!(IA32_CR_PAT, 0x277);
    }

    #[test]
    fn cr4_fsgsbase_is_bit_sixteen_and_clears_cleanly() {
        assert_eq!(CR4_FSGSBASE, 0x1_0000);
        assert_eq!(cr4_without_fsgsbase(0x1_0000), 0);
        // Every other bit survives the mask (PAE|PGE|OSFXSR|SMEP|… stay put).
        assert_eq!(cr4_without_fsgsbase(0xFFFF_FFFF), 0xFFFF_FFFF & !0x1_0000);
        assert_eq!(cr4_without_fsgsbase(0), 0);
        assert_eq!(CR4_SMEP, 0x10_0000);
        assert_eq!(crate::regs::cr4_with_smep(0x6f0, true), 0x10_06f0);
        assert_eq!(crate::regs::cr4_with_smep(0x6f0, false), 0x6f0);
    }

    #[test]
    fn only_upper_half_gs_bases_read_as_kernel() {
        // Kernel-image per-CPU page (BSS) and an HHDM-mapped AP per-CPU page.
        assert!(gs_base_is_kernel(0xffff_ffff_8100_0000));
        assert!(gs_base_is_kernel(0xffff_8000_0010_0000));
        assert!(gs_base_is_kernel(u64::MAX));
        // Every base a user thread can install: 0 ..< TASK_SIZE_MAX.
        assert!(!gs_base_is_kernel(0));
        assert!(!gs_base_is_kernel(0x7fff_ffff_f000));
        assert!(!gs_base_is_kernel((1u64 << 47) - 4096));
        // The boundary itself: bit 63 is the whole test.
        assert!(!gs_base_is_kernel(0x7fff_ffff_ffff_ffff));
        assert!(gs_base_is_kernel(0x8000_0000_0000_0000));
    }
}
