// AMD/Hygon identification: microcode level, Zen generation, and the
// per-CPU errata the vendor init applies (`20§2.4`). Pure over `Probe`.

use super::bugs::*;
use super::decode::{CpuCaps, CpuIdent};
use super::feature::*;
use super::ids::*;
use super::matching::{exact, min_microcode, Row};
use super::probe::{msr_clear_bit, msr_set_bit, Probe};
use super::sanitize::clear;
use crate::msr as m;

const fn z(family: u32, model: u32, step: u32, rev: u32) -> Row<u32> { exact(Vendor::Amd, family, model, step, rev) }

/// Zen3/Zen4 microcode that implements the VERW-based TSA clear.
static TSA_MICROCODE: &[Row<u32>] = &[
    z(0x19, 0x01, 0x1, 0x0a0011d7), z(0x19, 0x01, 0x2, 0x0a00123b), z(0x19, 0x08, 0x2, 0x0a00820d),
    z(0x19, 0x11, 0x1, 0x0a10114c), z(0x19, 0x11, 0x2, 0x0a10124c), z(0x19, 0x18, 0x1, 0x0a108109),
    z(0x19, 0x21, 0x0, 0x0a20102e), z(0x19, 0x21, 0x2, 0x0a201211), z(0x19, 0x44, 0x1, 0x0a404108),
    z(0x19, 0x50, 0x0, 0x0a500012), z(0x19, 0x61, 0x2, 0x0a60120a), z(0x19, 0x74, 0x1, 0x0a704108),
    z(0x19, 0x75, 0x2, 0x0a705208), z(0x19, 0x78, 0x0, 0x0a708008), z(0x19, 0x7c, 0x0, 0x0a70c008),
    z(0x19, 0xa0, 0x2, 0x0aa00216),
];
/// Zen1/Zen2 microcode with the XSAVES erratum 1386 fix.
static ERRATUM_1386_MICROCODE: &[Row<u32>] = &[z(0x17, 0x01, 0x2, 0x0800126e), z(0x17, 0x31, 0x0, 0x08301052)];
/// Zen2 microcode with the Zenbleed fix.
static ZENBLEED_MICROCODE: &[Row<u32>] = &[
    z(0x17, 0x31, 0x0, 0x0830107b), z(0x17, 0x60, 0x1, 0x0860010c), z(0x17, 0x68, 0x1, 0x08608107),
    z(0x17, 0x71, 0x0, 0x08701033), z(0x17, 0xa0, 0x0, 0x08a00009),
];
/// Zen5 microcode with a working 32-bit RDSEED.
static ZEN5_RDSEED_MICROCODE: &[Row<u32>] = &[
    z(0x1a, 0x02, 0x1, 0x0b00215a), z(0x1a, 0x08, 0x1, 0x0b008121), z(0x1a, 0x11, 0x0, 0x0b101054),
    z(0x1a, 0x24, 0x0, 0x0b204037), z(0x1a, 0x44, 0x0, 0x0b404035), z(0x1a, 0x44, 0x1, 0x0b404108),
    z(0x1a, 0x60, 0x0, 0x0b600037), z(0x1a, 0x68, 0x0, 0x0b608038), z(0x1a, 0x70, 0x0, 0x0b700037),
];

/// Family 16h models with erratum 793; family 15h models whose way access
/// filter is disabled; Cyan Skillfish (Zen2 with broken RDSEED).
const F16H_E793_LAST_MODEL: u32 = 0x0f;
const F15H_WAY_FILTER_MODELS: core::ops::Range<u32> = 0x02..0x20;
const CYAN_SKILLFISH: (u32, u32) = (0x47, 0x0);
/// Zen1 models with the inaccurate instructions-retired counter (erratum 1054).
const ZEN1_IRPERF_BROKEN_BELOW: u32 = 0x30;
/// K8 models before revision D do not implement LAHF/SAHF in 64-bit mode.
const K8_LAHF_LM_FIRST_MODEL: u32 = 0x14;
/// Families whose local APIC timer runs in deep C-states.
const ARAT_FAMILY_ABOVE: u32 = AMD_FAM_11H;
const CPUID_LEAF1: u32 = 1;
const LEAF1_ECX_RDRAND: u32 = 1 << 30;

/// Early per-CPU step: the patch level. # C: O(1)
pub fn early(c: &mut CpuCaps, p: &mut dyn Probe) {
    c.id.microcode = p.rdmsr(m::UCODE_REV).unwrap_or(0) as u32;
    if c.id.family == AMD_FAM_16H && c.id.model <= F16H_E793_LAST_MODEL { msr_set_bit(p, m::AMD64_LS_CFG, m::LS_CFG_F16H_E793_BIT); }
    super::vendor::early_init_tsc(c);
}

/// Zen generation of an AMD family/model; `None` outside Zen or for an
/// unlisted Zen model. # C: O(1)
pub fn zen_generation(family: u32, model: u32) -> Option<Feature> {
    Some(match (family, model) {
        (AMD_FAM_17H, 0x00..=0x2f | 0x50..=0x5f) => ZEN1,
        (AMD_FAM_17H, 0x30..=0x4f | 0x60..=0x7f | 0x90..=0x91 | 0xa0..=0xaf) => ZEN2,
        (AMD_FAM_19H, 0x00..=0x0f | 0x20..=0x5f) => ZEN3,
        (AMD_FAM_19H, 0x10..=0x1f | 0x60..=0xaf) => ZEN4,
        (AMD_FAM_1AH, 0x00..=0x2f | 0x40..=0x4f | 0x60..=0x7f) => ZEN5,
        (AMD_FAM_1AH, 0x50..=0x5f | 0x80..=0xaf | 0xc0..=0xef) => ZEN6,
        _ => return None,
    })
}

/// Boot-CPU step before bug derivation: Zen generation and TSA
/// enumeration. Every CPU runs it so APs carry the same synthetic bits.
/// # C: O(table)
pub fn bsp_init(c: &mut CpuCaps) {
    if let Some(z) = zen_generation(c.id.family, c.id.model) { c.set(z); }
    if c.has(HYPERVISOR) { return; }
    if c.has(ZEN3) || c.has(ZEN4) {
        if min_microcode(TSA_MICROCODE, &c.id) { c.set(VERW_CLEAR); }
    } else { c.set(TSA_SQ_NO); c.set(TSA_L1_NO); }
}

/// Hide RDRAND on families whose firmware may not restore it after
/// suspend: clear the CPUID override bit, confirm CPUID no longer reports
/// it, then withdraw the feature. Returns whether RDRAND was hidden.
/// `force` keeps RDRAND (`rdrand=force`). # C: O(1)
pub fn clear_rdrand_cpuid_bit(c: &mut CpuCaps, p: &mut dyn Probe, force: bool) -> bool {
    if p.cpuid(CPUID_LEAF1, 0).2 & LEAF1_ECX_RDRAND == 0 || force { return false; }
    msr_clear_bit(p, m::AMD64_CPUID_FN_1, m::CPUID_FN_1_RDRAND_BIT);
    // A hypervisor may ignore the override; then RDRAND stays enumerated.
    if p.cpuid(CPUID_LEAF1, 0).2 & LEAF1_ECX_RDRAND != 0 {
        klog::write_raw(b"[cpu] firmware may not restore RDRAND after suspend, but the hypervisor does not support hiding it via CPUID\n");
        return false;
    }
    clear(c, RDRAND);
    klog::write_raw(b"[cpu] firmware may not restore RDRAND after suspend; hiding RDRAND via CPUID\n");
    true
}

fn fix_erratum_1386(c: &mut CpuCaps) { if !min_microcode(ERRATUM_1386_MICROCODE, &c.id) { clear(c, XSAVES); } }

/// Zenbleed: set the FP backup fix bit unless the microcode carries the
/// fix (then clear it). Bare metal with AVX only. Returns whether the
/// chicken bit is now required. # C: O(table)
pub fn zenbleed_check(c: &CpuCaps, p: &mut dyn Probe) -> bool {
    if c.has(HYPERVISOR) || !c.has(AVX) { return false; }
    let fixed = min_microcode(ZENBLEED_MICROCODE, &c.id);
    if fixed { msr_clear_bit(p, m::AMD64_DE_CFG, m::DE_CFG_ZEN2_FP_BACKUP_FIX_BIT); }
    else { msr_set_bit(p, m::AMD64_DE_CFG, m::DE_CFG_ZEN2_FP_BACKUP_FIX_BIT); }
    !fixed
}

fn e400(c: &mut CpuCaps, model: u32, step: u32) {
    if c.id.model > model || (c.id.model == model && c.id.stepping >= step) { c.set(BUG_AMD_E400); }
}

/// Per-CPU vendor init errata (every CPU, after bug derivation).
/// # C: O(table)
pub fn init(c: &mut CpuCaps, p: &mut dyn Probe, rdrand_force: bool) {
    let hv = c.has(HYPERVISOR);
    // x2APIC and TSC-deadline MSR writes are ordered after prior stores here.
    c.unset(APIC_MSRS_FENCE);
    match c.id.family {
        AMD_FAM_K8 => {
            if c.id.model < K8_LAHF_LM_FIRST_MODEL && c.has(LAHF_LM) && !hv {
                clear(c, LAHF_LM);
                msr_clear_bit(p, m::K8_CPUID_EXT_FEATURES, m::K8_CPUID_LAHF_LM_BIT);
            }
            msr_set_bit(p, m::K7_HWCR, m::K7_HWCR_FFDIS_BIT);
            c.set(BUG_SWAPGS_FENCE);
            e400(c, 0x41, 0x2);
        }
        AMD_FAM_10H => {
            msr_set_bit(p, m::AMD64_MC4_MASK, m::AMD64_MC4_MASK_GART_TLB_WALK_BIT);
            msr_clear_bit(p, m::AMD64_BU_CFG2, m::BU_CFG2_WCPLUS_DIS_BIT);
            c.set(BUG_AMD_TLB_MMATCH);
            e400(c, 0x2, 0x1);
        }
        AMD_FAM_12H => { msr_set_bit(p, m::AMD64_DE_CFG, m::DE_CFG_F12H_E665_BIT); }
        AMD_FAM_15H => {
            if F15H_WAY_FILTER_MODELS.contains(&c.id.model) {
                if let Some(v) = p.rdmsr(m::F15H_IC_CFG) {
                    if v & m::F15H_IC_CFG_WAY_FILTER_OFF == 0 { p.wrmsr(m::F15H_IC_CFG, v | m::F15H_IC_CFG_WAY_FILTER_OFF); }
                }
            }
            clear_rdrand_cpuid_bit(c, p, rdrand_force);
        }
        AMD_FAM_16H => { clear_rdrand_cpuid_bit(c, p, rdrand_force); }
        _ => {}
    }
    if c.id.family >= AMD_FAM_17H { c.set(ZEN); }
    if c.has(ZEN1) {
        fix_erratum_1386(c);
        c.set(BUG_DIV0);
        if c.id.model < ZEN1_IRPERF_BROKEN_BELOW {
            msr_clear_bit(p, m::K7_HWCR, m::K7_HWCR_IRPERF_EN_BIT);
            clear(c, IRPERF);
        }
        msr_set_bit(p, m::AMD64_FP_CFG, m::FP_CFG_ZEN1_DENORM_FIX_BIT);
    } else if c.has(ZEN2) {
        fix_erratum_1386(c);
        zenbleed_check(c, p);
        if (c.id.model, c.id.stepping) == CYAN_SKILLFISH {
            clear(c, RDSEED);
            msr_clear_bit(p, m::AMD64_CPUID_FN_7, m::CPUID_FN_7_RDSEED_BIT);
            klog::write_raw(b"[cpu] RDSEED is not reliable on this platform; disabling\n");
        }
        clear(c, INVLPGB);
        if !hv { msr_set_bit(p, m::ZEN_BP_CFG, m::BP_CFG_ZEN2_BUG_FIX_BIT); }
    } else if c.has(ZEN3) {
        if !hv { c.set(BTC_NO); }
    } else if c.has(ZEN4) {
        if !hv { msr_set_bit(p, m::ZEN_BP_CFG, m::BP_CFG_ZEN4_SHARED_BTB_FIX_BIT); }
    } else if c.has(ZEN5) && !min_microcode(ZEN5_RDSEED_MICROCODE, &c.id) {
        clear(c, RDSEED);
        msr_clear_bit(p, m::AMD64_CPUID_FN_7, m::CPUID_FN_7_RDSEED_BIT);
    }
    if !c.has(XSAVEERPTR) { c.set(BUG_FXSAVE_LEAK); }
    if c.has(SVM) && p.rdmsr(m::AMD_VM_CR).is_some_and(|v| v & m::VM_CR_SVM_DIS != 0) { clear(c, SVM); }
    if !c.has(LFENCE_RDTSC) && c.has(XMM2) {
        msr_set_bit(p, m::AMD64_DE_CFG, m::DE_CFG_LFENCE_SERIALIZE_BIT);
        c.set(LFENCE_RDTSC);
    }
    if c.id.family > ARAT_FAMILY_ABOVE { c.set(ARAT); }
    if c.has(LM) { c.set(PREFETCHW); }
    c.set(BUG_SYSRET_SS_ATTRS);
    if c.has(IRPERF) { msr_set_bit(p, m::K7_HWCR, m::K7_HWCR_IRPERF_EN_BIT); }
    null_seg(c, p);
    if c.has(GP_ON_USER_CPUID) { c.set(CPUID_FAULT); }
}

/// Null selector loads keep the old base unless the CPU enumerates
/// otherwise; a guest trusts the enumeration; Zen2-era parts are probed.
/// # C: O(1)
pub fn null_seg(c: &mut CpuCaps, p: &mut dyn Probe) {
    if c.has(NULL_SEL_CLR_BASE) { return; }
    if c.has(HYPERVISOR) { c.set(BUG_NULL_SEG); return; }
    if (c.id.family == AMD_FAM_17H || c.id.family == HYGON_FAM_18H) && p.null_seg_clears_base() { return; }
    c.set(BUG_NULL_SEG);
}

/// Families whose CPUID override MSR (RDRAND hide) must be carried across
/// a sleep. # C: O(1)
pub fn saves_cpuid_fn1(id: &CpuIdent) -> bool {
    id.vendor == Vendor::Amd && (id.family == AMD_FAM_15H || id.family == AMD_FAM_16H)
}
