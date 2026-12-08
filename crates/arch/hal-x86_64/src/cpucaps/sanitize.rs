// Capability sanitize + kernel floor, per `20§2.1`/`20§2.2`. Pure.

use super::decode::CpuCaps;
use super::feature::*;

/// `(feature, prerequisite)`: a feature whose prerequisite is absent is
/// cleared, transitively (dependency table of the capability ABI).
pub const DEPS: &[(Feature, Feature)] = &[
    (FXSR, FPU), (XSAVEOPT, XSAVE), (XSAVEC, XSAVE), (XSAVES, XSAVE), (AVX, XSAVE), (PKU, XSAVE),
    (XGETBV1, XSAVE), (CMOV, FXSR), (MMX, FXSR), (MMXEXT, MMX), (FXSR_OPT, FXSR), (XSAVE, FXSR),
    (XMM, FXSR), (XMM2, XMM), (XMM3, XMM2), (XMM4_1, XMM2), (XMM4_2, XMM2), (PCLMULQDQ, XMM2),
    (SSSE3, XMM2), (F16C, XMM2), (AES, XMM2), (SHA_NI, XMM2), (GFNI, XMM2), (AVX_VNNI, AVX),
    (FMA, AVX), (VAES, AVX), (VPCLMULQDQ, AVX), (AVX2, AVX), (AVX512F, AVX), (AVX512IFMA, AVX512F),
    (AVX512CD, AVX512F), (AVX512DQ, AVX512F), (AVX512BW, AVX512F), (AVX512VL, AVX512F),
    (AVX512VBMI, AVX512F), (AVX512_VBMI2, AVX512VL), (AVX512_VNNI, AVX512VL), (AVX512_BITALG, AVX512VL),
    (AVX512_4VNNIW, AVX512F), (AVX512_4FMAPS, AVX512F), (AVX512_VPOPCNTDQ, AVX512F),
    (AVX512_VP2INTERSECT, AVX512VL), (AVX512_BF16, AVX512VL), (AVX512_FP16, AVX512BW),
    (XFD, XSAVES), (XFD, XGETBV1), (AMX_TILE, XFD), (AMX_BF16, AMX_TILE), (AMX_INT8, AMX_TILE),
];

/// Kernel ISA floor (`20§2.1`): the Linux x86_64 required set plus NX,
/// TSC and the local APIC, which this kernel has no path without.
pub const FLOOR: &[Feature] = &[
    FPU, PSE, TSC, MSR, PAE, CX8, APIC, PGE, CMOV, FXSR, XMM, XMM2, SYSCALL, NX, LM,
];

/// Bits that report kernel-enabled CR4 state rather than hardware.
const OS_STATE: [Feature; 2] = [OSPKE, OSXSAVE];
/// Synthetic bits the kernel forces from boot-CPU findings (TSC frequency
/// source, enhanced IBRS); every CPU inherits them, so an AP passes them
/// through.
const FORCED: [Feature; 3] = [TSC_KNOWN_FREQ, TSC_RELIABLE, IBRS_ENHANCED];

/// XCR0 bits x87 and SSE: an XSAVE implementation must enumerate both.
const XFEATURE_MASK_FPSSE: u64 = 0b11;

/// Clear `f` and every feature that transitively depends on it. # C: O(DEPS²)
pub fn clear(c: &mut CpuCaps, f: Feature) {
    c.words[f.word()] &= !f.mask();
    propagate(c);
}

/// Clear dependents of absent prerequisites until nothing changes. # C: O(DEPS²)
fn propagate(c: &mut CpuCaps) {
    loop {
        let mut changed = false;
        for &(f, dep) in DEPS {
            if c.has(f) && !c.has(dep) { c.words[f.word()] &= !f.mask(); changed = true; }
        }
        if !changed { return; }
    }
}

/// Forced clears for inconsistent enumerations, then dependency closure.
/// # C: O(DEPS²)
pub fn sanitize(c: &mut CpuCaps) {
    // XSAVE that does not enumerate x87|SSE state cannot hold the legacy area.
    if c.has(XSAVE) && c.id.xfeatures & XFEATURE_MASK_FPSSE != XFEATURE_MASK_FPSSE { c.words[XSAVE.word()] &= !XSAVE.mask(); }
    // OSPKE/OSXSAVE reflect this CPU's CR4, not the hardware; their owners
    // (PKU setup, xstate init) set them once enabled.
    for f in OS_STATE { c.words[f.word()] &= !f.mask(); }
    propagate(c);
}

/// Floor features this CPU lacks, as a bitmask over `FLOOR` indices.
/// # C: O(FLOOR)
pub fn missing_floor(c: &CpuCaps) -> u32 {
    FLOOR.iter().enumerate().fold(0, |m, (i, f)| if c.has(*f) { m } else { m | 1 << i })
}

/// Words an AP contributes to the shared record: the AP's own words, with
/// OS-state and forced synthetic bits the BSP already owns passed through.
/// # C: O(NWORDS)
pub fn secondary_words(ap: &CpuCaps) -> [u32; NWORDS] {
    let mut w = ap.words;
    for f in OS_STATE.into_iter().chain(FORCED) { w[f.word()] |= f.mask(); }
    // Bug bits are the boot CPU's (derived there once); an AP keeps them.
    for b in w.iter_mut().skip(NCAPINTS) { *b = u32::MAX; }
    w
}

/// RDRAND self-test sample count and the minimum number of value changes
/// between consecutive samples a working source must show.
pub const RDRAND_SAMPLES: usize = 8;
const RDRAND_MIN_CHANGE: usize = 5;

/// RDRAND sanity: any failed read, or fewer than `RDRAND_MIN_CHANGE` changes
/// between consecutive samples, marks the source unreliable (RDRAND and
/// RDSEED are then cleared). # C: O(n)
pub fn rdrand_samples_sane(samples: &[Option<u64>]) -> bool {
    if samples.iter().any(|s| s.is_none()) { return false; }
    samples.windows(2).filter(|w| w[0] != w[1]).count() >= RDRAND_MIN_CHANGE
}
