// CPUID → capability record, per `20§2.2`. Pure: the leaf reader is a
// parameter, so the hosted tests feed synthetic Intel/AMD/QEMU leaves.

use super::feature::*;

/// XSAVE components described by CPUID.0Dh sub-leaves 2.. (standard format).
pub const XCOMP_N: usize = 20;

/// CPUID leaves the decoder consumes.
const LEAF_VENDOR: u32 = 0;
const LEAF_FEATURES: u32 = 1;
const LEAF_MWAIT: u32 = 5;
const LEAF_THERMAL: u32 = 6;
const LEAF_EXT_FEATURES: u32 = 7;
const LEAF_XSTATE: u32 = 0xd;
const LEAF_TSC_CRYSTAL: u32 = 0x15;
const LEAF_FREQ: u32 = 0x16;
const LEAF_HYBRID: u32 = 0x1a;
const LEAF_HYP_BASE: u32 = 0x4000_0000;
const LEAF_HYP_TIMING: u32 = 0x4000_0010;
const LEAF_EXT_BASE: u32 = 0x8000_0000;
const LEAF_EXT_FEATURES1: u32 = 0x8000_0001;
const LEAF_BRAND_FIRST: u32 = 0x8000_0002;
const LEAF_BRAND_LAST: u32 = 0x8000_0004;
const LEAF_POWER: u32 = 0x8000_0007;
const LEAF_ADDR_SIZES: u32 = 0x8000_0008;
const LEAF_AMD_EXT21: u32 = 0x8000_0021;
/// `x86_power` bit: TSC runs at a constant rate in every P/C-state.
pub const POWER_INVARIANT_TSC: u32 = 1 << 8;
/// Scattered bits: CPUID.7.2 EDX bit 4 (BHI_DIS_S control) and
/// CPUID.8000_0021h ECX bits 1/2 (TSA-SQ / TSA-L1 not affected).
const L72_EDX_BHI_CTRL: u32 = 1 << 4;
const L8021_ECX_TSA_SQ_NO: u32 = 1 << 1;
const L8021_ECX_TSA_L1_NO: u32 = 1 << 2;
/// CPUID.1Ah EAX bits 31:24: hybrid core type of the reading CPU.
const HYBRID_TYPE_SHIFT: u32 = 24;
/// Leaf-1 EAX family value that carries an extended family; families 6
/// and 0xF also carry an extended model.
const FAMILY_EXTENDED: u32 = 0xf;
const FAMILY_P6: u32 = 0x6;

/// Identification and enumeration data that is not a feature bit.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct CpuIdent {
    pub vendor: Vendor,
    pub vendor_id: [u8; 12],
    pub family: u32,
    pub model: u32,
    pub stepping: u32,
    pub max_basic: u32,
    pub max_ext: u32,
    pub brand: [u8; 48],
    /// CPUID.0Dh.0 `EDX:EAX`: XCR0 bits this CPU can enable.
    pub xfeatures: u64,
    /// CPUID.0Dh.i `(size, offset)` per component (0 when absent).
    pub xcomp: [(u32, u32); XCOMP_N],
    /// CPUID.5 `(ECX, EDX)`: MWAIT extensions and sub-state counts.
    pub mwait: (u32, u32),
    /// CPUID.15h `(EAX denominator, EBX numerator, ECX crystal Hz)`.
    pub tsc_ratio: (u32, u32, u32),
    /// CPUID.16h EAX base MHz.
    pub base_mhz: u32,
    /// Hypervisor timing leaf EAX: TSC kHz.
    pub hyp_tsc_khz: u32,
    /// CPUID.8000_0007h EDX (`x86_power`).
    pub x86_power: u32,
    /// CPUID.8000_0021h EAX (AMD extended features 2).
    pub amd_ext21_eax: u32,
    /// Hybrid core type (CPUID.1Ah EAX[31:24]); 0 when not enumerated.
    pub cpu_type: u32,
    /// Microcode revision (Intel `UCODE_REV` high half, AMD patch level);
    /// 0 when unread (hosted decode, or the MSR is absent).
    pub microcode: u32,
    /// `IA32_ARCH_CAPABILITIES`; 0 when not enumerated.
    pub arch_cap: u64,
}

impl CpuIdent {
    /// All-zero record (pre-boot, hosted). # C: O(1)
    pub const EMPTY: CpuIdent = CpuIdent {
        vendor: Vendor::Unknown, vendor_id: [0; 12], family: 0, model: 0, stepping: 0, max_basic: 0, max_ext: 0,
        brand: [0; 48], xfeatures: 0, xcomp: [(0, 0); XCOMP_N], mwait: (0, 0), tsc_ratio: (0, 0, 0), base_mhz: 0,
        hyp_tsc_khz: 0, x86_power: 0, amd_ext21_eax: 0, cpu_type: 0, microcode: 0, arch_cap: 0,
    };
}

impl Default for CpuIdent { fn default() -> Self { Self::EMPTY } }

/// Capability words plus identification. # C: O(1) copy
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct CpuCaps {
    pub words: [u32; NWORDS],
    pub id: CpuIdent,
}

impl CpuCaps {
    /// # C: O(1)
    pub fn has(&self, f: Feature) -> bool { self.words[f.word()] & f.mask() != 0 }
    /// # C: O(1)
    pub fn set(&mut self, f: Feature) { self.words[f.word()] |= f.mask(); }
    /// Drop one bit without dependency closure (see `sanitize::clear`). # C: O(1)
    pub fn unset(&mut self, f: Feature) { self.words[f.word()] &= !f.mask(); }
}

/// Decode one CPU from `leaf(leaf, subleaf) -> (eax, ebx, ecx, edx)`. Every
/// leaf is read only after the matching maximum-leaf value admits it.
/// # C: O(XCOMP_N)
pub fn decode(mut leaf: impl FnMut(u32, u32) -> (u32, u32, u32, u32)) -> CpuCaps {
    let mut c = CpuCaps::default();
    let (max, b, cx, d) = leaf(LEAF_VENDOR, 0);
    c.id.max_basic = max;
    c.id.vendor_id[0..4].copy_from_slice(&b.to_le_bytes());
    c.id.vendor_id[4..8].copy_from_slice(&d.to_le_bytes());
    c.id.vendor_id[8..12].copy_from_slice(&cx.to_le_bytes());
    c.id.vendor = vendor_of(&c.id.vendor_id);
    if max >= LEAF_FEATURES {
        let (a, _, ecx, edx) = leaf(LEAF_FEATURES, 0);
        c.words[W_1_EDX] = edx; c.words[W_1_ECX] = ecx;
        let (fam, model, step) = family_model_stepping(a);
        c.id.family = fam; c.id.model = model; c.id.stepping = step;
    }
    if max >= LEAF_MWAIT { let (_, _, ecx, edx) = leaf(LEAF_MWAIT, 0); c.id.mwait = (ecx, edx); }
    if max >= LEAF_THERMAL { c.words[W_6_EAX] = leaf(LEAF_THERMAL, 0).0; }
    if max >= LEAF_EXT_FEATURES {
        let (sub_max, ebx, ecx, edx) = leaf(LEAF_EXT_FEATURES, 0);
        c.words[W_7_EBX] = ebx; c.words[W_7_ECX] = ecx; c.words[W_7_EDX] = edx;
        if sub_max >= 1 { c.words[W_71_EAX] = leaf(LEAF_EXT_FEATURES, 1).0; }
        if sub_max >= 2 && leaf(LEAF_EXT_FEATURES, 2).3 & L72_EDX_BHI_CTRL != 0 { c.set(BHI_CTRL); }
    }
    if max >= LEAF_XSTATE && c.has(XSAVE) {
        let (a, _, _, d) = leaf(LEAF_XSTATE, 0);
        c.id.xfeatures = (a as u64) | ((d as u64) << 32);
        c.words[W_D1_EAX] = leaf(LEAF_XSTATE, 1).0;
        for i in 2..XCOMP_N {
            if c.id.xfeatures & (1 << i) == 0 { continue; }
            let (size, off, _, _) = leaf(LEAF_XSTATE, i as u32);
            c.id.xcomp[i] = (size, off);
        }
    }
    if max >= LEAF_TSC_CRYSTAL { let (a, b, cx, _) = leaf(LEAF_TSC_CRYSTAL, 0); c.id.tsc_ratio = (a, b, cx); }
    if max >= LEAF_FREQ { c.id.base_mhz = leaf(LEAF_FREQ, 0).0; }
    if max >= LEAF_HYBRID { c.id.cpu_type = leaf(LEAF_HYBRID, 0).0 >> HYBRID_TYPE_SHIFT; }
    if c.has(HYPERVISOR) && leaf(LEAF_HYP_BASE, 0).0 >= LEAF_HYP_TIMING {
        c.id.hyp_tsc_khz = leaf(LEAF_HYP_TIMING, 0).0;
    }
    let ext = leaf(LEAF_EXT_BASE, 0).0;
    // A CPU without extended leaves echoes garbage; the range must start at the base.
    c.id.max_ext = if ext & LEAF_EXT_BASE == LEAF_EXT_BASE { ext } else { 0 };
    let ext = c.id.max_ext;
    if ext >= LEAF_EXT_FEATURES1 {
        let (_, _, ecx, edx) = leaf(LEAF_EXT_FEATURES1, 0);
        c.words[W_8001_ECX] = ecx; c.words[W_8001_EDX] = edx;
    }
    if ext >= LEAF_BRAND_LAST {
        for (i, l) in (LEAF_BRAND_FIRST..=LEAF_BRAND_LAST).enumerate() {
            let (a, b, cx, d) = leaf(l, 0);
            for (j, r) in [a, b, cx, d].into_iter().enumerate() {
                c.id.brand[i * 16 + j * 4..i * 16 + j * 4 + 4].copy_from_slice(&r.to_le_bytes());
            }
        }
    }
    if ext >= LEAF_POWER { c.id.x86_power = leaf(LEAF_POWER, 0).3; }
    if ext >= LEAF_ADDR_SIZES { c.words[W_8008_EBX] = leaf(LEAF_ADDR_SIZES, 0).1; }
    if ext >= LEAF_AMD_EXT21 {
        let (a, _, ecx, _) = leaf(LEAF_AMD_EXT21, 0);
        c.id.amd_ext21_eax = a; c.words[W_8021_EAX] = a;
        if ecx & L8021_ECX_TSA_SQ_NO != 0 { c.set(TSA_SQ_NO); }
        if ecx & L8021_ECX_TSA_L1_NO != 0 { c.set(TSA_L1_NO); }
    }
    vendor_init(&mut c);
    speculation_control(&mut c);
    c
}

/// Fold the vendor speculation-control enumerations into the common
/// IBRS/IBPB/STIBP/SSBD bits (Intel SPEC_CTRL implies IBRS+IBPB; AMD
/// enumerates each). # C: O(1)
fn speculation_control(c: &mut CpuCaps) {
    if c.has(SPEC_CTRL) { c.set(IBRS); c.set(IBPB); c.set(MSR_SPEC_CTRL); }
    if c.has(INTEL_STIBP) { c.set(STIBP); }
    if c.has(SPEC_CTRL_SSBD) || c.has(VIRT_SSBD) { c.set(SSBD); }
    if c.has(AMD_IBRS) { c.set(IBRS); c.set(MSR_SPEC_CTRL); }
    if c.has(AMD_IBPB) { c.set(IBPB); }
    if c.has(AMD_STIBP) { c.set(STIBP); c.set(MSR_SPEC_CTRL); }
    if c.has(AMD_SSBD) { c.set(SSBD); c.set(MSR_SPEC_CTRL); c.words[VIRT_SSBD.word()] &= !VIRT_SSBD.mask(); }
}

/// Per-vendor early init: every supported vendor derives the constant and
/// non-stop TSC properties from the invariant-TSC power bit. # C: O(1)
fn vendor_init(c: &mut CpuCaps) {
    match c.id.vendor {
        Vendor::Intel | Vendor::Amd | Vendor::Hygon | Vendor::Zhaoxin | Vendor::Centaur => {
            if c.id.x86_power & POWER_INVARIANT_TSC != 0 { c.set(CONSTANT_TSC); c.set(NONSTOP_TSC); }
        }
        Vendor::Unknown => {}
    }
}

/// Leaf-1 EAX → `(display family, display model, stepping)` (SDM Vol 2A
/// CPUID signature fold-in). # C: O(1)
pub fn family_model_stepping(a: u32) -> (u32, u32, u32) {
    let base_family = (a >> 8) & 0xf;
    let base_model = (a >> 4) & 0xf;
    let family = if base_family == FAMILY_EXTENDED { base_family + ((a >> 20) & 0xff) } else { base_family };
    let model = if base_family == FAMILY_P6 || base_family == FAMILY_EXTENDED {
        (((a >> 16) & 0xf) << 4) | base_model
    } else { base_model };
    (family, model, a & 0xf)
}
