// CPU bug bits (`20§2.4`): numbering, names, and the boot-CPU derivation
// from vendor/family/model/stepping, CPUID and `IA32_ARCH_CAPABILITIES`.
// Pure; the whitelist/blacklist tables are the affected-CPU contract.

use super::decode::CpuCaps;
use super::feature::*;
use super::ids::*;
use super::matching::{fam, first, intel, intel_type, Row, V};

/// Bug `x` as a record feature (`NCAPINTS * 32 + x`). # C: O(1)
pub const fn bug(x: u32) -> Feature { Feature::new(NCAPINTS + (x / 32) as usize, x % 32) }

macro_rules! bugs {
    ($($name:ident = ($x:expr, $flag:expr);)*) => {
        $(pub const $name: Feature = bug($x);)*
        /// `(bug, /proc/cpuinfo bugs name)` in bit order; `""` = unnamed.
        pub const BUG_FLAGS: &[(Feature, &str)] = &[$(($name, $flag)),*];
    };
}

bugs! {
    BUG_F00F = (0, "f00f"); BUG_FDIV = (1, "fdiv"); BUG_COMA = (2, "coma");
    BUG_AMD_TLB_MMATCH = (3, "tlb_mmatch"); BUG_AMD_APIC_C1E = (4, "apic_c1e"); BUG_11AP = (5, "11ap");
    BUG_FXSAVE_LEAK = (6, "fxsave_leak"); BUG_CLFLUSH_MONITOR = (7, "clflush_monitor");
    BUG_SYSRET_SS_ATTRS = (8, "sysret_ss_attrs"); BUG_ESPFIX = (9, ""); BUG_NULL_SEG = (10, "null_seg");
    BUG_SWAPGS_FENCE = (11, "swapgs_fence"); BUG_MONITOR = (12, "monitor"); BUG_AMD_E400 = (13, "amd_e400");
    BUG_CPU_MELTDOWN = (14, "cpu_meltdown"); BUG_SPECTRE_V1 = (15, "spectre_v1"); BUG_SPECTRE_V2 = (16, "spectre_v2");
    BUG_SPEC_STORE_BYPASS = (17, "spec_store_bypass"); BUG_L1TF = (18, "l1tf"); BUG_MDS = (19, "mds");
    BUG_MSBDS_ONLY = (20, "msbds_only"); BUG_SWAPGS = (21, "swapgs"); BUG_TAA = (22, "taa");
    BUG_ITLB_MULTIHIT = (23, "itlb_multihit"); BUG_SRBDS = (24, "srbds"); BUG_MMIO_STALE_DATA = (25, "mmio_stale_data");
    BUG_RETBLEED = (27, "retbleed"); BUG_EIBRS_PBRSB = (28, "eibrs_pbrsb"); BUG_SMT_RSB = (29, "smt_rsb");
    BUG_GDS = (30, "gds"); BUG_TDX_PW_MCE = (31, "tdx_pw_mce");
    BUG_SRSO = (32, "srso"); BUG_DIV0 = (33, "div0"); BUG_RFDS = (34, "rfds"); BUG_BHI = (35, "bhi");
    BUG_IBPB_NO_RET = (36, "ibpb_no_ret"); BUG_SPECTRE_V2_USER = (37, "spectre_v2_user");
    BUG_OLD_MICROCODE = (38, "old_microcode"); BUG_ITS = (39, "its"); BUG_ITS_NATIVE_ONLY = (40, "its_native_only");
    BUG_TSA = (41, "tsa"); BUG_VMSCAPE = (42, "vmscape"); BUG_SEAMRET_INVD_VMCS = (43, "seamret_invd_vmcs");
}

/// `IA32_ARCH_CAPABILITIES` bits consulted by the derivation.
pub mod arch_cap {
    pub const RDCL_NO: u64 = 1 << 0;
    pub const IBRS_ALL: u64 = 1 << 1;
    pub const RSBA: u64 = 1 << 2;
    pub const SSB_NO: u64 = 1 << 4;
    pub const MDS_NO: u64 = 1 << 5;
    pub const PSCHANGE_MC_NO: u64 = 1 << 6;
    pub const TSX_CTRL_MSR: u64 = 1 << 7;
    pub const TAA_NO: u64 = 1 << 8;
    pub const SBDR_SSDP_NO: u64 = 1 << 13;
    pub const FBSDP_NO: u64 = 1 << 14;
    pub const PSDP_NO: u64 = 1 << 15;
    pub const PBRSB_NO: u64 = 1 << 24;
    pub const GDS_NO: u64 = 1 << 26;
    pub const RFDS_NO: u64 = 1 << 27;
    pub const RFDS_CLEAR: u64 = 1 << 28;
    pub const ITS_NO: u64 = 1 << 62;
}
use arch_cap as ac;

// Whitelist bits: the CPU is known unaffected.
const NO_SPECULATION: u32 = 1 << 0;
const NO_MELTDOWN: u32 = 1 << 1;
const NO_SSB: u32 = 1 << 2;
const NO_L1TF: u32 = 1 << 3;
const NO_MDS: u32 = 1 << 4;
const MSBDS_ONLY: u32 = 1 << 5;
const NO_SWAPGS: u32 = 1 << 6;
const NO_ITLB_MULTIHIT: u32 = 1 << 7;
const NO_SPECTRE_V2: u32 = 1 << 8;
const NO_MMIO: u32 = 1 << 9;
const NO_EIBRS_PBRSB: u32 = 1 << 10;
const NO_BHI: u32 = 1 << 11;

const SLM: u32 = NO_SSB | NO_L1TF | MSBDS_ONLY | NO_SWAPGS | NO_ITLB_MULTIHIT;
const GLM: u32 = NO_MDS | NO_L1TF | NO_SWAPGS | NO_ITLB_MULTIHIT | NO_MMIO;
const AMD_OLD: u32 = NO_MELTDOWN | NO_SSB | NO_L1TF | NO_MDS | NO_SWAPGS | NO_ITLB_MULTIHIT | NO_MMIO | NO_BHI;
const AMD_ANY: u32 = NO_MELTDOWN | NO_L1TF | NO_MDS | NO_SWAPGS | NO_ITLB_MULTIHIT | NO_MMIO | NO_EIBRS_PBRSB | NO_BHI;
const ZX: u32 = NO_SPECTRE_V2 | NO_SWAPGS | NO_MMIO | NO_BHI;
const S: u32 = 0xf;
const A: V = V::Is(Vendor::Amd);
const H: V = V::Is(Vendor::Hygon);

/// Affected-CPU whitelist; first match wins (the any-family AMD row last).
pub static WHITELIST: &[Row<u32>] = &[
    fam(V::Any, Some(4), NO_SPECULATION),
    fam(V::Is(Vendor::Centaur), Some(5), NO_SPECULATION),
    fam(V::Is(Vendor::Intel), Some(5), NO_SPECULATION),
    intel(INTEL_TIGERLAKE, 0, S, NO_MMIO), intel(INTEL_TIGERLAKE_L, 0, S, NO_MMIO),
    intel(INTEL_ALDERLAKE, 0, S, NO_MMIO), intel(INTEL_ALDERLAKE_L, 0, S, NO_MMIO),
    intel(INTEL_ATOM_SALTWELL, 0, S, NO_SPECULATION | NO_ITLB_MULTIHIT),
    intel(INTEL_ATOM_SALTWELL_TABLET, 0, S, NO_SPECULATION | NO_ITLB_MULTIHIT),
    intel(INTEL_ATOM_SALTWELL_MID, 0, S, NO_SPECULATION | NO_ITLB_MULTIHIT),
    intel(INTEL_ATOM_BONNELL, 0, S, NO_SPECULATION | NO_ITLB_MULTIHIT),
    intel(INTEL_ATOM_BONNELL_MID, 0, S, NO_SPECULATION | NO_ITLB_MULTIHIT),
    intel(INTEL_ATOM_SILVERMONT, 0, S, SLM), intel(INTEL_ATOM_SILVERMONT_D, 0, S, SLM),
    intel(INTEL_ATOM_SILVERMONT_MID, 0, S, SLM), intel(INTEL_ATOM_AIRMONT, 0, S, SLM),
    intel(INTEL_XEON_PHI_KNL, 0, S, SLM), intel(INTEL_XEON_PHI_KNM, 0, S, SLM),
    intel(INTEL_CORE_YONAH, 0, S, NO_SSB),
    intel(INTEL_ATOM_SILVERMONT_MID2, 0, S, SLM),
    intel(INTEL_ATOM_AIRMONT_NP, 0, S, NO_SSB | NO_L1TF | NO_SWAPGS | NO_ITLB_MULTIHIT),
    intel(INTEL_ATOM_GOLDMONT, 0, S, GLM), intel(INTEL_ATOM_GOLDMONT_D, 0, S, GLM),
    intel(INTEL_ATOM_GOLDMONT_PLUS, 0, S, GLM | NO_EIBRS_PBRSB),
    intel(INTEL_ATOM_TREMONT, 0, S, NO_EIBRS_PBRSB), intel(INTEL_ATOM_TREMONT_L, 0, S, NO_EIBRS_PBRSB),
    intel(INTEL_ATOM_TREMONT_D, 0, S, NO_ITLB_MULTIHIT | NO_EIBRS_PBRSB),
    fam(A, Some(AMD_FAM_K8), AMD_OLD), fam(A, Some(AMD_FAM_10H), AMD_OLD),
    fam(A, Some(AMD_FAM_11H), AMD_OLD), fam(A, Some(AMD_FAM_12H), AMD_OLD),
    fam(A, None, AMD_ANY), fam(H, None, AMD_ANY),
    fam(V::Is(Vendor::Centaur), Some(7), ZX), fam(V::Is(Vendor::Zhaoxin), Some(7), ZX),
];

// Blacklist bits: the CPU is known affected.
const SRBDS: u32 = 1 << 0;
const MMIO: u32 = 1 << 1;
const MMIO_SBDS: u32 = 1 << 2;
const RETBLEED: u32 = 1 << 3;
const SMT_RSB: u32 = 1 << 4;
const SRSO: u32 = 1 << 5;
const GDS: u32 = 1 << 6;
const RFDS: u32 = 1 << 7;
const ITS: u32 = 1 << 8;
const ITS_NATIVE_ONLY: u32 = 1 << 9;
const TSA: u32 = 1 << 10;
const VMSCAPE: u32 = 1 << 11;

const SKL: u32 = MMIO | RETBLEED | GDS | SRBDS | VMSCAPE;
const CML: u32 = MMIO | MMIO_SBDS | RETBLEED | GDS | ITS | VMSCAPE;
const ICX: u32 = MMIO | GDS | ITS | ITS_NATIVE_ONLY;
const TGL: u32 = GDS | ITS | ITS_NATIVE_ONLY;

/// Affected-CPU blacklist; first match wins (stepping-bounded rows first).
pub static BLACKLIST: &[Row<u32>] = &[
    intel(INTEL_SANDYBRIDGE_X, 0, S, VMSCAPE), intel(INTEL_SANDYBRIDGE, 0, S, VMSCAPE),
    intel(INTEL_IVYBRIDGE_X, 0, S, VMSCAPE), intel(INTEL_IVYBRIDGE, 0, S, SRBDS | VMSCAPE),
    intel(INTEL_HASWELL, 0, S, SRBDS | VMSCAPE), intel(INTEL_HASWELL_L, 0, S, SRBDS | VMSCAPE),
    intel(INTEL_HASWELL_G, 0, S, SRBDS | VMSCAPE), intel(INTEL_HASWELL_X, 0, S, MMIO | VMSCAPE),
    intel(INTEL_BROADWELL_D, 0, S, MMIO | VMSCAPE), intel(INTEL_BROADWELL_X, 0, S, MMIO | VMSCAPE),
    intel(INTEL_BROADWELL_G, 0, S, SRBDS | VMSCAPE), intel(INTEL_BROADWELL, 0, S, SRBDS | VMSCAPE),
    intel(INTEL_SKYLAKE_X, 0, 0x5, MMIO | RETBLEED | GDS | VMSCAPE),
    intel(INTEL_SKYLAKE_X, 0, S, MMIO | RETBLEED | GDS | ITS | VMSCAPE),
    intel(INTEL_SKYLAKE_L, 0, S, SKL), intel(INTEL_SKYLAKE, 0, S, SKL),
    intel(INTEL_KABYLAKE_L, 0, 0xb, SKL), intel(INTEL_KABYLAKE_L, 0, S, SKL | ITS),
    intel(INTEL_KABYLAKE, 0, 0xc, SKL), intel(INTEL_KABYLAKE, 0, S, SKL | ITS),
    intel(INTEL_CANNONLAKE_L, 0, S, RETBLEED | VMSCAPE),
    intel(INTEL_ICELAKE_L, 0, S, MMIO | MMIO_SBDS | RETBLEED | GDS | ITS | ITS_NATIVE_ONLY),
    intel(INTEL_ICELAKE_D, 0, S, ICX), intel(INTEL_ICELAKE_X, 0, S, ICX),
    intel(INTEL_COMETLAKE, 0, S, CML),
    intel(INTEL_COMETLAKE_L, 0, 0, MMIO | RETBLEED | ITS | VMSCAPE), intel(INTEL_COMETLAKE_L, 0, S, CML),
    intel(INTEL_TIGERLAKE_L, 0, S, TGL), intel(INTEL_TIGERLAKE, 0, S, TGL),
    intel(INTEL_LAKEFIELD, 0, S, MMIO | MMIO_SBDS | RETBLEED),
    intel(INTEL_ROCKETLAKE, 0, S, MMIO | RETBLEED | GDS | ITS | ITS_NATIVE_ONLY),
    intel_type(INTEL_ALDERLAKE, INTEL_CPU_TYPE_ATOM, RFDS | VMSCAPE), intel(INTEL_ALDERLAKE, 0, S, VMSCAPE),
    intel(INTEL_ALDERLAKE_L, 0, S, RFDS | VMSCAPE),
    intel_type(INTEL_RAPTORLAKE, INTEL_CPU_TYPE_ATOM, RFDS | VMSCAPE), intel(INTEL_RAPTORLAKE, 0, S, VMSCAPE),
    intel(INTEL_RAPTORLAKE_P, 0, S, RFDS | VMSCAPE), intel(INTEL_RAPTORLAKE_S, 0, S, RFDS | VMSCAPE),
    intel(INTEL_METEORLAKE_L, 0, S, VMSCAPE), intel(INTEL_ARROWLAKE_H, 0, S, VMSCAPE),
    intel(INTEL_ARROWLAKE, 0, S, VMSCAPE), intel(INTEL_ARROWLAKE_U, 0, S, VMSCAPE),
    intel(INTEL_LUNARLAKE_M, 0, S, VMSCAPE), intel(INTEL_SAPPHIRERAPIDS_X, 0, S, VMSCAPE),
    intel(INTEL_GRANITERAPIDS_X, 0, S, VMSCAPE), intel(INTEL_EMERALDRAPIDS_X, 0, S, VMSCAPE),
    intel(INTEL_ATOM_GRACEMONT, 0, S, RFDS | VMSCAPE),
    intel(INTEL_ATOM_TREMONT, 0, S, MMIO | MMIO_SBDS | RFDS), intel(INTEL_ATOM_TREMONT_D, 0, S, MMIO | RFDS),
    intel(INTEL_ATOM_TREMONT_L, 0, S, MMIO | MMIO_SBDS | RFDS),
    intel(INTEL_ATOM_GOLDMONT, 0, S, RFDS), intel(INTEL_ATOM_GOLDMONT_D, 0, S, RFDS),
    intel(INTEL_ATOM_GOLDMONT_PLUS, 0, S, RFDS), intel(INTEL_ATOM_CRESTMONT_X, 0, S, VMSCAPE),
    fam(A, Some(AMD_FAM_15H), RETBLEED), fam(A, Some(AMD_FAM_16H), RETBLEED),
    fam(A, Some(AMD_FAM_17H), RETBLEED | SMT_RSB | SRSO | VMSCAPE),
    fam(H, Some(HYGON_FAM_18H), RETBLEED | SMT_RSB | SRSO | VMSCAPE),
    fam(A, Some(AMD_FAM_19H), SRSO | TSA | VMSCAPE), fam(A, Some(AMD_FAM_1AH), SRSO | VMSCAPE),
];

fn wl(c: &CpuCaps, which: u32) -> bool { first(WHITELIST, &c.id).is_some_and(|d| d & which != 0) }
fn bl(c: &CpuCaps, which: u32) -> bool { first(BLACKLIST, &c.id).is_some_and(|d| d & which != 0) }

/// Derive the boot CPU's bug bits from the identification, the feature
/// words and `c.id.arch_cap`; also forces `IBRS_ENHANCED` when the CPU has
/// enhanced/automatic IBRS. Old-microcode detection is not derived (no
/// minimum-revision table; ledger). # C: O(table rows)
pub fn set_bug_bits(c: &mut CpuCaps) {
    let cap = c.id.arch_cap;
    let hv = c.has(HYPERVISOR);
    if !wl(c, NO_ITLB_MULTIHIT) && cap & ac::PSCHANGE_MC_NO == 0 { c.set(BUG_ITLB_MULTIHIT); }
    if wl(c, NO_SPECULATION) { return; }
    c.set(BUG_SPECTRE_V1);
    if !wl(c, NO_SPECTRE_V2) { c.set(BUG_SPECTRE_V2); c.set(BUG_SPECTRE_V2_USER); }
    if !wl(c, NO_SSB) && cap & ac::SSB_NO == 0 && !c.has(AMD_SSB_NO) { c.set(BUG_SPEC_STORE_BYPASS); }
    // No SEV-SNP host support, so automatic IBRS is always usable.
    if cap & ac::IBRS_ALL != 0 || c.has(AUTOIBRS) {
        c.set(IBRS_ENHANCED);
        if !wl(c, NO_EIBRS_PBRSB) && cap & ac::PBRSB_NO == 0 { c.set(BUG_EIBRS_PBRSB); }
    }
    if !wl(c, NO_MDS) && cap & ac::MDS_NO == 0 {
        c.set(BUG_MDS);
        if wl(c, MSBDS_ONLY) { c.set(BUG_MSBDS_ONLY); }
    }
    if !wl(c, NO_SWAPGS) { c.set(BUG_SWAPGS); }
    if cap & ac::TAA_NO == 0 && (c.has(RTM) || cap & ac::TSX_CTRL_MSR != 0) { c.set(BUG_TAA); }
    if (c.has(RDRAND) || c.has(RDSEED)) && bl(c, SRBDS | MMIO_SBDS) { c.set(BUG_SRBDS); }
    let mmio_immune = cap & ac::FBSDP_NO != 0 && cap & ac::PSDP_NO != 0 && cap & ac::SBDR_SSDP_NO != 0;
    if !mmio_immune && bl(c, MMIO) { c.set(BUG_MMIO_STALE_DATA); }
    if !c.has(BTC_NO) && (bl(c, RETBLEED) || cap & ac::RSBA != 0) { c.set(BUG_RETBLEED); }
    if bl(c, SMT_RSB) { c.set(BUG_SMT_RSB); }
    if !c.has(SRSO_NO) && bl(c, SRSO) { c.set(BUG_SRSO); }
    if bl(c, GDS) && cap & ac::GDS_NO == 0 && c.has(AVX) { c.set(BUG_GDS); }
    let rfds = cap & ac::RFDS_NO == 0 && (cap & ac::RFDS_CLEAR != 0 || bl(c, RFDS));
    if rfds { c.set(BUG_RFDS); }
    if !wl(c, NO_BHI) && (c.has(IBRS_ENHANCED) || hv) { c.set(BUG_BHI); }
    if c.has(AMD_IBPB) && !c.has(AMD_IBPB_RET) { c.set(BUG_IBPB_NO_RET); }
    let its = cap & ac::ITS_NO == 0 && c.id.vendor == Vendor::Intel && !c.has(BHI_CTRL) && (hv || bl(c, ITS));
    if its {
        c.set(BUG_ITS);
        if bl(c, ITS_NATIVE_ONLY) { c.set(BUG_ITS_NATIVE_ONLY); }
    }
    if c.id.vendor == Vendor::Amd && (!c.has(TSA_SQ_NO) || !c.has(TSA_L1_NO)) && (bl(c, TSA) || (hv && c.has(ZEN))) {
        c.set(BUG_TSA);
    }
    if bl(c, VMSCAPE) && !hv { c.set(BUG_VMSCAPE); }
    if wl(c, NO_MELTDOWN) || cap & ac::RDCL_NO != 0 { return; }
    c.set(BUG_CPU_MELTDOWN);
    if wl(c, NO_L1TF) { return; }
    c.set(BUG_L1TF);
}
