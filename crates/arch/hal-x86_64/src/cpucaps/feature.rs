// CPU feature naming per `20§2.2`. A feature is `word * 32 + bit`; word
// numbering is the Linux capability-word numbering, so a number here equals
// the same-named Linux feature number and `/proc/cpuinfo` flag order matches.

/// Capability words (Linux `NCAPINTS`); words with no source stay zero.
pub const NCAPINTS: usize = 22;
/// Bug words following the capability words (Linux `NBUGINTS`): bug `x` is
/// feature number `NCAPINTS * 32 + x`.
pub const NBUGINTS: usize = 2;
/// Words held by the record: capabilities then bugs.
pub const NWORDS: usize = NCAPINTS + NBUGINTS;

/// CPUID source of each populated word.
pub const W_1_EDX: usize = 0;
pub const W_8001_EDX: usize = 1;
/// Synthetic word: kernel-derived properties (TSC behaviour).
pub const W_SYNTH: usize = 3;
/// CPUID.C000_0001h EDX: Centaur/Zhaoxin PadLock units (vendor init fills it).
pub const W_C001_EDX: usize = 5;
pub const W_1_ECX: usize = 4;
pub const W_8001_ECX: usize = 6;
/// Synthetic word: speculation-control summary, Zen marker, mitigation state.
pub const W_LNX7: usize = 7;
pub const W_7_EBX: usize = 9;
pub const W_D1_EAX: usize = 10;
/// Synthetic word: Zen generation markers.
pub const W_LNX11: usize = 11;
pub const W_71_EAX: usize = 12;
pub const W_8008_EBX: usize = 13;
pub const W_6_EAX: usize = 14;
pub const W_7_ECX: usize = 16;
pub const W_7_EDX: usize = 18;
pub const W_8021_EAX: usize = 20;
/// Scattered word: single bits from leaves with no whole-word mapping.
pub const W_LNX21: usize = 21;

/// One capability bit. # C: O(1)
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Feature(pub u16);

impl Feature {
    /// # C: O(1)
    pub const fn new(word: usize, bit: u32) -> Self { Feature((word as u16) * 32 + bit as u16) }
    /// # C: O(1)
    pub const fn word(self) -> usize { (self.0 / 32) as usize }
    /// # C: O(1)
    pub const fn mask(self) -> u32 { 1 << (self.0 % 32) }
}

macro_rules! features {
    ($($name:ident = ($w:expr, $b:expr, $flag:expr);)*) => {
        $(pub const $name: Feature = Feature::new($w, $b);)*
        /// `(feature, /proc/cpuinfo flag)` in Linux word order; `""` = unnamed.
        pub const FLAGS: &[(Feature, &str)] = &[$(($name, $flag)),*];
    };
}

features! {
    FPU = (W_1_EDX, 0, "fpu"); VME = (W_1_EDX, 1, "vme"); DE = (W_1_EDX, 2, "de");
    PSE = (W_1_EDX, 3, "pse"); TSC = (W_1_EDX, 4, "tsc"); MSR = (W_1_EDX, 5, "msr");
    PAE = (W_1_EDX, 6, "pae"); MCE = (W_1_EDX, 7, "mce"); CX8 = (W_1_EDX, 8, "cx8");
    APIC = (W_1_EDX, 9, "apic"); SEP = (W_1_EDX, 11, "sep"); MTRR = (W_1_EDX, 12, "mtrr");
    PGE = (W_1_EDX, 13, "pge"); MCA = (W_1_EDX, 14, "mca"); CMOV = (W_1_EDX, 15, "cmov");
    PAT = (W_1_EDX, 16, "pat"); PSE36 = (W_1_EDX, 17, "pse36"); CLFLUSH = (W_1_EDX, 19, "clflush");
    DS = (W_1_EDX, 21, "dts"); MMX = (W_1_EDX, 23, "mmx"); FXSR = (W_1_EDX, 24, "fxsr"); XMM = (W_1_EDX, 25, "sse");
    XMM2 = (W_1_EDX, 26, "sse2"); HT = (W_1_EDX, 28, "ht");
    SYSCALL = (W_8001_EDX, 11, "syscall"); NX = (W_8001_EDX, 20, "nx");
    MMXEXT = (W_8001_EDX, 22, "mmxext"); FXSR_OPT = (W_8001_EDX, 25, "fxsr_opt");
    GBPAGES = (W_8001_EDX, 26, "pdpe1gb"); RDTSCP = (W_8001_EDX, 27, "rdtscp"); LM = (W_8001_EDX, 29, "lm");
    ZEN5 = (W_SYNTH, 5, ""); ZEN6 = (W_SYNTH, 6, "");
    CONSTANT_TSC = (W_SYNTH, 8, "constant_tsc"); ARCH_PERFMON = (W_SYNTH, 11, "arch_perfmon");
    PEBS = (W_SYNTH, 12, "pebs"); BTS = (W_SYNTH, 13, "bts"); REP_GOOD = (W_SYNTH, 16, "rep_good");
    XTOPOLOGY = (W_SYNTH, 22, "xtopology"); TSC_RELIABLE = (W_SYNTH, 23, "tsc_reliable");
    NONSTOP_TSC = (W_SYNTH, 24, "nonstop_tsc"); AMD_DCM = (W_SYNTH, 27, "amd_dcm"); NONSTOP_TSC_S3 = (W_SYNTH, 30, "nonstop_tsc_s3");
    TSC_KNOWN_FREQ = (W_SYNTH, 31, "tsc_known_freq");
    XMM3 = (W_1_ECX, 0, "pni"); PCLMULQDQ = (W_1_ECX, 1, "pclmulqdq"); MWAIT = (W_1_ECX, 3, "monitor");
    EST = (W_1_ECX, 7, "est"); SSSE3 = (W_1_ECX, 9, "ssse3");
    FMA = (W_1_ECX, 12, "fma"); CX16 = (W_1_ECX, 13, "cx16"); PCID = (W_1_ECX, 17, "pcid");
    XMM4_1 = (W_1_ECX, 19, "sse4_1"); XMM4_2 = (W_1_ECX, 20, "sse4_2"); X2APIC = (W_1_ECX, 21, "x2apic");
    MOVBE = (W_1_ECX, 22, "movbe"); POPCNT = (W_1_ECX, 23, "popcnt");
    TSC_DEADLINE_TIMER = (W_1_ECX, 24, "tsc_deadline_timer"); AES = (W_1_ECX, 25, "aes");
    XSAVE = (W_1_ECX, 26, "xsave"); OSXSAVE = (W_1_ECX, 27, "osxsave"); AVX = (W_1_ECX, 28, "avx"); F16C = (W_1_ECX, 29, "f16c");
    RDRAND = (W_1_ECX, 30, "rdrand"); HYPERVISOR = (W_1_ECX, 31, "hypervisor");
    XSTORE = (W_C001_EDX, 2, "rng"); XSTORE_EN = (W_C001_EDX, 3, "rng_en");
    XCRYPT = (W_C001_EDX, 6, "ace"); XCRYPT_EN = (W_C001_EDX, 7, "ace_en");
    ACE2 = (W_C001_EDX, 8, "ace2"); ACE2_EN = (W_C001_EDX, 9, "ace2_en");
    PHE = (W_C001_EDX, 10, "phe"); PHE_EN = (W_C001_EDX, 11, "phe_en");
    PMM = (W_C001_EDX, 12, "pmm"); PMM_EN = (W_C001_EDX, 13, "pmm_en");
    LAHF_LM = (W_8001_ECX, 0, "lahf_lm"); SVM = (W_8001_ECX, 2, "svm"); ABM = (W_8001_ECX, 5, "abm");
    SSE4A = (W_8001_ECX, 6, "sse4a"); PREFETCHW = (W_8001_ECX, 8, "3dnowprefetch"); TCE = (W_8001_ECX, 17, "tce");
    NODEID_MSR = (W_8001_ECX, 19, "nodeid_msr"); TOPOEXT = (W_8001_ECX, 22, "topoext");
    RING3MWAIT = (W_LNX7, 0, "ring3mwait"); CPUID_FAULT = (W_LNX7, 1, "cpuid_fault"); HW_PSTATE = (W_LNX7, 8, "hw_pstate");
    MSR_SPEC_CTRL = (W_LNX7, 16, ""); SSBD = (W_LNX7, 17, "ssbd"); IBRS = (W_LNX7, 25, "ibrs");
    IBPB = (W_LNX7, 26, "ibpb"); STIBP = (W_LNX7, 27, "stibp"); ZEN = (W_LNX7, 28, "");
    IBRS_ENHANCED = (W_LNX7, 30, "ibrs_enhanced");
    FSGSBASE = (W_7_EBX, 0, "fsgsbase"); TSC_ADJUST = (W_7_EBX, 1, "tsc_adjust"); BMI1 = (W_7_EBX, 3, "bmi1");
    HLE = (W_7_EBX, 4, "hle"); AVX2 = (W_7_EBX, 5, "avx2");
    SMEP = (W_7_EBX, 7, "smep"); BMI2 = (W_7_EBX, 8, "bmi2"); ERMS = (W_7_EBX, 9, "erms");
    INVPCID = (W_7_EBX, 10, "invpcid"); RTM = (W_7_EBX, 11, "rtm"); AVX512F = (W_7_EBX, 16, "avx512f"); AVX512DQ = (W_7_EBX, 17, "avx512dq");
    RDSEED = (W_7_EBX, 18, "rdseed"); ADX = (W_7_EBX, 19, "adx"); SMAP = (W_7_EBX, 20, "smap");
    AVX512IFMA = (W_7_EBX, 21, "avx512ifma"); CLFLUSHOPT = (W_7_EBX, 23, "clflushopt");
    CLWB = (W_7_EBX, 24, "clwb"); AVX512CD = (W_7_EBX, 28, "avx512cd"); SHA_NI = (W_7_EBX, 29, "sha_ni");
    AVX512BW = (W_7_EBX, 30, "avx512bw"); AVX512VL = (W_7_EBX, 31, "avx512vl");
    XSAVEOPT = (W_D1_EAX, 0, "xsaveopt"); XSAVEC = (W_D1_EAX, 1, "xsavec");
    XGETBV1 = (W_D1_EAX, 2, "xgetbv1"); XSAVES = (W_D1_EAX, 3, "xsaves"); XFD = (W_D1_EAX, 4, "xfd");
    MSR_TSX_CTRL = (W_LNX11, 20, ""); APIC_MSRS_FENCE = (W_LNX11, 27, "");
    ZEN2 = (W_LNX11, 28, ""); ZEN3 = (W_LNX11, 29, ""); ZEN4 = (W_LNX11, 30, ""); ZEN1 = (W_LNX11, 31, "");
    AVX_VNNI = (W_71_EAX, 4, "avx_vnni"); AVX512_BF16 = (W_71_EAX, 5, "avx512_bf16");
    CLZERO = (W_8008_EBX, 0, "clzero"); IRPERF = (W_8008_EBX, 1, "irperf"); XSAVEERPTR = (W_8008_EBX, 2, "xsaveerptr");
    INVLPGB = (W_8008_EBX, 3, ""); RDPRU = (W_8008_EBX, 4, "rdpru"); WBNOINVD = (W_8008_EBX, 9, "wbnoinvd");
    AMD_IBPB = (W_8008_EBX, 12, ""); AMD_IBRS = (W_8008_EBX, 14, ""); AMD_STIBP = (W_8008_EBX, 15, "");
    AMD_SSBD = (W_8008_EBX, 24, ""); VIRT_SSBD = (W_8008_EBX, 25, "virt_ssbd"); AMD_SSB_NO = (W_8008_EBX, 26, "");
    BTC_NO = (W_8008_EBX, 29, ""); AMD_IBPB_RET = (W_8008_EBX, 30, "");
    ARAT = (W_6_EAX, 2, "arat");
    AVX512VBMI = (W_7_ECX, 1, "avx512vbmi"); UMIP = (W_7_ECX, 2, "umip"); PKU = (W_7_ECX, 3, "pku");
    OSPKE = (W_7_ECX, 4, "ospke"); WAITPKG = (W_7_ECX, 5, "waitpkg");
    AVX512_VBMI2 = (W_7_ECX, 6, "avx512_vbmi2"); GFNI = (W_7_ECX, 8, "gfni"); VAES = (W_7_ECX, 9, "vaes");
    VPCLMULQDQ = (W_7_ECX, 10, "vpclmulqdq"); AVX512_VNNI = (W_7_ECX, 11, "avx512_vnni");
    AVX512_BITALG = (W_7_ECX, 12, "avx512_bitalg"); AVX512_VPOPCNTDQ = (W_7_ECX, 14, "avx512_vpopcntdq");
    LA57 = (W_7_ECX, 16, "la57"); RDPID = (W_7_ECX, 22, "rdpid");
    AVX512_4VNNIW = (W_7_EDX, 2, "avx512_4vnniw"); AVX512_4FMAPS = (W_7_EDX, 3, "avx512_4fmaps");
    FSRM = (W_7_EDX, 4, "fsrm"); AVX512_VP2INTERSECT = (W_7_EDX, 8, "avx512_vp2intersect"); SRBDS_CTRL = (W_7_EDX, 9, "");
    MD_CLEAR = (W_7_EDX, 10, "md_clear"); RTM_ALWAYS_ABORT = (W_7_EDX, 11, ""); TSX_FORCE_ABORT = (W_7_EDX, 13, ""); SERIALIZE = (W_7_EDX, 14, "serialize");
    AMX_BF16 = (W_7_EDX, 22, "amx_bf16"); AVX512_FP16 = (W_7_EDX, 23, "avx512_fp16");
    AMX_TILE = (W_7_EDX, 24, "amx_tile"); AMX_INT8 = (W_7_EDX, 25, "amx_int8");
    SPEC_CTRL = (W_7_EDX, 26, ""); INTEL_STIBP = (W_7_EDX, 27, ""); FLUSH_L1D = (W_7_EDX, 28, "flush_l1d");
    ARCH_CAPABILITIES = (W_7_EDX, 29, "arch_capabilities"); SPEC_CTRL_SSBD = (W_7_EDX, 31, "");
    LFENCE_RDTSC = (W_8021_EAX, 2, ""); VERW_CLEAR = (W_8021_EAX, 5, ""); NULL_SEL_CLR_BASE = (W_8021_EAX, 6, "");
    AUTOIBRS = (W_8021_EAX, 8, ""); GP_ON_USER_CPUID = (W_8021_EAX, 17, ""); SRSO_NO = (W_8021_EAX, 29, "");
    BHI_CTRL = (W_LNX21, 2, ""); TSA_SQ_NO = (W_LNX21, 11, ""); TSA_L1_NO = (W_LNX21, 12, "");
}

/// CPU vendor, selected from the leaf-0 identification string by
/// `vendor::cpu_dev`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub enum Vendor { Intel, Amd, Hygon, Zhaoxin, Centaur, #[default] Unknown }
