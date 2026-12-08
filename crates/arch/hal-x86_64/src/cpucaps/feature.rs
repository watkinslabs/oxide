// CPU feature naming per `20§2.2`. A feature is `word * 32 + bit`; word
// numbering is the Linux capability-word numbering, so a number here equals
// the same-named Linux feature number and `/proc/cpuinfo` flag order matches.

/// Capability words held by the record; words with no CPUID source stay zero.
pub const NWORDS: usize = 19;

/// CPUID source of each populated word.
pub const W_1_EDX: usize = 0;
pub const W_8001_EDX: usize = 1;
/// Synthetic word: kernel-derived properties (TSC behaviour).
pub const W_SYNTH: usize = 3;
pub const W_1_ECX: usize = 4;
pub const W_8001_ECX: usize = 6;
pub const W_7_EBX: usize = 9;
pub const W_D1_EAX: usize = 10;
pub const W_71_EAX: usize = 12;
pub const W_6_EAX: usize = 14;
pub const W_7_ECX: usize = 16;
pub const W_7_EDX: usize = 18;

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
        /// `(feature, /proc/cpuinfo flag)` in Linux word order.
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
    MMX = (W_1_EDX, 23, "mmx"); FXSR = (W_1_EDX, 24, "fxsr"); XMM = (W_1_EDX, 25, "sse");
    XMM2 = (W_1_EDX, 26, "sse2"); HT = (W_1_EDX, 28, "ht");
    SYSCALL = (W_8001_EDX, 11, "syscall"); NX = (W_8001_EDX, 20, "nx");
    MMXEXT = (W_8001_EDX, 22, "mmxext"); FXSR_OPT = (W_8001_EDX, 25, "fxsr_opt");
    GBPAGES = (W_8001_EDX, 26, "pdpe1gb"); RDTSCP = (W_8001_EDX, 27, "rdtscp"); LM = (W_8001_EDX, 29, "lm");
    CONSTANT_TSC = (W_SYNTH, 8, "constant_tsc"); TSC_RELIABLE = (W_SYNTH, 23, "tsc_reliable");
    NONSTOP_TSC = (W_SYNTH, 24, "nonstop_tsc"); TSC_KNOWN_FREQ = (W_SYNTH, 31, "tsc_known_freq");
    XMM3 = (W_1_ECX, 0, "pni"); PCLMULQDQ = (W_1_ECX, 1, "pclmulqdq"); SSSE3 = (W_1_ECX, 9, "ssse3");
    FMA = (W_1_ECX, 12, "fma"); CX16 = (W_1_ECX, 13, "cx16"); PCID = (W_1_ECX, 17, "pcid");
    XMM4_1 = (W_1_ECX, 19, "sse4_1"); XMM4_2 = (W_1_ECX, 20, "sse4_2"); X2APIC = (W_1_ECX, 21, "x2apic");
    MOVBE = (W_1_ECX, 22, "movbe"); POPCNT = (W_1_ECX, 23, "popcnt");
    TSC_DEADLINE_TIMER = (W_1_ECX, 24, "tsc_deadline_timer"); AES = (W_1_ECX, 25, "aes");
    XSAVE = (W_1_ECX, 26, "xsave"); OSXSAVE = (W_1_ECX, 27, "osxsave"); AVX = (W_1_ECX, 28, "avx"); F16C = (W_1_ECX, 29, "f16c");
    RDRAND = (W_1_ECX, 30, "rdrand"); HYPERVISOR = (W_1_ECX, 31, "hypervisor");
    LAHF_LM = (W_8001_ECX, 0, "lahf_lm"); SVM = (W_8001_ECX, 2, "svm"); ABM = (W_8001_ECX, 5, "abm");
    SSE4A = (W_8001_ECX, 6, "sse4a"); PREFETCHW = (W_8001_ECX, 8, "3dnowprefetch");
    FSGSBASE = (W_7_EBX, 0, "fsgsbase"); TSC_ADJUST = (W_7_EBX, 1, "tsc_adjust"); BMI1 = (W_7_EBX, 3, "bmi1"); AVX2 = (W_7_EBX, 5, "avx2");
    SMEP = (W_7_EBX, 7, "smep"); BMI2 = (W_7_EBX, 8, "bmi2"); ERMS = (W_7_EBX, 9, "erms");
    INVPCID = (W_7_EBX, 10, "invpcid"); AVX512F = (W_7_EBX, 16, "avx512f"); AVX512DQ = (W_7_EBX, 17, "avx512dq");
    RDSEED = (W_7_EBX, 18, "rdseed"); ADX = (W_7_EBX, 19, "adx"); SMAP = (W_7_EBX, 20, "smap");
    AVX512IFMA = (W_7_EBX, 21, "avx512ifma"); CLFLUSHOPT = (W_7_EBX, 23, "clflushopt");
    CLWB = (W_7_EBX, 24, "clwb"); AVX512CD = (W_7_EBX, 28, "avx512cd"); SHA_NI = (W_7_EBX, 29, "sha_ni");
    AVX512BW = (W_7_EBX, 30, "avx512bw"); AVX512VL = (W_7_EBX, 31, "avx512vl");
    XSAVEOPT = (W_D1_EAX, 0, "xsaveopt"); XSAVEC = (W_D1_EAX, 1, "xsavec");
    XGETBV1 = (W_D1_EAX, 2, "xgetbv1"); XSAVES = (W_D1_EAX, 3, "xsaves"); XFD = (W_D1_EAX, 4, "xfd");
    AVX_VNNI = (W_71_EAX, 4, "avx_vnni"); AVX512_BF16 = (W_71_EAX, 5, "avx512_bf16");
    ARAT = (W_6_EAX, 2, "arat");
    AVX512VBMI = (W_7_ECX, 1, "avx512vbmi"); UMIP = (W_7_ECX, 2, "umip"); PKU = (W_7_ECX, 3, "pku");
    OSPKE = (W_7_ECX, 4, "ospke"); WAITPKG = (W_7_ECX, 5, "waitpkg");
    AVX512_VBMI2 = (W_7_ECX, 6, "avx512_vbmi2"); GFNI = (W_7_ECX, 8, "gfni"); VAES = (W_7_ECX, 9, "vaes");
    VPCLMULQDQ = (W_7_ECX, 10, "vpclmulqdq"); AVX512_VNNI = (W_7_ECX, 11, "avx512_vnni");
    AVX512_BITALG = (W_7_ECX, 12, "avx512_bitalg"); AVX512_VPOPCNTDQ = (W_7_ECX, 14, "avx512_vpopcntdq");
    LA57 = (W_7_ECX, 16, "la57"); RDPID = (W_7_ECX, 22, "rdpid");
    AVX512_4VNNIW = (W_7_EDX, 2, "avx512_4vnniw"); AVX512_4FMAPS = (W_7_EDX, 3, "avx512_4fmaps");
    FSRM = (W_7_EDX, 4, "fsrm"); AVX512_VP2INTERSECT = (W_7_EDX, 8, "avx512_vp2intersect");
    MD_CLEAR = (W_7_EDX, 10, "md_clear"); SERIALIZE = (W_7_EDX, 14, "serialize");
    AMX_BF16 = (W_7_EDX, 22, "amx_bf16"); AVX512_FP16 = (W_7_EDX, 23, "avx512_fp16");
    AMX_TILE = (W_7_EDX, 24, "amx_tile"); AMX_INT8 = (W_7_EDX, 25, "amx_int8");
    ARCH_CAPABILITIES = (W_7_EDX, 29, "arch_capabilities");
}

/// CPU vendor, from the CPUID leaf-0 identification string.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub enum Vendor { Intel, Amd, Hygon, Zhaoxin, Centaur, #[default] Unknown }

/// Leaf-0 identification strings, as `EBX‖EDX‖ECX`.
const VENDOR_IDS: &[(&[u8; 12], Vendor)] = &[
    (b"GenuineIntel", Vendor::Intel), (b"AuthenticAMD", Vendor::Amd), (b"AMDisbetter!", Vendor::Amd),
    (b"HygonGenuine", Vendor::Hygon), (b"  Shanghai  ", Vendor::Zhaoxin), (b"CentaurHauls", Vendor::Centaur),
];

/// Classify a leaf-0 identification string. # C: O(1)
pub fn vendor_of(id: &[u8; 12]) -> Vendor {
    VENDOR_IDS.iter().find(|(s, _)| *s == id).map(|(_, v)| *v).unwrap_or(Vendor::Unknown)
}
