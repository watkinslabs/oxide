//! x86-64 identification records: the brand-string contract and the
//! processor feature word.

use super::contract::{query, Class, Length::Minimum, Null::Fault, Target::Local};
use super::system_query::Record;
use hal_x86_64::cpucaps::Vendor;

/// The 48-byte brand string and its terminator.
pub const BRAND_STRING_BYTES: u32 = 49;

/// # C: O(1)
pub fn brand_string() -> Option<Class<Record>> {
    Some(Class::Decided(query(Minimum(BRAND_STRING_BYTES), Fault, Local), Record::BrandString))
}

use elf_load::process_env::processor_features::{PF_COMPARE_EXCHANGE128 as PF_CX16, PF_RDRAND_INSTRUCTION_AVAILABLE as PF_RDRAND,
    PF_RDTSCP_INSTRUCTION_AVAILABLE as PF_RDTSCP, PF_RDWRFSGSBASE_AVAILABLE as PF_FSGSBASE,
    PF_SSE3_INSTRUCTIONS_AVAILABLE as PF_SSE3, PF_XSAVE_ENABLED as PF_XSAVE};

/// Feature bits every x86-64 processor carries: tsc, vme, cmov, pge, pse,
/// mtrr, cx8, mmx, pat, fxsr, sep, sse, sse2, nx.
const X64_BASE_FEATURES: u64 = 0x2001_3dfe;

/// x86-64 processor feature word from the published feature vector and the
/// vendor identification. # C: O(1)
pub fn x86_features(vector: &[u8], vendor: Vendor) -> u64 {
    let has = |slot: usize| vector.get(slot).is_some_and(|value| *value != 0);
    let mut features = X64_BASE_FEATURES;
    if has(PF_RDRAND) { features |= 0x1_0000_0000; }
    if has(PF_XSAVE) { features |= 0x0080_0000; }
    if has(PF_CX16) { features |= 0x0010_0000; }
    if has(PF_SSE3) { features |= 0x0008_0000; }
    if has(PF_RDTSCP) { features |= 0x4_0000_0000; }
    if has(PF_FSGSBASE) { features |= 0x1000_0000; }
    match vendor { Vendor::Amd => features |= 0x0020_0000, Vendor::Intel => features |= 0x0100_0000, _ => {} }
    features
}

