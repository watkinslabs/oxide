// Cache-sharing ids for the topology record (`20§2.6`): the L2 cluster id
// and the LLC id, from the deterministic cache leaves (4 on Intel, Centaur
// and Zhaoxin; 8000_001Dh on AMD/Hygon). Cache sizes are not decoded here.

use super::super::decode::CpuCaps;
use super::super::ids::AMD_FAM_17H;
use super::super::probe::Probe;
use super::dom::*;

const LEAF_CACHE: u32 = 4;
const LEAF_AMD_L2L3: u32 = 0x8000_0006;
const LEAF_AMD_CACHE: u32 = 0x8000_001d;
/// Bound on deterministic cache sub-leaves read.
const MAX_CACHE_LEAVES: u32 = 64;
/// Family 17h models up to this one keep the LLC per core complex: APIC ID bit 3.
const AMD_CCX_LAST_MODEL: u32 = 0x1f;
const CCX_SHIFT: u32 = 3;

/// Deterministic cache sub-leaf `EAX` fields.
const fn cache_type(eax: u32) -> u32 { eax & 0x1f }
const fn cache_level(eax: u32) -> u32 { (eax >> 5) & 0x7 }
const fn threads_sharing(eax: u32) -> u32 { ((eax >> 14) & 0xfff) + 1 }

/// Number of deterministic cache sub-leaves of `leaf`. # C: O(leaves)
fn num_leaves(p: &mut dyn Probe, leaf: u32) -> u32 {
    let mut i = 0;
    while i < MAX_CACHE_LEAVES && cache_type(p.cpuid(leaf, i).0) != 0 { i += 1; }
    i
}

/// Intel-style ids: L2 and L3 sharing ids are the APIC ID with the bits of
/// the threads sharing that cache cleared; LLC is L3, else L2. Without
/// leaf 4 both stay unset (LLC then defaults to the package). # C: O(leaves)
pub(super) fn intel_ids(t: &mut Scan, c: &CpuCaps, p: &mut dyn Probe) {
    if c.id.max_basic < LEAF_CACHE { return; }
    let (mut l2, mut l3) = (BAD_APICID, BAD_APICID);
    for i in 0..num_leaves(p, LEAF_CACHE) {
        let eax = p.cpuid(LEAF_CACHE, i).0;
        let id = t.apicid & !((1u32 << count_order(threads_sharing(eax))) - 1);
        match cache_level(eax) { 2 => l2 = id, 3 => l3 = id, _ => {} }
    }
    t.l2c_id = l2;
    t.llc_id = if l3 == BAD_APICID { l2 } else { l3 };
}

/// Whether CPUID reports an L3 (8000_0006h EDX nonzero). # C: O(1)
fn has_l3(c: &CpuCaps, p: &mut dyn Probe) -> bool {
    c.id.max_ext >= LEAF_AMD_L2L3 && p.cpuid(LEAF_AMD_L2L3, 0).3 != 0
}

/// AMD LLC id: the node before Zen, the core complex on early Zen, else
/// the APIC ID shifted by the order of the threads sharing the last cache
/// level. # C: O(cache leaves)
pub(super) fn amd_llc(t: &mut Scan, c: &CpuCaps, p: &mut dyn Probe, node: u32) {
    if !has_l3(c, p) { return; }
    if c.id.family < AMD_FAM_17H { t.llc_id = node; return; }
    if c.id.family == AMD_FAM_17H && c.id.model <= AMD_CCX_LAST_MODEL { t.llc_id = t.apicid >> CCX_SHIFT; return; }
    let n = num_leaves(p, LEAF_AMD_CACHE);
    if n == 0 { return; }
    let eax = p.cpuid(LEAF_AMD_CACHE, n - 1).0;
    t.llc_id = t.apicid.checked_shr(count_order(threads_sharing(eax))).unwrap_or(0);
}

/// Hygon LLC id: the core complex, APIC ID bit 3. # C: O(1)
pub(super) fn hygon_llc(t: &mut Scan, c: &CpuCaps, p: &mut dyn Probe) {
    if has_l3(c, p) { t.llc_id = t.apicid >> CCX_SHIFT; }
}
