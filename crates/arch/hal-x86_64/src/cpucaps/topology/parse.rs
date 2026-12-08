// CPUID topology scan (`20§2.6`): extended leaves 1Fh, 8000_0026h, 0Bh;
// the AMD/Hygon chain (`amd`); the legacy leaf 1 + leaf 4 fallback; the
// cache-sharing ids (`cache`). Pure over `Probe`.

use super::super::decode::CpuCaps;
use super::super::feature::{Vendor, HT};
use super::super::probe::Probe;
use super::dom::*;
use super::{amd, cache};

const LEAF_FEATURES: u32 = 1;
const LEAF_CACHE: u32 = 4;
const LEAF_XTOPO: u32 = 0xb;
const LEAF_HYBRID: u32 = 0x1a;
const LEAF_V2XTOPO: u32 = 0x1f;
pub(super) const LEAF_AMD_XTOPO: u32 = 0x8000_0026;

/// Extended-topology level types (`ECX[15:8]`): 0Bh/1Fh numbering; on
/// 8000_0026h type 3 is the CCD and type 4 the socket.
const T_INVALID: u32 = 0;
const T_SMT: u32 = 1;
const T_CORE: u32 = 2;
const T_MODULE: u32 = 3;
const T_TILE: u32 = 4;
const T_DIE: u32 = 5;
const T_DIEGRP: u32 = 6;
/// First type each leaf does not define.
const MAX_TYPE_0B: u32 = 3;
const MAX_TYPE_80000026: u32 = 5;
const MAX_TYPE_1F: u32 = 7;
/// Bound on sub-leaves read from one leaf (types are 8 bits wide).
const MAX_SUBLEAVES: u32 = 256;

/// Domain level a known `ty` of `leaf` names. # C: O(1)
fn level_of(leaf: u32, ty: u32) -> usize {
    match (leaf, ty) {
        (_, T_SMT) => SMT,
        (_, T_CORE) => CORE,
        (LEAF_AMD_XTOPO, T_MODULE) => TILE,
        (LEAF_AMD_XTOPO, _) => DIE,
        (_, T_MODULE) => MODULE,
        (_, T_TILE) => TILE,
        (_, T_DIE) => DIE,
        (_, T_DIEGRP) => DIEGRP,
        _ => DIE,
    }
}

/// Parse one sub-leaf; false ends the walk. `last` is the level of the
/// previous known type: an unknown type is the level above it. # C: O(1)
fn subleaf(t: &mut Scan, p: &mut dyn Probe, leaf: u32, sub: u32, last: &mut usize) -> bool {
    let max = match leaf { LEAF_XTOPO => MAX_TYPE_0B, LEAF_V2XTOPO => MAX_TYPE_1F, _ => MAX_TYPE_80000026 };
    let (eax, ebx, ecx, edx) = p.cpuid(leaf, sub);
    let (shift, nproc, ty) = (eax & 0x1f, ebx & 0xffff, (ecx >> 8) & 0xff);
    if nproc == 0 || ty == T_INVALID { return false; }
    let dom = if ty >= max { *last + 1 } else { *last = level_of(leaf, ty); *last };
    if dom >= NDOM { return false; }
    if dom == SMT { t.apicid = edx; }
    t.set_dom(dom, shift, nproc);
    true
}

/// Walk every sub-leaf of an extended topology leaf. # C: O(sub-leaves)
fn parse_leaf(t: &mut Scan, p: &mut dyn Probe, leaf: u32) -> bool {
    let (mut sub, mut last) = (0, SMT);
    while sub < MAX_SUBLEAVES && subleaf(t, p, leaf, sub, &mut last) { sub += 1; }
    if sub == 0 { return false; }
    // Sub-leaf 0 with shift 0 but several processors is SMT all the same.
    if t.shifts[SMT] == 0 && t.ncpus[SMT] > 1 { t.update_dom(SMT, count_order(t.ncpus[SMT]), t.ncpus[SMT]); }
    t.xtopology = true;
    true
}

/// Extended topology: 1Fh, then 8000_0026h, then 0Bh. # C: O(sub-leaves)
pub(super) fn parse_ext(t: &mut Scan, c: &CpuCaps, p: &mut dyn Probe) -> bool {
    (c.id.max_basic >= LEAF_V2XTOPO && parse_leaf(t, p, LEAF_V2XTOPO))
        || (c.id.max_ext >= LEAF_AMD_XTOPO && parse_leaf(t, p, LEAF_AMD_XTOPO))
        || (c.id.max_basic >= LEAF_XTOPO && parse_leaf(t, p, LEAF_XTOPO))
}

/// Cores per package from CPUID.4.0 EAX[31:26]; 1 without the leaf. # C: O(1)
fn legacy_cores(c: &CpuCaps, p: &mut dyn Probe) -> u32 {
    if c.id.max_basic < LEAF_CACHE { return 1; }
    let eax = p.cpuid(LEAF_CACHE, 0).0;
    if eax & 0x1f == 0 { 1 } else { (eax >> 26) + 1 }
}

/// Legacy topology: cores from leaf 4, threads from leaf 1 with HT. The
/// core level counts threads, as the extended leaves do. # C: O(1)
fn parse_legacy(t: &mut Scan, c: &CpuCaps, p: &mut dyn Probe) {
    let mut cores = legacy_cores(c, p);
    let mut core_shift = count_order(cores);
    let mut smt_shift = 0;
    if c.has(HT) {
        if t.ebx1_nproc_shift >= core_shift { smt_shift = t.ebx1_nproc_shift - core_shift; }
        core_shift += smt_shift;
        cores <<= smt_shift;
    }
    t.set_dom(SMT, smt_shift, 1 << smt_shift);
    t.set_dom(CORE, core_shift, cores);
}

/// Scan this CPU's topology. Sets `xtopology` when an extended leaf parsed;
/// the AMD chain may re-enable TOPOEXT and set AMD_DCM on `c`.
/// # C: O(sub-leaves + cache leaves)
pub fn parse(c: &mut CpuCaps, p: &mut dyn Probe) -> Scan {
    let mut t = Scan::new();
    t.set_dom(SMT, 0, 1);
    t.set_dom(CORE, 0, 1);
    if c.id.max_basic < LEAF_FEATURES { return t; }
    let ebx = p.cpuid(LEAF_FEATURES, 0).1;
    t.apicid = ebx >> 24;
    t.ebx1_nproc_shift = count_order((ebx >> 16) & 0xff);
    match c.id.vendor {
        Vendor::Amd | Vendor::Hygon => amd::parse(&mut t, c, p),
        Vendor::Centaur | Vendor::Zhaoxin => { parse_legacy(&mut t, c, p); cache::intel_ids(&mut t, c, p); }
        Vendor::Intel => {
            if !parse_ext(&mut t, c, p) { parse_legacy(&mut t, c, p); }
            if c.id.max_basic >= LEAF_HYBRID { t.cpu_type = p.cpuid(LEAF_HYBRID, 0).0; }
            cache::intel_ids(&mut t, c, p);
        }
        Vendor::Unknown => {}
    }
    t
}
