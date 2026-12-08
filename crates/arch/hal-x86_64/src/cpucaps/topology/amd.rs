// AMD/Hygon topology chain (`20§2.6`): TopologyExtensions re-enable,
// extended leaves (8000_0026h/0Bh), else 8000_0008h core width; then
// 8000_001Eh (thread count, node, LLC) or the family 10h NODE_ID MSR.

use super::super::decode::CpuCaps;
use super::super::feature::{Vendor, AMD_DCM, HYPERVISOR, NODEID_MSR, TOPOEXT};
use super::super::ids::{AMD_FAM_15H, AMD_FAM_17H};
use super::super::probe::{self, Probe};
use super::dom::*;
use super::cache;
use super::parse::parse_ext;
use crate::msr as m;

const LEAF_ADDR_SIZES: u32 = 0x8000_0008;
const LEAF_AMD_TOPO: u32 = 0x8000_001e;
/// Family 15h models whose TopologyExtensions firmware may hide.
const TOPOEXT_FIX_MODELS: core::ops::RangeInclusive<u32> = 0x10..=0x6f;
/// Hygon models with the package id at APIC ID bit 6.
const HYGON_PKG_SHIFT_MAX_MODEL: u32 = 0x3;
const HYGON_PKG_SHIFT: u32 = 6;

/// Re-enable TopologyExtensions a family 15h firmware switched off. # C: O(1)
fn topoext_fixup(c: &mut CpuCaps, p: &mut dyn Probe) {
    if c.has(TOPOEXT) || c.id.vendor != Vendor::Amd || c.id.family != AMD_FAM_15H
        || !TOPOEXT_FIX_MODELS.contains(&c.id.model) { return; }
    if probe::msr_set_bit(p, m::AMD64_CPUID_EXT_FEAT, m::CPUID_EXT_FEAT_TOPOEXT_BIT) != Some(true) { return; }
    if p.rdmsr(m::AMD64_CPUID_EXT_FEAT).is_some_and(|v| v & 1 << m::CPUID_EXT_FEAT_TOPOEXT_BIT != 0) { c.set(TOPOEXT); }
}

/// Core-level width from 8000_0008h ECX: APIC-ID core bits (or the order
/// of the thread count), one thread per core until a later leaf says
/// otherwise. # C: O(1)
fn parse_8000_0008(t: &mut Scan, c: &CpuCaps, p: &mut dyn Probe) -> bool {
    if c.id.max_ext < LEAF_ADDR_SIZES { return false; }
    let ecx = p.cpuid(LEAF_ADDR_SIZES, 0).2;
    let nthreads = (ecx & 0xff) + 1;
    let sft = match (ecx >> 12) & 0xf { 0 => count_order(nthreads), s => s };
    t.update_dom(SMT, 0, 1);
    t.set_dom(CORE, sft, nthreads);
    true
}

fn store_node(t: &mut Scan, nodes: u16, node: u16) { t.amd_nodes_per_pkg = nodes; t.amd_node_id = node; }

/// 8000_001Eh: without an extended leaf, the APIC ID and (family ≥ 17h)
/// the SMT width; always the node; then the LLC id. # C: O(cache leaves)
fn parse_8000_001e(t: &mut Scan, c: &CpuCaps, p: &mut dyn Probe) -> bool {
    if !c.has(TOPOEXT) { return false; }
    let (eax, ebx, ecx, _) = p.cpuid(LEAF_AMD_TOPO, 0);
    if !t.xtopology {
        t.apicid = eax;
        if c.id.family >= AMD_FAM_17H {
            let n = ((ebx >> 8) & 0xff) + 1;
            t.update_dom(SMT, count_order(n), n);
        }
    }
    let node = (ecx & 0xff) as u16;
    store_node(t, (((ecx >> 8) & 0x7) + 1) as u16, node);
    if c.id.vendor == Vendor::Amd {
        if c.id.family == AMD_FAM_15H { t.cu_id = ebx & 0xff; }
        cache::amd_llc(t, c, p, node as u32);
    } else {
        if !c.has(HYPERVISOR) && c.id.model <= HYGON_PKG_SHIFT_MAX_MODEL { t.set_dom(CORE, HYGON_PKG_SHIFT, t.ncpus[CORE]); }
        cache::hygon_llc(t, c, p);
    }
    true
}

/// Family 10h NODE_ID MSR: node, nodes per package, LLC = node. # C: O(1)
fn parse_fam10h_node_id(t: &mut Scan, c: &CpuCaps, p: &mut dyn Probe) {
    if !c.has(NODEID_MSR) { return; }
    let Some(v) = p.rdmsr(m::FAM10H_NODE_ID) else { return };
    store_node(t, (((v >> 3) & 0x7) + 1) as u16, (v & 0x7) as u16);
    t.llc_id = (v & 0x7) as u32;
}

/// AMD/Hygon scan. # C: O(sub-leaves + cache leaves)
pub(super) fn parse(t: &mut Scan, c: &mut CpuCaps, p: &mut dyn Probe) {
    t.amd_nodes_per_pkg = 1;
    topoext_fixup(c, p);
    if parse_ext(t, c, p) || parse_8000_0008(t, c, p) {
        if !parse_8000_001e(t, c, p) { parse_fam10h_node_id(t, c, p); }
    }
    // No parser named the LLC: use the core-level (die) id.
    if t.llc_id == BAD_APICID { t.llc_id = t.apicid.checked_shr(t.shifts[CORE]).unwrap_or(0); }
    if t.amd_nodes_per_pkg > 1 { c.set(AMD_DCM); }
}
