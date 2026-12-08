// Per-CPU topology record (`20§2.6`): the scan decomposed with the
// system-wide domain shifts the boot CPU latched.

use super::super::feature::Vendor;
use super::super::ids::AMD_FAM_17H;
use super::dom::*;

/// One CPU's topology ids.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Topo {
    pub apicid: u32,
    pub pkg_id: u32,
    /// Die id: physical on AMD, package-relative on Intel.
    pub die_id: u32,
    /// Package-relative core id.
    pub core_id: u32,
    /// AMD family 15h compute unit; `BAD_CU_ID` elsewhere.
    pub cu_id: u32,
    pub amd_node_id: u32,
    pub llc_id: u32,
    /// L2 cluster id (`cluster_id`); `BAD_APICID` when not enumerated.
    pub l2c_id: u32,
    pub cpu_type: u32,
}

/// Decompose `t` with the system shifts `sys`. # C: O(1)
pub fn topo(t: &Scan, sys: &[u32; NDOM], vendor: Vendor, family: u32) -> Topo {
    let a = t.apicid;
    let pkg_id = shift_apicid(sys, a, PKG);
    let mut core = core_id(sys, a);
    // Pre-Zen multi-node packages number cores within the node.
    if vendor == Vendor::Amd && family < AMD_FAM_17H && t.amd_nodes_per_pkg > 1 {
        let per_node = t.ncpus[CORE] / t.amd_nodes_per_pkg as u32;
        if per_node != 0 { core %= per_node; }
    }
    // Leaf-2-only Intel-style CPUs: SMT shares every cache, so LLC = package.
    let llc_id = match vendor {
        Vendor::Intel | Vendor::Centaur | Vendor::Zhaoxin if t.llc_id == BAD_APICID => pkg_id,
        _ => t.llc_id,
    };
    Topo { apicid: a, pkg_id, die_id: shift_apicid(sys, a, DIE), core_id: core, cu_id: t.cu_id,
           amd_node_id: t.amd_node_id as u32, llc_id, l2c_id: t.l2c_id, cpu_type: t.cpu_type }
}
