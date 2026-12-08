// CPU topology rendering: `/sys/devices/system/cpu/cpuN/topology/*` and the
// `/proc/cpuinfo` core lines (`19`, `20§2.6`). Ungated so the attribute
// set and formats are hosted-testable; the gated readers supply `CpuTopo`.

use alloc::vec::Vec;

use crate::status_render::format::{push, push_cpulist, push_cpumask, push_dec};

/// One CPU's topology as the topology owner reports it.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct CpuTopo {
    pub pkg: u32,
    pub die: u32,
    /// L2 cluster id; the unset id renders as the owner's value.
    pub cluster: u32,
    pub core: u32,
    pub apicid: u32,
    /// Cores of this package that are up (`cpu cores`).
    pub booted_cores: u32,
    /// SMT threads of this core (`thread_siblings`, `core_cpus`).
    pub thread: cpu::CpuMask,
    pub cluster_cpus: cpu::CpuMask,
    pub die_cpus: cpu::CpuMask,
    /// CPUs of this package (`core_siblings`, `package_cpus`).
    pub package: cpu::CpuMask,
}

/// x86 topology group attributes (`physical_package_id` first, the mask
/// pairs after the ids; no `ppin` without a protected identification number).
pub const X86_FILES: &[&str] = &[
    "physical_package_id", "die_id", "cluster_id", "core_id",
    "core_cpus", "core_cpus_list", "thread_siblings", "thread_siblings_list",
    "core_siblings", "core_siblings_list", "cluster_cpus", "cluster_cpus_list",
    "die_cpus", "die_cpus_list", "package_cpus", "package_cpus_list",
];

/// Body of attribute `name` for `t`; masks span `nbits` CPUs. `None` for an
/// attribute outside `files`. # C: O(nbits)
pub fn attr(t: &CpuTopo, files: &[&str], name: &str, nbits: u32) -> Option<Vec<u8>> {
    if !files.contains(&name) { return None; }
    let mut v = Vec::new();
    let (mask, list) = match name.strip_suffix("_list") { Some(b) => (b, true), None => (name, false) };
    let m = match mask {
        "physical_package_id" => { push_dec(&mut v, t.pkg as u64); None }
        "die_id" => { push_dec(&mut v, t.die as u64); None }
        "cluster_id" => { push_dec(&mut v, t.cluster as u64); None }
        "core_id" => { push_dec(&mut v, t.core as u64); None }
        "core_cpus" | "thread_siblings" => Some(t.thread),
        "core_siblings" | "package_cpus" => Some(t.package),
        "cluster_cpus" => Some(t.cluster_cpus),
        "die_cpus" => Some(t.die_cpus),
        _ => return None,
    };
    if let Some(m) = m { if list { push_cpulist(&mut v, m, nbits) } else { push_cpumask(&mut v, m, nbits) } }
    v.push(b'\n');
    Some(v)
}

/// `/proc/cpuinfo` core lines: `physical id`, `siblings` (CPUs of the
/// package), `core id`, `cpu cores`, `apicid`, `initial apicid`. # C: O(MAX_CPUS)
pub fn cpuinfo_core(v: &mut Vec<u8>, t: &CpuTopo) {
    for (k, n) in [(b"physical id\t: " as &[u8], t.pkg), (b"siblings\t: ", t.package.count_ones()), (b"core id\t\t: ", t.core),
                   (b"cpu cores\t: ", t.booted_cores), (b"apicid\t\t: ", t.apicid), (b"initial apicid\t: ", t.apicid)] {
        push(v, k); push_dec(v, n as u64); v.push(b'\n');
    }
}

#[cfg(test)]
#[path = "topology_render/tests.rs"]
mod tests;
