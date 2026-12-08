// aarch64 topology reader: no MPIDR/PPTT topology owner yet (KI row), so
// every CPU is its own core of one package.

use crate::topology_render::CpuTopo;

pub(super) const FILES: &[&str] = &[
    "core_id", "physical_package_id", "cluster_id", "die_id",
    "thread_siblings", "thread_siblings_list", "core_cpus", "core_cpus_list",
    "core_siblings", "core_siblings_list", "package_cpus", "package_cpus_list",
];

/// `cpu`'s topology. # C: O(ncpu)
pub(crate) fn topo(cpu: usize) -> CpuTopo {
    let mut package = cpu::CpuMask::empty();
    for c in 0..super::super::ncpu() { package.insert(c); }
    CpuTopo { core: cpu as u32, thread: cpu::CpuMask::of(cpu), cluster_cpus: cpu::CpuMask::of(cpu),
              die_cpus: package, package, ..CpuTopo::default() }
}
