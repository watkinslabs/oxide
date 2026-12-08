// x86 topology reader: the `hal_x86_64::cpucaps::topology` record and masks.

use hal_x86_64::cpucaps::topology as t;

use crate::topology_render::CpuTopo;

pub(super) const FILES: &[&str] = crate::topology_render::X86_FILES;

/// `cpu`'s topology. # C: O(MAX_CPUS)
pub(crate) fn topo(cpu: usize) -> CpuTopo {
    let c = cpu as u32;
    let r = t::topo(c).unwrap_or_default();
    let m = |k| cpu::CpuMask::from_words(&t::mask(c, k));
    CpuTopo { pkg: r.pkg_id, die: r.die_id, cluster: r.l2c_id, core: r.core_id, apicid: r.apicid,
              booted_cores: t::booted_cores(c), thread: m(t::THREAD), cluster_cpus: m(t::L2C),
              die_cpus: m(t::DIE_MASK), package: m(t::PACKAGE) }
}
