#![cfg_attr(not(all(target_arch = "x86_64", target_os = "oxide-kernel")), allow(dead_code))]
// Live topology state (`20§2.6`): the boot CPU latches the domain shifts,
// every CPU stores its record at identification, the firmware CPU walk
// registers the APIC IDs (counts), bring-up links and CPU-down unlinks.

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering::*};

use super::super::decode::CpuCaps;
use super::super::feature::TOPOEXT;
use super::dom::*;
use super::record::{self, Topo};
use super::siblings::{Bits, Policy, Table};
use super::system::{self, Counts};

static SHIFTS: [AtomicU32; NDOM] = [const { AtomicU32::new(0) }; NDOM];
/// Boot CPU has TopologyExtensions.
static TOPOEXT_BOOT: AtomicBool = AtomicBool::new(false);
static AMD_NODES: AtomicU32 = AtomicU32::new(1);
/// `Counts` fields in declaration order; one package until registration.
static COUNTS: [AtomicU32; 6] = [const { AtomicU32::new(1) }; 6];
static TABLE: Table = Table::new();

fn shifts() -> [u32; NDOM] { core::array::from_fn(|d| SHIFTS[d].load(Relaxed)) }

/// Boot CPU: latch the system shifts from its scan and store its record.
/// # C: O(NDOM)
/// # Ctx: boot CPU identification, before any AP
pub fn boot(cpu: u32, t: &Scan, c: &CpuCaps) {
    for (a, s) in SHIFTS.iter().zip(t.shifts) { a.store(s, Relaxed); }
    TOPOEXT_BOOT.store(c.has(TOPOEXT), Relaxed);
    AMD_NODES.store(t.amd_nodes_per_pkg as u32, Relaxed);
    TABLE.store(cpu as usize, record::topo(t, &t.shifts, c.id.vendor, c.id.family));
}

/// Secondary: store its record under the boot CPU's shifts; report the
/// first level whose shift differs from the boot CPU's. # C: O(NDOM)
/// # Ctx: AP identification
pub fn secondary(cpu: u32, t: &Scan, c: &CpuCaps) -> Option<(usize, u32, u32)> {
    let sys = shifts();
    TABLE.store(cpu as usize, record::topo(t, &sys, c.id.vendor, c.id.family));
    (0..NDOM).find(|&d| t.shifts[d] != sys[d]).map(|d| (d, t.shifts[d], sys[d]))
}

/// Register the firmware's usable APIC IDs: set the system counts and log
/// them. # C: O(n²)
/// # Ctx: boot CPU, after the firmware CPU walk, before APs start
pub fn register(apics: &[u32]) -> Counts {
    let n = system::counts(&shifts(), apics);
    let v = [n.packages, n.dies, n.dies_per_package, n.threads_per_core, n.cores_per_package, n.threads_per_package];
    for (a, x) in COUNTS.iter().zip(v) { a.store(x, Relaxed); }
    for (name, x) in [(b"Max. logical packages: " as &[u8], n.packages), (b"Max. logical dies: ", n.dies),
                      (b"Max. dies per package: ", n.dies_per_package), (b"Max. threads per core: ", n.threads_per_core),
                      (b"Num. cores per package: ", n.cores_per_package), (b"Num. threads per package: ", n.threads_per_package)] {
        klog::write_raw(b"CPU topo: "); klog::write_raw(name); klog::write_dec_u64(x as u64); klog::write_raw(b"\n");
    }
    n
}

/// System counts; one package of one thread before `register`. # C: O(1)
pub fn counts() -> Counts {
    let f = |i: usize| COUNTS[i].load(Relaxed);
    Counts { packages: f(0), dies: f(1), dies_per_package: f(2), threads_per_core: f(3), cores_per_package: f(4), threads_per_package: f(5) }
}

/// Packages in the system (`topology_max_packages`). # C: O(1)
pub fn max_packages() -> u32 { COUNTS[0].load(Relaxed) }

fn policy() -> Policy {
    let n = counts();
    let has_smt = n.threads_per_core > 1;
    Policy { has_smt, has_mp: has_smt || n.cores_per_package > 1, topoext: TOPOEXT_BOOT.load(Relaxed),
             amd_nodes_per_pkg: AMD_NODES.load(Relaxed) }
}

/// Link `cpu` into the sibling masks. # C: O(MAX_CPUS)
/// # Ctx: bring-up of `cpu` (boot CPU after `register`), serialized
pub fn link(cpu: u32) { TABLE.link(cpu as usize, &policy()); }

/// Unlink `cpu` from the sibling masks. # C: O(MAX_CPUS)
/// # Ctx: CPU-down commit of `cpu`, serialized
pub fn unlink(cpu: u32) { TABLE.unlink(cpu as usize); }

/// `cpu`'s ids, once identified. # C: O(1)
pub fn topo(cpu: u32) -> Option<Topo> { TABLE.get(cpu as usize) }

/// Sibling mask `kind` (`siblings::THREAD`…`PACKAGE`) of `cpu`. # C: O(MASK_WORDS)
pub fn mask(cpu: u32, kind: usize) -> Bits { TABLE.mask(cpu as usize, kind) }

/// Cores of `cpu`'s package that are up. # C: O(1)
pub fn booted_cores(cpu: u32) -> u32 { TABLE.booted_cores(cpu as usize) }

/// A set-up CPU of `cpu`'s package other than `cpu`. # C: O(MAX_CPUS)
pub fn package_sibling(cpu: u32) -> Option<u32> { TABLE.package_sibling(cpu as usize) }

/// CPUID only: topology parsing outside identification (no MSR access).
#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
struct CpuidOnly;

#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
impl super::super::probe::Probe for CpuidOnly {
    fn rdmsr(&mut self, _: u32) -> Option<u64> { None }
    fn wrmsr(&mut self, _: u32, _: u64) -> bool { false }
    fn cpuid(&mut self, l: u32, s: u32) -> (u32, u32, u32, u32) {
        // SAFETY: `cpuid` is unprivileged with no memory effects.
        unsafe { crate::cpuid::cpuid_count(l, s) }
    }
    fn null_seg_clears_base(&mut self) -> bool { false }
    fn set_misc_shadow(&mut self, _: u64) {}
}

/// This CPU's initial APIC ID from the topology scan, before (or without)
/// identification. # C: O(CPUID leaves)
pub fn initial_apicid_local() -> u32 {
    #[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
    {
        // SAFETY: `cpuid` is unprivileged with no memory effects; `decode` reads only admitted leaves.
        let mut c = super::super::decode::decode(|l, s| unsafe { crate::cpuid::cpuid_count(l, s) });
        super::parse(&mut c, &mut CpuidOnly).apicid
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "oxide-kernel")))]
    { 0 }
}
