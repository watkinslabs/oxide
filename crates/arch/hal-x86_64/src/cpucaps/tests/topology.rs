// Topology scan, decomposition, system counts and sibling linking over
// synthetic CPUID (`20§2.6`): QEMU two-socket SMT, Intel hybrid client,
// Intel multi-die two-socket server, legacy leaf 1+4. AMD: `topology_amd`.

use alloc::boxed::Box;
use alloc::vec::Vec;
use super::super::decode::CpuCaps;
use super::super::feature::*;
use super::super::probe::Probe;
use super::super::topology::{dom, parse, record, siblings::Table, system, Counts, Policy, Topo, Bits,
                             L2C, LLC, PACKAGE, THREAD, DIE_MASK};
use super::super::vendor::vendor_of;

pub(super) type Regs = (u32, u32, u32, u32);

/// One CPU's CPUID: `f(apic, leaf, sub)`.
pub(super) struct Cpu { pub apic: u32, pub f: fn(u32, u32, u32) -> Regs }

impl Probe for Cpu {
    fn rdmsr(&mut self, _: u32) -> Option<u64> { None }
    fn wrmsr(&mut self, _: u32, _: u64) -> bool { false }
    fn cpuid(&mut self, l: u32, s: u32) -> Regs { (self.f)(self.apic, l, s) }
    fn null_seg_clears_base(&mut self) -> bool { false }
    fn set_misc_shadow(&mut self, _: u64) {}
}

pub(super) fn caps(vendor_id: &[u8; 12], family: u32, model: u32, max_basic: u32, max_ext: u32, feats: &[Feature]) -> CpuCaps {
    let mut c = CpuCaps::default();
    c.id.vendor_id = *vendor_id; c.id.vendor = vendor_of(vendor_id);
    c.id.family = family; c.id.model = model; c.id.max_basic = max_basic; c.id.max_ext = max_ext;
    for f in feats { c.set(*f); }
    c
}

/// A booted system: per-CPU records (CPU 0 latches the shifts), counts
/// over every APIC ID, then every CPU linked in order.
pub(super) struct Sys { pub table: Box<Table>, pub topo: Vec<Topo>, pub counts: Counts, pub scans: Vec<dom::Scan> }

pub(super) fn boot(c: &CpuCaps, f: fn(u32, u32, u32) -> Regs, apics: &[u32]) -> Sys {
    let scans: Vec<dom::Scan> = apics.iter().map(|&a| { let mut c = *c; parse(&mut c, &mut Cpu { apic: a, f }) }).collect();
    let sys = scans[0].shifts;
    let topo: Vec<Topo> = scans.iter().map(|t| record::topo(t, &sys, c.id.vendor, c.id.family)).collect();
    let counts = system::counts(&sys, apics);
    let has_smt = counts.threads_per_core > 1;
    let p = Policy { has_smt, has_mp: has_smt || counts.cores_per_package > 1, topoext: c.has(TOPOEXT),
                     amd_nodes_per_pkg: scans[0].amd_nodes_per_pkg as u32 };
    let table = Box::new(Table::new());
    for (i, t) in topo.iter().enumerate() { table.store(i, *t); }
    for i in 0..apics.len() { table.link(i, &p); }
    Sys { table, topo, counts, scans }
}

pub(super) fn list(b: Bits) -> Vec<usize> { super::super::topology::siblings::cpus(b).collect() }

impl Sys {
    pub fn mask(&self, cpu: usize, k: usize) -> Vec<usize> { list(self.table.mask(cpu, k)) }
}

/// Extended-topology sub-leaf: `(shift, nproc, type)` levels of `apic`.
pub(super) fn xleaf(levels: &[(u32, u32, u32)], apic: u32, sub: u32) -> Regs {
    match levels.get(sub as usize) {
        Some(&(shift, n, ty)) => (shift, n, ty << 8 | sub, apic),
        None => (0, 0, sub, apic),
    }
}

/// Deterministic cache sub-leaf EAX: type, level, sharing ids − 1.
pub(super) const fn cache_eax(ty: u32, level: u32, sharing: u32) -> u32 { ty | level << 5 | (sharing - 1) << 14 }

// ---- QEMU `-smp 16,sockets=2,cores=4,threads=2`, Intel model ----------

/// Leaf 0Bh: SMT width 1 (2 threads), core width 3 (8 per socket).
fn qemu_intel(apic: u32, l: u32, s: u32) -> Regs {
    match l {
        1 => (0x506e3, apic << 24 | 16 << 16, 0, 1 << 28),
        4 => match s { 0 => (cache_eax(1, 1, 2) | 3 << 26, 0, 0, 0), 1 => (cache_eax(2, 2, 2) | 3 << 26, 0, 0, 0),
                       2 => (cache_eax(3, 3, 8) | 3 << 26, 0, 0, 0), _ => (0, 0, 0, 0) },
        0xb => xleaf(&[(1, 2, 1), (3, 8, 2)], apic, s),
        _ => (0, 0, 0, 0),
    }
}

#[test]
fn qemu_two_socket_smt_decomposes_packages_cores_threads() {
    let c = caps(b"GenuineIntel", 6, 0x5e, 0xd, 0x8000_0008, &[HT]);
    let apics: Vec<u32> = (0..16).collect();
    let s = boot(&c, qemu_intel, &apics);
    assert!(s.scans[0].xtopology);
    assert_eq!(s.counts, Counts { packages: 2, dies: 2, dies_per_package: 1, threads_per_core: 2,
                                  cores_per_package: 4, threads_per_package: 8 });
    for (i, t) in s.topo.iter().enumerate() {
        let a = i as u32;
        assert_eq!((t.pkg_id, t.core_id, t.die_id), (a >> 3, (a >> 1) & 3, a >> 3), "cpu {i}");
    }
    assert_eq!(s.mask(9, THREAD), [8, 9]);
    assert_eq!(s.mask(9, PACKAGE), (8..16).collect::<Vec<_>>());
    assert_eq!(s.mask(2, PACKAGE), (0..8).collect::<Vec<_>>());
    assert_eq!(s.mask(9, DIE_MASK), (8..16).collect::<Vec<_>>());
    assert_eq!(s.mask(9, LLC), (8..16).collect::<Vec<_>>(), "L3 shared by the socket");
    assert_eq!(s.mask(9, L2C), [8, 9], "L2 per core");
    assert!((0..16).all(|i| s.table.booted_cores(i) == 4 && s.table.smt_active(i)));
    assert_eq!(s.table.package_sibling(9), Some(8));
    assert_eq!(s.table.package_sibling(0), Some(1));
}

/// The first CPU of the second socket comes up with no package sibling:
/// the TSC warp test runs for it (no `TSC_ADJUST` copy from socket 0).
#[test]
fn first_cpu_of_second_socket_has_no_package_sibling_until_linked() {
    let c = caps(b"GenuineIntel", 6, 0x5e, 0xd, 0x8000_0008, &[HT]);
    let apics: Vec<u32> = (0..16).collect();
    let s = boot(&c, qemu_intel, &apics);
    let t = Box::new(Table::new());
    let p = Policy { has_smt: true, has_mp: true, topoext: false, amd_nodes_per_pkg: 1 };
    for (i, r) in s.topo.iter().enumerate() { t.store(i, *r); }
    for i in 0..8 { t.link(i, &p); }
    t.link(8, &p);
    assert_eq!(t.package_sibling(8), None, "socket 1's first CPU must run the warp test");
    t.link(9, &p);
    assert_eq!(t.package_sibling(9), Some(8));
    assert_eq!(t.booted_cores(8), 1);
    t.unlink(9);
    assert_eq!(list(t.mask(8, PACKAGE)), [8]);
    assert_eq!(list(t.mask(8, THREAD)), [8]);
    assert!(!t.smt_active(8));
}

// ---- Intel hybrid client: 8 P-cores × 2 + 8 E-cores, leaf 1Fh -------------

const ADL_ATOM: u32 = 0x20 << 24;
const ADL_CORE: u32 = 0x40 << 24;

fn adl(apic: u32, l: u32, s: u32) -> Regs {
    let ecore = apic >= 0x20;
    match l {
        1 => (0x90672, apic << 24 | 128 << 16, 0, 1 << 28),
        4 => match (s, ecore) {
            (0, _) => (cache_eax(1, 1, 2), 0, 0, 0),
            (1, false) => (cache_eax(3, 2, 2), 0, 0, 0),
            (1, true) => (cache_eax(3, 2, 8), 0, 0, 0),
            (2, _) => (cache_eax(3, 3, 128), 0, 0, 0),
            _ => (0, 0, 0, 0),
        },
        0x1a => (if ecore { ADL_ATOM } else { ADL_CORE }, 0, 0, 0),
        0x1f => xleaf(&[(1, if ecore { 1 } else { 2 }, 1), (6, 24, 2)], apic, s),
        0xb => xleaf(&[(1, 2, 1), (6, 24, 2)], apic, s),
        _ => (0, 0, 0, 0),
    }
}

#[test]
fn intel_hybrid_client_leaf_1f_one_package_mixed_smt() {
    let c = caps(b"GenuineIntel", 6, 0x97, 0x20, 0x8000_0008, &[HT]);
    let apics: Vec<u32> = (0..16).chain((0..8).map(|k| 0x20 + 2 * k)).collect();
    let s = boot(&c, adl, &apics);
    assert_eq!(s.counts, Counts { packages: 1, dies: 1, dies_per_package: 1, threads_per_core: 2,
                                  cores_per_package: 16, threads_per_package: 24 });
    assert_eq!(s.mask(0, THREAD), [0, 1]);
    assert_eq!(s.mask(16, THREAD), [16], "E-core has no SMT sibling");
    assert_eq!(s.mask(16, L2C), [16, 17, 18, 19], "four E-cores share an L2 cluster");
    assert_eq!(s.mask(0, L2C), [0, 1]);
    assert_eq!(s.mask(0, PACKAGE).len(), 24);
    assert!((0..24).all(|i| s.table.booted_cores(i) == 16));
    assert_eq!(s.topo[16].core_id, 0x10);
    assert_eq!((s.topo[0].cpu_type, s.topo[16].cpu_type), (ADL_CORE, ADL_ATOM));
    assert!(!s.table.smt_active(16) && s.table.smt_active(0));
}

// ---- Intel two-socket server, two dies per package, 3 cores per die ------

fn xeon(apic: u32, l: u32, s: u32) -> Regs {
    match l {
        1 => (0x606a6, apic << 24 | 32 << 16, 0, 1 << 28),
        0x1f => xleaf(&[(1, 2, 1), (3, 6, 2), (4, 12, 5)], apic, s),
        _ => (0, 0, 0, 0),
    }
}

#[test]
fn intel_server_two_sockets_two_dies_sparse_apic_ids() {
    let c = caps(b"GenuineIntel", 6, 0x6a, 0x1f, 0x8000_0008, &[HT]);
    let apics: Vec<u32> = [0u32, 8, 16, 24].iter().flat_map(|&b| b..b + 6).collect();
    let s = boot(&c, xeon, &apics);
    assert_eq!(s.counts, Counts { packages: 2, dies: 4, dies_per_package: 2, threads_per_core: 2,
                                  cores_per_package: 6, threads_per_package: 12 });
    let t = s.topo[19]; // APIC 25: package 1, die 3, core 4
    assert_eq!((t.apicid, t.pkg_id, t.die_id, t.core_id), (25, 1, 3, 4));
    assert_eq!(s.mask(19, DIE_MASK), (18..24).collect::<Vec<_>>());
    assert_eq!(s.mask(19, PACKAGE), (12..24).collect::<Vec<_>>());
    assert_eq!(s.mask(19, THREAD), [18, 19]);
    assert_eq!(s.table.booted_cores(19), 6);
    assert_eq!(s.topo[23].llc_id, 1, "no leaf 4: LLC is the package");
}

// ---- legacy leaf 1 + leaf 4 (no extended leaf) ----------------------------

fn core2(apic: u32, l: u32, _s: u32) -> Regs {
    match l { 1 => (0x1067a, apic << 24 | 4 << 16, 0, 1 << 28), 4 => (1 | 1 << 26, 0, 0, 0), _ => (0, 0, 0, 0) }
}

#[test]
fn legacy_leaf_1_and_4_two_cores_two_threads() {
    let c = caps(b"GenuineIntel", 6, 0x17, 0xa, 0x8000_0008, &[HT]);
    let s = boot(&c, core2, &[0, 1, 2, 3]);
    assert!(!s.scans[0].xtopology);
    assert_eq!((s.scans[0].shifts[dom::SMT], s.scans[0].shifts[dom::CORE]), (1, 2));
    assert_eq!(s.counts.threads_per_core, 2);
    assert_eq!(s.counts.cores_per_package, 2);
    assert_eq!(s.mask(3, THREAD), [2, 3]);
}

/// The initial APIC ID comes from the first parsed extended leaf, else
/// 8000_001Eh (AMD with TOPOEXT), else CPUID.1 EBX[31:24].
#[test]
fn initial_apic_id_source_order() {
    fn leaves(apic: u32, l: u32, s: u32) -> Regs {
        match (l, apic) {
            (1, _) => (0, 0x7a00_0000, 0, 0),
            (0x1f, 0x1f) | (0xb, 0xb) | (0x8000_0026, 0x26) => xleaf(&[(1, 2, 1)], 0x1234, s),
            (0x8000_001e, 0x1e) => (0x1234, 0, 0, 0),
            _ => (0, 0, 0, 0),
        }
    }
    for (v, src) in [(b"GenuineIntel", 0x1f), (b"GenuineIntel", 0xb), (b"AuthenticAMD", 0x26), (b"AuthenticAMD", 0x1e), (b"GenuineIntel", 1)] {
        let mut c = caps(v, 0x19, 0, 0x1f, 0x8000_0026, &[TOPOEXT]);
        let t = parse(&mut c, &mut Cpu { apic: src, f: leaves });
        assert_eq!(t.apicid, if src == 1 { 0x7a } else { 0x1234 }, "source {src:#x}");
    }
}
