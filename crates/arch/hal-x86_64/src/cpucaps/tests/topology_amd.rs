// AMD topology over synthetic CPUID (`20§2.6`): Zen 4 two-socket
// multi-CCD (0Bh + 8000_001Eh + 8000_001Dh LLC), the 8000_0026h CCD/socket
// leaf, QEMU EPYC `-smp 16,sockets=2,cores=4,threads=2`, and the
// pre-Zen multi-node package.

use alloc::vec::Vec;
use super::super::feature::*;
use super::super::topology::{dom, Counts, DIE_MASK, LLC, PACKAGE, THREAD};
use super::topology::{boot, cache_eax, caps, xleaf, Regs};

/// Zen 4 socket: 3 CCDs × 8 cores × 2 threads; a CCD spans 16 APIC IDs,
/// a socket 64 (leaf 0Bh core width 6). L3 per CCD.
fn zen4(apic: u32, l: u32, s: u32) -> Regs {
    match l {
        1 => (0xa10f11, apic << 24 | 96 << 16, 0, 1 << 28),
        0xb => xleaf(&[(1, 2, 1), (6, 48, 2)], apic, s),
        0x8000_0006 => (0, 0, 0, 0x0c00_9140),
        0x8000_0008 => (0, 0, 0x0000_602f, 0),
        0x8000_001d => match s { 0 => (cache_eax(1, 1, 2), 0, 0, 0), 1 => (cache_eax(2, 1, 2), 0, 0, 0),
                                 2 => (cache_eax(3, 2, 2), 0, 0, 0), 3 => (cache_eax(3, 3, 16), 0, 0, 0), _ => (0, 0, 0, 0) },
        0x8000_001e => (apic, 1 << 8 | (apic >> 1) & 0x3f, 0, 0),
        _ => (0, 0, 0, 0),
    }
}

fn zen4_apics() -> Vec<u32> { [0u32, 64].iter().flat_map(|&p| (0..3).flat_map(move |d| p + 16 * d..p + 16 * d + 16)).collect() }

#[test]
fn zen4_two_socket_multi_ccd_llc_per_ccd() {
    let c = caps(b"AuthenticAMD", 0x19, 0x11, 0x10, 0x8000_0021, &[HT, TOPOEXT]);
    let s = boot(&c, zen4, &zen4_apics());
    assert!(s.scans[0].xtopology);
    assert_eq!(s.counts, Counts { packages: 2, dies: 2, dies_per_package: 1, threads_per_core: 2,
                                  cores_per_package: 24, threads_per_package: 48 });
    // CPU 60 = socket 1, CCD 0, APIC 76.
    let t = s.topo[60];
    assert_eq!((t.apicid, t.pkg_id, t.core_id, t.llc_id), (76, 1, 6, 76 >> 4));
    assert_eq!(s.mask(60, THREAD), [60, 61]);
    assert_eq!(s.mask(60, LLC), (48..64).collect::<Vec<_>>(), "L3 is per CCD");
    assert_eq!(s.mask(60, PACKAGE), (48..96).collect::<Vec<_>>());
    assert_eq!(s.mask(60, DIE_MASK), (48..96).collect::<Vec<_>>());
    assert_eq!(s.table.booted_cores(60), 24);
    assert_eq!(s.table.package_sibling(48), Some(49));
}

/// 8000_0026h: SMT, core, CCD (tile), socket (die) levels.
fn zen5(apic: u32, l: u32, s: u32) -> Regs {
    match l {
        1 => (0xb00f21, apic << 24 | 64 << 16, 0, 1 << 28),
        0x8000_0026 => xleaf(&[(1, 2, 1), (4, 16, 2), (5, 32, 3), (5, 32, 4)], apic, s),
        0x8000_001e => (apic, 1 << 8 | (apic >> 1) & 0x3f, 0, 0),
        _ => (0, 0, 0, 0),
    }
}

#[test]
fn amd_leaf_8000_0026_maps_ccd_to_tile_and_socket_to_die() {
    let c = caps(b"AuthenticAMD", 0x1a, 0x02, 0x10, 0x8000_0026, &[HT, TOPOEXT]);
    let apics: Vec<u32> = (0..32).chain(32..64).collect();
    let s = boot(&c, zen5, &apics);
    let sh = s.scans[0].shifts;
    assert_eq!((sh[dom::SMT], sh[dom::CORE], sh[dom::TILE], sh[dom::DIE], sh[dom::PKG]), (1, 4, 5, 5, 5));
    assert_eq!(s.counts.packages, 2);
    assert_eq!(s.counts.cores_per_package, 16);
    assert_eq!((s.topo[40].pkg_id, s.topo[40].die_id, s.topo[40].core_id), (1, 1, 4));
    assert_eq!(s.mask(40, PACKAGE), (32..64).collect::<Vec<_>>());
}

/// QEMU EPYC-Genoa / `-cpu host` (Zen 4) with `-smp 16,sockets=2,cores=4,threads=2`:
/// leaf 0Bh core width 3; 8000_001Eh node = socket; L3 shared by the socket.
fn qemu_epyc(apic: u32, l: u32, s: u32) -> Regs {
    match l {
        1 => (0xa10f11, apic << 24 | 8 << 16, 0, 1 << 28),
        0xb => xleaf(&[(1, 2, 1), (3, 8, 2)], apic, s),
        0x8000_0006 => (0, 0, 0, 0x0200_8140),
        0x8000_0008 => (0, 0, 0x0000_3007, 0),
        0x8000_001d => match s { 0 => (cache_eax(1, 1, 2), 0, 0, 0), 1 => (cache_eax(3, 3, 8), 0, 0, 0), _ => (0, 0, 0, 0) },
        0x8000_001e => (apic, 1 << 8 | (apic >> 1) & 3, apic >> 3, 0),
        _ => (0, 0, 0, 0),
    }
}

#[test]
fn qemu_epyc_two_socket_smt() {
    let c = caps(b"AuthenticAMD", 0x19, 0x11, 0xd, 0x8000_0021, &[HT, TOPOEXT]);
    let apics: Vec<u32> = (0..16).collect();
    let s = boot(&c, qemu_epyc, &apics);
    assert_eq!(s.counts, Counts { packages: 2, dies: 2, dies_per_package: 1, threads_per_core: 2,
                                  cores_per_package: 4, threads_per_package: 8 });
    assert_eq!((s.topo[13].pkg_id, s.topo[13].core_id, s.topo[13].amd_node_id), (1, 2, 1));
    assert_eq!(s.mask(13, THREAD), [12, 13]);
    assert_eq!(s.mask(13, PACKAGE), (8..16).collect::<Vec<_>>());
    assert!((0..16).all(|i| s.table.booted_cores(i) == 4));
}

/// Family 10h two-node package: NODE_ID-free 8000_001Eh absent; leaf
/// 8000_0008h sizes the core level; AMD_DCM set from the node count.
#[test]
fn pre_zen_multi_node_sets_amd_dcm_and_node_relative_core_ids() {
    fn magny(apic: u32, l: u32, _s: u32) -> Regs {
        match l {
            1 => (0x100f91, apic << 24 | 16 << 16, 0, 1 << 28),
            0x8000_0006 => (0, 0, 0, 0x0c00_0140),
            0x8000_0008 => (0, 0, 0x0000_400b, 0),
            0x8000_001e => (apic, 0, 1 << 8 | (apic >> 3) & 1, 0),
            _ => (0, 0, 0, 0),
        }
    }
    let mut c = caps(b"AuthenticAMD", 0x15, 0x01, 0xd, 0x8000_001e, &[HT, TOPOEXT]);
    let apics: Vec<u32> = (0..12).map(|i| if i < 6 { i } else { i + 2 }).collect();
    let s = boot(&c, magny, &apics);
    let mut c2 = c;
    let _ = super::super::topology::parse(&mut c2, &mut super::topology::Cpu { apic: 0, f: magny });
    assert!(c2.has(AMD_DCM), "two nodes per package");
    assert_eq!(s.scans[0].amd_nodes_per_pkg, 2);
    assert_eq!(s.counts.packages, 1);
    assert_eq!(s.topo[7].core_id, 3, "core id is node-relative: (9 & 15) % (12 / 2)");
    assert_eq!(s.topo[7].llc_id, 1, "pre-Zen LLC is the node");
    c.unset(TOPOEXT);
}
