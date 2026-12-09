use alloc::vec::Vec;

use super::*;

fn gicc(cpu_if: u64, gicr: u64, flags: u32) -> Vec<u8> {
    let mut e = alloc::vec![0u8; 80];
    e[0] = MADT_GICC;
    e[1] = 80;
    e[12..16].copy_from_slice(&flags.to_le_bytes());
    e[32..40].copy_from_slice(&cpu_if.to_le_bytes());
    e[60..68].copy_from_slice(&gicr.to_le_bytes());
    e
}

fn gicd(pa: u64, version: u8) -> Vec<u8> {
    let mut e = alloc::vec![0u8; 24];
    e[0] = MADT_GICD;
    e[1] = 24;
    e[8..16].copy_from_slice(&pa.to_le_bytes());
    e[20] = version;
    e
}

fn gicr(pa: u64, len: u32) -> Vec<u8> {
    let mut e = alloc::vec![0u8; 16];
    e[0] = MADT_GICR;
    e[1] = 16;
    e[4..12].copy_from_slice(&pa.to_le_bytes());
    e[12..16].copy_from_slice(&len.to_le_bytes());
    e
}

/// The `virt` machine's GICv2 MADT: GICD version 2, every GICC naming the one
/// banked CPU interface, no redistributors.
#[test]
fn virt_gicv2_madt_records_distributor_and_cpu_interface() {
    let mut m = MadtGic::EMPTY;
    for _ in 0..4 { m.note(&gicc(0x0801_0000, 0, GICC_ENABLED)); }
    m.note(&gicd(0x0800_0000, 2));
    assert_eq!(m.gicd, Some(MadtGicd { pa: 0x0800_0000, version: 2 }));
    assert_eq!((m.nr_gicc, m.cpu_if_pa, m.cpu_if_conflict), (4, 0x0801_0000, false));
    assert_eq!((m.nr_gicr, m.nr_gicc_rdist), (0, 0));
}

/// The `virt` machine's GICv3 MADT: GICD version 3 and one GICR region.
#[test]
fn virt_gicv3_madt_records_redistributor_region() {
    let mut m = MadtGic::EMPTY;
    m.note(&gicc(0, 0, GICC_ENABLED));
    m.note(&gicd(0x0800_0000, 3));
    m.note(&gicr(0x080a_0000, 0xf6_0000));
    assert_eq!(m.gicd.map(|d| d.version), Some(3));
    assert_eq!(&m.gicr[..m.nr_gicr], &[(0x080a_0000, 0xf6_0000)]);
}

/// Per-CPU redistributor frames come from enabled GICCs only; disagreeing
/// CPU-interface bases are recorded as a conflict.
#[test]
fn gicc_redistributors_need_enabled_flag_and_cpu_interfaces_must_agree() {
    let mut m = MadtGic::EMPTY;
    m.note(&gicc(0x1000, 0x2000_0000, GICC_ENABLED));
    m.note(&gicc(0x1000, 0x2002_0000, 0));
    m.note(&gicc(0x3000, 0x2004_0000, GICC_ENABLED));
    assert_eq!(&m.gicc_rdist[..m.nr_gicc_rdist], &[0x2000_0000, 0x2004_0000]);
    assert!(m.cpu_if_conflict);
}

/// The MADT walker feeds every GIC subtable to this inventory.
#[test]
fn madt_walk_publishes_distributor() {
    let mut table = alloc::vec![0u8; 44];
    table.extend_from_slice(&gicd(0x0abc_0000, 4));
    let len = table.len() as u32;
    table[4..8].copy_from_slice(&len.to_le_bytes());
    // SAFETY: the owned vector is a complete MADT whose declared length equals
    // its allocation; a zero HHDM offset addresses it directly.
    unsafe { crate::acpi::decode_madt(table.as_ptr() as u64, 0); }
    assert_eq!(madt_gic().and_then(|g| g.gicd), Some(MadtGicd { pa: 0x0abc_0000, version: 4 }));
}
