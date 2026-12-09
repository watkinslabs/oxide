use super::*;
use firmware::acpi::madt_gic::{MadtGic, MadtGicd};

fn madt(version: u8) -> MadtGic { MadtGic { gicd: Some(MadtGicd { pa: 0x0800_0000, version }), ..MadtGic::EMPTY } }

/// The `virt` machine's GICv2 MADT selects the memory-mapped-CPU-interface
/// model with the stated distributor and the GICC-shared CPU interface.
#[test]
fn madt_version_2_selects_v2_with_cpu_interface() {
    let m = MadtGic { nr_gicc: 4, cpu_if_pa: 0x0801_0000, ..madt(ACPI_GIC_VERSION_V2) };
    let p = from_madt(&m).unwrap();
    assert_eq!(p.version, GicVersion::V2);
    assert_eq!(p.dist, Region { pa: 0x0800_0000, len: V2_DIST_BYTES });
    assert_eq!(p.cpu_if, Region { pa: 0x0801_0000, len: V2_CPU_IF_BYTES });
}

/// A GICv2 MADT whose GICCs disagree on the CPU interface is rejected; so is
/// one with no GICC at all.
#[test]
fn madt_v2_requires_one_shared_cpu_interface() {
    let m = MadtGic { nr_gicc: 2, cpu_if_pa: 0x1000, cpu_if_conflict: true, ..madt(ACPI_GIC_VERSION_V2) };
    assert_eq!(from_madt(&m), None);
    assert_eq!(from_madt(&madt(ACPI_GIC_VERSION_V2)), None);
}

/// The `virt` machine's GICv3 MADT selects the redistributor model with the
/// GICR region; versions 3 and 4 both need a redistributor.
#[test]
fn madt_version_3_and_4_select_v3_with_gicr_regions() {
    let mut m = madt(ACPI_GIC_VERSION_V3);
    m.gicr[0] = (0x080a_0000, 0xf6_0000);
    m.nr_gicr = 1;
    let p = from_madt(&m).unwrap();
    assert_eq!(p.version, GicVersion::V3);
    assert_eq!(p.dist, Region { pa: 0x0800_0000, len: V3_DIST_BYTES });
    assert_eq!(&p.rdist[..p.nr_rdist], &[Region { pa: 0x080a_0000, len: 0xf6_0000 }]);
    assert!(!p.single_rdist);
    assert_eq!(from_madt(&madt(ACPI_GIC_VERSION_V4)), None, "v4 without redistributors");
}

/// Without GICR subtables the per-GICC redistributor frames are used, one
/// PE per region, sized later from the distributor's revision.
#[test]
fn madt_gicc_redistributors_are_single_frames() {
    let mut m = madt(ACPI_GIC_VERSION_V4);
    m.gicc_rdist[0] = 0x2000_0000;
    m.gicc_rdist[1] = 0x2004_0000;
    m.nr_gicc_rdist = 2;
    let p = from_madt(&m).unwrap();
    assert!(p.single_rdist);
    assert_eq!(&p.rdist[..2], &[Region { pa: 0x2000_0000, len: 0 }, Region { pa: 0x2004_0000, len: 0 }]);
}

/// Version "none stated" follows redistributor presence.
#[test]
fn madt_unstated_version_follows_redistributor_presence() {
    let v2 = MadtGic { nr_gicc: 1, cpu_if_pa: 0x0801_0000, ..madt(ACPI_GIC_VERSION_NONE) };
    assert_eq!(from_madt(&v2).map(|p| p.version), Some(GicVersion::V2));
    let mut v3 = madt(ACPI_GIC_VERSION_NONE);
    v3.gicr[0] = (0x080a_0000, 0x2_0000);
    v3.nr_gicr = 1;
    assert_eq!(from_madt(&v3).map(|p| p.version), Some(GicVersion::V3));
    assert_eq!(from_madt(&madt(1)), None, "GICv1 has no driver");
}

fn dt(model: DtGicModel, regs: &[(u64, u64)], redist_regions: u32) -> DtGic {
    let mut d = DtGic { model, regs: [(0, 0); firmware::fdt::MAX_GIC_REGS], nr_regs: regs.len(),
        redist_regions, redist_stride: 0 };
    d.regs[..regs.len()].copy_from_slice(regs);
    d
}

/// DT GICv2: distributor then CPU interface at their stated sizes.
#[test]
fn dt_v2_node_maps_distributor_and_cpu_interface() {
    let d = dt(DtGicModel::V2, &[(0x0800_0000, 0x1_0000), (0x0801_0000, 0x1_0000)], 1);
    let p = from_dt(&d).unwrap();
    assert_eq!((p.version, p.dist.pa, p.cpu_if.pa, p.cpu_if.len), (GicVersion::V2, 0x0800_0000, 0x0801_0000, 0x1_0000));
    assert_eq!(from_dt(&dt(DtGicModel::V2, &[(0x0800_0000, 0x1_0000)], 1)), None);
}

/// DT GICv3: `#redistributor-regions` regions follow the distributor.
#[test]
fn dt_v3_node_takes_redistributor_regions() {
    let d = dt(DtGicModel::V3, &[(0x0800_0000, 0x1_0000), (0x080a_0000, 0xf6_0000), (0x1000, 0x10)], 1);
    let p = from_dt(&d).unwrap();
    assert_eq!(&p.rdist[..p.nr_rdist], &[Region { pa: 0x080a_0000, len: 0xf6_0000 }]);
    let short = dt(DtGicModel::V3, &[(0x0800_0000, 0x1_0000), (0x080a_0000, 0x2_0000)], 2);
    assert_eq!(from_dt(&short), None);
}

/// A MADT distributor is authoritative even when it fails validation; the
/// device tree is used only when no MADT GIC exists.
#[test]
fn acpi_takes_precedence_over_device_tree() {
    let d = dt(DtGicModel::V2, &[(0x0800_0000, 0x1_0000), (0x0801_0000, 0x1_0000)], 1);
    assert_eq!(select(Some(&madt(ACPI_GIC_VERSION_V2)), Some(&d)), None);
    assert_eq!(select(None, Some(&d)).map(|p| p.version), Some(GicVersion::V2));
}

/// Redistributor walk: two-frame stride, four with VLPIs, stop at Last.
#[test]
fn rdist_walk_matches_affinity_and_honours_last_and_vlpis() {
    let region = Region { pa: 0, len: 0xf6_0000 };
    // A frame past the Last one claims affinity 3: a walk that ignores Last finds it.
    let frames = [(0u64, 0u64), (0x2_0000, 1u64 << 32), (0x4_0000, (2u64 << 32) | GICR_TYPER_LAST),
                  (0x6_0000, 3u64 << 32)];
    let read = |off: u64| frames.iter().find(|f| f.0 == off).map(|f| f.1).unwrap_or(u64::MAX);
    assert_eq!(find_rdist(&region, false, 0, 2, read), Some(0x4_0000));
    assert_eq!(find_rdist(&region, false, 0, 3, read), None, "Last stops the walk");
    let v4 = |off: u64| if off == 0 { GICR_TYPER_VLPIS } else if off == 0x4_0000 { 7u64 << 32 } else { 0 };
    assert_eq!(find_rdist(&region, false, 0, 7, v4), Some(0x4_0000));
    assert_eq!(find_rdist(&region, true, 0, 1, read), None, "single region holds one frame");
    assert_eq!(single_rdist_bytes(PIDR2_ARCH_GICV4), 0x4_0000);
    assert_eq!(single_rdist_bytes(PIDR2_ARCH_GICV3), 0x2_0000);
}

/// MPIDR Aff3 lives at bits [39:32]; the redistributor packs it at [31:24].
#[test]
fn mpidr_affinity_packs_into_typer_layout() {
    assert_eq!(mpidr_to_rdist_aff(0x0000_0012_0003_0201), 0x1203_0201);
    assert_eq!(mpidr_to_rdist_aff(0x8000_0000), 0);
}

/// `ICC_SGI1R_EL1`: SGI id [27:24], target-list bit aff0%16, range selector
/// aff0/16 at [47:44], Aff1/2/3 at [23:16]/[39:32]/[55:48].
#[test]
fn gicv3_sgi_encodes_affinity_route() {
    assert_eq!(sgi1r(0x0, 1), 0x0100_0001);
    assert_eq!(sgi1r(0x3, 0), 0x8);
    assert_eq!(sgi1r(0x0000_0004_0005_0113, 2), 0x0004_1005_0201_0008);
}

/// `GICD_SGIR`: target list [23:16], filter 0, SGI id [3:0].
#[test]
fn gicv2_sgi_encodes_cpu_target_list() {
    assert_eq!(sgir(0b0000_0100, 1), 0x0004_0001);
    assert_eq!(sgir(0x80, 0x1F), 0x0080_000F);
}

/// The reading CPU's interface bit comes from the first nonzero banked
/// target byte.
#[test]
fn gicv2_cpu_mask_from_banked_targets() {
    assert_eq!(v2_cpu_mask([0, 0, 0x0202_0202, 0]), 0x02);
    assert_eq!(v2_cpu_mask([0x0000_0400, 0]), 0x04);
    assert_eq!(v2_cpu_mask([0u32; 8]), 0);
}

/// IAR: INTIDs 1020..=1023 are special on both models; the GICv2 source-CPU
/// bits [12:10] are not part of the INTID.
#[test]
fn iar_special_intids_are_not_handled() {
    assert_eq!(iar_intid(GicVersion::V2, 1023), None);
    assert_eq!(iar_intid(GicVersion::V2, 1020), None);
    assert_eq!(iar_intid(GicVersion::V2, (3 << 10) | 1), Some(1));
    assert_eq!(iar_intid(GicVersion::V2, 27), Some(27));
    assert_eq!(iar_intid(GicVersion::V3, 1022), None);
    assert_eq!(iar_intid(GicVersion::V3, 8192), Some(8192));
    assert_eq!(iar_intid(GicVersion::V3, 1019), Some(1019));
}
