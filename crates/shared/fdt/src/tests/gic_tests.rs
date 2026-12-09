use alloc::vec::Vec;

use super::super::*;
use crate::fixture::Fdt;

fn reg2(tuples: &[(u64, u64)]) -> Vec<u8> {
    let mut v = Vec::new();
    for (b, s) in tuples { v.extend_from_slice(&b.to_be_bytes()); v.extend_from_slice(&s.to_be_bytes()); }
    v
}

fn root(f: &mut Fdt) { f.begin("").prop_u32("#address-cells", 2).prop_u32("#size-cells", 2); }

/// The `virt` machine's GICv2 node: distributor then CPU interface.
#[test]
fn virt_gicv2_node_decodes_distributor_and_cpu_interface() {
    let mut f = Fdt::new();
    root(&mut f);
    f.begin("intc@8000000").prop("compatible", b"arm,cortex-a15-gic\0")
        .prop("reg", &reg2(&[(0x0800_0000, 0x1_0000), (0x0801_0000, 0x1_0000)])).end();
    f.end();
    let g = gic_node(&f.finish()).unwrap();
    assert_eq!(g.model, DtGicModel::V2);
    assert_eq!(&g.regs[..g.nr_regs], &[(0x0800_0000, 0x1_0000), (0x0801_0000, 0x1_0000)]);
}

/// The `virt` machine's GICv3 node: distributor then one redistributor region.
#[test]
fn virt_gicv3_node_decodes_redistributor_regions() {
    let mut f = Fdt::new();
    root(&mut f);
    f.begin("intc@8000000").prop("compatible", b"arm,gic-v3\0").prop_u32("#redistributor-regions", 1)
        .prop("reg", &reg2(&[(0x0800_0000, 0x1_0000), (0x080a_0000, 0xf6_0000)])).end();
    f.end();
    let g = gic_node(&f.finish()).unwrap();
    assert_eq!(g.model, DtGicModel::V3);
    assert_eq!(g.redist_regions, 1);
    assert_eq!(&g.regs[..g.nr_regs], &[(0x0800_0000, 0x1_0000), (0x080a_0000, 0xf6_0000)]);
}

/// `arm,gic-400` is a GICv2 implementation; `reg` follows the parent bus's
/// one-cell widths, not the root's.
#[test]
fn gic400_under_one_cell_bus_uses_parent_cells() {
    let mut f = Fdt::new();
    root(&mut f);
    f.begin("soc").prop_u32("#address-cells", 1).prop_u32("#size-cells", 1);
    let mut reg = Vec::new();
    for w in [0x2c00_1000u32, 0x1000, 0x2c00_2000, 0x2000] { reg.extend_from_slice(&w.to_be_bytes()); }
    f.begin("interrupt-controller@2c001000").prop("compatible", b"arm,gic-400\0").prop("reg", &reg).end();
    f.end();
    f.end();
    let g = gic_node(&f.finish()).unwrap();
    assert_eq!(g.model, DtGicModel::V2);
    assert_eq!(&g.regs[..g.nr_regs], &[(0x2c00_1000, 0x1000), (0x2c00_2000, 0x2000)]);
}

/// A disabled GIC node is skipped; an unrelated compatible never matches.
#[test]
fn disabled_and_foreign_nodes_are_skipped() {
    let mut f = Fdt::new();
    root(&mut f);
    f.begin("intc@1").prop("compatible", b"arm,gic-v3\0").prop("status", b"disabled\0")
        .prop("reg", &reg2(&[(0x1000, 0x1000)])).end();
    f.begin("uart@2").prop("compatible", b"arm,pl011\0").prop("reg", &reg2(&[(0x2000, 0x1000)])).end();
    f.end();
    assert_eq!(gic_node(&f.finish()), None);
}
