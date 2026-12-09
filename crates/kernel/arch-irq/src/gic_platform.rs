// GIC platform selection from firmware, and the model-specific encodings the
// GIC drivers program. Ungated so every decision is hosted-testable; the gated
// `gic::chip` maps what is selected here and drives the hardware.
//
// Selection follows firmware precedence: a MADT that declares a distributor is
// authoritative (its validation result stands, the device tree is not
// consulted); otherwise the device tree's first enabled GIC node.

use firmware::acpi::MadtGic;
use firmware::fdt::{DtGic, DtGicModel};

use crate::gicdef::{GICR_FRAME_BYTES, GICR_TYPER_LAST, GICR_TYPER_VLPIS, SPECIAL_INTID_FIRST,
                    SPURIOUS_INTID};

/// Programming model of the selected interrupt controller.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum GicVersion {
    /// Distributor + memory-mapped CPU interface (GICv2 and GICv3/4 in legacy mode).
    V2,
    /// Distributor + redistributors + system-register CPU interface (GICv3, GICv4).
    V3,
}

/// One physical register window. `len == 0` on a GICC-described
/// redistributor: sized from the distributor's architecture revision.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct Region { pub pa: u64, pub len: u64 }

pub const MAX_RDIST_REGIONS: usize = firmware::acpi::madt_gic::MAX_MADT_GICC_RDIST;

/// Everything the probe maps.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct GicPlatform {
    pub version: GicVersion,
    pub dist: Region,
    /// Memory-mapped CPU interface (`V2` only).
    pub cpu_if: Region,
    /// Redistributor regions (`V3` only).
    pub rdist: [Region; MAX_RDIST_REGIONS],
    pub nr_rdist: usize,
    /// Each region holds exactly one PE's redistributor (GICC-described).
    pub single_rdist: bool,
    /// Firmware-stated frame stride; 0 = derived from each frame's type.
    pub rdist_stride: u64,
}

/// ACPI MADT GICD `version` values.
pub const ACPI_GIC_VERSION_NONE: u8 = 0;
pub const ACPI_GIC_VERSION_V2: u8 = 2;
pub const ACPI_GIC_VERSION_V3: u8 = 3;
pub const ACPI_GIC_VERSION_V4: u8 = 4;

/// Window sizes for firmware descriptions that state only a base.
pub const V2_DIST_BYTES: u64 = 0x1000;
pub const V2_CPU_IF_BYTES: u64 = 0x2000;
pub const V3_DIST_BYTES: u64 = 0x1_0000;

/// `GIC*_PIDR2` architecture-revision field.
const PIDR2_ARCH_MASK: u32 = 0xF0;
pub const PIDR2_ARCH_GICV3: u32 = 0x30;
pub const PIDR2_ARCH_GICV4: u32 = 0x40;

const EMPTY: GicPlatform = GicPlatform { version: GicVersion::V2, dist: Region { pa: 0, len: 0 },
    cpu_if: Region { pa: 0, len: 0 }, rdist: [Region { pa: 0, len: 0 }; MAX_RDIST_REGIONS], nr_rdist: 0,
    single_rdist: false, rdist_stride: 0 };

/// Validate a MADT GIC description. `V2` for a version-2 GICD, or a GICD with
/// no stated version and no redistributors; `V3` for version 3/4 (or none
/// stated) with at least one redistributor. # C: O(regions)
pub fn from_madt(m: &MadtGic) -> Option<GicPlatform> {
    let d = m.gicd?;
    let has_rdist = m.nr_gicr != 0 || m.nr_gicc_rdist != 0;
    let version = match d.version {
        ACPI_GIC_VERSION_V2 => GicVersion::V2,
        ACPI_GIC_VERSION_NONE if !has_rdist => GicVersion::V2,
        ACPI_GIC_VERSION_NONE | ACPI_GIC_VERSION_V3 | ACPI_GIC_VERSION_V4 if has_rdist => GicVersion::V3,
        _ => return None,
    };
    let mut p = GicPlatform { version, ..EMPTY };
    match version {
        GicVersion::V2 => {
            if m.nr_gicc == 0 || m.cpu_if_conflict || m.cpu_if_pa == 0 { return None; }
            p.dist = Region { pa: d.pa, len: V2_DIST_BYTES };
            p.cpu_if = Region { pa: m.cpu_if_pa, len: V2_CPU_IF_BYTES };
        }
        GicVersion::V3 => {
            p.dist = Region { pa: d.pa, len: V3_DIST_BYTES };
            if m.nr_gicr != 0 {
                for (i, (pa, len)) in m.gicr[..m.nr_gicr].iter().enumerate() {
                    p.rdist[i] = Region { pa: *pa, len: *len as u64 };
                }
                p.nr_rdist = m.nr_gicr;
            } else {
                for (i, pa) in m.gicc_rdist[..m.nr_gicc_rdist].iter().enumerate() {
                    p.rdist[i] = Region { pa: *pa, len: 0 };
                }
                p.nr_rdist = m.nr_gicc_rdist;
                p.single_rdist = true;
            }
        }
    }
    Some(p)
}

/// Validate a device-tree GIC node against its binding's `reg` layout.
/// # C: O(regions)
pub fn from_dt(d: &DtGic) -> Option<GicPlatform> {
    let reg = |i: usize| Region { pa: d.regs[i].0, len: d.regs[i].1 };
    match d.model {
        DtGicModel::V2 => {
            if d.nr_regs < 2 { return None; }
            Some(GicPlatform { version: GicVersion::V2, dist: reg(0), cpu_if: reg(1), ..EMPTY })
        }
        DtGicModel::V3 => {
            let n = d.redist_regions.max(1) as usize;
            if d.nr_regs < 1 + n || n > MAX_RDIST_REGIONS { return None; }
            let mut p = GicPlatform { version: GicVersion::V3, dist: reg(0), rdist_stride: d.redist_stride, ..EMPTY };
            for i in 0..n { p.rdist[i] = reg(1 + i); }
            p.nr_rdist = n;
            Some(p)
        }
    }
}

/// Firmware precedence: ACPI when a MADT declared a distributor, else DT.
/// # C: O(regions)
pub fn select(madt: Option<&MadtGic>, dt: Option<&DtGic>) -> Option<GicPlatform> {
    match madt {
        Some(m) => from_madt(m),
        None => dt.and_then(from_dt),
    }
}

/// Whether a `PIDR2` names a redistributor-model (GICv3/v4) block. # C: O(1)
pub fn pidr2_is_v3_or_v4(pidr2: u32) -> bool {
    matches!(pidr2 & PIDR2_ARCH_MASK, PIDR2_ARCH_GICV3 | PIDR2_ARCH_GICV4)
}

/// Bytes of one GICC-described redistributor, from the distributor's `PIDR2`:
/// four frames on GICv4 (VLPI + reserved), two otherwise. # C: O(1)
pub fn single_rdist_bytes(dist_pidr2: u32) -> u64 {
    if dist_pidr2 & PIDR2_ARCH_MASK == PIDR2_ARCH_GICV4 { 4 * GICR_FRAME_BYTES } else { 2 * GICR_FRAME_BYTES }
}

/// Offset of the next redistributor after one whose `GICR_TYPER` is `typer`.
/// # C: O(1)
pub fn rdist_step(typer: u64, stride: u64) -> u64 {
    if stride != 0 { return stride; }
    if typer & GICR_TYPER_VLPIS != 0 { 4 * GICR_FRAME_BYTES } else { 2 * GICR_FRAME_BYTES }
}

/// `GICR_TYPER[63:32]` affinity value for an MPIDR: Aff3.Aff2.Aff1.Aff0.
/// # C: O(1)
pub fn mpidr_to_rdist_aff(mpidr: u64) -> u32 {
    let aff = |lvl: u32| -> u32 {
        let shift = if lvl == 3 { 32 } else { lvl * 8 };
        ((mpidr >> shift) & 0xFF) as u32
    };
    aff(3) << 24 | aff(2) << 16 | aff(1) << 8 | aff(0)
}

/// Walk one redistributor region for the frame whose affinity is `aff`.
/// `typer_at(offset)` reads `GICR_TYPER` of the frame at `offset`. Stops at
/// the frame flagged Last, after one frame of a single-redistributor region,
/// or at the end of a sized region. # C: O(frames)
pub fn find_rdist(region: &Region, single: bool, stride: u64, aff: u32,
                  mut typer_at: impl FnMut(u64) -> u64) -> Option<u64> {
    let mut off = 0u64;
    loop {
        let typer = typer_at(off);
        if (typer >> 32) as u32 == aff { return Some(off); }
        if single || typer & GICR_TYPER_LAST != 0 { return None; }
        off += rdist_step(typer, stride);
        if region.len != 0 && off >= region.len { return None; }
    }
}

/// `ICC_SGI1R_EL1` value raising SGI `intid` on the PE `mpidr` names. # C: O(1)
pub fn sgi1r(mpidr: u64, intid: u32) -> u64 {
    const AFF1_SHIFT: u32 = 16;
    const SGI_ID_SHIFT: u32 = 24;
    const AFF2_SHIFT: u32 = 32;
    const RS_SHIFT: u32 = 44;
    const AFF3_SHIFT: u32 = 48;
    let aff0 = mpidr & 0xFF;
    ((mpidr >> 32) & 0xFF) << AFF3_SHIFT
        | ((mpidr >> 16) & 0xFF) << AFF2_SHIFT
        | ((intid as u64) & 0xF) << SGI_ID_SHIFT
        | ((mpidr >> 8) & 0xFF) << AFF1_SHIFT
        | (aff0 >> 4) << RS_SHIFT
        | 1u64 << (aff0 & 0xF)
}

/// `GICD_SGIR` value raising SGI `intid` on the CPU interfaces in `targets`
/// (target-list filter 0: use the list). # C: O(1)
pub fn sgir(targets: u8, intid: u32) -> u32 {
    const TARGET_LIST_SHIFT: u32 = 16;
    (targets as u32) << TARGET_LIST_SHIFT | (intid & 0xF)
}

/// This CPU interface's bit, from the banked `GICD_ITARGETSR0..7` words:
/// the first nonzero byte names the reading CPU. # C: O(8)
pub fn v2_cpu_mask(itargetsr: impl IntoIterator<Item = u32>) -> u8 {
    for w in itargetsr {
        let m = w | w >> 16;
        let m = m | m >> 8;
        if m & 0xFF != 0 { return m as u8; }
    }
    0
}

/// INTID from an interrupt-acknowledge value, or `None` for the special
/// INTIDs 1020..=1023 (spurious / no pending interrupt), which are neither
/// handled nor completed. # C: O(1)
pub fn iar_intid(version: GicVersion, raw: u32) -> Option<u32> {
    let intid = match version {
        GicVersion::V2 => raw & crate::gicdef::GICC_IAR_INTID_MASK,
        GicVersion::V3 => raw & crate::gicdef::IAR_INTID_MASK,
    };
    (!(SPECIAL_INTID_FIRST..=SPURIOUS_INTID).contains(&intid)).then_some(intid)
}

#[cfg(test)]
#[path = "gic_platform/tests.rs"]
mod tests;
