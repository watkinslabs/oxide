// Memory-mapped-CPU-interface GIC state across a system sleep (`32a§7`).
//
// The CPU-PM pair runs from the system-sleep core callbacks: on the way down
// this CPU's banked private state is saved first, then the distributor; on the
// way up the distributor is restored first, then this CPU's banked state and
// its CPU interface. Restore order inside each half is the contract:
//
//   * the distributor is disabled first and re-enabled last;
//   * every enable/active word is cleared before the saved word is set, since
//     the set registers can only add bits;
//   * priorities return to the default rather than a saved copy;
//   * the CPU interface comes up last: priority mask, cleared active
//     priorities, then signalling enable with the bypass-disable bits kept.

use alloc::vec::Vec;

use super::gic_state::GicRegs;
use crate::gicdef::*;

/// Distributor-wide state (every word from INTID 0, banked words included).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct GicV2Dist {
    pub irqs: u32,
    pub config: Vec<u32>,
    pub target: Vec<u32>,
    pub enable: Vec<u32>,
    pub active: Vec<u32>,
}

/// One CPU's banked private-interrupt state.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct GicV2Cpu {
    pub enable: u32,
    pub active: u32,
    /// SGI and PPI trigger words.
    pub config: [u32; 2],
}

/// Save the distributor. # C: O(implemented INTIDs)
pub fn dist_save(d: &impl GicRegs) -> GicV2Dist {
    let irqs = gic_irqs(d.read(GICD_TYPER));
    let read = |base: usize, n: u32| (0..n).map(|i| d.read(base + i as usize * 4)).collect::<Vec<u32>>();
    GicV2Dist {
        irqs,
        config: read(GICD_ICFGR, words_2bit(irqs)),
        target: read(GICD_ITARGETSR, words_8bit(irqs)),
        enable: read(GICD_ISENABLER, words_1bit(irqs)),
        active: read(GICD_ISACTIVER, words_1bit(irqs)),
    }
}

/// Restore the distributor saved by `dist_save`. # C: O(implemented INTIDs)
pub fn dist_restore(d: &mut impl GicRegs, s: &GicV2Dist) {
    d.write(GICD_CTLR, 0);
    for (i, v) in s.config.iter().enumerate() { d.write(GICD_ICFGR + i * 4, *v); }
    for i in 0..s.target.len() { d.write(GICD_IPRIORITYR + i * 4, default_priority_word()); }
    for (i, v) in s.target.iter().enumerate() { d.write(GICD_ITARGETSR + i * 4, *v); }
    for (i, v) in s.enable.iter().enumerate() {
        d.write(GICD_ICENABLER + i * 4, ALL_BITS);
        d.write(GICD_ISENABLER + i * 4, *v);
    }
    for (i, v) in s.active.iter().enumerate() {
        d.write(GICD_ICACTIVER + i * 4, ALL_BITS);
        d.write(GICD_ISACTIVER + i * 4, *v);
    }
    d.write(GICD_CTLR, GICD_ENABLE);
}

/// Save this CPU's banked private state. # C: O(1)
pub fn cpu_save(d: &impl GicRegs) -> GicV2Cpu {
    GicV2Cpu {
        enable: d.read(GICD_ISENABLER),
        active: d.read(GICD_ISACTIVER),
        config: [d.read(GICD_ICFGR), d.read(GICD_ICFGR + 4)],
    }
}

/// Restore this CPU's banked state and bring its CPU interface up. # C: O(1)
pub fn cpu_restore(d: &mut impl GicRegs, c: &mut impl GicRegs, s: &GicV2Cpu) {
    d.write(GICD_ICENABLER, ALL_BITS);
    d.write(GICD_ISENABLER, s.enable);
    d.write(GICD_ICACTIVER, ALL_BITS);
    d.write(GICD_ISACTIVER, s.active);
    d.write(GICD_ICFGR, s.config[0]);
    d.write(GICD_ICFGR + 4, s.config[1]);
    for i in 0..words_8bit(SPI_BASE) as usize { d.write(GICD_IPRIORITYR + i * 4, default_priority_word()); }
    c.write(GICC_PMR, GICC_INT_PRI_THRESHOLD);
    if c.read(GICC_IIDR) & GICC_IIDR_V2_MASK == GICC_IIDR_V2 {
        for i in 0..GICC_APR_WORDS { c.write(GICC_APR0 + i * 4, 0); }
    }
    let bypass = c.read(GICC_CTLR) & GICC_DIS_BYPASS_MASK;
    c.write(GICC_CTLR, bypass | GICC_ENABLE);
}

fn default_priority_word() -> u32 { u32::from_ne_bytes([GICD_INT_DEF_PRI; 4]) }
