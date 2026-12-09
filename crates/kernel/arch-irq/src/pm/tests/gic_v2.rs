// Memory-mapped-CPU-interface GIC sleep state (`32a§7`): distributor and
// banked-CPU round trips, and the restore ordering contract.

use alloc::vec::Vec;

use crate::gicdef::*;
use crate::pm::gic_state::GicRegs;
use crate::pm::gic_v2_state::*;

/// Sixty-four implemented INTIDs.
const TYPER_2_BLOCKS: u32 = 1;

#[derive(Default)]
struct Fake { cells: Vec<(usize, u32)>, writes: Vec<(usize, u32)> }

impl Fake {
    fn put(&mut self, off: usize, v: u32) {
        match self.cells.iter_mut().find(|(o, _)| *o == off) { Some(c) => c.1 = v, None => self.cells.push((off, v)) }
    }
    fn peek(&self, off: usize) -> u32 { self.cells.iter().find(|(o, _)| *o == off).map(|c| c.1).unwrap_or(0) }
    fn order(&self) -> Vec<usize> { self.writes.iter().map(|w| w.0).collect() }
    fn dist() -> Self {
        let mut f = Fake::default();
        f.put(GICD_TYPER, TYPER_2_BLOCKS);
        f.put(GICD_CTLR, GICD_ENABLE);
        for i in 0..2 { f.put(GICD_ISENABLER + i * 4, 0x00F0_0000 | i as u32); f.put(GICD_ISACTIVER + i * 4, 0x10 << i); }
        for i in 0..4 { f.put(GICD_ICFGR + i * 4, 0xAAAA_0000 | i as u32); }
        for i in 0..16 { f.put(GICD_ITARGETSR + i * 4, 0x0101_0101); }
        f
    }
}

impl GicRegs for Fake {
    fn read(&self, off: usize) -> u32 { self.peek(off) }
    fn write(&mut self, off: usize, v: u32) { self.writes.push((off, v)); self.put(off, v); }
    fn read64(&self, off: usize) -> u64 { self.peek(off) as u64 }
    fn write64(&mut self, off: usize, v: u64) { self.write(off, v as u32) }
}

#[test]
fn distributor_round_trip_restores_config_targets_enables_and_active() {
    let f = Fake::dist();
    let s = dist_save(&f);
    assert_eq!((s.irqs, s.config.len(), s.target.len(), s.enable.len()), (64, 4, 16, 2));
    let mut g = Fake::default();
    g.put(GICD_TYPER, TYPER_2_BLOCKS);
    dist_restore(&mut g, &s);
    for off in [GICD_ISENABLER, GICD_ISENABLER + 4, GICD_ISACTIVER + 4, GICD_ICFGR + 12, GICD_ITARGETSR + 60] {
        assert_eq!(g.peek(off), f.peek(off), "offset {off:#x}");
    }
    assert_eq!(g.peek(GICD_IPRIORITYR + 60), u32::from_ne_bytes([GICD_INT_DEF_PRI; 4]));
}

#[test]
fn distributor_is_disabled_first_enabled_last_and_enables_cleared_before_set() {
    let f = Fake::dist();
    let s = dist_save(&f);
    let mut g = Fake::default();
    dist_restore(&mut g, &s);
    assert_eq!(g.writes.first().copied(), Some((GICD_CTLR, 0)));
    assert_eq!(g.writes.last().copied(), Some((GICD_CTLR, GICD_ENABLE)));
    let o = g.order();
    for (clr, set) in [(GICD_ICENABLER, GICD_ISENABLER), (GICD_ICACTIVER + 4, GICD_ISACTIVER + 4)] {
        let c = o.iter().position(|x| *x == clr).unwrap();
        let s = o.iter().position(|x| *x == set).unwrap();
        assert!(c < s, "clear {clr:#x} before set {set:#x}");
    }
}

#[test]
fn cpu_restore_replays_banked_state_then_brings_the_interface_up_last() {
    let f = Fake::dist();
    let s = cpu_save(&f);
    assert_eq!(s.enable, f.peek(GICD_ISENABLER));
    let mut d = Fake::default();
    let mut c = Fake::default();
    c.put(GICC_IIDR, GICC_IIDR_V2);
    c.put(GICC_CTLR, 0x1E0);
    cpu_restore(&mut d, &mut c, &s);
    assert_eq!((d.peek(GICD_ISENABLER), d.peek(GICD_ICFGR + 4)), (s.enable, s.config[1]));
    assert_eq!(c.writes.first().copied(), Some((GICC_PMR, GICC_INT_PRI_THRESHOLD)));
    assert_eq!(c.writes.last().copied(), Some((GICC_CTLR, 0x1E0 | GICC_ENABLE)));
    assert_eq!(c.order().iter().filter(|o| (GICC_APR0..GICC_APR0 + 16).contains(o)).count(), GICC_APR_WORDS);
}
