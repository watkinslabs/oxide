use super::*;
use alloc::vec::Vec;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op { Save, Restore, Wait(bool), Icr2(u32), Icr(u32), Fence, X2(u64) }

/// Recording xAPIC/x2APIC model. `nest_at` fires one interrupt at that step
/// index while interrupts are enabled; its handler sends to `nest_dest`.
struct Port {
    x2: bool,
    ops: Vec<Op>,
    irqs_on: bool,
    icr2: u32,
    delivered: Vec<(u32, u32)>,
    nest_at: Option<usize>,
    nest_dest: u32,
}

impl Port {
    fn new(x2: bool) -> Self {
        Self { x2, ops: Vec::new(), irqs_on: true, icr2: 0, delivered: Vec::new(), nest_at: None, nest_dest: 0 }
    }
    /// An interrupt can only arrive between steps while interrupts are on.
    fn step(&mut self, op: Op) {
        self.ops.push(op);
        if self.irqs_on && self.nest_at == Some(self.ops.len()) {
            self.nest_at = None;
            let d = self.nest_dest;
            send_phys(self, d, 0x41);
        }
    }
}

impl IcrPort for Port {
    fn x2apic(&self) -> bool { self.x2 }
    fn irq_save(&mut self) -> u64 { let f = self.irqs_on as u64; self.irqs_on = false; self.step(Op::Save); f }
    fn irq_restore(&mut self, flags: u64) { self.irqs_on = flags != 0; self.step(Op::Restore); }
    fn wait_idle(&mut self, bounded: bool) { self.step(Op::Wait(bounded)); }
    fn write_icr2(&mut self, v: u32) { self.icr2 = v; self.step(Op::Icr2(v)); }
    fn write_icr(&mut self, v: u32) {
        self.delivered.push((self.icr2 >> XAPIC_DEST_SHIFT, v));
        self.step(Op::Icr(v));
    }
    fn msr_fence(&mut self) { self.step(Op::Fence); }
    fn write_x2apic_icr(&mut self, v: u64) {
        self.delivered.push(((v >> X2APIC_DEST_SHIFT) as u32, v as u32));
        self.step(Op::X2(v));
    }
}

#[test]
fn xapic_send_waits_then_writes_both_words_with_irqs_saved() {
    let mut p = Port::new(false);
    send_phys(&mut p, 3, 0xf2);
    assert_eq!(p.ops, [Op::Save, Op::Wait(false), Op::Icr2(3 << 24), Op::Icr(0xf2), Op::Restore]);
    assert!(p.irqs_on);
}

#[test]
fn xapic_nmi_send_uses_the_bounded_wait() {
    let mut p = Port::new(false);
    send_phys(&mut p, 1, 0b100 << 8);
    assert_eq!(p.ops[1], Op::Wait(true));
}

#[test]
fn nested_ipi_at_every_step_never_retargets_the_outer_ipi() {
    // Fire the nested sender at each possible step of the outer sequence.
    for at in 1..=5 {
        let mut p = Port::new(false);
        p.nest_at = Some(at);
        p.nest_dest = 9;
        send_phys(&mut p, 3, 0xf2);
        assert!(p.delivered.contains(&(3, 0xf2)), "outer IPI retargeted with nest at {at}: {:?}", p.delivered);
    }
}

#[test]
fn raw_icr_write_is_irq_atomic_without_waiting() {
    let mut p = Port::new(false);
    icr_write(&mut p, 2, 0x608);
    assert_eq!(p.ops, [Op::Save, Op::Icr2(2 << 24), Op::Icr(0x608), Op::Restore]);
}

#[test]
fn x2apic_send_fences_then_writes_one_msr() {
    let mut p = Port::new(true);
    send_phys(&mut p, 0x1_0000, 0xf2);
    assert_eq!(p.ops, [Op::Fence, Op::X2((0x1_0000u64 << 32) | 0xf2)]);
    let mut p = Port::new(true);
    icr_write(&mut p, 7, 0x608);
    assert_eq!(p.ops, [Op::X2((7u64 << 32) | 0x608)]);
}
