// Interrupt-command (ICR) write and fixed-IPI send sequences, pure over
// `IcrPort` so ordering is hosted-testable; `lapic::ipi` supplies hardware.
//
// xAPIC splits the command over two MMIO registers: ICR2 (destination, bits
// 56..63) then ICR (command; this write sends). An interrupt between the two
// whose handler sends its own IPI rewrites ICR2, so the outer command goes to
// the nested destination. Both writes, and the busy-bit wait that precedes
// them, therefore run with local interrupts saved and disabled. x2APIC sends
// with one 64-bit MSR write: no split, no busy bit, but the MSR write is not
// ordered after prior stores on parts that set `APIC_MSRS_FENCE`.

/// Hardware steps an ICR sequence issues. # C: O(1) each
pub(crate) trait IcrPort {
    /// Local APIC is in x2APIC (MSR) mode.
    fn x2apic(&self) -> bool;
    /// Save interrupt state and disable; returns the saved flags.
    fn irq_save(&mut self) -> u64;
    /// Restore interrupt state saved by `irq_save`.
    fn irq_restore(&mut self, flags: u64);
    /// Wait for ICR delivery-status idle; `bounded` = 1000 × 100 µs cap.
    fn wait_idle(&mut self, bounded: bool);
    /// xAPIC ICR2 (destination word) write.
    fn write_icr2(&mut self, value: u32);
    /// xAPIC ICR (command word) write.
    fn write_icr(&mut self, value: u32);
    /// Make prior stores visible before an x2APIC MSR write when required.
    fn msr_fence(&mut self);
    /// x2APIC ICR MSR write.
    fn write_x2apic_icr(&mut self, value: u64);
}

/// Destination-field shift inside xAPIC ICR2.
pub(crate) const XAPIC_DEST_SHIFT: u32 = 24;
/// Destination shift inside the 64-bit x2APIC ICR.
pub(crate) const X2APIC_DEST_SHIFT: u32 = 32;
/// ICR delivery-mode field mask and its NMI encoding.
const ICR_DM_MASK: u32 = 0x7 << 8;
const ICR_DM_NMI: u32 = 0b100 << 8;

/// Raw command write to `dest`: no idle wait, no fence (INIT/SIPI path).
/// Two-register xAPIC writes are interrupt-atomic. # C: O(1)
pub(crate) fn icr_write<P: IcrPort>(p: &mut P, dest: u32, low: u32) {
    if p.x2apic() { p.write_x2apic_icr(((dest as u64) << X2APIC_DEST_SHIFT) | low as u64); return; }
    let flags = p.irq_save();
    p.write_icr2(dest << XAPIC_DEST_SHIFT);
    p.write_icr(low);
    p.irq_restore(flags);
}

/// Physical-destination single IPI. xAPIC: idle wait (bounded for NMI
/// delivery), ICR2, ICR, all interrupt-atomic, no trailing wait. x2APIC:
/// fence, one MSR write. # C: O(1) + hardware idle wait
pub(crate) fn send_phys<P: IcrPort>(p: &mut P, dest: u32, low: u32) {
    if p.x2apic() {
        p.msr_fence();
        p.write_x2apic_icr(((dest as u64) << X2APIC_DEST_SHIFT) | low as u64);
        return;
    }
    let flags = p.irq_save();
    p.wait_idle(low & ICR_DM_MASK == ICR_DM_NMI);
    p.write_icr2(dest << XAPIC_DEST_SHIFT);
    p.write_icr(low);
    p.irq_restore(flags);
}

#[cfg(test)]
#[path = "icr_send/tests.rs"]
mod tests;
