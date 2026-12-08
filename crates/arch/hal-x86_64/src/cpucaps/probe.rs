// Hardware access the identification pipeline needs beyond CPUID words:
// fault-tolerant MSR access, CPUID re-reads after an override write, and
// the null-selector probe. Kernel implementation in `live`; hosted tests
// supply a recording fake.

/// One CPU's identification-time hardware access.
pub trait Probe {
    /// `rdmsr`; `None` when the MSR faults. # C: O(1)
    fn rdmsr(&mut self, msr: u32) -> Option<u64>;
    /// `wrmsr`; `false` when the write faults. # C: O(1)
    fn wrmsr(&mut self, msr: u32, v: u64) -> bool;
    /// `cpuid(leaf, sub)` as `(eax, ebx, ecx, edx)`. # C: O(1)
    fn cpuid(&mut self, leaf: u32, sub: u32) -> (u32, u32, u32, u32);
    /// Does loading the null selector into FS clear the FS base? # C: O(1)
    fn null_seg_clears_base(&mut self) -> bool;
    /// Install this CPU's `MISC_FEATURES_ENABLES` software copy (Intel
    /// init); the CPUID-fault toggle edits it afterwards. # C: O(1)
    fn set_misc_shadow(&mut self, v: u64);
}

/// Read-modify-write one MSR bit through the fault-tolerant accessors:
/// `None` = MSR faulted, `Some(false)` = already in state, `Some(true)` =
/// changed. # C: O(1)
pub fn msr_change_bit(p: &mut dyn Probe, msr: u32, bit: u32, set: bool) -> Option<bool> {
    let v = p.rdmsr(msr)?;
    let n = if set { v | 1 << bit } else { v & !(1 << bit) };
    if n == v { return Some(false); }
    if p.wrmsr(msr, n) { Some(true) } else { None }
}
/// # C: O(1)
pub fn msr_set_bit(p: &mut dyn Probe, msr: u32, bit: u32) -> Option<bool> { msr_change_bit(p, msr, bit, true) }
/// # C: O(1)
pub fn msr_clear_bit(p: &mut dyn Probe, msr: u32, bit: u32) -> Option<bool> { msr_change_bit(p, msr, bit, false) }
