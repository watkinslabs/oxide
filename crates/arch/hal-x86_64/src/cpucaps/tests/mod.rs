// Hosted capability-owner tests: synthetic CPUID tables for the QEMU
// baseline, Intel and AMD models of the `20§2` regression matrix.

mod models;
mod decode;
mod xstate;
mod errata;
mod vendor;
mod vendor_init;
mod topology;
mod topology_amd;
mod hypervisor;

/// Probe with no MSRs, no CPUID re-reads and no null-selector clear.
pub(super) struct NoMsr;

impl super::probe::Probe for NoMsr {
    fn rdmsr(&mut self, _: u32) -> Option<u64> { None }
    fn wrmsr(&mut self, _: u32, _: u64) -> bool { false }
    fn cpuid(&mut self, _: u32, _: u32) -> (u32, u32, u32, u32) { (0, 0, 0, 0) }
    fn null_seg_clears_base(&mut self) -> bool { false }
    fn set_misc_shadow(&mut self, _: u64) {}
}
