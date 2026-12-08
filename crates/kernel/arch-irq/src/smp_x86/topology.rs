// x86 topology bring-up wiring (`20§2.6`): register the firmware's usable
// APIC IDs and link the boot CPU after the MADT walk, link each AP before
// its TSC synchronization, unlink a CPU at its CPU-down commit.

use hal_x86_64::cpucaps::topology;

/// Register every usable firmware APIC ID with the topology owner, then
/// link the boot CPU. Without a firmware CPU table the boot CPU's own APIC
/// ID stands for the system. # C: O(N_cpus²)
/// # Ctx: BSP boot, after the ACPI MADT walk, before any AP starts
pub fn init_possible() {
    let boot = <hal_x86_64::X86CpuOps as hal::CpuOps>::current_cpu();
    let mut ids = [0u32; ::cpu::MAX_CPUS];
    let mut n = 0;
    for i in 0..(::cpu::count() as usize).min(::cpu::MAX_CPUS) {
        let Some((id, flags)) = ::cpu::get(i) else { continue };
        if flags & (::cpu::FLAG_ENABLED | ::cpu::FLAG_ONLINE_CAPABLE) == 0 { continue; }
        let Ok(id) = u32::try_from(id) else { continue };
        ids[n] = id;
        n += 1;
    }
    if n == 0 { ids[0] = topology::topo(boot).map_or(0, |t| t.apicid); n = 1; }
    topology::register(&ids[..n]);
    starting(boot);
}

/// Link `cpu` into the sibling masks, reporting an APIC ID that differs
/// from the firmware's for this logical CPU. # C: O(MAX_CPUS)
/// # Ctx: bring-up of `cpu`, IRQs masked, serialized by the boot CPU
pub(super) fn starting(cpu: u32) {
    if let (Some(t), Some(fw)) = (topology::topo(cpu), ::cpu::hardware_id_for_logical(cpu)) {
        if u64::from(t.apicid) != fw {
            klog::write_raw(b"[Firmware Bug]: CPU"); klog::write_dec_u64(cpu as u64);
            klog::write_raw(b": APIC ID mismatch. Firmware: "); klog::write_hex_u64(fw);
            klog::write_raw(b" APIC: "); klog::write_hex_u64(t.apicid as u64); klog::write_raw(b"\n");
        }
    }
    topology::link(cpu);
}

/// Remove `cpu` from the sibling masks. # C: O(MAX_CPUS)
/// # Ctx: CPU-down commit on `cpu`, IRQs masked, serialized by hotplug
pub(crate) fn dying(cpu: u32) { topology::unlink(cpu); }
