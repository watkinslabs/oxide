//! RTC alarm interrupt routing (x86 ISA IRQ 8 through its MADT override and
//! the owning I/O APIC; arm64 the PL031's DT interrupt on the GIC), then the
//! RTC class bring-up over every registered clock.

/// Route the line, then publish the class. # C: O(devices)
pub fn init() {
    let routed = route();
    klog::write_raw(if routed { b"[BOOT]  rtc: alarm interrupt routed\n" } else { b"[BOOT]  rtc: no alarm interrupt\n" });
    rtc::init();
}

#[cfg(target_arch = "x86_64")]
fn route() -> bool {
    if !firmware::rtc_cmos::registered() { return false; }
    let Some(vector) = arch_irq::alloc_x86_vector() else { return false; };
    if arch_irq::register_irq_line_handler(u32::from(vector), cmos_irq).is_err() {
        let _ = arch_irq::free_x86_vector(vector);
        return false;
    }
    let source = firmware::rtc_cmos::RTC_IRQ;
    let gsi = firmware::legacy_irq_gsi(source).unwrap_or(u32::from(source));
    let flags = firmware::legacy_irq_flags(source).unwrap_or(0);
    let (level, active_low) = firmware::isa_irq_characteristics(flags);
    // SAFETY: PCI boot mapped every MADT I/O APIC before this provider phase;
    // the line handler owns `vector` before the source is unmasked.
    if unsafe { arch_irq::program_x86_intx_gsi(gsi, vector, arch_irq::lapic::local_apic_id(), level, active_low) }
        && firmware::rtc_cmos::attach_irq()
    {
        return true;
    }
    let _ = arch_irq::free_irq_line_handler(u32::from(vector));
    let _ = arch_irq::free_x86_vector(vector);
    false
}

/// IRQ 8 delivery. # C: O(1) # Ctx: hard IRQ
#[cfg(target_arch = "x86_64")]
fn cmos_irq(_vector: u32) -> arch_irq::IrqReport {
    arch_irq::IrqReport::hard(if firmware::rtc_cmos::interrupt() { arch_irq::IrqRet::Handled } else { arch_irq::IrqRet::NotMine })
}

#[cfg(target_arch = "aarch64")]
fn route() -> bool {
    let Some((intid, level)) = firmware::fdt::rtc::irq_intid() else { return false; };
    if arch_irq::request_arm_irq_line_handler(intid, pl031_irq).is_err() { return false; }
    // SAFETY: GIC init completed before runtime device probing; the PL031
    // owns its DT INTID for kernel life.
    unsafe { if level { arch_irq::gic::enable_intid_level(intid); } else { arch_irq::gic::enable_intid(intid); } }
    if firmware::fdt::rtc::attach_irq() { return true; }
    // SAFETY: as above; the line is released before its handler.
    unsafe { arch_irq::gic::disable_intid(intid); }
    let _ = arch_irq::free_arm_irq_line_handler(intid);
    false
}

/// PL031 alarm delivery. # C: O(1) # Ctx: hard IRQ
#[cfg(target_arch = "aarch64")]
fn pl031_irq(_intid: u32) -> arch_irq::IrqReport {
    arch_irq::IrqReport::hard(if firmware::fdt::rtc::interrupt() { arch_irq::IrqRet::Handled } else { arch_irq::IrqRet::NotMine })
}
