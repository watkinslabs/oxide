// Platform RTC probe order.
//
// Drivers register with the RTC owner (`timekeeper::rtc`) in the order they
// probe, and the first registered becomes `rtc0`, the hctosys device. The
// firmware clock (`rtc-efi`, present only with EFI runtime time services)
// probes ahead of the device-tree PL031, so an EFI boot reads wall time
// through firmware and a device-tree boot without EFI reads the PL031. On
// x86 the motherboard CMOS clock (`rtc_cmos`) is the only source.

use timekeeper::rtc::RtcDevice;

/// Register the probed devices in probe order through `register`; returns
/// how many registered and the PL031's index. # C: O(1)
pub fn register_platform(efi: Option<RtcDevice>, pl031: Option<RtcDevice>,
                         mut register: impl FnMut(RtcDevice) -> Option<usize>) -> (usize, Option<usize>) {
    let efi = efi.and_then(&mut register);
    let pl031 = pl031.and_then(&mut register);
    (usize::from(efi.is_some()) + usize::from(pl031.is_some()), pl031)
}

/// Probe and register every platform RTC. EFI runtime services must already
/// be enabled (`efi::runtime::init`) and the device tree retained.
/// # C: O(firmware + struct_block_size)
/// # Ctx: boot CPU
#[cfg(target_arch = "aarch64")]
pub fn probe_all() -> usize {
    let (n, pl031) = register_platform(crate::efi::rtc::probe(), crate::fdt::rtc::probe(), timekeeper::rtc::register);
    if let Some(idx) = pl031 { crate::fdt::rtc::set_index(idx); }
    n
}

/// Probe and register the CMOS clock. # C: O(UIP wait)
/// # Ctx: boot CPU
#[cfg(target_arch = "x86_64")]
pub fn probe_all() -> usize {
    crate::rtc_cmos::probe().and_then(timekeeper::rtc::register).map(crate::rtc_cmos::set_index).map_or(0, |_| 1)
}

#[cfg(test)]
#[path = "rtc/tests.rs"]
mod tests;
