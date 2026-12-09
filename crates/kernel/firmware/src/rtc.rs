// Platform RTC probe order.
//
// Drivers register with the RTC owner (`timekeeper::rtc`) in the order they
// probe, and the first registered becomes `rtc0`, the hctosys device. The
// firmware clock (`rtc-efi`, present only with EFI runtime time services)
// probes ahead of the device-tree PL031, so an EFI boot reads wall time
// through firmware and a device-tree boot without EFI reads the PL031.

use timekeeper::rtc::RtcDevice;

/// Register the probed devices in probe order through `register`; returns how
/// many registered. # C: O(1)
pub fn register_platform(efi: Option<RtcDevice>, pl031: Option<RtcDevice>,
                         mut register: impl FnMut(RtcDevice) -> Option<usize>) -> usize {
    [efi, pl031].into_iter().flatten().filter(|dev| register(*dev).is_some()).count()
}

/// Probe and register every platform RTC. EFI runtime services must already
/// be enabled (`efi::runtime::init`) and the device tree retained.
/// # C: O(firmware + struct_block_size)
/// # Ctx: boot CPU
pub fn probe_all() -> usize {
    register_platform(crate::efi::rtc::probe(), crate::fdt::rtc::probe(), timekeeper::rtc::register)
}

#[cfg(test)]
#[path = "rtc/tests.rs"]
mod tests;
