// Which clock becomes rtc0 (the hctosys device) for each platform shape.

use super::register_platform;
use timekeeper::rtc::{RtcDevice, RtcRegistry};

fn efi_secs() -> Option<i64> { Some(1_796_819_696) }
fn pl031_secs() -> Option<i64> { Some(7) }
const EFI: RtcDevice = RtcDevice { name: "rtc-efi", read_time: efi_secs };
const PL031: RtcDevice = RtcDevice { name: "rtc-pl031", read_time: pl031_secs };

fn rtc0(efi: Option<RtcDevice>, pl031: Option<RtcDevice>) -> (Option<&'static str>, usize) {
    let mut r = RtcRegistry::new();
    let n = register_platform(efi, pl031, |d| r.register(d));
    (r.hctosys_device().map(|d| d.name), n)
}

#[test]
fn efi_runtime_clock_is_rtc0_ahead_of_the_pl031() {
    assert_eq!(rtc0(Some(EFI), Some(PL031)), (Some("rtc-efi"), 2));
}

#[test]
fn acpi_boot_without_a_device_tree_pl031_uses_firmware_time() {
    assert_eq!(rtc0(Some(EFI), None), (Some("rtc-efi"), 1));
}

#[test]
fn device_tree_boot_without_efi_uses_the_pl031() {
    assert_eq!(rtc0(None, Some(PL031)), (Some("rtc-pl031"), 1));
}

#[test]
fn no_clock_registers_nothing() {
    assert_eq!(rtc0(None, None), (None, 0));
}
