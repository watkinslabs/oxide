// Which clock becomes rtc0 (the hctosys device) for each platform shape.

use super::register_platform;
use syscall::Errno;
use timekeeper::rtc::{time64_to_tm, RtcDevice, RtcOps, RtcRegistry, RtcTime};

fn efi_time() -> Result<RtcTime, Errno> { Ok(time64_to_tm(1_796_819_696)) }
fn pl031_time() -> Result<RtcTime, Errno> { Ok(time64_to_tm(7)) }
const fn ops(read_time: fn() -> Result<RtcTime, Errno>) -> RtcOps {
    RtcOps { read_time, set_time: None, read_alarm: None, set_alarm: None, alarm_irq_enable: None, proc: None }
}
const EFI: RtcDevice = RtcDevice::new("rtc-efi", "rtc-efi.0", ops(efi_time));
const PL031: RtcDevice = RtcDevice::new("rtc-pl031", "9010000.pl031", ops(pl031_time));

fn rtc0(efi: Option<RtcDevice>, pl031: Option<RtcDevice>) -> (Option<&'static str>, usize, Option<usize>) {
    let mut r = RtcRegistry::new();
    let (n, idx) = register_platform(efi, pl031, |d| r.register(d));
    (r.hctosys_device().map(|d| d.driver), n, idx)
}

#[test]
fn efi_runtime_clock_is_rtc0_ahead_of_the_pl031() {
    assert_eq!(rtc0(Some(EFI), Some(PL031)), (Some("rtc-efi"), 2, Some(1)));
}

#[test]
fn acpi_boot_without_a_device_tree_pl031_uses_firmware_time() {
    assert_eq!(rtc0(Some(EFI), None), (Some("rtc-efi"), 1, None));
}

#[test]
fn device_tree_boot_without_efi_uses_the_pl031() {
    assert_eq!(rtc0(None, Some(PL031)), (Some("rtc-pl031"), 1, Some(0)));
}

#[test]
fn no_clock_registers_nothing() {
    assert_eq!(rtc0(None, None), (None, 0, None));
}
