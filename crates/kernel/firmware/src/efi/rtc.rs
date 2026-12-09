//! `rtc-efi`: the firmware clock as an RTC device. Time read and set only;
//! the firmware wakeup timer is not an alarm source, so the alarm feature is
//! cleared and the class emulates update events.

use super::time::{convert_from_efi_time, convert_to_efi_time};
use super::uapi::{EfiTime, EfiTimeCap, EFI_SUCCESS, EFI_UNSPECIFIED_TIMEZONE, RT_SUPPORTED_TIME_SERVICES};
use syscall::Errno;
use timekeeper::rtc::{RtcDevice, RtcOps, RtcTime, FEATURE_ALARM};

/// Driver name.
pub const NAME: &str = "rtc-efi";
/// Parent platform device: `rtc-efi`, instance 0.
pub const PARENT: &str = "rtc-efi.0";

/// GetTime outcome → reading: a failed call is `EINVAL`, an out-of-range
/// field `EIO`. # C: O(1)
pub fn read_from(reading: Option<EfiTime>) -> Result<RtcTime, Errno> {
    let eft = reading.ok_or(Errno::Einval)?;
    convert_from_efi_time(&eft).ok_or(Errno::Eio)
}

/// SetTime status → result: anything but success is `EINVAL`. # C: O(1)
pub fn set_status(status: Option<u64>) -> Result<(), Errno> {
    if status == Some(EFI_SUCCESS) { Ok(()) } else { Err(Errno::Einval) }
}

fn read_time() -> Result<RtcTime, Errno> { read_from(super::runtime::get_time().map(|(t, _)| t)) }

fn set_time(tm: &RtcTime) -> Result<(), Errno> { set_status(super::runtime::set_time(&convert_to_efi_time(tm))) }

/// The `/proc/driver/rtc` lines for one GetTime result (zeroed on failure).
/// # C: O(1)
pub fn proc_lines(out: &mut dyn core::fmt::Write, eft: &EfiTime, cap: &EfiTimeCap) {
    let _ = write!(out, "Time\t\t: {}:{}:{}.{:09}\nDate\t\t: {}-{}-{}\nDaylight\t: {}\n",
        eft.hour, eft.minute, eft.second, eft.nanosecond, eft.year, eft.month, eft.day, eft.daylight);
    if eft.timezone == EFI_UNSPECIFIED_TIMEZONE { let _ = out.write_str("Timezone\t: unspecified\n"); }
    else { let _ = writeln!(out, "Timezone\t: {}", eft.timezone as i32 as u32); }
    let _ = write!(out, "Resolution\t: {}\nAccuracy\t: {}\nSetstoZero\t: {}\n",
        cap.resolution, cap.accuracy, cap.sets_to_zero);
}

fn proc(out: &mut dyn core::fmt::Write) {
    let (eft, cap) = super::runtime::get_time().unwrap_or_default();
    proc_lines(out, &eft, &cap);
}


/// `rtc-efi` operations.
pub const OPS: RtcOps = RtcOps {
    read_time, set_time: Some(set_time), read_alarm: None, set_alarm: None,
    alarm_irq_enable: None, proc: Some(proc),
};

/// Probe: present when runtime time services are supported and one GetTime
/// succeeds. # C: O(firmware)
pub fn probe() -> Option<RtcDevice> {
    if !super::runtime::supported(RT_SUPPORTED_TIME_SERVICES) { return None; }
    super::runtime::get_time()?;
    Some(RtcDevice::new(NAME, PARENT, OPS).without(FEATURE_ALARM))
}
