//! `rtc-efi`: the firmware clock as an RTC device.

use super::uapi::RT_SUPPORTED_TIME_SERVICES;
use timekeeper::rtc::RtcDevice;

/// Driver name.
pub const NAME: &str = "rtc-efi";

fn read_time() -> Option<i64> { super::time::efi_time_to_secs(&super::runtime::get_time()?.0) }

/// Probe: present when runtime time services are supported and one GetTime
/// succeeds. # C: O(firmware)
pub fn probe() -> Option<RtcDevice> {
    if !super::runtime::supported(RT_SUPPORTED_TIME_SERVICES) { return None; }
    super::runtime::get_time()?;
    Some(RtcDevice { name: NAME, read_time })
}
