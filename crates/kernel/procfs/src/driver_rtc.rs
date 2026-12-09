// `/proc/driver/rtc` — the hctosys RTC's state, rendered per read by the
// RTC class (`rtc::proc`). Published when `rtc0` registers.

/// Publish the file. # C: O(depth)
pub fn publish() {
    crate::reg::register("/proc/driver/rtc", crate::dyn_file::make_gen_file(crate::ids::DRIVER_RTC, rtc::proc::body));
}
