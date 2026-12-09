//! `/proc/driver/rtc`: the hctosys device's time, alarm and event state,
//! then its driver's lines.

extern crate alloc;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;
use timekeeper::rtc::RtcDevice;

use crate::attrs::{fmt_date, fmt_time};
use crate::interface as rtc;
use crate::state::ClassState;

fn yn(b: bool) -> &'static str { if b { "yes" } else { "no" } }

/// Body for one device. # C: O(device reads)
pub fn render(st: &ClassState, dev: &RtcDevice) -> Vec<u8> {
    let mut s = String::new();
    if let Ok(tm) = rtc::read_time(dev) {
        s.push_str("rtc_time\t: "); fmt_time(&mut s, &tm);
        s.push_str("\nrtc_date\t: "); fmt_date(&mut s, &tm); s.push('\n');
    }
    if let Ok(a) = rtc::read_alarm(st, dev) {
        s.push_str("alrm_time\t: "); fmt_time(&mut s, &a.time);
        s.push_str("\nalrm_date\t: "); fmt_date(&mut s, &a.time);
        let _ = write!(s, "\nalarm_IRQ\t: {}\nalrm_pending\t: {}\nupdate IRQ enabled\t: {}\nperiodic IRQ enabled\t: {}\nperiodic IRQ frequency\t: {}\nmax user IRQ frequency\t: {}\n",
            yn(a.enabled != 0), yn(a.pending != 0), yn(st.uie_rt.enabled), yn(st.pie_enabled), st.irq_freq, st.max_user_freq);
    }
    s.push_str("24hr\t\t: yes\n");
    if let Some(f) = dev.ops.proc { f(&mut s); }
    s.into_bytes()
}

/// Body of `/proc/driver/rtc` (`rtc0`); empty without one. # C: O(device reads)
pub fn body() -> Vec<u8> { crate::class::with(0, |st, dev| Ok(render(st, dev))).unwrap_or_default() }
