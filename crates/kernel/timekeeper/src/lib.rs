//! System timekeeper manifest.
//! - `model`: deterministic realtime, boottime, and TAI state transitions.
//! - `platform`: architecture monotonic-clock sampling.
//! - `state`: canonical synchronized clock providers and adjustment API.
//! - `ntp`: NTP discipline state and the `adjtimex(2)` transaction.
//! - `suspend`: the timekeeping core callbacks and sleep-time accounting.
//! - `rtc`: RTC class owner — registered clocks, `rtc0`, hctosys.

#![no_std]

mod model;
mod platform;
pub use platform::raw_monotonic_ns;
mod state;
pub mod ntp;
pub mod suspend;
pub mod rtc;

pub use state::monotonic_ns;
pub use state::{account_suspend, boottime_ns, boot_unix_seconds, inject_offset,
    coarse_realtime_ns, realtime_generation, realtime_ns, realtime_offset_ns,
    refresh_coarse_realtime, seed_realtime, set_realtime,
    set_tai_offset, slew_realtime, snapshot, tai_ns, tai_offset, ClockSnapshot, TimeError,
    MAX_TAI_OFFSET};
