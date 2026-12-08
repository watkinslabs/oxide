// Module manifest: x86 clocksource owner (`20§12`). One owner chooses what
// CLOCK_MONOTONIC counts; every `X86TimerOps::monotonic_ns` read lands here.
//   freq     — TSC frequency in the reference order + LAPIC period hint (pure).
//   rating   — source descriptions, current/watchdog selection, TSC trust (pure).
//   watchdog — frequency check and inter-CPU skew handshake (pure).
//   sync     — bring-up warp test protocol and TSC_ADJUST rule (pure).
//   smp      — live per-CPU TSC_ADJUST, warp-test and skew-round state.
//   hw       — counter reads incl. the one `rdtsc` (hardware on kernel builds, injected when hosted).
//   tsc      — calibrated `tsc_khz` and the PIT calibration gate.
//   verify   — HPET period and PM timer consistency checks (pure).
//   live     — registration, latch-published current source, tick, demotion.
//   boot     — early frequency, late reference calibration, TSC registration.

pub mod freq;
pub mod rating;
pub mod watchdog;
pub mod sync;
pub mod smp;
pub mod hw;
pub mod tsc;
pub mod verify;
mod live;
mod boot;

pub use boot::{apply as apply_freq, calibrate_against_reference, init_acpi_pm, init_hpet, init_tsc_clocksource, lapic_period_hint};
#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
pub use boot::init_tsc_freq;
pub use live::{current, desc, is_unstable, mark_tsc_unstable, monotonic_ns, read, resume, select, tick};
#[cfg(test)]
pub(crate) use live::{register_acpi_pm, register_hpet, register_tsc};
pub use rating::Cs;
pub use tsc::tsc_khz;

#[cfg(test)]
#[path = "clocksource/tests/mod.rs"]
pub(crate) mod tests;
