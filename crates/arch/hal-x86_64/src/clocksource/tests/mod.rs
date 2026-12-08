// Hosted clocksource-owner tests: frequency order, rating selection, the
// watchdog demotion rule over synthetic counters, and the live switch.

extern crate std;

mod freq;
mod watchdog;
mod live;
mod sync;

/// Serializes tests that touch the process-global TSC rate and live set.
pub(crate) static TIME_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

pub(crate) fn time_lock() -> std::sync::MutexGuard<'static, ()> { TIME_LOCK.lock().unwrap_or_else(|e| e.into_inner()) }
