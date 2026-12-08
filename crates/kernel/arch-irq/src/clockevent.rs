// Module manifest: tick-device (clockevent) owner (`20§12`). One owner picks
// the LAPIC mode every CPU's deadline programming goes through.
//   choose — mode/rating choice, calibration arithmetic, one-shot counts (pure).
//   x86    — BSP choice + calibration, per-CPU start, `program`.

pub mod choose;
#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
mod x86;

#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
pub use x86::{c3stop, init_time, mode, period, program, start_local};

#[cfg(test)]
#[path = "clockevent/tests.rs"]
mod tests;
