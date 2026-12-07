//! Module manifest: scheduler-side RCU quiescent-state and stall reporting
//! (`06§3.5`). `qs` = tick-time QS decision; `stall` = grace-period stall
//! warning. The grace machine itself is `sync::rcu`.

pub mod qs;
pub mod stall;

#[cfg(test)]
#[path = "rcu/tests.rs"]
mod tests;
