//! Module manifest: scheduler-side RCU (`06§3.5`). `invoke` = RCU softirq
//! (callback invocation, tick raise, rcu_work hand-off); `qs` = tick-time QS
//! decision; `stall` = grace-period stall warning. The grace machine itself is
//! `sync::rcu`.

#[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
pub mod invoke;
pub mod qs;
pub mod stall;

#[cfg(test)]
#[path = "rcu/tests.rs"]
mod tests;
