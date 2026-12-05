//! Restart record of a native wait a Linux signal interrupted.
//!
//! A pending Linux signal never ends an NT wait: the wait returns the
//! unconditional restart code, the signal is delivered, and the same call
//! re-enters. Its timeout pointer still holds the relative value it started
//! with, so the absolute deadline is kept here, keyed by that pointer and
//! value, for the re-entered call to resume.

use sync::{Spinlock, TaskList as TaskListClass};

/// The interrupted wait's timeout argument and the deadline it computed.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct Record { pub timeout: u64, pub raw: i64, pub deadline_ns: u64 }

/// One thread's pending restart record.
pub struct WaitRestart(Spinlock<Option<Record>, TaskListClass>);

impl Default for WaitRestart { fn default() -> Self { Self::new() } }

impl WaitRestart {
    pub const fn new() -> Self { Self(Spinlock::new(None)) }

    /// Record the interrupted wait. # C: O(1)
    pub fn save(&self, record: Record) { *self.0.lock() = Some(record); }

    /// The record, consumed when `matches` accepts it. # C: O(1)
    pub fn take_if(&self, matches: impl FnOnce(Record) -> bool) -> Option<Record> {
        let mut held = self.0.lock();
        let record = (*held).filter(|record| matches(*record))?;
        *held = None;
        Some(record)
    }
}
