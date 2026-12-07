//! Native NT mailslots.
//!
//! Module manifest:
//! - uapi: status, access and information values.
//! - slot: the mailslot: message queue, held reads, writers, information.
//! - end: one handle object's view: the reading end or one writer.
//! - tests: hosted coverage of reads, writes, sharing and lifetime.

mod end;
mod slot;
pub mod uapi;

pub use end::{NtMailslotEnd, NtMailslotReader, NtMailslotWriter};
pub use slot::NtMailslot;

#[cfg(test)]
#[path = "mailslot/tests/slot.rs"]
mod slot_tests;
