//! `NtSetSystemInformation` class table.
//!
//! The reference accepts every class without inspecting the buffer and
//! applies none; no class here has a settable owner either, so the one
//! contract is acceptance.

use super::status::SUCCESS;

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Decision { Accept(u64) }

/// Decide one settable system class. # C: O(1)
pub const fn class(_class: u32) -> Decision { Decision::Accept(SUCCESS) }
