//! `NtSetInformationProcess` class table and its value checks.
//!
//! Order per call: length, value checks the caller's side makes, handle
//! admission, then the owner applies the value and may refuse it itself.

use super::contract::{set, Class, Contract, Length::*, Null::*, Target::*};
use super::handle::PROCESS_SET_INFORMATION as SET;
use super::status::{INVALID_PARAMETER, NOT_IMPLEMENTED, NOT_SUPPORTED};

/// Status for a class the reference switch does not name.
pub const DEFAULT_STATUS: u64 = NOT_IMPLEMENTED;

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Record { HardErrorMode, AffinityMask, PriorityClass, BasePriority, PriorityBoost, StackAllocation, PowerThrottling, MakeSystem, AccessToken, GrantAdminToken, InstrumentationCallback }

pub const BASE_PRIORITY: u32 = 5;
pub const ACCESS_TOKEN: u32 = 9;
pub const DEFAULT_HARD_ERROR_MODE: u32 = 12;
pub const PRIORITY_CLASS: u32 = 18;
pub const AFFINITY_MASK: u32 = 21;
pub const PRIORITY_BOOST: u32 = 22;
pub const EXECUTE_FLAGS: u32 = 34;
pub const INSTRUMENTATION_CALLBACK: u32 = 40;
pub const THREAD_STACK_ALLOCATION: u32 = 41;
pub const POWER_THROTTLING_STATE: u32 = 77;
pub const MANAGE_WRITES_TO_EXECUTABLE_MEMORY: u32 = 83;
pub const WINE_MAKE_PROCESS_SYSTEM: u32 = 1000;
pub const WINE_GRANT_ADMIN_TOKEN: u32 = 1002;
/// `PROCESS_ACCESS_TOKEN`: token handle and thread handle.
pub const ACCESS_TOKEN_BYTES: u32 = 16;

/// `ProcessWineMakeProcessSystem` record: the shutdown-event handle the call
/// writes back into the caller's buffer.
pub const MAKE_SYSTEM_BYTES: u32 = 8;

/// `PROCESS_STACK_ALLOCATION_INFORMATION` and its extended form, which
/// prefixes a preferred node and three reserved words.
pub const STACK_ALLOCATION_BYTES: u32 = 24;
pub const STACK_ALLOCATION_EX_BYTES: u32 = 40;
pub const STACK_ALLOCATION_EX_PREFIX: usize = 16;

/// Every class the reference switch names.
#[cfg(test)]
pub const REFERENCE: &[u32] = &[5, 9, 12, 18, 21, 22, 34, 40, 41, 77, 83, 1000, 1002];
/// Reference classes with no decided contract yet. May only shrink.
#[cfg(test)]
pub const UNDECIDED: &[u32] = &[];

const fn decided(contract: Contract, record: Record) -> Option<Class<Record>> { Some(Class::Decided(contract, record)) }

/// Decide one settable process class. `None` answers `DEFAULT_STATUS`.
/// # C: O(1)
pub fn class(class: u32) -> Option<Class<Record>> {
    match class {
        DEFAULT_HARD_ERROR_MODE => decided(set(ExactOrInvalid(4), Fault, Local), Record::HardErrorMode),
        AFFINITY_MASK => decided(set(ExactOrInvalid(8), Fault, Handle(SET)), Record::AffinityMask),
        PRIORITY_CLASS => decided(set(ExactOrInvalid(2), Fault, Handle(SET)), Record::PriorityClass),
        BASE_PRIORITY => decided(set(ExactOrInvalid(4), Fault, Handle(SET)), Record::BasePriority),
        PRIORITY_BOOST => decided(set(ExactOrInvalid(4), Fault, Handle(SET)), Record::PriorityBoost),
        THREAD_STACK_ALLOCATION => decided(set(Variable, Fault, Local), Record::StackAllocation),
        // Throttling is an advisory hint the reference accepts unconditionally.
        POWER_THROTTLING_STATE => decided(set(Variable, Skip, Local), Record::PowerThrottling),
        // A native 64-bit process's execution options are permanent.
        EXECUTE_FLAGS => Some(Class::Refused(INVALID_PARAMETER)),
        #[cfg(not(target_arch = "aarch64"))]
        MANAGE_WRITES_TO_EXECUTABLE_MEMORY => Some(Class::Refused(NOT_SUPPORTED)),
        // No write-exception owner for executable memory on this kernel.
        #[cfg(target_arch = "aarch64")]
        MANAGE_WRITES_TO_EXECUTABLE_MEMORY => Some(Class::Unsupported(NOT_SUPPORTED)),
        // `PROCESS_ACCESS_TOKEN` (token, thread): the process's primary token.
        ACCESS_TOKEN => decided(set(Exact(ACCESS_TOKEN_BYTES), Fault, Handle(SET)), Record::AccessToken),
        // No record: the process is given an administrator token.
        WINE_GRANT_ADMIN_TOKEN => decided(set(Variable, Skip, Handle(SET)), Record::GrantAdminToken),
        // The callback record is accepted and validated, but callback entry
        // is not installed until the dispatcher has a return-hook owner.
        INSTRUMENTATION_CALLBACK => decided(set(Minimum(8), Fault, Local), Record::InstrumentationCallback),
        // Marks the named process system and answers the shutdown event (`31fl§6`).
        WINE_MAKE_PROCESS_SYSTEM => decided(set(Exact(MAKE_SYSTEM_BYTES), Fault, Handle(SET)), Record::MakeSystem),
        _ => None,
    }
}

/// Affinity the caller may request: nonzero and within the active set.
/// # C: O(1)
pub const fn affinity(requested: u64, system: u64) -> Result<u64, u64> {
    if requested & !system != 0 || requested == 0 { return Err(INVALID_PARAMETER); }
    Ok(requested)
}

/// Stack-allocation record length: base or extended form; returns the
/// offset of the base record. # C: O(1)
pub const fn stack_allocation_offset(length: u32) -> Result<usize, u64> {
    match length {
        STACK_ALLOCATION_BYTES => Ok(0),
        STACK_ALLOCATION_EX_BYTES => Ok(STACK_ALLOCATION_EX_PREFIX),
        _ => Err(super::status::INFO_LENGTH_MISMATCH),
    }
}

/// Priority-class wire value to the scheduler's class. # C: O(1)
pub const fn priority_class(raw: u8) -> Option<sched_class::Class> { sched_class::decode(raw) }

/// Wire encoding of priority classes, shared by query and set.
pub mod sched_class {
    use super::super::records::*;

    #[derive(Copy, Clone, Debug, Eq, PartialEq)]
    pub enum Class { Idle, BelowNormal, Normal, AboveNormal, High, Realtime }

    /// # C: O(1)
    pub const fn decode(raw: u8) -> Option<Class> {
        match raw {
            PRIORITY_CLASS_IDLE => Some(Class::Idle), PRIORITY_CLASS_NORMAL => Some(Class::Normal),
            PRIORITY_CLASS_HIGH => Some(Class::High), PRIORITY_CLASS_REALTIME => Some(Class::Realtime),
            PRIORITY_CLASS_BELOW_NORMAL => Some(Class::BelowNormal),
            PRIORITY_CLASS_ABOVE_NORMAL => Some(Class::AboveNormal), _ => None,
        }
    }

    /// # C: O(1)
    pub const fn encode(class: Class) -> u8 {
        match class {
            Class::Idle => PRIORITY_CLASS_IDLE, Class::Normal => PRIORITY_CLASS_NORMAL,
            Class::High => PRIORITY_CLASS_HIGH, Class::Realtime => PRIORITY_CLASS_REALTIME,
            Class::BelowNormal => PRIORITY_CLASS_BELOW_NORMAL, Class::AboveNormal => PRIORITY_CLASS_ABOVE_NORMAL,
        }
    }
}
