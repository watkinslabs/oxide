//! `NtQueryInformationThread` class table: the one decision point per class.

use super::contract::{query, Class, Contract, Length::*, Null::*, Target::*};
use super::handle::{THREAD_QUERY_INFORMATION as QI, THREAD_QUERY_LIMITED_INFORMATION as QL};
use super::status::{ACCESS_DENIED, ACCESS_VIOLATION as AV, INVALID_INFO_CLASS, NOT_IMPLEMENTED, UNSUCCESSFUL};

/// Status for a class the reference switch does not name.
pub const DEFAULT_STATUS: u64 = NOT_IMPLEMENTED;

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Record {
    Basic, Times, AffinityMask, StartAddress, AmILastThread, GroupInformation, IsIoPending,
    IsTerminated, SuspendCount, Name, Wow64Context, HideFromDebugger, PriorityBoost, IdealProcessorEx,
}

pub const BASIC: u32 = 0;
pub const TIMES: u32 = 1;
pub const AFFINITY_MASK: u32 = 4;
pub const DESCRIPTOR_TABLE_ENTRY: u32 = 6;
pub const ENABLE_ALIGNMENT_FAULT_FIXUP: u32 = 7;
pub const WIN32_START_ADDRESS: u32 = 9;
pub const AM_I_LAST_THREAD: u32 = 12;
pub const IDEAL_PROCESSOR: u32 = 13;
pub const PRIORITY_BOOST: u32 = 14;
pub const IS_IO_PENDING: u32 = 16;
pub const HIDE_FROM_DEBUGGER: u32 = 17;
pub const IS_TERMINATED: u32 = 20;
pub const WOW64_CONTEXT: u32 = 29;
pub const GROUP_INFORMATION: u32 = 30;
pub const IDEAL_PROCESSOR_EX: u32 = 33;
pub const SUSPEND_COUNT: u32 = 35;
pub const NAME_INFORMATION: u32 = 38;

pub const BASIC_BYTES: u32 = 48;
pub const TIMES_BYTES: u32 = 32;
pub const POINTER_BYTES: u32 = 8;
pub const ULONG_BYTES: u32 = 4;
pub const BOOLEAN_BYTES: u32 = 1;
pub const GROUP_AFFINITY_BYTES: u32 = 16;
pub const PROCESSOR_NUMBER_BYTES: u32 = 4;
/// 32-bit x86 `CONTEXT`, the only 32-bit context form on x86-64.
pub const I386_CONTEXT_BYTES: u32 = 716;
/// 32-bit ARM `CONTEXT`, accepted beside the x86 form on ARM64.
pub const ARM_CONTEXT_BYTES: u32 = 416;

/// Classes the reference answers `NOT_IMPLEMENTED` by name.
const NOT_IMPLEMENTED_CLASSES: &[u32] = &[2, 3, 5, 8, 10, 11, 15];

/// Every class the reference switch names.
#[cfg(test)]
pub const REFERENCE: &[u32] = &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 20, 29, 30, 33, 35, 38];
/// Reference classes with no decided contract yet. May only shrink.
#[cfg(test)]
pub const UNDECIDED: &[u32] = &[];

const fn decided(contract: Contract, record: Record) -> Option<Class<Record>> { Some(Class::Decided(contract, record)) }

/// Decide one thread-information class. `None` answers `DEFAULT_STATUS`.
/// # C: O(1)
pub fn class(class: u32) -> Option<Class<Record>> {
    let mut index = 0;
    while index < NOT_IMPLEMENTED_CLASSES.len() {
        if NOT_IMPLEMENTED_CLASSES[index] == class { return Some(Class::Refused(NOT_IMPLEMENTED)); }
        index += 1;
    }
    match class {
        BASIC => decided(query(Truncate(BASIC_BYTES), Skip, Handle(QL)), Record::Basic),
        TIMES => decided(query(Truncate(TIMES_BYTES), Skip, Handle(QL)), Record::Times),
        AFFINITY_MASK => decided(query(Truncate(POINTER_BYTES), Skip, Handle(QI)), Record::AffinityMask),
        WIN32_START_ADDRESS => decided(query(Truncate(POINTER_BYTES), Skip, Handle(QI)), Record::StartAddress),
        GROUP_INFORMATION => decided(query(Truncate(GROUP_AFFINITY_BYTES), Skip, Handle(QL)), Record::GroupInformation),
        AM_I_LAST_THREAD => decided(query(ExactEarly(ULONG_BYTES), Skip, Handle(QL)), Record::AmILastThread),
        IS_IO_PENDING => decided(query(ExactEarly(ULONG_BYTES), Check(ACCESS_DENIED), Handle(QI)), Record::IsIoPending),
        IS_TERMINATED => decided(query(ExactEarly(ULONG_BYTES), Fault, Handle(QL)), Record::IsTerminated),
        SUSPEND_COUNT => decided(Contract { reports: false, ..query(ExactEarly(ULONG_BYTES), Check(AV), Handle(QL)) }, Record::SuspendCount),
        NAME_INFORMATION => decided(query(Variable, Skip, Handle(QL)), Record::Name),
        WOW64_CONTEXT => decided(query(Variable, Fault, Handle(QI)), Record::Wow64Context),
        HIDE_FROM_DEBUGGER => decided(query(ExactEarly(BOOLEAN_BYTES), Check(AV), Handle(QI)), Record::HideFromDebugger),
        PRIORITY_BOOST => decided(query(ExactEarly(ULONG_BYTES), Skip, Handle(QL)), Record::PriorityBoost),
        IDEAL_PROCESSOR_EX => decided(query(ExactEarly(PROCESSOR_NUMBER_BYTES), Fault, Local), Record::IdealProcessorEx),
        IDEAL_PROCESSOR | ENABLE_ALIGNMENT_FAULT_FIXUP => Some(Class::Refused(INVALID_INFO_CLASS)),
        // A native 64-bit process has no LDT descriptors to report.
        #[cfg(target_arch = "aarch64")]
        DESCRIPTOR_TABLE_ENTRY => Some(Class::Refused(NOT_IMPLEMENTED)),
        #[cfg(not(target_arch = "aarch64"))]
        DESCRIPTOR_TABLE_ENTRY => Some(Class::Unsupported(UNSUCCESSFUL)),
        _ => None,
    }
}

/// A 32-bit context exists only for a 32-bit thread, and this kernel runs
/// none: the accepted sizes reach the per-thread refusal, any other size
/// is a length error. # C: O(1)
pub const fn wow64_context_length(length: u32) -> Result<(), u64> {
    let arm = cfg!(target_arch = "aarch64") && length == ARM_CONTEXT_BYTES;
    if length == I386_CONTEXT_BYTES || arm { Ok(()) } else { Err(super::status::INFO_LENGTH_MISMATCH) }
}
