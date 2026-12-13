//! `NtQueryInformationProcess` class table: the one decision point per class.

use super::contract::{query, Class, Contract, Length::*, Null::*, Target::*};
use super::handle::PROCESS_QUERY_LIMITED_INFORMATION as QL;
use super::status::{ACCESS_VIOLATION as AV, INVALID_INFO_CLASS, INVALID_PARAMETER};

/// Status for a class the reference switch does not name.
pub const DEFAULT_STATUS: u64 = INVALID_INFO_CLASS;

/// Producers the gated executor runs for a decided class.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Record {
    Basic, QuotaLimits, IoCounters, VmCounters, Times, DebugPort, HardErrorMode, PriorityClass,
    HandleCount, AffinityMask, PriorityBoost, Session, Wow64, ImageFileName, ImageFileNameWin32,
    DebugObjectHandle, DebugFlags, ExecuteFlags, Cookie, ImageInformation, CycleTime, HandleTable,
    CommandLine,
}

pub const BASIC: u32 = 0;
pub const QUOTA_LIMITS: u32 = 1;
pub const IO_COUNTERS: u32 = 2;
pub const VM_COUNTERS: u32 = 3;
pub const TIMES: u32 = 4;
pub const DEBUG_PORT: u32 = 7;
pub const DEFAULT_HARD_ERROR_MODE: u32 = 12;
pub const PRIORITY_CLASS: u32 = 18;
pub const HANDLE_COUNT: u32 = 20;
pub const AFFINITY_MASK: u32 = 21;
pub const PRIORITY_BOOST: u32 = 22;
pub const SESSION_INFORMATION: u32 = 24;
pub const WOW64_INFORMATION: u32 = 26;
pub const IMAGE_FILE_NAME: u32 = 27;
pub const DEBUG_OBJECT_HANDLE: u32 = 30;
pub const DEBUG_FLAGS: u32 = 31;
pub const EXECUTE_FLAGS: u32 = 34;
pub const COOKIE: u32 = 36;
pub const IMAGE_INFORMATION: u32 = 37;
pub const CYCLE_TIME: u32 = 38;
pub const IMAGE_FILE_NAME_WIN32: u32 = 43;
pub const HANDLE_TABLE: u32 = 58;
pub const COMMAND_LINE_INFORMATION: u32 = 60;

pub const BASIC_BYTES: u32 = 48;
pub const QUOTA_LIMITS_BYTES: u32 = 48;
pub const IO_COUNTERS_BYTES: u32 = 48;
pub const VM_COUNTERS_BYTES: u32 = 88;
pub const VM_COUNTERS_EX_BYTES: u32 = 96;
pub const TIMES_BYTES: u32 = 32;
pub const POINTER_BYTES: u32 = 8;
pub const ULONG_BYTES: u32 = 4;
pub const PRIORITY_CLASS_BYTES: u32 = 2;
pub const IMAGE_INFORMATION_BYTES: u32 = 64;
pub const CYCLE_TIME_BYTES: u32 = 16;

/// Classes the reference refuses outright with `INVALID_INFO_CLASS`.
const REFUSED: &[u32] = &[5, 6, 8, 9, 10, 11, 13, 14, 15, 16, 17, 19, 23, 25, 28, 29, 32];

/// Every class the reference switch names.
#[cfg(test)]
pub const REFERENCE: &[u32] = &[
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26,
    27, 28, 29, 30, 31, 32, 34, 36, 37, 38, 43, 58,
];

/// Reference classes with no decided contract yet. May only shrink.
#[cfg(test)]
pub const UNDECIDED: &[u32] = &[];

/// Classes decided beyond the reference switch, each a documented Windows
/// class whose backing state this kernel owns.
#[cfg(test)]
pub const EXTENSIONS: &[u32] = &[COMMAND_LINE_INFORMATION];

const fn decided(contract: Contract, record: Record) -> Option<Class<Record>> { Some(Class::Decided(contract, record)) }

/// Decide one process-information class. `None` answers `DEFAULT_STATUS`.
/// # C: O(1)
pub fn class(class: u32) -> Option<Class<Record>> {
    let mut index = 0;
    while index < REFUSED.len() {
        if REFUSED[index] == class { return Some(Class::Refused(INVALID_INFO_CLASS)); }
        index += 1;
    }
    match class {
        BASIC => decided(query(Fill(BASIC_BYTES), Check(AV), Handle(QL)), Record::Basic),
        QUOTA_LIMITS => decided(query(Exact(QUOTA_LIMITS_BYTES), Fault, Handle(QL)), Record::QuotaLimits),
        IO_COUNTERS => decided(query(Fill(IO_COUNTERS_BYTES), Check(AV), Handle(QL)), Record::IoCounters),
        VM_COUNTERS => decided(query(Forms(VM_COUNTERS_BYTES, VM_COUNTERS_EX_BYTES), Check(AV), Handle(QL)), Record::VmCounters),
        TIMES => decided(query(Fill(TIMES_BYTES), Check(AV), Handle(QL)), Record::Times),
        DEBUG_PORT => decided(query(ExactEarly(POINTER_BYTES), Check(AV), Handle(QL)), Record::DebugPort),
        DEFAULT_HARD_ERROR_MODE => decided(query(Exact(ULONG_BYTES), Fault, Local), Record::HardErrorMode),
        PRIORITY_CLASS => decided(query(Exact(PRIORITY_CLASS_BYTES), Check(AV), Handle(QL)), Record::PriorityClass),
        HANDLE_COUNT => decided(query(Fill(ULONG_BYTES), Check(AV), Handle(QL)), Record::HandleCount),
        AFFINITY_MASK => decided(query(ExactEarly(POINTER_BYTES), Fault, Handle(QL)), Record::AffinityMask),
        PRIORITY_BOOST => decided(query(ExactEarly(ULONG_BYTES), Check(AV), Handle(QL)), Record::PriorityBoost),
        SESSION_INFORMATION => decided(query(Exact(ULONG_BYTES), Fault, Handle(QL)), Record::Session),
        WOW64_INFORMATION => decided(query(ExactEarly(POINTER_BYTES), Fault, Handle(QL)), Record::Wow64),
        IMAGE_FILE_NAME => decided(query(Variable, Fault, Handle(QL)), Record::ImageFileName),
        IMAGE_FILE_NAME_WIN32 => decided(query(Variable, Fault, Handle(QL)), Record::ImageFileNameWin32),
        DEBUG_OBJECT_HANDLE => decided(query(ExactEarly(POINTER_BYTES), FaultNoReport, Handle(QL)), Record::DebugObjectHandle),
        DEBUG_FLAGS => decided(query(Exact(ULONG_BYTES), Check(AV), Handle(QL)), Record::DebugFlags),
        EXECUTE_FLAGS => decided(query(Exact(ULONG_BYTES), Fault, Local), Record::ExecuteFlags),
        COOKIE => decided(query(Exact(ULONG_BYTES), Fault, CurrentOnly(INVALID_PARAMETER)), Record::Cookie),
        IMAGE_INFORMATION => decided(query(Exact(IMAGE_INFORMATION_BYTES), Check(AV), Handle(QL)), Record::ImageInformation),
        CYCLE_TIME => decided(query(Exact(CYCLE_TIME_BYTES), Check(AV), Handle(QL)), Record::CycleTime),
        HANDLE_TABLE => decided(query(Variable, Fault, Handle(QL)), Record::HandleTable),
        COMMAND_LINE_INFORMATION => decided(query(Variable, Fault, Handle(QL)), Record::CommandLine),
        _ => None,
    }
}

/// `ProcessDebugObjectHandle` refuses a misaligned buffer before its length
/// check, but only when a buffer length is given. # C: O(1)
pub const fn debug_object_misaligned(info: u64, length: u32) -> bool { length != 0 && info & 3 != 0 }
