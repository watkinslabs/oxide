//! `NtSetInformationThread` class table and its value checks.
//!
//! Order per call: length, value checks the caller's side makes, handle
//! admission, then the owner applies the value and may refuse it itself.

use super::contract::{set, Class, Contract, Length::*, Null::*, Target::*};
use super::handle::{THREAD_SET_INFORMATION as SET, THREAD_SET_LIMITED_INFORMATION as SET_LIMITED,
    THREAD_QUERY_LIMITED_INFORMATION as QL};
use super::status::{ACCESS_VIOLATION as AV, INFO_LENGTH_MISMATCH, INVALID_PARAMETER, NOT_IMPLEMENTED, NOT_SUPPORTED};

/// Status for a class the reference switch does not name.
pub const DEFAULT_STATUS: u64 = NOT_IMPLEMENTED;

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Record {
    ZeroTlsCell, Priority, BasePriority, AffinityMask, HideFromDebugger, StartAddress, GroupInformation,
    Name, NativeName, Wow64Context, AlignmentFaultFixup, PowerThrottling, IdealProcessor, PriorityBoost,
    ImpersonationToken,
}

pub const PRIORITY: u32 = 2;
pub const BASE_PRIORITY: u32 = 3;
pub const AFFINITY_MASK: u32 = 4;
pub const IMPERSONATION_TOKEN: u32 = 5;
pub const ENABLE_ALIGNMENT_FAULT_FIXUP: u32 = 7;
pub const WIN32_START_ADDRESS: u32 = 9;
pub const ZERO_TLS_CELL: u32 = 10;
pub const IDEAL_PROCESSOR: u32 = 13;
pub const PRIORITY_BOOST: u32 = 14;
pub const HIDE_FROM_DEBUGGER: u32 = 17;
pub const WOW64_CONTEXT: u32 = 29;
pub const GROUP_INFORMATION: u32 = 30;
pub const NAME_INFORMATION: u32 = 38;
pub const MANAGE_WRITES_TO_EXECUTABLE_MEMORY: u32 = 48;
pub const POWER_THROTTLING_STATE: u32 = 49;
pub const WINE_NATIVE_THREAD_NAME: u32 = 1000;

/// `THREAD_NAME_INFORMATION` is one `UNICODE_STRING`.
pub const NAME_BYTES: u32 = 16;
/// `THREAD_POWER_THROTTLING_STATE`: version, control mask, state mask.
pub const POWER_THROTTLING_BYTES: u32 = 12;
pub const GROUP_AFFINITY_BYTES: u32 = 16;
/// Highest processor number an ideal-processor hint may name.
pub const MAXIMUM_PROCESSORS: u32 = 64;

/// Classes the reference answers `NOT_IMPLEMENTED` by name.
const NOT_IMPLEMENTED_CLASSES: &[u32] = &[0, 1, 6, 8, 11, 12, 15, 16];

/// Every class the reference switch names.
#[cfg(test)]
pub const REFERENCE: &[u32] = &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 29, 30, 38, 48, 49, 1000];
/// Reference classes with no decided contract yet. May only shrink.
#[cfg(test)]
pub const UNDECIDED: &[u32] = &[];

const fn decided(contract: Contract, record: Record) -> Option<Class<Record>> { Some(Class::Decided(contract, record)) }

/// Decide one settable thread class. `None` answers `DEFAULT_STATUS`.
/// # C: O(1)
pub fn class(class: u32) -> Option<Class<Record>> {
    let mut index = 0;
    while index < NOT_IMPLEMENTED_CLASSES.len() {
        if NOT_IMPLEMENTED_CLASSES[index] == class { return Some(Class::Refused(NOT_IMPLEMENTED)); }
        index += 1;
    }
    match class {
        ZERO_TLS_CELL => decided(set(ExactOrInvalid(4), Fault, CurrentOnly(NOT_IMPLEMENTED)), Record::ZeroTlsCell),
        PRIORITY => decided(set(ExactOrInvalid(4), Fault, Handle(SET)), Record::Priority),
        BASE_PRIORITY => decided(set(ExactOrInvalid(4), Fault, Handle(SET)), Record::BasePriority),
        AFFINITY_MASK => decided(set(ExactOrInvalid(8), Fault, Handle(SET)), Record::AffinityMask),
        HIDE_FROM_DEBUGGER => decided(set(Variable, Skip, Handle(SET)), Record::HideFromDebugger),
        WIN32_START_ADDRESS => decided(set(ExactOrInvalid(8), Fault, Handle(SET)), Record::StartAddress),
        GROUP_INFORMATION => decided(set(ExactOrInvalid(GROUP_AFFINITY_BYTES), Check(AV), Handle(SET)), Record::GroupInformation),
        NAME_INFORMATION => decided(set(ExactEarly(NAME_BYTES), Check(AV), Handle(SET_LIMITED)), Record::Name),
        WINE_NATIVE_THREAD_NAME => decided(set(ExactEarly(NAME_BYTES), Fault, Handle(QL)), Record::NativeName),
        WOW64_CONTEXT => decided(set(Variable, Fault, Handle(SET)), Record::Wow64Context),
        ENABLE_ALIGNMENT_FAULT_FIXUP => decided(set(ExactEarly(1), Check(AV), Local), Record::AlignmentFaultFixup),
        POWER_THROTTLING_STATE => decided(set(ExactEarly(POWER_THROTTLING_BYTES), Check(AV), Local), Record::PowerThrottling),
        IDEAL_PROCESSOR => decided(set(ExactEarly(4), Fault, Local), Record::IdealProcessor),
        PRIORITY_BOOST => decided(set(ExactOrInvalid(4), Fault, Handle(SET)), Record::PriorityBoost),
        #[cfg(not(target_arch = "aarch64"))]
        MANAGE_WRITES_TO_EXECUTABLE_MEMORY => Some(Class::Refused(NOT_SUPPORTED)),
        // No write-exception owner for executable memory on this kernel.
        #[cfg(target_arch = "aarch64")]
        MANAGE_WRITES_TO_EXECUTABLE_MEMORY => Some(Class::Unsupported(NOT_SUPPORTED)),
        // One token handle; zero reverts to the process token.
        IMPERSONATION_TOKEN => decided(set(ExactOrInvalid(8), Fault, Handle(SET)), Record::ImpersonationToken),
        _ => None,
    }
}

/// `ThreadHideFromDebugger` carries no value. # C: O(1)
pub const fn hide_length(length: u32) -> Result<(), u64> {
    if length != 0 { Err(INFO_LENGTH_MISMATCH) } else { Ok(()) }
}

/// Affinity request: masked to the active set, then required nonzero.
/// # C: O(1)
pub const fn affinity(requested: u64, system: u64) -> Result<u64, u64> {
    let mask = requested & system;
    if mask == 0 { Err(INVALID_PARAMETER) } else { Ok(mask) }
}

/// `GROUP_AFFINITY` request: reserved words clear, group 0, mask within the
/// active set and nonzero. # C: O(1)
pub const fn group_affinity(mask: u64, group: u16, reserved: [u16; 3], system: u64) -> Result<u64, u64> {
    if reserved[0] != 0 || reserved[1] != 0 || reserved[2] != 0 || group != 0
        || mask & !system != 0 || mask == 0 { return Err(INVALID_PARAMETER); }
    Ok(mask)
}

/// A named thread needs text whenever it names a length. # C: O(1)
pub const fn name_text(length: u16, buffer: u64) -> Result<(), u64> {
    if length != 0 && buffer == 0 { Err(AV) } else { Ok(()) }
}

/// The ideal-processor hint names a processor slot. # C: O(1)
pub const fn ideal_processor(number: u32) -> Result<(), u64> {
    if number > MAXIMUM_PROCESSORS { Err(INVALID_PARAMETER) } else { Ok(()) }
}

/// The TLS index names a slot in the fixed or the expansion array.
pub const TLS_SLOTS: u32 = 64;
pub const TLS_EXPANSION_SLOTS: u32 = 1024;
pub const TEB_TLS_SLOTS_OFFSET: u64 = 0x1480;
pub const TEB_TLS_EXPANSION_OFFSET: u64 = 0x1780;

/// Where one TLS index lives in a TEB. # C: O(1)
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum TlsSlot { Fixed(u64), Expansion(u64) }

/// # C: O(1)
pub const fn tls_slot(index: u32) -> Result<TlsSlot, u64> {
    if index < TLS_SLOTS { return Ok(TlsSlot::Fixed(TEB_TLS_SLOTS_OFFSET + index as u64 * 8)); }
    let expansion = index - TLS_SLOTS;
    if expansion >= TLS_EXPANSION_SLOTS { return Err(INVALID_PARAMETER); }
    Ok(TlsSlot::Expansion(expansion as u64 * 8))
}
