//! `NtQuerySystemInformation[Ex]` class tables: one decision point per class.

use super::contract::{query, Class, Contract, Length::*, Null::*, Target::Local};
use super::status::{ACCESS_VIOLATION as AV, INVALID_INFO_CLASS, NOT_IMPLEMENTED};

/// Status for a class the reference switch does not name.
pub const DEFAULT_STATUS: u64 = INVALID_INFO_CLASS;
/// Status for a class the extended switch does not name.
pub const EX_DEFAULT_STATUS: u64 = NOT_IMPLEMENTED;

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Record {
    Basic, Cpu, EmulationCpu, Performance, TimeOfDay, ProcessList, ExtendedProcessList, ModuleList, ModuleListEx,
    ProcessorPerformance, FileCache, Interrupt, TimeAdjustment, KernelDebugger, CurrentTimeZone,
    NumaProcessorMap, RegistryQuota, SharedDataAlignment, LogicalProcessor, IdleCycleTime, ProcessId,
    DynamicTimeZone, CodeIntegrity, BrandString, KernelDebuggerEx, ProcessorFeatures, CpuSet,
    LeapSecond, FeaturesBitMap, WineVersion, FirmwareTable, HandleList, ExtendedHandleList,
}

pub const BASIC: u32 = 0;
pub const CPU: u32 = 1;
pub const PERFORMANCE: u32 = 2;
pub const TIME_OF_DAY: u32 = 3;
pub const PROCESS: u32 = 5;
pub const PROCESSOR_PERFORMANCE: u32 = 8;
pub const MODULE: u32 = 11;
pub const HANDLE: u32 = 16;
pub const FILE_CACHE: u32 = 21;
pub const INTERRUPT: u32 = 23;
pub const TIME_ADJUSTMENT: u32 = 28;
pub const KERNEL_DEBUGGER: u32 = 35;
pub const REGISTRY_QUOTA: u32 = 37;
pub const CURRENT_TIME_ZONE: u32 = 44;
pub const NUMA_PROCESSOR_MAP: u32 = 55;
pub const EXTENDED_PROCESS: u32 = 57;
pub const SHARED_DATA_ALIGNMENT: u32 = 58;
pub const EMULATION_BASIC: u32 = 62;
pub const EMULATION_PROCESSOR: u32 = 63;
pub const EXTENDED_HANDLE: u32 = 64;
pub const LOGICAL_PROCESSOR: u32 = 73;
pub const FIRMWARE_TABLE: u32 = 76;
pub const MODULE_EX: u32 = 77;
pub const IDLE_CYCLE_TIME: u32 = 83;
pub const PROCESS_ID: u32 = 88;
pub const DYNAMIC_TIME_ZONE: u32 = 102;
pub const CODE_INTEGRITY: u32 = 103;
pub const BRAND_STRING: u32 = 105;
pub const LOGICAL_PROCESSOR_EX: u32 = 107;
pub const NATIVE_BASIC: u32 = 114;
pub const KERNEL_DEBUGGER_EX: u32 = 149;
pub const PROCESSOR_FEATURES: u32 = 154;
pub const CPU_SET: u32 = 175;
pub const SUPPORTED_ARCHITECTURES: u32 = 181;
pub const LEAP_SECOND: u32 = 206;
pub const SUPPORTED_ARCHITECTURES2: u32 = 230;
pub const FEATURES_BITMAP: u32 = 250;
pub const WINE_VERSION: u32 = 1000;

pub const BASIC_BYTES: u32 = 64;
pub const CPU_BYTES: u32 = 12;
pub const PERFORMANCE_BYTES: u32 = 312;
pub const TIME_OF_DAY_BYTES: u32 = 48;
pub const FILE_CACHE_BYTES: u32 = 64;
pub const TIME_ADJUSTMENT_BYTES: u32 = 12;
pub const REGISTRY_QUOTA_BYTES: u32 = 16;
pub const KERNEL_DEBUGGER_BYTES: u32 = 2;
pub const KERNEL_DEBUGGER_EX_BYTES: u32 = 3;
pub const TIME_ZONE_BYTES: u32 = 172;
pub const DYNAMIC_TIME_ZONE_BYTES: u32 = 432;
pub const ULONG_BYTES: u32 = 4;
pub const CODE_INTEGRITY_BYTES: u32 = 8;
pub const PROCESSOR_FEATURES_BYTES: u32 = 32;
pub const LEAP_SECOND_BYTES: u32 = 8;
pub const FEATURES_BITMAP_BYTES: u32 = 16;

/// Every class the reference switch names.
#[cfg(test)]
pub const REFERENCE: &[u32] = &[
    0, 1, 2, 3, 5, 8, 11, 16, 21, 23, 28, 35, 37, 44, 55, 57, 58, 62, 63, 64, 73, 76, 77, 83, 88, 102,
    103, 105, 114, 149, 154, 175, 206, 250, 1000,
];
/// Every class the extended reference switch names.
#[cfg(test)]
pub const EX_REFERENCE: &[u32] = &[83, 107, 175, 181, 230];
/// Reference classes with no decided contract yet. May only shrink.
#[cfg(test)]
pub const UNDECIDED: &[u32] = &[];

const fn decided(contract: Contract, record: Record) -> Option<Class<Record>> { Some(Class::Decided(contract, record)) }

/// Decide one system-information class. `None` answers `DEFAULT_STATUS`.
/// # C: O(1)
pub fn class(class: u32) -> Option<Class<Record>> {
    match class {
        BASIC | NATIVE_BASIC | EMULATION_BASIC => decided(query(Exact(BASIC_BYTES), Check(AV), Local), Record::Basic),
        CPU => decided(query(Minimum(CPU_BYTES), Fault, Local), Record::Cpu),
        EMULATION_PROCESSOR => decided(query(Minimum(CPU_BYTES), Fault, Local), Record::EmulationCpu),
        PERFORMANCE => decided(query(Minimum(PERFORMANCE_BYTES), Check(AV), Local), Record::Performance),
        TIME_OF_DAY => decided(query(Maximum(TIME_OF_DAY_BYTES), Check(AV), Local), Record::TimeOfDay),
        PROCESS => decided(query(Variable, Fault, Local), Record::ProcessList),
        EXTENDED_PROCESS => decided(query(Variable, Fault, Local), Record::ExtendedProcessList),
        PROCESSOR_PERFORMANCE => decided(query(Variable, Check(AV), Local), Record::ProcessorPerformance),
        FILE_CACHE => decided(query(Minimum(FILE_CACHE_BYTES), Check(AV), Local), Record::FileCache),
        INTERRUPT => decided(query(Variable, Check(AV), Local), Record::Interrupt),
        TIME_ADJUSTMENT => decided(query(Exact(TIME_ADJUSTMENT_BYTES), Check(AV), Local), Record::TimeAdjustment),
        KERNEL_DEBUGGER => decided(query(Minimum(KERNEL_DEBUGGER_BYTES), Check(AV), Local), Record::KernelDebugger),
        CURRENT_TIME_ZONE => decided(query(Minimum(TIME_ZONE_BYTES), Check(AV), Local), Record::CurrentTimeZone),
        NUMA_PROCESSOR_MAP => decided(query(Variable, Fault, Local), Record::NumaProcessorMap),
        SHARED_DATA_ALIGNMENT => decided(query(Minimum(ULONG_BYTES), Check(AV), Local), Record::SharedDataAlignment),
        LOGICAL_PROCESSOR => decided(query(Variable, Check(AV), Local), Record::LogicalProcessor),
        IDLE_CYCLE_TIME => decided(query(Variable, FaultNoReport, Local), Record::IdleCycleTime),
        PROCESS_ID => decided(query(Variable, Fault, Local), Record::ProcessId),
        DYNAMIC_TIME_ZONE => decided(query(Minimum(DYNAMIC_TIME_ZONE_BYTES), Check(AV), Local), Record::DynamicTimeZone),
        CODE_INTEGRITY => decided(query(Minimum(CODE_INTEGRITY_BYTES), Fault, Local), Record::CodeIntegrity),
        BRAND_STRING => super::arch::brand_string(),
        KERNEL_DEBUGGER_EX => decided(query(Minimum(KERNEL_DEBUGGER_EX_BYTES), Check(AV), Local), Record::KernelDebuggerEx),
        PROCESSOR_FEATURES => decided(query(Minimum(PROCESSOR_FEATURES_BYTES), Fault, Local), Record::ProcessorFeatures),
        CPU_SET => decided(query(Variable, Fault, Local), Record::CpuSet),
        LEAP_SECOND => decided(query(Minimum(LEAP_SECOND_BYTES), Fault, Local), Record::LeapSecond),
        FEATURES_BITMAP => decided(query(Exact(FEATURES_BITMAP_BYTES), Fault, Local), Record::FeaturesBitMap),
        WINE_VERSION => decided(query(Variable, Fault, Local), Record::WineVersion),
        HANDLE => decided(query(Variable, Fault, Local), Record::HandleList),
        EXTENDED_HANDLE => decided(query(Variable, Fault, Local), Record::ExtendedHandleList),
        MODULE => decided(query(Variable, Fault, Local), Record::ModuleList),
        MODULE_EX => decided(query(Variable, Fault, Local), Record::ModuleListEx),
        FIRMWARE_TABLE => decided(query(Variable, Fault, Local), Record::FirmwareTable),
        REGISTRY_QUOTA => decided(query(Minimum(REGISTRY_QUOTA_BYTES), Check(AV), Local), Record::RegistryQuota),
        _ => None,
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum ExRecord { IdleCycleTime, LogicalProcessor, CpuSet, Architectures }

/// Decide one extended system-information class. `None` answers
/// `EX_DEFAULT_STATUS`. Each extended class validates its own query input.
/// # C: O(1)
pub fn ex_class(class: u32) -> Option<ExRecord> {
    match class {
        IDLE_CYCLE_TIME => Some(ExRecord::IdleCycleTime),
        LOGICAL_PROCESSOR_EX => Some(ExRecord::LogicalProcessor),
        CPU_SET => Some(ExRecord::CpuSet),
        SUPPORTED_ARCHITECTURES | SUPPORTED_ARCHITECTURES2 => Some(ExRecord::Architectures),
        _ => None,
    }
}

/// The brand string is refused when the buffer is not 4-byte aligned.
/// # C: O(1)
pub const fn brand_misaligned(info: u64) -> bool { info & 3 != 0 }
