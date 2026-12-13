//! `NtQuerySystemInformation` executor: runs the class table's contract
//! and produces each record from the kernel owner of its state.

extern crate alloc;

use alloc::vec::Vec;

use super::contract::{decide, Class, Decision, Length};
use super::exec_common::{caller, counter_hz, finish, nt_time_of_boottime, report, system_affinity};
use super::status::{DATATYPE_MISALIGNMENT, INFO_LENGTH_MISMATCH, NOT_SUPPORTED};
use super::system_query::{self as table, Record};
use super::system_records as rec;

/// Clock interrupt period in 100 ns units.
const TIME_INCREMENT: u32 = (sched::posix_clock::TICK_NSEC / 100) as u32;

/// Run one `NtQuerySystemInformation` call. # C: O(record)
pub fn run(class: u32, info: u64, length: u32, ret_len: u64) -> u64 {
    if let Err(status) = caller() { return status; }
    let (contract, record) = match table::class(class) {
        None => return report(ret_len, Some(0), table::DEFAULT_STATUS),
        Some(Class::Refused(status) | Class::Unsupported(status)) => return report(ret_len, Some(0), status),
        Some(Class::Decided(contract, record)) => (contract, record),
    };
    if record == Record::BrandString {
        if brand()[0] == 0 { return NOT_SUPPORTED; }
        if table::brand_misaligned(info) { return DATATYPE_MISALIGNMENT; }
    }
    if record == Record::LogicalProcessor && info == 0 && length == 0 {
        let bytes = rec::logical_processors(processors());
        return report(ret_len, Some(bytes.len() as u32), INFO_LENGTH_MISMATCH);
    }
    let decision = decide(contract, length, info == 0, true, |_| Ok(()));
    if decision.transfer.is_none() { return report(ret_len, decision.reported, decision.status); }
    if contract.length == Length::Variable {
        return super::system_list_exec::variable(record, info, length, ret_len);
    }
    let bytes = produce(record);
    finish(Decision { ..decision }, info, ret_len, &bytes)
}

/// The processor count every per-processor class answers for, the one the PEB
/// publishes (`elf_load::process_env::processor_count`). # C: O(1)
fn processors() -> u32 { elf_load::process_env::processor_count() }

fn produce(record: Record) -> Vec<u8> {
    match record {
        Record::Basic => {
            let memory = procfs::memory::snapshot();
            rec::basic(rec::Basic {
                increment: TIME_INCREMENT, page: hal::PAGE_SIZE_BYTES as u32,
                physical_pages: memory.managed_pages.min(u32::MAX as u64) as u32,
                highest_user: hal::USER_VA_END.saturating_sub(1), affinity: system_affinity(),
                processors: processors().min(u8::MAX as u32) as u8,
            }).to_vec()
        }
        Record::Cpu => cpu_record(false).to_vec(),
        Record::EmulationCpu => cpu_record(true).to_vec(),
        Record::Performance => {
            let memory = procfs::memory::snapshot();
            let page = hal::PAGE_SIZE_BYTES;
            let idle = sched::cpustat::snapshot().2.saturating_mul(sched::posix_clock::TICK_NSEC) / 100;
            rec::performance(rec::Performance {
                idle, available_pages: memory.available_pages(),
                committed_pages: memory.committed_virtual_bytes / page,
                commit_limit: memory.managed_pages + memory.swap_total_pages,
                page_faults: memory.faults, context_switches: sched::diag::switches(),
            }).to_vec()
        }
        Record::TimeOfDay => {
            let now = crate::nt_system_time::unix_ns_to_nt_100ns(timekeeper::realtime_ns());
            let bias = crate::time_common::timezone_minuteswest() as i64 * 60 * 10_000_000;
            rec::time_of_day(nt_time_of_boottime(0), now, bias).to_vec()
        }
        Record::FileCache => {
            let memory = procfs::memory::snapshot();
            rec::file_cache(memory.file_cache_pages * hal::PAGE_SIZE_BYTES, memory.faults.min(u32::MAX as u64) as u32).to_vec()
        }
        Record::TimeAdjustment => rec::time_adjustment(TIME_INCREMENT).to_vec(),
        Record::RegistryQuota => rec::registry_quota().to_vec(),
        Record::KernelDebugger => rec::kernel_debugger(false),
        Record::KernelDebuggerEx => rec::kernel_debugger(true),
        Record::CurrentTimeZone => rec::time_zone(crate::time_common::timezone_minuteswest(), table::TIME_ZONE_BYTES as usize),
        Record::DynamicTimeZone => rec::time_zone(crate::time_common::timezone_minuteswest(), table::DYNAMIC_TIME_ZONE_BYTES as usize),
        Record::SharedDataAlignment => rec::SHARED_DATA_ALIGNMENT.to_le_bytes().to_vec(),
        Record::CodeIntegrity => rec::code_integrity().to_vec(),
        Record::BrandString => { let mut name = brand().to_vec(); name.push(0); name }
        Record::ProcessorFeatures => rec::processor_features(feature_bits()).to_vec(),
        Record::LeapSecond => rec::leap_second().to_vec(),
        // Extended feature bits past the published vector: none are reported.
        Record::FeaturesBitMap => alloc::vec![0u8; table::FEATURES_BITMAP_BYTES as usize],
        _ => Vec::new(),
    }
}

/// Idle time of each processor as cycles of the cycle counter. # C: O(cpus)
pub fn idle_cycles() -> Vec<u64> {
    (0..processors() as usize).map(|cpu| {
        let idle_ns = sched::cpustat::snapshot_cpu(cpu).2.saturating_mul(sched::posix_clock::TICK_NSEC);
        (idle_ns as u128 * counter_hz() as u128 / 1_000_000_000) as u64
    }).collect()
}

/// `(idle, kernel, user)` of each processor in 100 ns units. # C: O(cpus)
pub fn cpu_times() -> Vec<rec::CpuTimes> {
    (0..processors() as usize).map(|cpu| {
        let (user, system, idle) = sched::cpustat::snapshot_cpu(cpu);
        let ticks = |count: u64| count.saturating_mul(sched::posix_clock::TICK_NSEC) / 100;
        (ticks(idle), ticks(system), ticks(user))
    }).collect()
}

#[cfg(target_arch = "x86_64")]
fn brand() -> [u8; 48] { hal_x86_64::cpucaps::ident().brand }
#[cfg(not(target_arch = "x86_64"))]
fn brand() -> [u8; 48] { [0u8; 48] }

#[cfg(target_arch = "x86_64")]
fn feature_bits() -> u64 { super::arch::x86_features(&elf_load::process_env::processor_features::local(), hal_x86_64::cpucaps::ident().vendor) }
#[cfg(not(target_arch = "x86_64"))]
fn feature_bits() -> u64 { 0 }

#[cfg(target_arch = "x86_64")]
fn cpu_record(emulated: bool) -> [u8; 12] {
    let id = hal_x86_64::cpucaps::ident();
    let (family, model, stepping) = (id.family, id.model, id.stepping);
    let architecture = if emulated { rec::emulated(rec::ARCHITECTURE_AMD64) } else { rec::ARCHITECTURE_AMD64 };
    rec::cpu(architecture, family as u16, ((model << 8) | stepping) as u16, processors() as u16, feature_bits() as u32)
}

#[cfg(target_arch = "aarch64")]
fn cpu_record(emulated: bool) -> [u8; 12] {
    let midr = hal_aarch64::cpuid::midr_el1();
    let (part, variant, revision) = ((midr >> 4) & 0xfff, (midr >> 20) & 0xf, midr & 0xf);
    let architecture = if emulated { rec::emulated(rec::ARCHITECTURE_ARM64) } else { rec::ARCHITECTURE_ARM64 };
    rec::cpu(architecture, part as u16, ((variant << 8) | revision) as u16, processors() as u16, feature_bits() as u32)
}
