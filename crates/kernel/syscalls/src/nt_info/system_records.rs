//! System information records (64-bit layouts) and their size rules.

extern crate alloc;

use alloc::vec::Vec;
use super::status::{BUFFER_TOO_SMALL, INFO_LENGTH_MISMATCH, INVALID_PARAMETER};

pub const ARCHITECTURE_INTEL: u16 = 0;
pub const ARCHITECTURE_ARM: u16 = 5;
pub const ARCHITECTURE_AMD64: u16 = 9;
pub const ARCHITECTURE_ARM64: u16 = 12;
pub const MACHINE_AMD64: u16 = 0x8664;
pub const MACHINE_I386: u16 = 0x014c;
pub const MACHINE_ARM64: u16 = 0xaa64;
pub const MACHINE_ARMNT: u16 = 0x01c4;
/// Lowest user address and allocation granularity of every NT process.
pub const ALLOCATION_GRANULARITY: u64 = 0x1_0000;
pub const LOWEST_USER_ADDRESS: u64 = 0x1_0000;
pub const PROCESSOR_PERFORMANCE_BYTES: u32 = 48;
pub const INTERRUPT_BYTES: u32 = 24;
pub const NUMA_HEADER_BYTES: u32 = 8;
pub const GROUP_AFFINITY_BYTES: u32 = 16;
pub const LOGICAL_PROCESSOR_BYTES: u32 = 32;
pub const CPU_SET_BYTES: u32 = 32;
pub const MODULE_RECORD_BYTES: usize = 296;
pub const MODULE_EX_RECORD_BYTES: usize = 320;
const MODULE_LIST_HEADER_BYTES: usize = 8;
/// Logical-processor relationship values.
pub const RELATION_CORE: u32 = 0;
pub const RELATION_NUMA_NODE: u32 = 1;
pub const RELATION_CACHE: u32 = 2;
pub const RELATION_PACKAGE: u32 = 3;
pub const RELATION_GROUP: u32 = 4;
pub const RELATION_ALL: u32 = 0xffff;
/// Shared-data alignment: the coherence granule each architecture reports.
#[cfg(target_arch = "aarch64")]
pub const SHARED_DATA_ALIGNMENT: u32 = 128;
#[cfg(not(target_arch = "aarch64"))]
pub const SHARED_DATA_ALIGNMENT: u32 = 64;

fn put(out: &mut [u8], at: usize, bytes: &[u8]) { out[at..at + bytes.len()].copy_from_slice(bytes); }

/// Facts `SYSTEM_BASIC_INFORMATION` reports.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct Basic { pub increment: u32, pub page: u32, pub physical_pages: u32, pub highest_user: u64, pub affinity: u64, pub processors: u8 }

/// One live image in the NT module-information projection.
pub struct ModuleImage { pub base: u64, pub size: u64, pub name: Vec<u8> }

/// `SYSTEM_BASIC_INFORMATION`; physical pages are numbered from 1. # C: O(1)
pub fn basic(facts: Basic) -> [u8; 64] {
    let mut out = [0u8; 64];
    let highest = facts.physical_pages.max(1);
    put(&mut out, 4, &facts.increment.to_le_bytes());
    put(&mut out, 8, &facts.page.to_le_bytes());
    put(&mut out, 12, &(highest - 1).to_le_bytes());
    put(&mut out, 16, &1u32.to_le_bytes());
    put(&mut out, 20, &highest.to_le_bytes());
    put(&mut out, 24, &ALLOCATION_GRANULARITY.to_le_bytes());
    put(&mut out, 32, &LOWEST_USER_ADDRESS.to_le_bytes());
    put(&mut out, 40, &facts.highest_user.to_le_bytes());
    put(&mut out, 48, &facts.affinity.to_le_bytes());
    out[56] = facts.processors;
    out
}

/// `SYSTEM_CPU_INFORMATION`. # C: O(1)
pub fn cpu(architecture: u16, level: u16, revision: u16, processors: u16, features: u32) -> [u8; 12] {
    let mut out = [0u8; 12];
    put(&mut out, 0, &architecture.to_le_bytes());
    put(&mut out, 2, &level.to_le_bytes());
    put(&mut out, 4, &revision.to_le_bytes());
    put(&mut out, 6, &processors.to_le_bytes());
    put(&mut out, 8, &features.to_le_bytes());
    out
}

/// The 32-bit architecture a 64-bit one emulates. # C: O(1)
pub const fn emulated(architecture: u16) -> u16 {
    match architecture { ARCHITECTURE_AMD64 => ARCHITECTURE_INTEL, ARCHITECTURE_ARM64 => ARCHITECTURE_ARM, other => other }
}

/// Facts `SYSTEM_PERFORMANCE_INFORMATION` reports.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct Performance { pub idle: u64, pub available_pages: u64, pub committed_pages: u64, pub commit_limit: u64, pub page_faults: u64, pub context_switches: u64 }

/// `SYSTEM_PERFORMANCE_INFORMATION`. # C: O(1)
pub fn performance(facts: Performance) -> [u8; 312] {
    let narrow = |value: u64| value.min(u32::MAX as u64) as u32;
    let mut out = [0u8; 312];
    put(&mut out, 0, &facts.idle.to_le_bytes());
    put(&mut out, 44, &narrow(facts.available_pages).to_le_bytes());
    put(&mut out, 48, &narrow(facts.committed_pages).to_le_bytes());
    put(&mut out, 52, &narrow(facts.commit_limit).to_le_bytes());
    put(&mut out, 60, &narrow(facts.page_faults).to_le_bytes());
    put(&mut out, 296, &narrow(facts.context_switches).to_le_bytes());
    out
}

/// `SYSTEM_TIMEOFDAY_INFORMATION`; bias in 100 ns units, positive west. # C: O(1)
pub fn time_of_day(boot: u64, now: u64, bias: i64) -> [u8; 48] {
    let mut out = [0u8; 48];
    put(&mut out, 0, &boot.to_le_bytes());
    put(&mut out, 8, &now.to_le_bytes());
    put(&mut out, 16, &bias.to_le_bytes());
    out
}

/// `(idle, kernel, user)` CPU time of one processor in 100 ns units.
pub type CpuTimes = (u64, u64, u64);

/// `SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION` array; kernel time includes
/// idle time. A buffer holding no record is a length error reporting 0.
/// # C: O(cpus)
pub fn processor_performance(times: &[CpuTimes], length: u32) -> Result<Vec<u8>, (u64, u32)> {
    let fits = (length / PROCESSOR_PERFORMANCE_BYTES) as usize;
    if fits == 0 { return Err((INFO_LENGTH_MISMATCH, 0)); }
    let count = times.len().min(fits);
    let mut out = alloc::vec![0u8; count * PROCESSOR_PERFORMANCE_BYTES as usize];
    for (index, (idle, kernel, user)) in times.iter().take(count).enumerate() {
        let at = index * PROCESSOR_PERFORMANCE_BYTES as usize;
        put(&mut out, at, &idle.to_le_bytes());
        put(&mut out, at + 8, &(kernel + idle).to_le_bytes());
        put(&mut out, at + 16, &user.to_le_bytes());
    }
    Ok(out)
}

/// `SYSTEM_CACHE_INFORMATION` for a file cache of `bytes`. # C: O(1)
pub fn file_cache(bytes: u64, faults: u32) -> [u8; 64] {
    let mut out = [0u8; 64];
    put(&mut out, 0, &bytes.to_le_bytes());
    put(&mut out, 8, &bytes.to_le_bytes());
    put(&mut out, 16, &faults.to_le_bytes());
    put(&mut out, 40, &bytes.to_le_bytes());
    put(&mut out, 48, &bytes.to_le_bytes());
    out
}

/// `SYSTEM_INTERRUPT_INFORMATION`, one record per processor, filled from the
/// random source: the class is the random source of the shipped runtime's
/// `RtlGenRandom` (`SystemFunction036`), whose RPC context handles, UUIDs and
/// key material come from it, and the reference answers it with random bytes
/// rather than interrupt statistics. # C: O(cpus)
pub fn interrupts(cpus: u32, fill: impl FnOnce(&mut [u8])) -> Vec<u8> {
    let mut out = alloc::vec![0u8; cpus as usize * INTERRUPT_BYTES as usize];
    fill(&mut out);
    out
}

/// `SYSTEM_TIME_ADJUSTMENT_QUERY`: adjustment disabled, ticking at `increment`.
/// # C: O(1)
pub fn time_adjustment(increment: u32) -> [u8; 12] {
    let mut out = [0u8; 12];
    put(&mut out, 0, &increment.to_le_bytes());
    put(&mut out, 4, &increment.to_le_bytes());
    out[8] = 1;
    out
}

/// `RTL_TIME_ZONE_INFORMATION` (and its dynamic extension) carrying the
/// bias in minutes west of UTC; this kernel keeps no zone names or rules.
/// # C: O(1)
pub fn time_zone(minutes_west: i32, bytes: usize) -> Vec<u8> {
    let mut out = alloc::vec![0u8; bytes];
    put(&mut out, 0, &minutes_west.to_le_bytes());
    out
}

/// `SYSTEM_REGISTRY_QUOTA_INFORMATION`: the registry server has no kernel
/// quota ledger, so publish Wine's bounded compatibility values. # C: O(1)
pub fn registry_quota() -> [u8; 16] {
    let mut out = [0u8; 16];
    put(&mut out, 0, &0x0200_0000u32.to_le_bytes());
    put(&mut out, 4, &0x0020_0000u32.to_le_bytes());
    put(&mut out, 8, &0x0020_0000u64.to_le_bytes());
    out
}

/// `SYSTEM_NUMA_INFORMATION` for one node. Below the header length is a
/// length error; a header-only buffer receives just the highest node number.
/// # C: O(1)
pub fn numa(mask: u64, length: u32) -> Result<Vec<u8>, (u64, u32)> {
    if length < 4 { return Err((INFO_LENGTH_MISMATCH, 4)); }
    let full = NUMA_HEADER_BYTES + GROUP_AFFINITY_BYTES;
    if length < full { return Ok(alloc::vec![0u8; 4]); }
    let mut out = alloc::vec![0u8; full as usize];
    put(&mut out, 8, &mask.to_le_bytes());
    Ok(out)
}

/// `SYSTEM_LOGICAL_PROCESSOR_INFORMATION` for `cpus` single-thread cores in
/// one package and one node. # C: O(cpus)
pub fn logical_processors(cpus: u32) -> Vec<u8> {
    let all = mask_of(cpus);
    let mut out = Vec::new();
    let mut record = |mask: u64, relation: u32| {
        let mut entry = [0u8; LOGICAL_PROCESSOR_BYTES as usize];
        put(&mut entry, 0, &mask.to_le_bytes());
        put(&mut entry, 8, &relation.to_le_bytes());
        out.extend_from_slice(&entry);
    };
    for cpu in 0..cpus.min(64) { record(1u64 << cpu, RELATION_CORE); }
    record(all, RELATION_PACKAGE);
    record(all, RELATION_NUMA_NODE);
    out
}

/// Mask of the first `cpus` processors. # C: O(1)
pub const fn mask_of(cpus: u32) -> u64 { if cpus >= 64 { u64::MAX } else { (1u64 << cpus) - 1 } }

fn ex_header(out: &mut Vec<u8>, relation: u32, size: u32) -> usize {
    let at = out.len();
    out.resize(at + size as usize, 0);
    put(out, at, &relation.to_le_bytes());
    put(out, at + 4, &size.to_le_bytes());
    at
}

/// `SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX` records matching `relation`.
/// # C: O(cpus)
pub fn logical_processors_ex(cpus: u32, relation: u32) -> Vec<u8> {
    let all = mask_of(cpus);
    let wants = |kind: u32| relation == RELATION_ALL || relation == kind;
    let mut out = Vec::new();
    let processor = |out: &mut Vec<u8>, kind: u32, mask: u64| {
        let at = ex_header(out, kind, 48);
        put(out, at + 30, &1u16.to_le_bytes());
        put(out, at + 32, &mask.to_le_bytes());
    };
    if wants(RELATION_CORE) { for cpu in 0..cpus.min(64) { processor(&mut out, RELATION_CORE, 1u64 << cpu); } }
    if wants(RELATION_PACKAGE) { processor(&mut out, RELATION_PACKAGE, all); }
    if wants(RELATION_NUMA_NODE) {
        let at = ex_header(&mut out, RELATION_NUMA_NODE, 48);
        put(&mut out, at + 30, &1u16.to_le_bytes());
        put(&mut out, at + 32, &all.to_le_bytes());
    }
    if wants(RELATION_CACHE) {
        let at = ex_header(&mut out, RELATION_CACHE, 56);
        out[at + 8] = 3;
        out[at + 9] = 0xff;
        put(&mut out, at + 10, &64u16.to_le_bytes());
        put(&mut out, at + 12, &32u32.to_le_bytes());
        put(&mut out, at + 16, &1u32.to_le_bytes());
        put(&mut out, at + 40, &1u16.to_le_bytes());
        put(&mut out, at + 48, &all.to_le_bytes());
    }
    if wants(RELATION_GROUP) {
        let at = ex_header(&mut out, RELATION_GROUP, 80);
        put(&mut out, at + 8, &1u16.to_le_bytes());
        put(&mut out, at + 10, &1u16.to_le_bytes());
        out[at + 32] = cpus.min(64) as u8;
        out[at + 33] = cpus.min(64) as u8;
        put(&mut out, at + 72, &all.to_le_bytes());
    }
    out
}

/// `SYSTEM_CPU_SET_INFORMATION` per processor; each processor is its own core.
/// # C: O(cpus)
pub fn cpu_sets(cpus: u32) -> Vec<u8> {
    let mut out = Vec::new();
    for cpu in 0..cpus.min(64) {
        let mut entry = [0u8; CPU_SET_BYTES as usize];
        put(&mut entry, 0, &CPU_SET_BYTES.to_le_bytes());
        put(&mut entry, 8, &(0x100 + cpu).to_le_bytes());
        entry[14] = cpu as u8;
        entry[15] = cpu as u8;
        out.extend_from_slice(&entry);
    }
    out
}

/// Extended-query input of the idle-cycle class: a USHORT group, group 0.
/// # C: O(1)
pub const fn idle_cycle_query(query: u64, query_len: u32, group: u16) -> Result<(), u64> {
    if query == 0 || query_len < 2 || group != 0 { Err(INVALID_PARAMETER) } else { Ok(()) }
}

/// Extended-query inputs naming a process handle or relation word.
/// # C: O(1)
pub const fn ex_query_word(query: u64, query_len: u32, bytes: u32) -> Result<(), u64> {
    if query == 0 || query_len < bytes { Err(INVALID_PARAMETER) } else { Ok(()) }
}

/// Extended answers too large for the buffer: `BUFFER_TOO_SMALL`. # C: O(1)
pub const fn ex_fits(needed: u32, length: u32) -> Result<(), u64> {
    if length < needed { Err(BUFFER_TOO_SMALL) } else { Ok(()) }
}

/// `SYSTEM_SUPPORTED_PROCESSOR_ARCHITECTURES_INFORMATION`, including the
/// 32-bit guest machine supported by a 64-bit kernel, terminated by an empty
/// record. The process bit is set when `process_machine` names that machine.
/// # C: O(architectures)
pub fn architectures(native: u16, process_machine: u16) -> Vec<u8> {
    const USER_MODE: u32 = 1 << 16;
    const KERNEL_MODE: u32 = 1 << 17;
    const NATIVE: u32 = 1 << 18;
    const PROCESS: u32 = 1 << 19;
    let guest = if native == MACHINE_AMD64 { MACHINE_I386 }
        else if native == MACHINE_ARM64 { MACHINE_ARMNT }
        else { 0 };
    let mut out = Vec::new();
    for machine in [native, guest] {
        if machine == 0 { continue; }
        let mut word = machine as u32 | USER_MODE;
        if machine == native { word |= KERNEL_MODE | NATIVE; }
        if machine == process_machine { word |= PROCESS; }
        if machine != native && (machine == MACHINE_I386 || machine == MACHINE_ARMNT) { word |= 1 << 20; }
        out.extend_from_slice(&word.to_le_bytes());
        out.extend_from_slice(&[0u8; 4]);
    }
    out.extend_from_slice(&[0u8; 8]);
    out
}

/// `SYSTEM_PROCESSOR_FEATURES_INFORMATION`. # C: O(1)
pub fn processor_features(bits: u64) -> [u8; 32] {
    let mut out = [0u8; 32];
    put(&mut out, 0, &bits.to_le_bytes());
    out
}

/// `RTL_PROCESS_MODULES`, including its leading count and fixed 256-byte
/// path field. The caller supplies the canonical image owners.
/// # C: O(N images)
pub fn module_list(images: &[ModuleImage]) -> Vec<u8> {
    let mut out = alloc::vec![0u8; MODULE_LIST_HEADER_BYTES + images.len() * MODULE_RECORD_BYTES];
    put(&mut out, 0, &(images.len() as u32).to_le_bytes());
    for (index, image) in images.iter().enumerate() {
        let at = MODULE_LIST_HEADER_BYTES + index * MODULE_RECORD_BYTES;
        module_base(&mut out, at, image, index);
    }
    out
}

/// `RTL_PROCESS_MODULE_INFORMATION_EX` records use a two-byte next offset.
/// # C: O(N images)
pub fn module_list_ex(images: &[ModuleImage]) -> Vec<u8> {
    let mut out = alloc::vec![0u8; images.len() * MODULE_EX_RECORD_BYTES + 2];
    for (index, image) in images.iter().enumerate() {
        let at = index * MODULE_EX_RECORD_BYTES;
        put(&mut out, at, &(MODULE_EX_RECORD_BYTES as u16).to_le_bytes());
        module_base(&mut out, at + 8, image, index);
    }
    out
}

fn module_base(out: &mut [u8], at: usize, image: &ModuleImage, index: usize) {
    put(out, at + 16, &image.base.to_le_bytes());
    put(out, at + 24, &(image.size.min(u32::MAX as u64) as u32).to_le_bytes());
    put(out, at + 32, &(index as u16).to_le_bytes());
    put(out, at + 34, &(index as u16).to_le_bytes());
    put(out, at + 36, &1u16.to_le_bytes());
    let name_at = image.name.iter().rposition(|byte| *byte == b'\\').map_or(0, |at| at + 1);
    put(out, at + 38, &(name_at.min(u16::MAX as usize) as u16).to_le_bytes());
    let name = &mut out[at + 40 .. at + MODULE_RECORD_BYTES];
    let count = image.name.len().min(name.len().saturating_sub(1));
    name[..count].copy_from_slice(&image.name[..count]);
}

/// `SYSTEM_CODEINTEGRITY_INFORMATION`: this kernel enforces no code-integrity
/// policy on user images. # C: O(1)
pub fn code_integrity() -> [u8; 8] {
    let mut out = [0u8; 8];
    put(&mut out, 0, &8u32.to_le_bytes());
    out
}

/// `SYSTEM_LEAP_SECOND_INFORMATION`: NT time here carries no leap seconds.
/// # C: O(1)
pub fn leap_second() -> [u8; 8] { [1u8, 0, 0, 0, 0, 0, 0, 0] }

/// `SYSTEM_KERNEL_DEBUGGER_INFORMATION` (and its extended form) for a kernel
/// that hosts no kernel debugger. # C: O(1)
pub fn kernel_debugger(extended: bool) -> Vec<u8> {
    if extended { alloc::vec![0u8; 3] } else { alloc::vec![0u8, 1u8] }
}

const NATIVE_NTDLL_VERSION: &[u8] = b"oxide-nt";
const NATIVE_NTDLL_BUILD: &[u8] = b"native";

/// The NTDLL version record: version, build, host system and host release,
/// each NUL-terminated; the host fields are the canonical UTS identity.
/// # C: O(n)
pub fn wine_version_payload() -> Vec<u8> {
    let mut output = Vec::new();
    for field in [NATIVE_NTDLL_VERSION, NATIVE_NTDLL_BUILD, syscall::uts::UTS_SYSNAME.as_bytes(), syscall::uts::UTS_RELEASE.as_bytes()] {
        output.extend_from_slice(field);
        output.push(0);
    }
    output
}
