//! Variable-length system records and the extended system query: process
//! lists from the scheduler registry, processor topology, per-CPU times.

extern crate alloc;

use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use super::exec_common::{caller, nt_time_of_boottime, process, report, system_affinity, threads_of};
use super::handle::PROCESS_QUERY_LIMITED_INFORMATION;
use super::records;
use super::status::{ACCESS_VIOLATION, INFO_LENGTH_MISMATCH, INVALID_CID, INVALID_PARAMETER, SUCCESS};
use super::system_process as list;
use super::system_query::{self as table, ExRecord, Record};
use super::system_records as rec;

/// The processor count every per-processor class answers for, the one the PEB
/// publishes (`elf_load::process_env::processor_count`). # C: O(1)
fn processors() -> u32 { elf_load::process_env::processor_count() }

fn write(info: u64, bytes: &[u8]) -> bool { bytes.is_empty() || uaccess::copy_to_user(info, bytes).is_ok() }

/// Produce one variable-length system record. # C: O(record)
pub fn variable(record: Record, info: u64, length: u32, ret_len: u64) -> u64 {
    let answer = |bytes: Vec<u8>, status: u64| {
        if !write(info, &bytes) { return ACCESS_VIOLATION; }
        report(ret_len, Some(bytes.len() as u32), status)
    };
    match record {
        Record::ProcessList | Record::ExtendedProcessList => {
            let (bytes, len, status) = list::encode_list(&processes(), record == Record::ExtendedProcessList, info, length);
            if !write(info, &bytes) { return ACCESS_VIOLATION; }
            report(ret_len, Some(len), status)
        }
        Record::ProcessorPerformance => match rec::processor_performance(&super::system_query_exec::cpu_times(), length) {
            Ok(bytes) => answer(bytes, SUCCESS),
            Err((status, len)) => report(ret_len, Some(len), status),
        },
        Record::Interrupt => {
            let bytes = rec::interrupts(processors(), crng::fill);
            if (length as usize) < bytes.len() { return report(ret_len, Some(bytes.len() as u32), INFO_LENGTH_MISMATCH); }
            answer(bytes, SUCCESS)
        }
        Record::NumaProcessorMap => match rec::numa(system_affinity(), length) {
            Ok(bytes) => {
                // `SYSTEM_NUMA_INFORMATION` contains reserved bytes between
                // the node header and GROUP_AFFINITY. Windows leaves those
                // caller bytes untouched; copying a zero-filled record would
                // incorrectly erase them.
                if uaccess::copy_to_user(info, &bytes[..4]).is_err()
                    || (bytes.len() > 8 && uaccess::copy_to_user(info + 8, &bytes[8..]).is_err()) {
                    return ACCESS_VIOLATION;
                }
                report(ret_len, Some(bytes.len() as u32), SUCCESS)
            }
            Err((status, len)) => report(ret_len, Some(len), status),
        },
        Record::LogicalProcessor => {
            let bytes = rec::logical_processors(processors());
            if (length as usize) < bytes.len() { return report(ret_len, Some(bytes.len() as u32), INFO_LENGTH_MISMATCH); }
            answer(bytes, SUCCESS)
        }
        Record::IdleCycleTime => idle_cycle_times(info, length, ret_len),
        Record::FirmwareTable => firmware_table(info, length, ret_len),
        // The plain service names no query input, which the extended class requires.
        Record::CpuSet => INVALID_PARAMETER,
        Record::ProcessId => process_id(info, length, ret_len),
        Record::HandleList | Record::ExtendedHandleList => {
            let (bytes, len, status) = super::system_handles::encode(&handles(), record == Record::ExtendedHandleList, info, length);
            if !write(info, &bytes) { return ACCESS_VIOLATION; }
            report(ret_len, Some(len), status)
        }
        Record::ModuleList => module_list(info, length, ret_len),
        Record::ModuleListEx => module_list_ex(info, length, ret_len),
        Record::WineVersion => {
            let payload = rec::wine_version_payload();
            let fits = (length as usize).min(payload.len());
            if fits != 0 && !write(info, &payload[..fits]) { return ACCESS_VIOLATION; }
            let status = if (length as usize) < payload.len() { INFO_LENGTH_MISMATCH } else { SUCCESS };
            report(ret_len, Some(payload.len() as u32), status)
        }
        _ => INVALID_PARAMETER,
    }
}

/// `SystemModuleInformation`: the kernel image and every live loadable module
/// are projected from their owners into the NT fixed-record array.
/// # C: O(N modules)
fn module_list(info: u64, length: u32, ret_len: u64) -> u64 {
    let bytes = rec::module_list(&module_images());
    if (length as usize) < bytes.len() { return report(ret_len, Some(bytes.len() as u32), INFO_LENGTH_MISMATCH); }
    if !write(info, &bytes) { return ACCESS_VIOLATION; }
    report(ret_len, Some(bytes.len() as u32), SUCCESS)
}

/// `SystemModuleInformationEx`: extended records share the module projection
/// and terminate with a zero `NextOffset` record.
/// # C: O(N modules)
fn module_list_ex(info: u64, length: u32, ret_len: u64) -> u64 {
    let bytes = rec::module_list_ex(&module_images());
    if (length as usize) < bytes.len() { return report(ret_len, Some(bytes.len() as u32), INFO_LENGTH_MISMATCH); }
    if !write(info, &bytes) { return ACCESS_VIOLATION; }
    report(ret_len, Some(bytes.len() as u32), SUCCESS)
}

fn module_images() -> Vec<rec::ModuleImage> {
    let (start, end) = procfs::kcore::live::image_range();
    let mut out = alloc::vec![rec::ModuleImage {
        base: start,
        size: end.saturating_sub(start),
        name: b"\\SystemRoot\\system32\\ntoskrnl.exe".to_vec(),
    }];
    for module in modules::registry::snapshot() {
        if module.base == 0 || module.size == 0 { continue; }
        let mut name = b"\\SystemRoot\\system32\\drivers\\".to_vec();
        name.extend_from_slice(module.name.as_bytes());
        name.extend_from_slice(b".sys");
        out.push(rec::ModuleImage { base: module.base, size: module.size as u64, name });
    }
    out
}

/// Run one `NtQuerySystemInformationEx` call. # C: O(record)
pub fn run_ex(class: u32, query: u64, query_len: u32, info: u64, length: u32, ret_len: u64) -> u64 {
    if let Err(status) = caller() { return status; }
    let Some(record) = table::ex_class(class) else { return report(ret_len, Some(0), table::EX_DEFAULT_STATUS); };
    let word = |bytes: u32| -> Result<u64, u64> {
        rec::ex_query_word(query, query_len, bytes)?;
        let mut raw = [0u8; 8];
        uaccess::copy_from_user(&mut raw[..bytes as usize], query).map_err(|_| ACCESS_VIOLATION)?;
        Ok(u64::from_le_bytes(raw))
    };
    match record {
        ExRecord::IdleCycleTime => {
            let group = if query == 0 || query_len < 2 { 0 } else { match word(2) { Ok(group) => group as u16, Err(status) => return status } };
            if let Err(status) = rec::idle_cycle_query(query, query_len, group) { return status; }
            idle_cycle_times(info, length, ret_len)
        }
        ExRecord::LogicalProcessor => {
            let relation = match word(4) { Ok(relation) => relation as u32, Err(status) => return report(ret_len, Some(0), status) };
            let bytes = rec::logical_processors_ex(processors(), relation);
            let fits = bytes.len() <= length as usize;
            if fits && !write(info, &bytes) { return ACCESS_VIOLATION; }
            report(ret_len, Some(bytes.len() as u32), if fits { SUCCESS } else { INFO_LENGTH_MISMATCH })
        }
        ExRecord::CpuSet => {
            let handle = match word(8) { Ok(handle) => handle, Err(status) => return status };
            if let Some(status) = named_process(handle) { return status; }
            let bytes = rec::cpu_sets(processors());
            if let Err(status) = rec::ex_fits(bytes.len() as u32, length) { return report(ret_len, Some(bytes.len() as u32), status); }
            if info == 0 { return ACCESS_VIOLATION; }
            if !write(info, &bytes) { return ACCESS_VIOLATION; }
            report(ret_len, Some(bytes.len() as u32), SUCCESS)
        }
        ExRecord::Architectures => {
            let handle = match word(8) { Ok(handle) => handle, Err(status) => return status };
            if let Some(status) = named_process(handle) { return status; }
            let native = if cfg!(target_arch = "aarch64") { rec::MACHINE_ARM64 } else { rec::MACHINE_AMD64 };
            let bytes = rec::architectures(native, if handle == 0 { 0 } else { native });
            if let Err(status) = rec::ex_fits(bytes.len() as u32, length) { return report(ret_len, Some(bytes.len() as u32), status); }
            if !write(info, &bytes) { return ACCESS_VIOLATION; }
            report(ret_len, Some(bytes.len() as u32), SUCCESS)
        }
    }
}

/// Admission of the optional process a query names; zero names none.
fn named_process(handle: u64) -> Option<u64> {
    if handle == 0 { return None; }
    let cur = caller().ok()?;
    process(cur, handle, PROCESS_QUERY_LIMITED_INFORMATION).err()
}

/// Idle time of every processor in cycles; group 0 is the only group.
fn idle_cycle_times(info: u64, length: u32, ret_len: u64) -> u64 {
    let bytes: Vec<u8> = super::system_query_exec::idle_cycles().iter().flat_map(|value| value.to_le_bytes()).collect();
    if let Err(status) = rec::ex_fits(bytes.len() as u32, length) { return report(ret_len, Some(bytes.len() as u32), status); }
    if !write(info, &bytes) { return ACCESS_VIOLATION; }
    report(ret_len, Some(bytes.len() as u32), SUCCESS)
}

/// Class 76: the request header is read from the caller's buffer; the raw
/// SMBIOS data comes from the firmware owner. # C: O(table)
fn firmware_table(info: u64, length: u32, ret_len: u64) -> u64 {
    use super::firmware_table as ft;
    let header = if length < ft::HEADER_BYTES { (0, 0) } else {
        match (uaccess::get_user_u32(info), uaccess::get_user_u32(info.wrapping_add(4))) {
            (Ok(provider), Ok(action)) => (provider, action),
            _ => return ACCESS_VIOLATION,
        }
    };
    let data = firmware::smbios::rsmb();
    let answer = ft::answer(length, header.0, header.1, data.as_deref());
    if let Some(size) = answer.table_length {
        if uaccess::put_user_u32(info.wrapping_add(ft::TABLE_LENGTH_OFFSET), size).is_err() { return ACCESS_VIOLATION; }
    }
    if let Some(table) = answer.table {
        if !write(info.wrapping_add(u64::from(ft::HEADER_BYTES)), &table) { return ACCESS_VIOLATION; }
    }
    report(ret_len, Some(answer.reported), answer.status)
}

/// Every handle of every NT process, in process then table order. # C: O(tasks + handles)
fn handles() -> Vec<super::system_handles::Handle> {
    let mut out = Vec::new();
    for task in sched::registry::snapshot() {
        let tgid = task.tgid.load(Ordering::Acquire);
        if task.tid != tgid || !task.is_nt_personality() { continue; }
        let owner = sched::nt_cid::process_id(&task.thread_group);
        for entry in task.thread_group.nt_handles().snapshot() {
            out.push(super::system_handles::Handle { owner, handle: entry.handle.raw(), access: entry.access,
                type_index: entry.object.kind().handle_type_index().unwrap_or(0) as u16,
                inherit: entry.flags & sched::nt_object::HANDLE_FLAG_INHERIT != 0,
                protect: entry.flags & sched::nt_object::HANDLE_FLAG_PROTECT_FROM_CLOSE != 0 });
        }
    }
    out
}

/// Every NT process the registry holds, leaders only. # C: O(tasks)
fn processes() -> Vec<list::Process> {
    let mut out = Vec::new();
    for task in sched::registry::snapshot() {
        let tgid = task.tgid.load(Ordering::Acquire);
        if task.tid != tgid || !task.is_nt_personality() { continue; }
        let config = task.thread_group.nt_sched_config();
        let (user, system) = task.thread_group.cpu_sample();
        let name = task.exe_path().map(|path| path.encode_utf16().collect::<Vec<u16>>()).unwrap_or_default();
        let vm = task.clone_mm().map(|mm| crate::nt_process_vm_counters::encode(&mm.accounting_snapshot())).unwrap_or([0u8; 96]);
        let mut io = records::Io::default();
        let threads = threads_of(&task).iter().filter_map(|member| {
            io.reads += member.io_syscr.load(Ordering::Relaxed);
            io.writes += member.io_syscw.load(Ordering::Relaxed);
            io.read_bytes += member.io_rchar.load(Ordering::Relaxed);
            io.write_bytes += member.io_wchar.load(Ordering::Relaxed);
            // A system thread is not listed among the process's threads (`31n§2`).
            if member.nt_native_thread.lock().system_thread() || member.nt_teb() == 0 { return None; }
            let nt = member.nt_sched_snapshot();
            let state = match member.state() {
                sched::TaskState::Zombie => list::THREAD_STATE_TERMINATED,
                sched::TaskState::Runnable | sched::TaskState::Waking => list::THREAD_STATE_RUNNING,
                _ => list::THREAD_STATE_WAITING,
            };
            Some(list::Thread {
                kernel: records::ticks_100ns(member.stime_ns.load(Ordering::Relaxed)),
                user: records::ticks_100ns(member.utime_ns.load(Ordering::Relaxed)),
                create: nt_time_of_boottime(member.start_boottime_ns), tid: u64::from(sched::nt_cid::thread_id(member)),
                priority: member.nt_current_priority() as u32, base_priority: nt.base_priority as u32, state,
                start: member.nt_start_address(), teb: member.nt_teb(),
            })
        }).collect();
        out.push(list::Process {
            create: nt_time_of_boottime(task.start_boottime_ns), user: records::ticks_100ns(user),
            kernel: records::ticks_100ns(system), base_priority: config.base_priority as u32, pid: u64::from(sched::nt_cid::process_id(&task.thread_group)),
            parent: super::exec_common::parent_id(&task) as u64,
            handles: task.thread_group.nt_handles().live_handle_count(), session: records::SESSION_ID,
            vm, io: records::io_counters(io), name: list::file_part(&name).to_vec(), threads,
        });
    }
    out
}

/// `SystemProcessIdInformation`: the image path of one process id into the
/// caller's string buffer. # C: O(path)
fn process_id(info: u64, length: u32, ret_len: u64) -> u64 {
    if info == 0 && length != 0 { return ACCESS_VIOLATION; }
    if ret_len != 0 && uaccess::put_user_u32(ret_len, list::PROCESS_ID_BYTES).is_err() { return ACCESS_VIOLATION; }
    let read = |at: u64| uaccess::get_user_u64(info + at).ok();
    let (pid, header, buffer) = if length >= list::PROCESS_ID_BYTES {
        match (read(0), read(8), read(16)) { (Some(a), Some(b), Some(c)) => (a, b, c), _ => return ACCESS_VIOLATION }
    } else { (0, 0, 0) };
    if let Err(status) = list::process_id_request(length, header as u16, pid) { return status; }
    let Some(task) = sched::nt_cid::lookup_process(pid as u32).and_then(|group| group.leader_task())
        .filter(|task| task.is_nt_personality()) else { return INVALID_CID; };
    let path = task.exe_path().and_then(|raw| crate::nt_path::render_windows_path(&raw)).unwrap_or_default();
    let mut text = alloc::string::String::from("\\??\\");
    text.push_str(&path);
    let bytes = records::utf16_bytes(&text);
    let (maximum, fit) = list::process_id_fit(bytes.len() as u32, (header >> 16) as u16);
    let header_at = info + 8;
    if uaccess::copy_to_user(header_at + 2, &maximum.to_le_bytes()).is_err() { return ACCESS_VIOLATION; }
    if let Err(status) = fit { return status; }
    let mut out = bytes.clone();
    out.extend_from_slice(&[0, 0]);
    if uaccess::copy_to_user(header_at, &(bytes.len() as u16).to_le_bytes()).is_err() { return ACCESS_VIOLATION; }
    if buffer == 0 || !write(buffer, &out) { return ACCESS_VIOLATION; }
    SUCCESS
}
