//! Service routing: each information service reaches exactly one executor.

use syscall::nt::{NtCall, NtService};

use super::system_set::{self, Decision};

/// Route one information-class service; `None` for every other service.
/// # C: O(record)
pub fn dispatch(call: NtCall) -> Option<u64> {
    let a = call.args;
    Some(match call.service {
        NtService::QueryInformationProcess => super::process_query_exec::run(a.a0, a.a1 as u32, a.a2, a.a3 as u32, a.a4),
        NtService::SetInformationProcess => super::process_set_exec::run(a.a0, a.a1 as u32, a.a2, a.a3 as u32),
        NtService::QueryInformationThread => super::thread_query_exec::run(a.a0, a.a1 as u32, a.a2, a.a3 as u32, a.a4),
        NtService::SetInformationThread => super::thread_set_exec::run(a.a0, a.a1 as u32, a.a2, a.a3 as u32),
        NtService::QuerySystemInformation => super::system_query_exec::run(a.a0 as u32, a.a1, a.a2 as u32, a.a3),
        NtService::NtQuerySystemInformationEx => super::system_list_exec::run_ex(a.a0 as u32, a.a1, a.a2 as u32, a.a3, a.a4 as u32, a.a5),
        NtService::NtSetSystemInformation => {
            if let Err(status) = super::exec_common::caller() { return Some(status); }
            match system_set::class(a.a0 as u32) { Decision::Accept(status) => status }
        }
        _ => return None,
    })
}
