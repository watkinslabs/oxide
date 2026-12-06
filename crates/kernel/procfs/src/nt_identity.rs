// `/proc/<pid>/nt` (KI-1867): the task's personality, its NT client ids
// (`sched::nt_cid`, `31f§4`) and the kernel build identity. Read-only and
// world-readable like `status`; a Linux task reports zero ids. Ungated so the
// rendering is hosted-testable; `live/pid_files.rs` only wires the inode.

use alloc::vec::Vec;

/// One task's identity as the file reports it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NtIdentity { pub nt: bool, pub process_id: u32, pub thread_id: u32 }

/// Identity of `task`; ids are read only for an NT task. # C: O(log N_tasks)
pub fn of_task(task: &sched::Task) -> NtIdentity {
    if !task.is_nt_personality() { return NtIdentity { nt: false, process_id: 0, thread_id: 0 }; }
    NtIdentity { nt: true, process_id: sched::nt_cid::process_id(&task.thread_group), thread_id: sched::nt_cid::thread_id(task) }
}

/// The file body: `Key:\tvalue` lines, as `status`. # C: O(1)
pub fn render(id: NtIdentity) -> Vec<u8> {
    let mut out = Vec::new();
    line(&mut out, b"Personality", if id.nt { b"nt" } else { b"linux" });
    line(&mut out, b"NtProcessId", dec(id.process_id).as_bytes());
    line(&mut out, b"NtThreadId", dec(id.thread_id).as_bytes());
    line(&mut out, b"KernelRelease", syscall::uts::UTS_RELEASE.as_bytes());
    line(&mut out, b"KernelVersion", syscall::uts::UTS_VERSION.as_bytes());
    out
}

fn line(out: &mut Vec<u8>, key: &[u8], value: &[u8]) {
    out.extend_from_slice(key);
    out.extend_from_slice(b":\t");
    out.extend_from_slice(value);
    out.push(b'\n');
}

fn dec(n: u32) -> alloc::string::String { alloc::format!("{n}") }

#[cfg(test)]
#[path = "nt_identity/tests.rs"]
mod tests;
