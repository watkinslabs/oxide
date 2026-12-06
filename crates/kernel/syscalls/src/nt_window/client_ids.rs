//! User-boundary translation between NT client ids (`sched::nt_cid`,
//! `31f§4`) and the kernel tid/tgid keys the GUI state is indexed by.

/// Key no task carries: an id naming no live thread matches nothing.
pub(crate) const NO_THREAD: u64 = u64::MAX;

/// Kernel tid key of a caller-supplied NT thread id; 0 stays 0 ("any" /
/// "current" per service); an id naming no thread maps to `NO_THREAD`.
/// # C: O(1)
pub(crate) fn kernel_tid(id: u64) -> u64 {
    if id == 0 { return 0; }
    u32::try_from(id).ok().and_then(sched::nt_cid::tid_of).map_or(NO_THREAD, u64::from)
}

/// Kernel tgid key of a caller-supplied NT process id; 0 stays 0; an id
/// naming no process maps to `NO_THREAD`. # C: O(1)
pub(crate) fn kernel_tgid(id: u64) -> u64 {
    if id == 0 { return 0; }
    u32::try_from(id).ok().and_then(sched::nt_cid::tgid_of).map_or(NO_THREAD, u64::from)
}

/// NT thread id the caller sees for kernel tid key `tid`; 0 for none.
/// # C: O(log N_tasks)
pub(crate) fn client_tid(tid: u64) -> u64 {
    u32::try_from(tid).map_or(0, |tid| u64::from(sched::nt_cid::thread_id_of_tid(tid)))
}
