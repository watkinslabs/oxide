// `[PL]` present-latency trace points (`debug-present-lat`): one line per
// KMS commit, flip event queued and flip event read, tagged with the caller.

/// Emit `tag` for the current task while the trace window is open. # C: O(1)
pub fn mark(tag: &[u8], a: u64, b: u64) {
    if klog::latwin::active().is_none() { return; }
    let comm = sched::live::current().map(|t| t.comm_bytes()).unwrap_or([0; 16]);
    klog::latwin::emit(tag, &comm, a, b);
}
