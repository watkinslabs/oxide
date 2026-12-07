// `/proc/<pid>/io` body. The tgid file reports the whole process (every
// thread, exited ones included); `/proc/<pid>/task/<tid>/io` reports the one
// thread. Ungated: the inodes that call it are kernel-target-only.

use alloc::vec::Vec;
use core::fmt::Write;
use sched::thread_group::group_acct::IoAcct;

/// Which counters a `/proc` io file reports for `t`. # C: O(1)
pub fn io_for(t: &sched::Task, whole: bool) -> IoAcct {
    if whole { t.thread_group.group_acct().io_snapshot() } else { t.io_thread() }
}

/// # C: O(1)
pub fn render(a: &IoAcct) -> Vec<u8> {
    let mut s = alloc::string::String::with_capacity(160);
    let _ = write!(s, "rchar: {}\nwchar: {}\nsyscr: {}\nsyscw: {}\nread_bytes: {}\nwrite_bytes: {}\ncancelled_write_bytes: {}\n",
        a.rchar, a.wchar, a.syscr, a.syscw, a.read_bytes, a.write_bytes, a.cancelled_write_bytes);
    s.into_bytes()
}

#[cfg(test)]
#[path = "tests/io_render.rs"]
mod tests;
