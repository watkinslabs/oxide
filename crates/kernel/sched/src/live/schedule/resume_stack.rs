// Resume-stack admission for the incoming task of a switch (KI-2000).
//
// The register switch pops `next`'s return address from its saved stack
// pointer. When that pointer lies in a kernel-stack slot whose stack was freed,
// the pop takes a `#PF` with no stack to push the exception frame on, and the
// CPU reports only a `#DF` at the switch's `ret` — naming neither task. This
// check runs first and names both, with the stack state of `next`.

use core::sync::atomic::Ordering;

use crate::Task;
use crate::kstack::{classify, describe_fault};

/// Halt, naming both tasks, rather than resume `next` on a freed kernel stack.
/// # C: O(1) — slot arithmetic and one atomic load on the healthy path
/// # Ctx: schedule round, rq lock held, preempt-off, IRQs off
/// # Lk: none taken
#[inline]
pub(super) fn check(prev: &Task, next: &Task, sp: u64, cpu: u32) {
    let found = describe_fault(sp);
    if classify::resumable(found) { return; }
    report(prev, next, sp, cpu, found.map_or(0, |(_, span)| span.slot as u64));
    hal::kassert!(false, "schedule: incoming task resumes on a freed kernel stack");
}

#[cold]
fn report(prev: &Task, next: &Task, sp: u64, cpu: u32, slot: u64) {
    klog::write_raw(b"[SCHED] BUG: resume on freed kernel stack: next tid=");
    klog::write_dec_u64(next.tid as u64);
    klog::write_raw(b" state=");          klog::write_dec_u64(next.state() as u64);
    klog::write_raw(b" sp=");             klog::write_hex_u64(sp);
    klog::write_raw(b" slot=");           klog::write_dec_u64(slot);
    klog::write_raw(b" kernel_stack=");   klog::write_hex_u64(next.kernel_stack.load(Ordering::Acquire) as u64);
    klog::write_raw(b" entry_top=");      klog::write_hex_u64(next.entry_top.load(Ordering::Acquire) as u64);
    klog::write_raw(b" on_wake_list=");   klog::write_dec_u64(next.on_wake_list.load(Ordering::Acquire) as u64);
    klog::write_raw(b" prev tid=");       klog::write_dec_u64(prev.tid as u64);
    klog::write_raw(b" prev state=");     klog::write_dec_u64(prev.state() as u64);
    klog::write_raw(b" cpu=");            klog::write_dec_u64(cpu as u64);
    klog::write_raw(b"\n");
}
