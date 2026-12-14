//! `/proc/<pid>/stat` fields read from their owners rather than printed as 0:
//! 10-13 faults, 20 num_threads, 23 vsize, 31-34 legacy sigsets, 35 wchan
//! flag, 38 exit_signal, 39 processor.

use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;
use sched::signum::Signum;
use sched::{SaHandler, SchedClass, Task, TaskState};
use hal::UserVirtAddr;
use vmm::{AddressSpace, VmaBacking, VmaFlags, VmaProt};

const HANDLER: u64 = 0x4000_1000;
/// A real-time signal, outside the 31-bit legacy view.
const RT_SIG: u32 = 41;
const REGION: u64 = 0x5000_0000;
const REGION_LEN: u64 = 0x4000;

fn f(tid: u32, whole: bool) -> Vec<String> {
    String::from_utf8(crate::pid_stat::body(tid, whole)).unwrap().split_whitespace().map(String::from).collect()
}

/// A user task: SIG_DFL everywhere (a kernel thread ignores every signal).
fn task(tid: u32) -> Arc<Task> {
    Arc::new(Task::new_user(tid, "stat", SchedClass::Normal { weight: 1024 }, AddressSpace::new(0).unwrap()))
}

#[test]
fn threads_faults_signals_and_exit_signal() {
    let _g = super::registry_guard();
    sched::registry::clear_for_tests();
    let leader = task(951);
    let thread = task(952);
    thread.tgid.store(leader.tid, Ordering::Release);
    sched::registry::insert(&leader);
    sched::registry::insert(&thread);
    leader.exit_signal.store(Signum::Sigchld as u8, Ordering::Release);
    sched::rusage_charge::fault(&leader, false);
    sched::rusage_charge::fault(&leader, false);
    sched::rusage_charge::fault(&leader, true);
    leader.rt_sigaction(Signum::Sigusr1 as usize, Some(SaHandler { handler: HANDLER, flags: 0, restorer: 0, mask: 0 })).unwrap();
    leader.rt_sigaction(Signum::Sigpipe as usize, Some(SaHandler { handler: 1, flags: 0, restorer: 0, mask: 0 })).unwrap();
    leader.sigmask.store(Signum::Sigint.bit() | sched::signum::bit_for(RT_SIG).unwrap(), Ordering::Release);
    leader.sigpending.fetch_or(Signum::Sighup.bit(), Ordering::Release);
    leader.cpu.store(3, Ordering::Release);
    let w = f(leader.tid, true);
    assert_eq!(w.len(), 52);
    assert_eq!((w[9].as_str(), w[11].as_str()), ("2", "1"), "min/maj faults");
    assert_eq!(w[19], "2", "num_threads");
    assert_eq!(w[30], Signum::Sighup.bit().to_string(), "pending");
    assert_eq!(w[31], Signum::Sigint.bit().to_string(), "blocked, legacy 31-bit view");
    assert_eq!(w[32], Signum::Sigpipe.bit().to_string(), "ignored");
    assert_eq!(w[33], Signum::Sigusr1.bit().to_string(), "caught");
    assert_eq!(w[37], (Signum::Sigchld as u8).to_string(), "leader exit_signal");
    assert_eq!(w[38], "3", "processor");
    assert_eq!(w[34], "0", "two threads: no whole-process wchan");
    let t = f(thread.tid, false);
    assert_eq!(t[37], "-1", "a CLONE_THREAD member has no exit signal");
    thread.set_state(TaskState::Stopped);
    assert_eq!(f(thread.tid, false)[34], "1", "a blocked thread reports a wchan");
    sched::registry::clear_for_tests();
}

#[test]
fn fragmented_memory_counts_extents_and_preserves_residency() {
    let t = task(954);
    let mm = t.clone_mm().unwrap();
    let page = hal::PAGE_SIZE_BYTES as u64;
    let groups = 256;
    for i in 0..groups * 4 {
        let (prot, flags) = match i % 4 {
            0 => (VmaProt::READ | VmaProt::EXEC, VmaFlags::PRIVATE),
            1 => (VmaProt::READ | VmaProt::WRITE, VmaFlags::PRIVATE),
            2 => (VmaProt::READ | VmaProt::WRITE, VmaFlags::PRIVATE | VmaFlags::GROWSDOWN),
            _ => (VmaProt::READ, VmaFlags::PRIVATE),
        };
        let addr = UserVirtAddr::new(REGION + i * 2 * page).unwrap();
        mm.mmap(Some(addr), page as usize, prot, flags | VmaFlags::ANONYMOUS, VmaBacking::Anonymous, true).unwrap();
    }
    let m = crate::pid_mem::mem_status(&t).unwrap();
    assert_eq!(m.total_vm_bytes, groups * 4 * page);
    assert_eq!(m.exec_vm_bytes, groups * page);
    assert_eq!(m.data_vm_bytes, groups * page);
    assert_eq!(m.stack_vm_bytes, groups * page);
    assert_eq!(m.rss_pages(), 0);
}

#[test]
fn vsize_is_the_mapped_extent() {
    let _g = super::registry_guard();
    sched::registry::clear_for_tests();
    let mm = AddressSpace::new(0).unwrap();
    mm.mmap(Some(UserVirtAddr::new(REGION).unwrap()), REGION_LEN as usize, VmaProt::READ | VmaProt::WRITE,
            VmaFlags::PRIVATE | VmaFlags::ANONYMOUS, VmaBacking::Anonymous, true).unwrap();
    let t = Arc::new(Task::new_user(953, "vm", SchedClass::Normal { weight: 1024 }, mm));
    sched::registry::insert(&t);
    let w = f(t.tid, true);
    assert_eq!(w[22], REGION_LEN.to_string(), "vsize");
    assert_eq!(w[23], "0", "nothing faulted in");
    sched::registry::clear_for_tests();
}
