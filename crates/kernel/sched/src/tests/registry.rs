// B1429: BTreeMap-backed tid/vpid registry — correctness at the point-lookup
// boundary the hint cache introduces, plus scale + concurrency coverage the
// old flat Vec never needed to prove (a Vec scan is trivially "consistent",
// it just never disagrees with itself; the vpid_hint accelerator can only
// ever be a hint, so these tests exist to pin that it never lies).

use super::common::registry_test_lock;
use crate::task::{SchedClass, Task};
use alloc::sync::Arc;
use alloc::vec::Vec as AVec;
use core::sync::atomic::Ordering;
use std::sync::Barrier;
use std::vec::Vec;

fn leader(tid: u32, vpid: u32) -> Arc<Task> {
    let t = Arc::new(Task::new(tid, "leader", SchedClass::Normal { weight: 1024 }));
    t.security.vtgid.store(vpid, Ordering::Release);
    t.security.vtid.store(vpid, Ordering::Release);
    t
}

/// A non-leader thread: its `tgid` names the leader, which is what makes the
/// process number resolvable from the group rather than from the thread.
fn member(tid: u32, leader_tid: u32, vpid: u32, vtid: u32) -> Arc<Task> {
    let t = Arc::new(Task::new(tid, "member", SchedClass::Normal { weight: 1024 }));
    t.tgid.store(leader_tid, Ordering::Release);
    t.security.vtgid.store(vpid, Ordering::Release);
    t.security.vtid.store(vtid, Ordering::Release);
    t
}

#[test]
fn mm_index_tracks_shared_mm_and_exec_replacement() {
    let _g = registry_test_lock();
    crate::registry::clear_for_tests();
    let old = vmm::AddressSpace::new(0).expect("old address space");
    let new = vmm::AddressSpace::new(0).expect("new address space");
    let first = Arc::new(Task::new_user(0x1918, "mm-first",
        SchedClass::Normal { weight: 1024 }, Arc::clone(&old)));
    let second = Arc::new(Task::new_user(0x1919, "mm-second",
        SchedClass::Normal { weight: 1024 }, Arc::clone(&old)));
    crate::registry::insert(&first);
    crate::registry::insert(&second);

    let before = crate::registry::mm_sharers(&old);
    assert_eq!(before.len(), 2, "CLONE_VM peers share one bounded mm bucket");
    assert!(before.iter().any(|task| Arc::ptr_eq(task, &first)));
    assert!(before.iter().any(|task| Arc::ptr_eq(task, &second)));

    // SAFETY: hosted test is this task's sole scheduler mutator.
    unsafe { second.replace_mm(Some(Arc::clone(&new))); }
    let old_after = crate::registry::mm_sharers(&old);
    assert_eq!(old_after.len(), 1, "stale old-mm bucket entries are revalidated");
    assert!(Arc::ptr_eq(&old_after[0], &first));
    let new_after = crate::registry::mm_sharers(&new);
    assert_eq!(new_after.len(), 1, "replacement publishes the new bucket before swapping");
    assert!(Arc::ptr_eq(&new_after[0], &second));
    crate::registry::clear_for_tests();
}

#[test]
fn syscall_tracepoint_registration_stamps_live_and_new_tasks() {
    let _g = registry_test_lock();
    crate::registry::clear_for_tests();
    crate::syscall_work::set_tracepoint_active(false);

    let existing = Arc::new(Task::new(0x1867, "trace-existing",
        SchedClass::Normal { weight: 1024 }));
    crate::registry::insert(&existing);
    assert!(!crate::syscall_work::tracepoint_pending(Some(&existing)));

    crate::syscall_work::set_tracepoint_active(true);
    assert!(crate::syscall_work::tracepoint_active());
    assert!(crate::syscall_work::tracepoint_pending(Some(&existing)),
        "registration stamps every task already under tasklist ownership");

    let newcomer = Arc::new(Task::new(0x1868, "trace-new",
        SchedClass::Normal { weight: 1024 }));
    assert!(!crate::syscall_work::tracepoint_pending(Some(&newcomer)),
        "an unpublished task cannot enter a syscall");
    crate::registry::insert(&newcomer);
    assert!(crate::syscall_work::tracepoint_pending(Some(&newcomer)),
        "registry publication reconciles the current registration state");

    crate::syscall_work::set_tracepoint_active(false);
    assert!(!crate::syscall_work::tracepoint_pending(Some(&existing)));
    assert!(!crate::syscall_work::tracepoint_pending(Some(&newcomer)));
    crate::registry::clear_for_tests();
}

#[test]
fn lookup_present_absent_and_dead_weak_tid() {
    let _g = registry_test_lock();
    crate::registry::clear_for_tests();
    let present = Arc::new(Task::new(1, "p", SchedClass::Normal { weight: 1024 }));
    crate::registry::insert(&present);
    assert!(Arc::ptr_eq(&present, &crate::registry::lookup(1).unwrap()));
    assert!(crate::registry::lookup(2).is_none(), "never-inserted tid must miss");
    {
        let dead = Arc::new(Task::new(3, "d", SchedClass::Normal { weight: 1024 }));
        crate::registry::insert(&dead);
    } // last Arc drops here — Weak decays
    assert!(crate::registry::lookup(3).is_none(), "decayed Weak must miss, not dangle");
}

#[test]
fn lookup_by_vpid_present_absent_and_dead_weak() {
    let _g = registry_test_lock();
    crate::registry::clear_for_tests();
    let l = leader(10, 500);
    crate::registry::insert(&l);
    assert!(Arc::ptr_eq(&l, &crate::registry::lookup_by_vpid(500).unwrap()));
    assert!(crate::registry::lookup_by_vpid(999).is_none(), "never-registered vpid must miss");
    {
        let dying = leader(11, 600);
        crate::registry::insert(&dying);
        assert!(crate::registry::lookup_by_vpid(600).is_some());
    } // dying drops — the vpid_hint entry now points at a decayed Weak
    assert!(crate::registry::lookup_by_vpid(600).is_none(),
        "a hint pointing at a decayed Weak must fall through to the authoritative scan and miss, not upgrade a dangling entry");
}

#[test]
fn namespace_pid_index_tracks_every_mapping_and_reap() {
    use namespace_identity::{allocate, initial, NamespaceKind};
    let _g = registry_test_lock();
    crate::registry::clear_for_tests();
    let root = initial(NamespaceKind::Pid);
    let inner = allocate(NamespaceKind::Pid, initial(NamespaceKind::User), Some(root.clone())).unwrap();
    let sibling = allocate(NamespaceKind::Pid, initial(NamespaceKind::User), Some(root.clone())).unwrap();
    let task = Arc::new(Task::new_user(0x1841, "pid-index",
        SchedClass::Normal { weight: 1024 }, vmm::AddressSpace::new(0).unwrap()));
    assert!(task.replace_namespace(inner.clone()).is_ok());
    task.alloc_pid_mappings(&[], true).unwrap();
    let inner_nr = task.pid.visible_tid(&inner).unwrap();
    let root_nr = task.pid.visible_tid(&root).unwrap();
    crate::registry::insert(&task);

    assert!(Arc::ptr_eq(&task, &crate::registry::lookup_in_namespace(&inner, inner_nr).unwrap()));
    assert!(Arc::ptr_eq(&task, &crate::registry::lookup_in_namespace(&root, root_nr).unwrap()));
    assert!(crate::registry::lookup_in_namespace(&sibling, inner_nr).is_none(),
        "a sibling namespace must not resolve another namespace's same numeric pid");

    crate::registry::mark_reaped(&task);
    assert!(crate::registry::lookup_in_namespace(&inner, inner_nr).is_none());
    assert!(crate::registry::lookup_in_namespace(&root, root_nr).is_none());
}

#[test]
fn insert_and_removal_keep_tid_and_vpid_resolution_consistent() {
    let _g = registry_test_lock();
    crate::registry::clear_for_tests();
    let l = leader(20, 700);
    crate::registry::insert(&l);
    let m = member(21, 20, 700, 721);
    crate::registry::insert(&m);

    // Leader always wins over a member, regardless of insertion order.
    let got = crate::registry::lookup_by_vpid(700).unwrap();
    assert_eq!(got.tid, 20, "hint must prefer the thread-group leader");

    // Reaping the leader must remove it from BOTH tid lookup and vpid
    // resolution, and vpid resolution must fall back to the live member —
    // never return the reaped leader, never return nothing while a live
    // member remains.
    crate::registry::mark_reaped(&l);
    assert!(crate::registry::lookup(20).is_none(), "reaped leader must be gone from tid lookup");
    let fallback = crate::registry::lookup_by_vpid(700).unwrap();
    assert_eq!(fallback.tid, 21, "vpid resolution must fall back to the surviving member");

    // Reaping the last member must make the vpid fully unresolvable.
    crate::registry::mark_reaped(&m);
    assert!(crate::registry::lookup_by_vpid(700).is_none());
    assert!(crate::registry::lookup(21).is_none());
}

#[test]
fn hint_never_demotes_a_live_leader_to_a_later_member() {
    let _g = registry_test_lock();
    crate::registry::clear_for_tests();
    // Member inserted BEFORE its leader (fork/exec ordering isn't guaranteed
    // to be leader-first in every caller) — the hint must still end up
    // pointing at the leader once it registers, and a later member insert
    // must not overwrite a live leader hint.
    let m = member(31, 30, 800, 831);
    crate::registry::insert(&m);
    assert_eq!(crate::registry::lookup_by_vpid(800).unwrap().tid, 31,
        "with no leader yet registered, the sole member is the correct answer");
    let l = leader(30, 800);
    crate::registry::insert(&l);
    assert_eq!(crate::registry::lookup_by_vpid(800).unwrap().tid, 30,
        "leader insert must claim the hint from an existing member");
    let m2 = member(32, 30, 800, 832);
    crate::registry::insert(&m2);
    assert_eq!(crate::registry::lookup_by_vpid(800).unwrap().tid, 30,
        "a second member insert must not demote the live leader hint");
}

#[test]
fn scale_thousands_of_entries_resolve_correctly() {
    let _g = registry_test_lock();
    crate::registry::clear_for_tests();
    const N: u32 = 5_000;
    let mut kept: AVec<Arc<Task>> = AVec::with_capacity(N as usize);
    for i in 0..N {
        let tid = 100_000 + i;
        let vpid = 1_000 + i;
        let t = leader(tid, vpid);
        crate::registry::insert(&t);
        kept.push(t);
    }
    assert_eq!(crate::registry::live_tids().len(), N as usize);

    // Spot-check first, middle, last, and a handful scattered through the
    // range — a linear-scan regression would still pass a "first" probe fast
    // and a "last" probe slow; checking all corners exercises both ends of
    // the map.
    for &i in &[0u32, 1, N / 2, N - 2, N - 1] {
        let tid = 100_000 + i;
        let vpid = 1_000 + i;
        let got = crate::registry::lookup(tid).expect("tid must resolve");
        assert_eq!(got.tid, tid);
        let got_v = crate::registry::lookup_by_vpid(vpid).expect("vpid must resolve");
        assert_eq!(got_v.tid, tid);
        let ns = namespace_identity::initial(namespace_identity::NamespaceKind::Pid);
        let exact = crate::registry::lookup_in_namespace(&ns, vpid).expect("namespace pid must resolve");
        assert_eq!(exact.tid, tid);
    }
    assert!(crate::registry::lookup(100_000 + N).is_none(), "one past the inserted range must miss");
    assert!(crate::registry::lookup_by_vpid(1_000 + N).is_none());

    let ns = namespace_identity::initial(namespace_identity::NamespaceKind::Pid);
    let miss_start = std::time::Instant::now();
    for i in 0..N {
        assert!(crate::registry::lookup_in_namespace(&ns, 20_000 + i).is_none());
    }
    assert!(miss_start.elapsed().as_millis() < 250,
        "{} namespace PID misses against {} tasks took {:?} — lookup must use the namespace index",
        N, N, miss_start.elapsed());

    // Coarse cost-shape guard: an O(N) linear scan pays for the full 5,000
    // entries on every one of these 5,000 lookups (25M comparisons); a
    // BTreeMap pays ~13 comparisons each (~65K total). Generous bound (this
    // is a correctness suite, not a benchmark) — regressing to a linear scan
    // here would blow through it by orders of magnitude, not by a hair.
    let start = std::time::Instant::now();
    for i in 0..N {
        let tid = 100_000 + i;
        assert!(crate::registry::lookup(tid).is_some());
    }
    let elapsed = start.elapsed();
    assert!(elapsed.as_secs() < 5,
        "{} point lookups against {} entries took {:?} — looks like an O(N) regression",
        N, N, elapsed);
}

#[test]
fn concurrent_insert_and_lookup_from_multiple_threads() {
    let _g = registry_test_lock();
    crate::registry::clear_for_tests();
    const THREADS: u32 = 8;
    const PER_THREAD: u32 = 200;
    let start = Arc::new(Barrier::new(THREADS as usize));
    let mut joins = Vec::new();
    for w in 0..THREADS {
        let start = Arc::clone(&start);
        joins.push(std::thread::spawn(move || {
            start.wait();
            // Keep the Arcs alive for the duration of this closure so the
            // Weak entries this thread inserts stay live while every thread
            // (including this one) concurrently looks tids up.
            let mut owned: AVec<Arc<Task>> = AVec::with_capacity(PER_THREAD as usize);
            for i in 0..PER_THREAD {
                let tid = w * 10_000 + i;
                let t = leader(tid, tid);
                crate::registry::insert(&t);
                owned.push(t);
            }
            // Look up every tid this thread just inserted — must all resolve
            // even while other threads are concurrently inserting/locking.
            for i in 0..PER_THREAD {
                let tid = w * 10_000 + i;
                assert!(crate::registry::lookup(tid).is_some(), "own insert must be visible");
            }
            owned
        }));
    }
    let mut all_owned: AVec<Arc<Task>> = AVec::new();
    for j in joins {
        all_owned.extend(j.join().expect("worker thread must not panic"));
    }
    assert_eq!(all_owned.len(), (THREADS * PER_THREAD) as usize);
    for owned in &all_owned {
        assert!(crate::registry::lookup(owned.tid).is_some(),
            "every concurrently-inserted tid must be visible after all threads join");
        assert!(crate::registry::lookup_by_vpid(owned.tid).is_some());
    }
}

#[test]
fn thread_group_reaches_every_thread_including_unnumbered_ones() {
    // The reporting view (`thread_entries`) drops a thread the reader's pid
    // namespace cannot name. A caller applying state to the whole process —
    // Landlock's cross-thread enforcement — must not, or one thread would
    // silently stay outside the policy the other threads just entered.
    let _g = registry_test_lock();
    crate::registry::clear_for_tests();
    let l = leader(100, 100);
    let m1 = member(101, 100, 100, 101);
    // vtid 0 = numbered by no namespace the reader can see.
    let m2 = member(102, 100, 100, 0);
    // A thread of a different process must not be swept in.
    let other = leader(200, 200);
    for t in [&l, &m1, &m2, &other] { crate::registry::insert(t); }

    let mut tids: AVec<u32> = crate::registry::thread_group(100)
        .iter().map(|t| t.tid).collect();
    tids.sort_unstable();
    assert_eq!(&tids[..], &[100, 101, 102]);

    // The reporting view omits the unnumbered thread, which is why the two
    // are separate functions.
    let reported: AVec<u32> = crate::registry::thread_entries(100)
        .into_iter().map(|(_, real)| real).collect();
    assert!(!reported.contains(&102));

    assert_eq!(crate::registry::thread_group(200).len(), 1);
    assert!(crate::registry::thread_group(999).is_empty());
}

#[test]
fn thread_group_drops_a_thread_that_has_exited() {
    // A dead thread must not receive policy: the registry holds weak refs, so
    // the sweep has to skip one whose task is gone.
    let _g = registry_test_lock();
    crate::registry::clear_for_tests();
    let l = leader(300, 300);
    crate::registry::insert(&l);
    {
        let m = member(301, 300, 300, 301);
        crate::registry::insert(&m);
        assert_eq!(crate::registry::thread_group(300).len(), 2);
    }
    assert_eq!(crate::registry::thread_group(300).len(), 1);
}

/// A task on its way out is refused a cgroup migration, and the fact lives on
/// the task rather than in a table beside it.
///
/// The reference tests `PF_EXITING` on the task. A side map keyed by tid used
/// to answer this here, and it retained an entry for a LIVE task — so the
/// service manager could not move its own pid into its own cgroup and froze at
/// boot with `Failed to create /init.scope control group: No such process`.
/// Two records of one fact can disagree; one cannot.
#[test]
fn the_exiting_flag_lives_on_the_task_and_starts_clear() {
    use core::sync::atomic::Ordering;
    let t = crate::task::Task::new(4242, "exiting", crate::task::SchedClass::Normal { weight: 1024 });
    assert!(!t.exiting.load(Ordering::Acquire), "a fresh task is not exiting");
    assert!(!t.reaped.load(Ordering::Acquire));
    t.exiting.store(true, Ordering::Release);
    assert!(t.exiting.load(Ordering::Acquire), "the flag is the task's own state");
}

/// A `cgroup.procs` write naming a task that is leaving succeeds and moves
/// nothing — it does not report ESRCH.
///
/// The reference decides this in `cgroup_migrate_add_task`, which returns
/// without acting when `PF_EXITING` is set, and the part that can fail
/// (`cgroup_procs_write_start`) rejects only a pid that resolves to nothing or
/// a kthread pinned by `PF_NO_SETAFFINITY`. Turning "this task is leaving" into
/// an error made the service manager fail to create its own scope and freeze at
/// boot.
#[test]
fn a_migration_naming_an_exiting_task_is_skipped_not_refused() {
    use core::sync::atomic::Ordering;
    let _g = registry_test_lock();
    crate::registry::clear_for_tests();
    let l = leader(7000, 7000);
    crate::registry::insert(&l);
    l.exiting.store(true, Ordering::Release);

    const DEST: u64 = 0;
    match crate::cgroup::migrate_hook(7000, DEST, false) {
        Ok(src) => assert_eq!(src, DEST, "nothing moved, so source is the destination"),
        Err(e) => panic!("an exiting task must be skipped, not refused: {e:?}"),
    }
}

/// A pid that resolves to nothing is still ESRCH — the one failure the
/// reference does report from this path.
#[test]
fn a_migration_naming_an_unknown_pid_is_still_esrch() {
    let _g = registry_test_lock();
    crate::registry::clear_for_tests();
    assert!(crate::cgroup::migrate_hook(65123, 0, false).is_err(),
        "an unresolvable pid is ESRCH, as the reference reports it");
}

#[test]
fn signed_pid_lookup_rejects_negative_values_before_registry_resolution() {
    let _g = registry_test_lock();
    crate::registry::clear_for_tests();
    assert!(crate::registry::resolve_user_pid_signed(-1).is_none());
    let t = leader(7123, 7123);
    crate::registry::insert(&t);
    assert_eq!(crate::registry::resolve_user_pid_signed(7123).map(|t| t.tid), Some(7123));
}
