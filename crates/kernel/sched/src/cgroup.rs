// cgroup v2 cpu.max bandwidth scanner (`26`,`13§3`). Runs from the
// periodic kthread tick (NOT under the runqueue lock — freeze/unfreeze
// take that lock, so inline charging from update_curr would deadlock).
// Reuses the F319 freeze mechanism: a cgroup over its quota this period
// has every member frozen until the next period refill unthrottles it.
//
// The cpu cgroup controller (CFS bandwidth) lives in `sched` — the
// scheduler owns cpu.max enforcement, reading quota groups from the leaf
// `cgroup` crate (sched->cgroup, no cycle). Linux: kernel/sched cfs_bandwidth.


use core::sync::atomic::Ordering;

use crate::{Task, TaskState};

fn scheduler_group(cgid: u64) -> alloc::sync::Arc<crate::task_group::TaskGroup> {
    if cgid == cgroup::ROOT_CGROUP { return crate::task_group::root(); }
    if let Some(group) = crate::task_group::lookup(cgid) {
        group.wait_online();
        return group;
    }
    let parent_id = cgroup::node_parent(cgid)
        .expect("live cgroup lacks scheduler parent");
    let parent = scheduler_group(parent_id);
    let shares = cgroup::cpu_weight_to_cfs(cgroup::cpu_weight(cgid));
    let (group, _) = crate::task_group::register(cgid, &parent, shares);
    if group.claim_online() {
        crate::live::runqueue::online_group(&group);
        group.finish_online();
    } else { group.wait_online(); }
    group
}

pub(crate) fn sync_task_group(task: &Task) {
    let group = scheduler_group(cgroup::cgroup_of(task.tid as u64));
    drop(task.sched.replace_group(crate::task_group::GroupHold::acquire(group.id())));
}

fn release_group(cgid: u64) {
    let _ = crate::task_group::unregister(cgid);
}

/// Serialize canonical membership against fork, migration, and task exit.
/// # C: O(body + contention)
/// # Sleeps: yes, in process context while another writer owns the transaction
pub fn with_group_writer<R>(body: impl FnOnce() -> R) -> R {
    cgroup::with_fork_writer(body)
}

/// Commit one unpublished task's canonical membership while fork, migration,
/// and exit are mutually excluded. # C: O(threads)
pub fn commit_new_task(cgid: Option<u64>, child_tid: u64, parent_tid: u64,
    thread: bool) -> vfs::KResult<()> {
    with_group_writer(|| {
        if thread {
            cgroup::charge_thread(parent_tid, child_tid);
            Ok(())
        } else if let Some(cgid) = cgid {
            cgroup::attach_tid_into(cgid, child_tid)
        } else {
            cgroup::inherit(child_tid, parent_tid);
            Ok(())
        }
    })
}

/// Give an NT-native task canonical membership before registry publication.
/// POSIX clone has already committed membership and remains unchanged. # C: O(log n)
pub(crate) fn commit_untracked_nt_task(task: &Task) {
    if !task.is_nt_personality() || cgroup::contains_task(task.tid as u64) { return; }
    let tgid = task.tgid.load(CgOrd::Acquire) as u64;
    let (parent, thread) = if tgid == task.tid as u64 {
        (task.parent_tid.load(CgOrd::Acquire) as u64, false)
    } else { (tgid, true) };
    let result = commit_new_task(None, task.tid as u64, parent, thread);
    debug_assert!(result.is_ok());
}


/// The cgroup tree keys members by internal tid (`commit_new_task(task.tid)`),
/// which only the tid index resolves. # C: O(log N_tasks)
fn lookup_member(tid: u32) -> Option<alloc::sync::Arc<crate::Task>> {
    crate::registry::lookup(tid)
}

/// Cumulative CPU time consumed by every member of `pids` (sum of each
/// task's scheduler entity runtime). Missing tasks contribute 0.
/// # C: O(members · registry-lookup)
fn members_runtime_ns(pids: &[u64]) -> u64 {
    let mut total = 0u64;
    for &p in pids {
        if let Some(t) = lookup_member(p as u32) {
            total = total.saturating_add(t.sched.se.sum_exec_runtime.load(Ordering::Acquire));
        }
    }
    total
}

/// One scan pass: for every cgroup with a cpu.max quota, decide
/// throttle / continue / refill and apply it via the freezer. Called at
/// the coarse periodic cadence (same site as `tick_wake_expired`).
/// # C: O(quota-groups · members)
pub fn tick(now_ns: u64) {
    let groups = cgroup::cpu_quota_groups();
    for g in groups {
        let total = members_runtime_ns(&g.pids);
        match cgroup::cpu_bandwidth_decision(
            total, g.base_ns, g.quota_ns, g.period_ns, g.period_start_ns, now_ns,
        ) {
            cgroup::CpuAction::Continue => {}
            cgroup::CpuAction::Throttle => {
                if !g.throttled {
                    for &p in &g.pids {
                        if let Some(t) = lookup_member(p as u32) {
                            crate::live::freeze_task(&t);
                        }
                    }
                    // base + period_start unchanged; only the flag flips.
                    cgroup::set_cpu_state(g.cgid, true, g.base_ns, g.period_start_ns);
                }
            }
            cgroup::CpuAction::Refill { new_base_ns } => {
                if g.throttled {
                    for &p in &g.pids {
                        if let Some(t) = lookup_member(p as u32) {
                            crate::live::unfreeze_task(&t);
                        }
                    }
                }
                cgroup::set_cpu_state(g.cgid, false, new_base_ns, now_ns);
            }
        }
    }
}

// ---- cgroup controllers that manipulate task scheduling state ----
// freezer / cpuset / cpu.weight / cgroup.kill / pid-resolve. Linux keeps
// these in the scheduler (kernel/sched, kernel/cgroup/freezer); they read
// the leaf `cgroup` crate's hierarchy and act on tasks via the runqueue.
use core::sync::atomic::Ordering as CgOrd;

/// cgroup.kill: post `sig` to the global-tid `pid` task and wake it.
/// # C: O(N) registry lookup
pub fn kill_hook(pid: u64, sig: i32) {
    if !(1..=64).contains(&sig) { return; }
    // Linux `cgroup_kill` -> `group_send_sig_info(SIGKILL, SEND_SIG_PRIV, task,
    // PIDTYPE_TGID)` — process-directed and kernel-generated, so it reaches a
    // thread that has not blocked it and a SIG_IGN disposition cannot eat it.
    if let Some(t) = lookup_member(pid as u32) {
        crate::live::send_sig_priv_group(&t, sig as u32);
    }
}

/// cgroup.freeze: freeze (`v`) / thaw the global-tid `pid` task.
/// # C: O(N) registry lookup + runqueue op
pub fn freeze_hook(pid: u64, v: bool) {
    if let Some(t) = lookup_member(pid as u32) {
        if v { crate::live::freeze_task(&t); } else { crate::live::unfreeze_task(&t); }
    }
}

/// cpuset.cpus: narrow the task's CPU set. Linux keeps the cpuset and the
/// `sched_setaffinity(2)` request in separate fields (`cpuset_cpus_allowed` vs
/// `user_cpus_ptr`) and derives `cpus_mask` from both, so neither erases the
/// other; storing the cpuset straight into the effective mask would make the
/// two a last-writer-wins pair. An empty intersection leaves the cpuset in
/// force rather than parking the task on an unschedulable mask.
/// # C: O(N) registry lookup + O(N_cpus) relocate
pub fn cpuset_hook(pid: u64, mask: cpu::CpuMask) {
    if mask.is_empty() { return; }
    if let Some(t) = lookup_member(pid as u32) {
        // A `SCHED_DEADLINE` task's reservation was admitted against the whole
        // span the class schedules over. A cpuset that would confine it to less
        // is not applied: honouring it would leave admitted bandwidth booked
        // against capacity the task can no longer reach, and silently break the
        // guarantee it was granted.
        if crate::deadline::live::confined_below_span(&t, mask) { return; }
        crate::live::update_affinity(&t, None, Some(mask));
    }
}

/// Reweight one scheduler group entity on every installed CPU. # C: O(CPUs * depth)
pub fn weight_hook(cgid: u64, weight: u32) {
    let group = scheduler_group(cgid);
    group.store_shares(weight);
    crate::live::runqueue::reweight_group(&group);
}

/// vpid → global tid for cgroup.procs/threads writes (identity fallback).
/// # C: O(N) registry lookup
pub fn pid_resolve_hook(vpid: u64) -> Option<u64> {
    crate::live::registry::lookup_by_vpid(vpid as u32)
        .map(|t| t.tgid.load(CgOrd::Acquire) as u64)
}

/// global tid → visible pid for cgroup.procs/threads reads.
/// # C: O(N) registry lookup
pub fn pid_display_hook(tid: u64) -> u64 {
    crate::live::registry::display_vpid(tid as u32)
}

/// global tid → visible tid for cgroup.threads reads. # C: O(N)
pub fn tid_display_hook(tid: u64) -> u64 {
    crate::live::registry::display_vtid(tid as u32)
}

fn exiting(task: &Task) -> bool {
    task.exiting.load(CgOrd::Acquire)
        || task.reaped.load(CgOrd::Acquire)
        || task.state() == TaskState::Zombie
}

fn migrate_resolved_with<F>(task: &Task, cgid: u64, thread: bool, before_writer: F)
    -> vfs::KResult<u64>
where F: FnOnce() {
    if exiting(task) { return Ok(cgid); }
    before_writer();
    with_group_writer(|| {
        // Exit publishes liveness before taking this writer. A migration that
        // resolved the task first must revalidate here before canonical state
        // can be committed; otherwise it can recreate membership after exit.
        if exiting(task) { return Ok(cgid); }
        let src = if thread {
            cgroup::migrate_thread(cgid, task.tid as u64)?
        } else {
            cgroup::migrate_process(cgid, task.tgid.load(CgOrd::Acquire) as u64)?
        };
        #[cfg(test)]
        {
            crate::tests::interleave::point("cgroup:canonical-move");
            crate::tests::interleave::point("cgroup:install-group");
        }
        let group = scheduler_group(cgid);
        for tid in cgroup::direct_tids(cgid)? {
            if let Some(member) = crate::registry::lookup(tid as u32) {
                if thread && member.tid != task.tid { continue; }
                if !thread && member.tgid.load(CgOrd::Acquire) != task.tgid.load(CgOrd::Acquire) { continue; }
                crate::live::runqueue::set_task_group(&member, group.id());
            }
        }
        Ok(src)
    })
}

/// Resolve and migrate one process or thread while excluding task exit.
/// # C: O(tasks + cgroup members)
pub fn migrate_hook(vpid: u64, cgid: u64, thread: bool) -> vfs::KResult<u64> {
    let current = || crate::live::current()
        .and_then(|task| crate::registry::lookup(task.tid));
    let task = if vpid == 0 {
        current()
    } else if thread {
        crate::registry::resolve_user_pid(vpid as u32)
    } else {
        crate::registry::resolve_user_pid(vpid as u32)
            .or_else(|| crate::live::registry::lookup_by_vpid(vpid as u32))
    }.ok_or(vfs::VfsError::Esrch)?;
    // Exiting tasks are skipped successfully. Canonical membership and the
    // lifecycle writer are the only state consulted by this transaction.
    migrate_resolved_with(&task, cgid, thread, || {})
}

/// Publish exit before removing canonical cgroup membership, excluding a
/// concurrent cgroup.procs/threads migration that could resurrect the task.
/// # C: O(exited tasks + threads)
pub fn exit_task(task: &Task) {
    // Publish exit first. A migration that already resolved this task must
    // revalidate after acquiring the same writer before changing membership.
    task.exiting.store(true, CgOrd::Release);
    cgroup::on_exit(task.tid as u64, task.tgid.load(CgOrd::Acquire) as u64);
}

/// Register the scheduler's cgroup controllers with the cgroup crate.
/// Called once at boot.
/// # C: O(1)
pub fn install() {
    cgroup::set_signal_hook(kill_hook);
    cgroup::set_freeze_hook(freeze_hook);
    cgroup::set_weight_hook(weight_hook);
    cgroup::set_group_release_hook(release_group);
    cgroup::set_cpuset_hook(cpuset_hook);
    cgroup::set_pid_resolve_hook(pid_resolve_hook);
    cgroup::set_pid_display_hook(pid_display_hook);
    cgroup::set_tid_display_hook(tid_display_hook);
    cgroup::set_migrate_hook(migrate_hook);
}

#[cfg(test)]
mod freezer_tests {
    use super::*;
    use alloc::sync::Arc;

    #[test]
    fn a_cgroup_freeze_write_reaches_its_registered_user_task() {
        let _ = cgroup::realize_tree();
        let name = "b2304-freezer-hook";
        let cgid = cgroup::mkdir_child(cgroup::ROOT_CGROUP, name, 0, 0).unwrap();
        let task = Arc::new(Task::new(
            97_006, "cgroup-freeze-test", crate::SchedClass::Normal { weight: 1024 }));
        task.kernel_thread.store(false, CgOrd::Release);
        task.nofreeze.store(false, CgOrd::Release);
        task.security.vtgid.store(606, CgOrd::Release);
        task.security.vtid.store(606, CgOrd::Release);
        task.set_state(TaskState::Sleeping);
        crate::registry::insert(&task);
        install();
        assert_eq!(cgroup::inode::make_cg_file(cgid, "cgroup.procs").write(0, b"606").unwrap(), 3);

        assert_eq!(cgroup::inode::make_cg_file(cgid, "cgroup.freeze").write(0, b"1").unwrap(), 1);
        assert_eq!(task.freeze_reasons.load(CgOrd::Acquire), crate::freeze_reason::CGROUP,
            "the VFS hierarchy freeze write did not reach its registered task");

        assert_eq!(cgroup::inode::make_cg_file(cgid, "cgroup.freeze").write(0, b"0").unwrap(), 1);
        cgroup::on_exit(task.tid as u64, task.tid as u64);
        cgroup::rmdir_child(cgroup::ROOT_CGROUP, name).unwrap();
    }

    #[test]
    fn cgroup_freeze_reaches_every_thread_not_only_the_process_leader() {
        let _ = cgroup::realize_tree();
        let name = "b2304-freezer-threads";
        let cgid = cgroup::mkdir_child(cgroup::ROOT_CGROUP, name, 0, 0).unwrap();
        let mm = vmm::AddressSpace::new(0).expect("hosted address space");
        let leader = Arc::new(Task::new_user(
            97_007, "freeze-leader", crate::SchedClass::Normal { weight: 1024 },
            Arc::clone(&mm)));
        let thread = Arc::new(Task::new_user(
            97_008, "freeze-thread", crate::SchedClass::Normal { weight: 1024 },
            mm));
        leader.set_state(TaskState::Sleeping);
        thread.set_state(TaskState::Sleeping);
        thread.tgid.store(leader.tid, CgOrd::Release);
        crate::registry::insert(&leader);
        crate::registry::insert(&thread);
        install();
        cgroup::attach_into(cgid, leader.visible_pid() as u64).unwrap();
        cgroup::charge_thread(leader.tid as u64, thread.tid as u64);

        cgroup::write_file(cgid, "cgroup.freeze", "1").unwrap();
        assert_eq!(leader.freeze_reasons.load(CgOrd::Acquire), crate::freeze_reason::CGROUP);
        assert_eq!(thread.freeze_reasons.load(CgOrd::Acquire), crate::freeze_reason::CGROUP,
            "a non-leader thread escaped the cgroup freezer");

        cgroup::write_file(cgid, "cgroup.freeze", "0").unwrap();
        assert_eq!(leader.freeze_reasons.load(CgOrd::Acquire), 0);
        assert_eq!(thread.freeze_reasons.load(CgOrd::Acquire), 0);
        cgroup::on_exit(thread.tid as u64, leader.tid as u64);
        cgroup::on_exit(leader.tid as u64, leader.tid as u64);
        cgroup::rmdir_child(cgroup::ROOT_CGROUP, name).unwrap();
    }
}

#[cfg(test)]
#[path = "cgroup/tests.rs"]
mod lifecycle_tests;
