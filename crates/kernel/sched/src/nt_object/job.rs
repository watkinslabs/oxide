//! Native NT job objects: limits, process membership, nesting, completion
//! notifications and termination. The single owner of job state; a process's
//! membership is its thread group's `nt_job` slot, written only here.
//!
//! Lock order: `TREE` (`NtJobTree`) → one job's `state` or one group's
//! `nt_job` (`TaskList`), never two of those together. Completion posts,
//! terminations and the job's signal run after `TREE` is released.

use alloc::{sync::{Arc, Weak}, vec::Vec};
use sync::{NtJobTree, Spinlock, TaskList as TaskListClass};
use super::{NtCompletionPacket, NtCompletionPort, NtEvent};
use crate::thread_group::ThreadGroup;

/// Completion message: a process joined the job (or its chain).
pub const JOB_OBJECT_MSG_NEW_PROCESS: u64 = 6;
/// Completion message: a member process ended.
pub const JOB_OBJECT_MSG_EXIT_PROCESS: u64 = 7;
/// Completion message: the job's active-process count reached zero.
pub const JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO: u64 = 4;
pub const JOB_OBJECT_LIMIT_BREAKAWAY_OK: u32 = 0x0000_0800;
pub const JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK: u32 = 0x0000_1000;
pub const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;

static TREE: Spinlock<(), NtJobTree> = Spinlock::new(());

/// The limit state shared by all handles referring to one job object.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct NtJobLimits {
    pub flags: u32,
    pub active_process_limit: u32,
    pub process_memory_limit: u64,
    pub job_memory_limit: u64,
}

/// Refusals of a job operation; the shim maps each to its NT status.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum JobError {
    /// Nesting rule refused the move, or creation breakaway was refused.
    AccessDenied,
    /// A completion port is already associated.
    PortAlreadySet,
}

/// One direct member; `killed` once its job's termination killed it, so
/// its exit reports no exit message to that job.
#[derive(Clone)]
struct Member { pid: u32, group: Weak<ThreadGroup>, killed: bool }

struct JobState {
    limits: NtJobLimits,
    num_processes: u32,
    total_processes: u32,
    /// Members of this job and its child jobs a termination killed that
    /// have not yet left; the job's signal is raised when none remains.
    kills_pending: u32,
    completion: Option<(Arc<NtCompletionPort>, u64)>,
    parent: Option<Arc<NtJob>>,
    children: Vec<Weak<NtJob>>,
    processes: Vec<Member>,
}

/// One job object; every handle to it shares this state. # C: O(1)
pub struct NtJob {
    state: Spinlock<JobState, TaskListClass>,
    /// Manual-reset signal raised when a termination completes.
    sync: Arc<NtEvent>,
}

/// Work decided under `TREE` and performed after it is released.
#[derive(Default)]
struct Deferred { posts: Vec<(Arc<NtCompletionPort>, NtCompletionPacket)>, victims: Vec<Arc<ThreadGroup>>, signals: Vec<Arc<NtEvent>> }

impl Deferred {
    fn post(&mut self, state: &JobState, msg: u64, pid: u64) {
        if let Some((port, key)) = state.completion.as_ref() {
            self.posts.push((Arc::clone(port), NtCompletionPacket { key: *key, overlapped: pid, status: 0, information: msg }));
        }
    }
    fn run(self, exit_code: u32) {
        for (port, packet) in self.posts { port.post(packet); }
        for signal in self.signals { signal.set(); }
        for group in self.victims { crate::nt_exit::kill_process(&group, exit_code); }
    }
}

impl NtJob {
    /// Create an empty job with no limits. # C: O(1)
    pub fn new() -> Arc<Self> {
        Arc::new(Self { state: Spinlock::new(JobState { limits: NtJobLimits::default(), num_processes: 0,
            total_processes: 0, kills_pending: 0, completion: None, parent: None,
            children: Vec::new(), processes: Vec::new() }), sync: NtEvent::new_shared(true, false) })
    }
    /// Signal object waits on this job observe. # C: O(1)
    pub fn sync(&self) -> Arc<NtEvent> { Arc::clone(&self.sync) }
    pub fn limits(&self) -> NtJobLimits { self.state.lock().limits }
    pub fn set_limits(&self, limits: NtJobLimits) { let _tree = TREE.lock(); self.state.lock().limits = limits; }
    /// Whether a completion port is associated. # C: O(1)
    pub fn has_completion_port(&self) -> bool { self.state.lock().completion.is_some() }
    /// `(total ever assigned, currently active)` process counts. # C: O(1)
    pub fn accounting(&self) -> (u32, u32) { let s = self.state.lock(); (s.total_processes, s.num_processes) }

    /// Associate (`Some`) or clear (`None`) the completion port. A second
    /// association is refused; a first one reports every running member of
    /// this job and its child jobs as new. # C: O(N_members)
    pub fn set_completion_port(self: &Arc<Self>, port: Option<(Arc<NtCompletionPort>, u64)>) -> Result<(), JobError> {
        let mut deferred = Deferred::default();
        {
            let _tree = TREE.lock();
            let mut state = self.state.lock();
            match port {
                None => { state.completion = None; return Ok(()); }
                Some(_) if state.completion.is_some() => return Err(JobError::PortAlreadySet),
                Some(port) => state.completion = Some(port),
            }
            drop(state);
            let target = self.state.lock().completion.clone();
            report_existing(self, &target, &mut deferred);
        }
        deferred.run(0);
        Ok(())
    }

    /// Ids of the active processes of this job and its child jobs, at most
    /// `max`, child jobs first. # C: O(N_members)
    pub fn process_ids(self: &Arc<Self>, max: usize) -> Vec<u32> {
        let _tree = TREE.lock();
        let mut out = Vec::new();
        collect_pids(self, max, &mut out);
        out
    }

    /// Whether `group` belongs to this job or to one nested beneath it. # C: O(depth)
    pub fn contains(self: &Arc<Self>, group: &ThreadGroup) -> bool {
        let _tree = TREE.lock();
        let mut job = group.nt_job.lock().clone();
        while let Some(current) = job {
            if Arc::ptr_eq(&current, self) { return true; }
            job = current.state.lock().parent.clone();
        }
        false
    }

    /// Kill every running process of this job and its child jobs with
    /// `exit_code`. Each victim leaves the job as it dies (`release_process`),
    /// reporting no exit message to the job that killed it; the job's (and
    /// each child job's) signal is raised once its killed members are gone,
    /// at once when there were none. # C: O(N_members)
    pub fn terminate(self: &Arc<Self>, exit_code: u32) {
        let mut deferred = Deferred::default();
        { let _tree = TREE.lock(); terminate_locked(self, &mut deferred); }
        deferred.run(exit_code);
    }

    /// Closing the last handle kills the members when the job asked for it. # C: O(N_members)
    pub fn last_handle_closed(self: &Arc<Self>) {
        if self.limits().flags & JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE != 0 { self.terminate(0); }
    }
}

/// The job `group` belongs to, if any. # C: O(1)
pub fn process_job(group: &ThreadGroup) -> Option<Arc<NtJob>> { group.nt_job.lock().clone() }

/// Assign a running process to `job`. A process already in a job may move
/// only into a job nested beneath its current one, or into a job that has
/// never held a process (which then nests beneath the current one).
/// # C: O(depth)
pub fn assign(job: &Arc<NtJob>, group: &Arc<ThreadGroup>, pid: u32) -> Result<(), JobError> {
    let mut deferred = Deferred::default();
    let result = { let _tree = TREE.lock(); add_locked(job, group, pid, &mut deferred) };
    deferred.run(0);
    result
}

/// Whether a creator in `parent` may ask its child to break away from the
/// creator's job: refused only when the creator's own job permits neither
/// breakaway. # C: O(1)
pub fn breakaway_admitted(parent: &ThreadGroup) -> bool {
    match process_job(parent) {
        None => true,
        Some(job) => job.limits().flags & (JOB_OBJECT_LIMIT_BREAKAWAY_OK | JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK) != 0,
    }
}

/// Place a new process: it joins the nearest job of its creator's chain that
/// neither silently releases children nor grants this request's breakaway,
/// then each job of the explicit creation list in order. On a refusal from the
/// list the child's accounting is released again. # C: O(depth + N_list)
pub fn place_new_process(parent: &ThreadGroup, child: &Arc<ThreadGroup>, pid: u32,
                         breakaway: bool, explicit: &[Arc<NtJob>]) -> Result<(), JobError> {
    let mut deferred = Deferred::default();
    let result = {
        let _tree = TREE.lock();
        let mut job = parent.nt_job.lock().clone();
        while let Some(current) = job {
            let flags = current.state.lock().limits.flags;
            if inherits(flags, breakaway) {
                let placed = add_locked(&current, child, pid, &mut deferred);
                hal::kassert!(placed.is_ok(), "fresh process refused its creator's job");
                break;
            }
            job = current.state.lock().parent.clone();
        }
        let mut result = Ok(());
        for job in explicit {
            if let Err(error) = add_locked(job, child, pid, &mut deferred) {
                release_locked(child, &mut deferred);
                result = Err(error);
                break;
            }
        }
        result
    };
    deferred.run(0);
    result
}

/// Whether a job with limit `flags` keeps a new process of one of its members.
/// # C: O(1)
pub const fn inherits(flags: u32, breakaway: bool) -> bool {
    flags & JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK == 0
        && !(breakaway && flags & JOB_OBJECT_LIMIT_BREAKAWAY_OK != 0)
}

/// A process ended: leave every job of its chain, reporting the exit and an
/// emptied job. Idempotent: a process already released by its job's
/// termination is not counted twice. # C: O(depth)
pub fn release_process(group: &ThreadGroup) {
    let mut deferred = Deferred::default();
    { let _tree = TREE.lock(); release_locked(group, &mut deferred); }
    deferred.run(0);
}

fn add_locked(job: &Arc<NtJob>, group: &Arc<ThreadGroup>, pid: u32, deferred: &mut Deferred) -> Result<(), JobError> {
    let current = group.nt_job.lock().clone();
    if current.as_ref().is_some_and(|current| Arc::ptr_eq(current, job)) { return Ok(()); }
    if let Some(common) = current.as_ref() {
        let parent = job.state.lock().parent.clone();
        if parent.is_some() {
            let mut walk = parent;
            let mut found = false;
            while let Some(j) = walk {
                if Arc::ptr_eq(&j, common) { found = true; break; }
                walk = j.state.lock().parent.clone();
            }
            if !found { return Err(JobError::AccessDenied); }
        } else {
            let mut state = job.state.lock();
            if state.total_processes != 0 { return Err(JobError::AccessDenied); }
            state.parent = Some(Arc::clone(common));
            drop(state);
            let mut common_state = common.state.lock();
            common_state.children.retain(|child| child.strong_count() != 0);
            common_state.children.push(Arc::downgrade(job));
        }
        common.state.lock().processes.retain(|member| !member.group.ptr_eq(&Arc::downgrade(group)));
    }
    *group.nt_job.lock() = Some(Arc::clone(job));
    job.state.lock().processes.push(Member { pid, group: Arc::downgrade(group), killed: false });
    let mut walk = Some(Arc::clone(job));
    while let Some(j) = walk {
        if current.as_ref().is_some_and(|common| Arc::ptr_eq(common, &j)) { break; }
        let mut state = j.state.lock();
        state.num_processes += 1;
        state.total_processes += 1;
        deferred.post(&state, JOB_OBJECT_MSG_NEW_PROCESS, pid as u64);
        walk = state.parent.clone();
    }
    Ok(())
}

fn release_locked(group: &ThreadGroup, deferred: &mut Deferred) {
    let Some(job) = group.nt_job.lock().clone() else { return; };
    let (pid, killed) = {
        let mut state = job.state.lock();
        let Some(index) = state.processes.iter().position(|member| core::ptr::eq(member.group.as_ptr(), group)) else { return; };
        let member = state.processes.remove(index);
        (member.pid, member.killed)
    };
    let mut walk = Some(job);
    let mut direct = true;
    while let Some(j) = walk {
        let mut state = j.state.lock();
        hal::kassert!(state.num_processes != 0, "NT job active count underflow");
        state.num_processes -= 1;
        // The job that killed this member reports no exit for it; the jobs
        // above it report the exit as any other.
        if !(direct && killed) { deferred.post(&state, JOB_OBJECT_MSG_EXIT_PROCESS, pid as u64); }
        if state.num_processes == 0 { deferred.post(&state, JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO, 0); }
        if killed && state.kills_pending != 0 {
            state.kills_pending -= 1;
            if state.kills_pending == 0 { deferred.signals.push(Arc::clone(&j.sync)); }
        }
        walk = state.parent.clone();
        direct = false;
    }
}

/// Mark every running member of `job` and its child jobs killed and queue
/// it; returns how many were marked. A job with none to wait for is
/// signalled now. # C: O(N_members)
fn terminate_locked(job: &Arc<NtJob>, deferred: &mut Deferred) -> u32 {
    let children: Vec<Arc<NtJob>> = job.state.lock().children.iter().filter_map(Weak::upgrade).collect();
    let mut killed = 0;
    for child in children { killed += terminate_locked(&child, deferred); }
    let mut state = job.state.lock();
    for member in state.processes.iter_mut().filter(|member| !member.killed) {
        let Some(group) = member.group.upgrade() else { continue; };
        if group.nt_ended.load(core::sync::atomic::Ordering::Acquire) { continue; }
        member.killed = true;
        killed += 1;
        deferred.victims.push(group);
    }
    state.kills_pending += killed;
    if state.kills_pending == 0 { deferred.signals.push(Arc::clone(&job.sync)); }
    killed
}

fn report_existing(job: &Arc<NtJob>, target: &Option<(Arc<NtCompletionPort>, u64)>, deferred: &mut Deferred) {
    let (children, pids) = {
        let state = job.state.lock();
        (state.children.iter().filter_map(Weak::upgrade).collect::<Vec<_>>(),
         state.processes.iter().map(|member| member.pid).collect::<Vec<_>>())
    };
    for child in children { report_existing(&child, target, deferred); }
    if let Some((port, key)) = target.as_ref() {
        for pid in pids {
            deferred.posts.push((Arc::clone(port), NtCompletionPacket { key: *key, overlapped: pid as u64,
                status: 0, information: JOB_OBJECT_MSG_NEW_PROCESS }));
        }
    }
}

fn collect_pids(job: &Arc<NtJob>, max: usize, out: &mut Vec<u32>) {
    let (children, pids) = {
        let state = job.state.lock();
        (state.children.iter().filter_map(Weak::upgrade).collect::<Vec<_>>(),
         state.processes.iter().map(|member| member.pid).collect::<Vec<_>>())
    };
    for child in children { collect_pids(&child, max, out); }
    for pid in pids { if out.len() == max { return; } out.push(pid); }
}

/// Kill one member process with `exit_code` latched as its group status. # C: O(N_threads)
#[cfg(test)]
#[path = "job/tests.rs"]
mod tests;
