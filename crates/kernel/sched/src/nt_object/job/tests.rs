// Job forest contract: membership, nesting, completion messages, termination
// and the close rule, driven through real thread groups and completion ports.

use alloc::{sync::Arc, vec::Vec};
use super::*;
use crate::pid::PidIdentity;

fn process(pid: u32) -> Arc<ThreadGroup> { Arc::new(ThreadGroup::new(Arc::new(PidIdentity::new(pid)))) }

fn port_job(key: u64) -> (Arc<NtJob>, Arc<NtCompletionPort>) {
    let job = NtJob::new();
    let port = Arc::new(NtCompletionPort::new(1));
    job.set_completion_port(Some((Arc::clone(&port), key))).unwrap();
    (job, port)
}

/// `(message, pid)` pairs drained from a port, checking the job key.
fn drain(port: &NtCompletionPort, key: u64) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    while let Some(packet) = port.try_remove() {
        assert_eq!((packet.key, packet.status), (key, 0));
        out.push((packet.information, packet.overlapped));
    }
    out
}

#[test]
fn assignment_counts_and_reports_the_new_process() {
    let (job, port) = port_job(0x77);
    let p = process(41);
    assign(&job, &p, 41).unwrap();
    assert_eq!(drain(&port, 0x77), [(JOB_OBJECT_MSG_NEW_PROCESS, 41)]);
    assert_eq!(job.accounting(), (1, 1));
    assert!(job.contains(&p));
    assert!(Arc::ptr_eq(&process_job(&p).unwrap(), &job));
    assign(&job, &p, 41).unwrap();
    assert!(drain(&port, 0x77).is_empty(), "re-assigning a member is a no-op");
}

#[test]
fn exit_reports_the_process_then_the_empty_job_once() {
    let (job, port) = port_job(5);
    let p = process(42);
    assign(&job, &p, 42).unwrap();
    drain(&port, 5);
    release_process(&p);
    assert_eq!(drain(&port, 5), [(JOB_OBJECT_MSG_EXIT_PROCESS, 42), (JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO, 0)]);
    assert_eq!(job.accounting(), (1, 0));
    release_process(&p);
    assert!(drain(&port, 5).is_empty(), "a released process is not counted twice");
    assert!(job.contains(&p), "an ended process still names its job");
}

#[test]
fn a_late_port_hears_every_running_member_including_nested_jobs() {
    let outer = NtJob::new();
    let inner = NtJob::new();
    let (a, b) = (process(43), process(44));
    assign(&outer, &a, 43).unwrap();
    assign(&outer, &b, 44).unwrap();
    assign(&inner, &b, 44).unwrap();
    let port = Arc::new(NtCompletionPort::new(1));
    outer.set_completion_port(Some((Arc::clone(&port), 9))).unwrap();
    assert_eq!(drain(&port, 9), [(JOB_OBJECT_MSG_NEW_PROCESS, 44), (JOB_OBJECT_MSG_NEW_PROCESS, 43)]);
}

#[test]
fn a_second_port_is_refused_until_the_first_is_cleared() {
    let (job, _port) = port_job(1);
    let other = Arc::new(NtCompletionPort::new(1));
    assert_eq!(job.set_completion_port(Some((Arc::clone(&other), 2))), Err(JobError::PortAlreadySet));
    job.set_completion_port(None).unwrap();
    job.set_completion_port(Some((other, 2))).unwrap();
}

#[test]
fn a_fresh_job_nests_beneath_the_members_current_job() {
    let (outer, outer_port) = port_job(1);
    let (inner, inner_port) = port_job(2);
    let p = process(45);
    assign(&outer, &p, 45).unwrap();
    drain(&outer_port, 1);
    assign(&inner, &p, 45).unwrap();
    assert_eq!(drain(&inner_port, 2), [(JOB_OBJECT_MSG_NEW_PROCESS, 45)]);
    assert!(drain(&outer_port, 1).is_empty(), "the common ancestor is not counted again");
    assert_eq!((outer.accounting(), inner.accounting()), ((1, 1), (1, 1)));
    assert!(outer.contains(&p) && inner.contains(&p));
    release_process(&p);
    assert_eq!(drain(&inner_port, 2), [(JOB_OBJECT_MSG_EXIT_PROCESS, 45), (JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO, 0)]);
    assert_eq!(drain(&outer_port, 1), [(JOB_OBJECT_MSG_EXIT_PROCESS, 45), (JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO, 0)]);
}

#[test]
fn a_used_or_unrelated_job_cannot_take_a_member_of_another() {
    let (a, used, unrelated_parent) = (NtJob::new(), NtJob::new(), NtJob::new());
    let p = process(46);
    assign(&a, &p, 46).unwrap();
    assign(&used, &process(47), 47).unwrap();
    assert_eq!(assign(&used, &p, 46), Err(JobError::AccessDenied));
    let nested = NtJob::new();
    assign(&unrelated_parent, &process(48), 48).unwrap();
    let q = process(49);
    assign(&unrelated_parent, &q, 49).unwrap();
    assign(&nested, &q, 49).unwrap();
    assert_eq!(assign(&nested, &p, 46), Err(JobError::AccessDenied));
    assert!(Arc::ptr_eq(&process_job(&p).unwrap(), &a));
}

#[test]
fn creation_follows_the_breakaway_rules_and_the_explicit_list() {
    let creator = process(50);
    let job = NtJob::new();
    assign(&job, &creator, 50).unwrap();
    let joined = process(51);
    place_new_process(&creator, &joined, 51, false, &[]).unwrap();
    assert!(job.contains(&joined));
    job.set_limits(NtJobLimits { flags: JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK, ..Default::default() });
    let silent = process(52);
    place_new_process(&creator, &silent, 52, false, &[]).unwrap();
    assert!(process_job(&silent).is_none());
    job.set_limits(NtJobLimits { flags: JOB_OBJECT_LIMIT_BREAKAWAY_OK, ..Default::default() });
    assert!(breakaway_admitted(&creator));
    let away = process(53);
    place_new_process(&creator, &away, 53, true, &[]).unwrap();
    assert!(process_job(&away).is_none());
    job.set_limits(NtJobLimits::default());
    assert!(!breakaway_admitted(&creator));
    let listed = NtJob::new();
    let child = process(54);
    place_new_process(&creator, &child, 54, false, &[Arc::clone(&listed)]).unwrap();
    assert!(listed.contains(&child) && job.contains(&child));
    let used = NtJob::new();
    assign(&used, &process(55), 55).unwrap();
    let refused = process(56);
    assert_eq!(place_new_process(&creator, &refused, 56, false, &[used]), Err(JobError::AccessDenied));
    assert_eq!(job.accounting().1, 3, "a refused child releases its inherited membership");
}

/// A termination kills; each member leaves its jobs as it dies. The job
/// that killed it reports no exit for it, the jobs above it do, and the
/// active-zero message and the job's signal follow the last death.
#[test]
fn termination_reports_and_signals_after_the_members_die() {
    let (parent, parent_port) = port_job(1);
    let (job, port) = port_job(2);
    let (p, q) = (process(57), process(58));
    assign(&parent, &p, 57).unwrap();
    assign(&job, &p, 57).unwrap();
    assign(&job, &q, 58).unwrap();
    drain(&parent_port, 1); drain(&port, 2);
    assert!(!job.sync().is_signaled());
    job.terminate(3);
    assert!(drain(&port, 2).is_empty() && drain(&parent_port, 1).is_empty(), "nothing is reported before a member dies");
    assert_eq!(job.accounting().1, 2, "members count until they die");
    assert!(!job.sync().is_signaled());
    release_process(&p);
    assert!(drain(&port, 2).is_empty());
    assert_eq!(drain(&parent_port, 1), [(JOB_OBJECT_MSG_EXIT_PROCESS, 57)]);
    assert!(!job.sync().is_signaled(), "one killed member still lives");
    release_process(&q);
    assert_eq!(drain(&port, 2), [(JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO, 0)]);
    assert_eq!(drain(&parent_port, 1), [(JOB_OBJECT_MSG_EXIT_PROCESS, 58), (JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO, 0)]);
    assert!(job.sync().is_signaled());
    release_process(&p);
    assert!(drain(&port, 2).is_empty(), "a member leaves once");
}

/// A process whose last thread already retired is not killed again: its
/// own exit reports as any exit. An empty job is signalled at once.
#[test]
fn termination_skips_an_ended_member_and_signals_an_empty_job() {
    let (job, port) = port_job(3);
    let p = process(59);
    assign(&job, &p, 59).unwrap();
    drain(&port, 3);
    p.nt_ended.store(true, core::sync::atomic::Ordering::Release);
    job.terminate(1);
    assert!(job.sync().is_signaled(), "nothing to wait for");
    release_process(&p);
    assert_eq!(drain(&port, 3), [(JOB_OBJECT_MSG_EXIT_PROCESS, 59), (JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO, 0)]);
}

#[test]
fn process_ids_list_nested_members_first_up_to_the_capacity() {
    let (outer, inner) = (NtJob::new(), NtJob::new());
    let (a, b) = (process(60), process(61));
    assign(&outer, &a, 60).unwrap();
    assign(&outer, &b, 61).unwrap();
    assign(&inner, &b, 61).unwrap();
    assert_eq!(outer.process_ids(8), [61, 60]);
    assert_eq!(outer.process_ids(1), [61]);
    assert_eq!(outer.accounting(), (2, 2));
}

#[test]
fn closing_the_last_handle_terminates_only_a_kill_on_close_job() {
    for (flags, ended) in [(0, false), (JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, true)] {
        let table = super::super::NtHandleTable::new();
        let object = table.new_job();
        let job = object.job().unwrap();
        job.set_limits(NtJobLimits { flags, ..Default::default() });
        let p = process(62);
        assign(&job, &p, 62).unwrap();
        let first = table.insert(Arc::clone(&object), 0).unwrap();
        let second = table.duplicate(first, 0).unwrap();
        assert!(table.close(first));
        assert_eq!(job.accounting().1, 1, "a remaining handle keeps the job open");
        assert!(table.close(second));
        assert_eq!(job.accounting().1, 1, "a killed member counts until it dies");
        release_process(&p);
        assert_eq!(object.is_signaled_at(0, 0), ended, "a job object waits on its own signal");
    }
}

#[test]
fn inheritance_rule_matches_the_limit_flags() {
    assert!(inherits(0, false) && inherits(0, true));
    assert!(inherits(JOB_OBJECT_LIMIT_BREAKAWAY_OK, false));
    assert!(!inherits(JOB_OBJECT_LIMIT_BREAKAWAY_OK, true));
    assert!(!inherits(JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK, false));
}
