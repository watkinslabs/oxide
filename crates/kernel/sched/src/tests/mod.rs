// Module manifest:
// - affinity: cpus_allowed fork inheritance + cpuset/user-mask composition.
// - child_rusage: signal_struct c* counters — reap-time child accounting for
//   getrusage(RUSAGE_CHILDREN) and times(2).
// - common: shared hosted-test fixtures and serialisation helpers.
// - cpu_clock_measure: VIRT/PROF/SCHED CPU-clock measures off the task + group totals.
// - cpu_nanosleep: CPU-clock clock_nanosleep arm/resolve + accounting-tick service.
// - interleave: deterministic two-actor step ordering for hosted race tests.
// - loom_scheduler: depth-eight exhaustive scheduler ownership protocol models.
// - nice_race: nice/policy mutation ordering under stable task ownership.
// - interleave_wait: reap-vs-exit races for wait4/waitid, both orders pinned.
// - interleave_pidfd: pidfd lifetime across namespace teardown and reap.
// - exit_notify: exit_notify/forget_original_parent adoption order + autoreap.
// - enqueue_reject: failed activation state restoration + idle CPU publication.
// - fair_group_live: live hierarchical fair runqueues and cgroup attachment.
// - net_namespace: task-owned network namespace lifetime and exit ordering.
// - namespaces: concrete non-network owner lifetime and exit ordering.
// - keyring_hooks: keyring exit/fsid-change hook dispatch + last-thread rule.
// - pidfd: exact identity acquisition, reap ordering, reuse, and readiness.
// - pi_deadline: borrowed reservation with owner-local CBS/EDF runtime state.
// - prctl: PR_SET_NAME/PR_GET_NAME comm rename + PR_SET_DUMPABLE/GET_DUMPABLE.
// - queues: RT/CFS/runqueue scheduling invariants and pick/remove behavior.
// - sched_state_ownership: sole task scheduler-state declaration/access guard.
// - task_rq_lock: stable task/runqueue lock and scheduler-change transaction model.
// - task: Task construction, state, identity, and proc-facing task helpers.
// - procfs: argv/cmdline, tid registry, process-group, and pid-visibility helpers.
// - registry: tid/vpid BTreeMap index correctness, scale, and concurrency (B1429).
// - rlimit_cpu: RLIMIT_CPU/RLIMIT_RTTIME SIGXCPU-then-SIGKILL enforcement.
// - rlimit_prio: getpriority(2) return bias, RLIMIT_NICE units, process-wide rlimits.
// - selinux_label: per-task security label — fork inheritance, the execve
//   domain decision, and the /proc/<pid>/attr/ parse and permission rules.
// - session: setpgid/setsid/getpgid/getsid/getppid error ladder + personality query.
// - sigpending: per-user RLIMIT_SIGPENDING charge/release symmetry.
// - signals: per-signal queue depth, shared-vs-private pending, saved sigmask.
// - timing: rlimit, clock, preempt, and RCU helper behavior.
// - ucounts: per-user RLIMIT_NPROC charge, fork EAGAIN gate, deferred execve.
// - umask: fs_struct-owned umask(2) sharing across CLONE_FS / fork / unshare.
// - wait_events: wait(2) child stop/continue selection + wait-rusage folding.
// - wait_pidns: wait-family child selection and reported numbers across a pid-ns nest.
// - wake_list: lock-free per-CPU wake list ownership + double-push coalescing.

mod affinity;
mod child_rusage;
pub(crate) mod common;
mod pi_boost;
mod pi_deadline;
mod cpu_clock_measure;
mod cpu_nanosleep;
mod enqueue_reject;
mod exit_notify;
mod fair_group_live;
pub(crate) mod interleave;
mod interleave_wait;
mod interleave_pidfd;
#[cfg(loom)]
mod loom_scheduler;
mod intrusive_queues;
mod net_namespace;
mod namespaces;
mod nice_race;
pub(crate) mod keyring_hooks;
mod pidfd;
mod pidfd_waitable;
mod pidns_report;
mod prctl;
mod ptrace_dumpable;
pub(crate) mod queue_alloc;
mod rt_tick_policy;
mod procfs;
mod queues;
mod sched_state_ownership;
mod task_rq_lock;
mod pid_collision;
mod registry;
mod rlimit_cpu;
mod rlimit_prio;
mod selinux_label;
mod session;
mod send_signal;
mod fatal_promotion;
mod ptrace_attach;
mod sigpending;
mod signals;
mod task;
mod timing;
mod ucounts;
mod umask;
mod wait_events;
mod wait_pidns;
pub(crate) mod wait_thread_identity;
mod wake_list;
