use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;

use crate::Task;
use super::{NtPriorityClass, NtSchedSnapshot, LOW_REALTIME_PRIORITY};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NtProcessSchedConfig {
    pub class: NtPriorityClass,
    pub base_priority: u8,
    pub boost_disabled: bool,
    pub foreground: bool,
}

impl Default for NtProcessSchedConfig {
    fn default() -> Self {
        Self { class: NtPriorityClass::Normal, base_priority: NtPriorityClass::Normal.base(),
            boost_disabled: false, foreground: false }
    }
}

impl NtProcessSchedConfig {
    fn realtime(self) -> bool { self.base_priority >= LOW_REALTIME_PRIORITY }
}

/// Process-wide native priority configuration plus its threads in creation order.
pub(crate) struct NtProcessState {
    pub(crate) config: NtProcessSchedConfig,
    members: Vec<Weak<Task>>,
}

impl NtProcessState {
    /// # C: O(1)
    pub(crate) fn new() -> Self { Self { config: NtProcessSchedConfig::default(), members: Vec::new() } }
    /// # C: O(members)
    pub(crate) fn register(&mut self, task: &Arc<Task>) {
        self.members.retain(|member| member.strong_count() != 0);
        if self.members.iter().any(|member| member.ptr_eq(&Arc::downgrade(task))) { return; }
        self.members.push(Arc::downgrade(task));
    }
    fn live_members(&mut self) -> Vec<Arc<Task>> {
        self.members.retain(|member| member.strong_count() != 0);
        self.members.iter().filter_map(Weak::upgrade).collect()
    }
    /// The process's first thread is its oldest live member; a task joining a
    /// process with none is the first. # C: O(members)
    pub(crate) fn is_first_thread(&mut self, task: &Task) -> bool {
        self.members.retain(|member| member.strong_count() != 0);
        self.members.first().is_none_or(|first| core::ptr::eq(first.as_ptr(), task))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NtSchedError { InvalidPriority, PrivilegeNotHeld }

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NtProcessSchedRequest {
    PriorityClass { class: NtPriorityClass, foreground: Option<bool>, may_increase: bool },
    BasePriority { priority: u8, may_increase: bool },
    PriorityBoost { disabled: bool },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NtThreadSchedRequest {
    Priority { priority: u8, may_increase: bool },
    BasePriority(i8),
    PriorityBoost { disabled: bool },
}

enum ProcessChange { Priority { old: u8 }, Boost }

/// Apply one process request to the configuration and every live thread, then
/// re-derive each thread's nice through the canonical nice owner. # C: O(threads)
#[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
pub fn apply_nt_process(group: &crate::thread_group::ThreadGroup,
                        request: NtProcessSchedRequest) -> Result<(), NtSchedError> {
    let updates = group.with_nt_sched(|state| {
        let (next, change) = validate_process_request(state.config, request)?;
        let members = state.live_members();
        let mut updates = Vec::with_capacity(members.len());
        for (index, task) in members.into_iter().enumerate() {
            let current = task.sched.nt_snapshot();
            let updated = match change {
                ProcessChange::Priority { old } => process_priority(current, old, next),
                ProcessChange::Boost => NtSchedSnapshot { boost_disabled: next.boost_disabled, ..current },
            };
            task.sched.store_nt(updated);
            updates.push((task, updated, index == 0));
        }
        state.config = next;
        Ok(updates)
    })?;
    for (task, state, first) in updates { apply_nice(&task, state, first); }
    Ok(())
}

fn validate_process_request(mut config: NtProcessSchedConfig, request: NtProcessSchedRequest)
    -> Result<(NtProcessSchedConfig, ProcessChange), NtSchedError> {
    let change = match request {
        NtProcessSchedRequest::PriorityClass { class, foreground, may_increase } => {
            if class.realtime() && !config.class.realtime() && !may_increase {
                return Err(NtSchedError::PrivilegeNotHeld);
            }
            let old = config.base_priority;
            config.class = class;
            config.base_priority = class.base();
            if let Some(foreground) = foreground { config.foreground = foreground; }
            ProcessChange::Priority { old }
        }
        NtProcessSchedRequest::BasePriority { priority, may_increase } => {
            if !(1..=31).contains(&priority) { return Err(NtSchedError::InvalidPriority); }
            if priority > config.base_priority && !may_increase {
                return Err(NtSchedError::PrivilegeNotHeld);
            }
            let old = config.base_priority;
            config.base_priority = priority;
            if priority >= LOW_REALTIME_PRIORITY { config.class = NtPriorityClass::Realtime; }
            ProcessChange::Priority { old }
        }
        NtProcessSchedRequest::PriorityBoost { disabled } => {
            config.boost_disabled = disabled;
            ProcessChange::Boost
        }
    };
    Ok((config, change))
}

fn process_priority(mut task: NtSchedSnapshot, old_process_base: u8,
                    config: NtProcessSchedConfig) -> NtSchedSnapshot {
    let (low, high) = band(config.realtime());
    if task.relative_priority == 0 {
        let delta = config.base_priority as i16 - old_process_base as i16;
        task.base_priority = (task.base_priority as i16 + delta).clamp(low, high) as u8;
    } else {
        // A direct ThreadPriority request changes the absolute level but
        // preserves the previously selected relative priority. Process-wide
        // changes must re-derive that relationship, rather than shifting the
        // absolute override by the process delta.
        task.base_priority = derive_thread_base(config.base_priority, task.relative_priority, config.realtime());
    }
    task
}

/// Apply one thread request and re-derive that thread's nice. # C: O(threads)
#[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
pub fn apply_nt_thread(task: &Arc<Task>, request: NtThreadSchedRequest)
    -> Result<(), NtSchedError> {
    let (state, first) = task.thread_group.with_nt_sched(|process| {
        let state = validate_thread_request(task.sched.nt_snapshot(), process.config, request)?;
        task.sched.store_nt(state);
        Ok((state, process.is_first_thread(task)))
    })?;
    apply_nice(task, state, first);
    Ok(())
}

fn validate_thread_request(mut state: NtSchedSnapshot, config: NtProcessSchedConfig,
                           request: NtThreadSchedRequest) -> Result<NtSchedSnapshot, NtSchedError> {
    match request {
        NtThreadSchedRequest::Priority { priority, may_increase } => {
            if !(1..=31).contains(&priority) { return Err(NtSchedError::InvalidPriority); }
            if priority >= LOW_REALTIME_PRIORITY && !may_increase {
                return Err(NtSchedError::PrivilegeNotHeld);
            }
            state.base_priority = priority;
        }
        NtThreadSchedRequest::BasePriority(relative) => {
            if !valid_relative(relative, config.realtime()) { return Err(NtSchedError::InvalidPriority); }
            state.base_priority = derive_thread_base(config.base_priority, relative, config.realtime());
            state.relative_priority = relative;
        }
        NtThreadSchedRequest::PriorityBoost { disabled } => state.boost_disabled = disabled,
    }
    Ok(state)
}

const fn band(realtime: bool) -> (i16, i16) {
    if realtime { (LOW_REALTIME_PRIORITY as i16, 31) } else { (1, LOW_REALTIME_PRIORITY as i16 - 1) }
}

fn valid_relative(relative: i8, realtime: bool) -> bool {
    relative == -15 || relative == 15 || if realtime {
        (-7..=6).contains(&relative)
    } else { (-2..=2).contains(&relative) }
}

fn derive_thread_base(process_base: u8, relative: i8, realtime: bool) -> u8 {
    let (low, high) = band(realtime);
    if relative == -15 { return low as u8; }
    if relative == 15 { return high as u8; }
    (process_base as i16 + relative as i16).clamp(low, high) as u8
}

/// Re-derive one thread's nice from its native state; a zero reach leaves it.
#[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
fn apply_nice(task: &Arc<Task>, state: NtSchedSnapshot, first_thread: bool) {
    if let Some(nice) = super::task_nice(task, state, first_thread) {
        crate::live::runqueue::set_nice(task, nice);
    }
}

fn initial_state(task: &Task) -> (NtSchedSnapshot, bool) {
    task.thread_group.with_nt_sched(|process| {
        let mut state = NtSchedSnapshot::new(process.config.base_priority);
        state.boost_disabled = process.config.boost_disabled;
        (state, process.is_first_thread(task))
    })
}

/// Seed an unpublished native thread from its process configuration. Like a
/// fork-time child, the unpublished task's nice is written directly.
/// # C: O(threads)
pub fn initialize_new_thread(task: &Task) {
    let (state, first) = initial_state(task);
    task.sched.store_nt(state);
    if let Some(nice) = super::task_nice(task, state, first) { task.sched.store_nice(nice); }
}

/// Move the running task into its process's native priority configuration.
/// # C: O(threads)
#[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
pub fn initialize_current_process(task: &Task) {
    let rq = crate::live::runqueue::global().expect("native exec requires an installed runqueue");
    // SAFETY: exec runs preempt-disabled on the current task.
    let current = unsafe { rq.current_arc() };
    assert!(core::ptr::eq(current.as_ref(), task),
        "native process initialization targeted a non-current task");
    let (state, first) = initial_state(task);
    task.sched.store_nt(state);
    apply_nice(&current, state, first);
}
