//! Schedule final VFS puts on the current task or the process-context worker pool.
use super::{add_current, add_resume, Arc, Box, Callback, Node, Task, TaskWork};
use crate::live::workqueue::StaticWork;
use vfs::{cleanup::{Hooks, TaskWork as ReservedWork}, mount::Mount, FileHandle};

impl Callback for Mount {
    fn run(self: Arc<Self>, _: &Task, _: TaskWork) { self.cleanup(); }
}

impl Callback for FileHandle {
    fn run(self: Arc<Self>, _: &Task, _: TaskWork) { self.finish_fput(); }
}

impl ReservedWork<Mount> for Node {
    fn queue(self: Box<Self>, mount: Arc<Mount>) -> Result<(), Arc<Mount>> {
        add_current(TaskWork(self), mount).map_err(|(_, mount)| mount)
    }
}

impl ReservedWork<FileHandle> for Node {
    fn queue(self: Box<Self>, file: Arc<FileHandle>) -> Result<(), Arc<FileHandle>> {
        queue_file(TaskWork(self), file, crate::current)
    }
}

fn queue_file<'a, T: Callback + 'static>(
    token: TaskWork, file: Arc<T>, current: impl FnOnce() -> Option<&'a Task>,
) -> Result<(), Arc<T>> {
    if crate::preempt::in_interrupt() { return Err(file); }
    let Some(task) = current() else { return Err(file); };
    add_resume(task, token, file).map_err(|(_, file)| file)
}

fn reserve<T: 'static>() -> Option<Box<dyn ReservedWork<T>>> where Node: ReservedWork<T> {
    let TaskWork(node) = TaskWork::try_new()?;
    Some(node)
}

fn drain_mounts(_: usize) { vfs::mount::drain_delayed_mounts(); }
fn drain_files(_: usize) { vfs::file::drain_delayed_files(); }

static DELAYED_MNTPUT: StaticWork = StaticWork::new(drain_mounts, 0);
static DELAYED_FPUT: StaticWork = StaticWork::new(drain_files, 0);

static MOUNT_HOOKS: Hooks<Mount> = Hooks::new(reserve, || DELAYED_MNTPUT.schedule());
static FILE_HOOKS: Hooks<FileHandle> = Hooks::new(reserve, || DELAYED_FPUT.schedule());

/// Install task-work reservations and worker wakeups before VFS publication.
/// # C: O(1) on an active CPU, O(CPUs) if a pending wake is redirected
pub fn install_vfs_cleanup() {
    vfs::mount::set_mount_cleanup_hooks(&MOUNT_HOOKS);
    vfs::file::set_file_cleanup_hooks(&FILE_HOOKS);
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::{AtomicUsize, Ordering};
    use crate::{preempt, SchedClass};

    struct Released(AtomicUsize);

    impl Callback for Released {
        fn run(self: Arc<Self>, _: &Task, _: TaskWork) { self.0.fetch_add(1, Ordering::Relaxed); }
    }

    #[test]
    fn final_file_put_in_hardirq_or_softirq_bypasses_the_interrupted_user_task() {
        let owner = Task::new(23007, "file-put", SchedClass::Normal { weight: 1024 });
        owner.kernel_thread.store(false, Ordering::Release);
        let release = Arc::new(Released(AtomicUsize::new(0)));
        let hard_token = TaskWork::try_new().unwrap();
        preempt::irq_enter();
        let hard = queue_file(hard_token, release.clone(), || Some(&owner));
        preempt::irq_exit();

        let soft_token = TaskWork::try_new().unwrap();
        preempt::preempt_count_add(preempt::SOFTIRQ_OFFSET);
        let soft = queue_file(soft_token, release.clone(), || Some(&owner));
        preempt::preempt_count_sub(preempt::SOFTIRQ_OFFSET);

        assert!(Arc::ptr_eq(&hard.err().expect("hardirq must retain the delayed put"), &release));
        assert!(Arc::ptr_eq(&soft.err().expect("softirq must retain the delayed put"), &release));
        assert!(!crate::task_work::pending(&owner));
        assert!(queue_file(TaskWork::try_new().unwrap(), release.clone(), || Some(&owner)).is_ok());
        assert!(crate::task_work::pending(&owner));
        super::super::dispatch_as(&owner, &owner, false);
        assert_eq!(release.0.load(Ordering::Relaxed), 1);
    }
}
