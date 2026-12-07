//! Schedule final VFS puts on the current task or the process-context worker pool.
use super::{link_raw, NonNull, Task};
use crate::live::workqueue::StaticWork;
use sync::TaskWorkLink;
use vfs::{cleanup::Hooks, mount::Mount, FileHandle};

fn queue_file<'a>(link: NonNull<TaskWorkLink>, current: impl FnOnce() -> Option<&'a Task>) -> Result<(), ()> {
    if crate::preempt::in_interrupt() { return Err(()); }
    let Some(task) = current() else { return Err(()); };
    if task.kernel_thread.load(core::sync::atomic::Ordering::Acquire) { return Err(()); }
    link_raw(task, link).map(|_| ())
}

fn queue(link: NonNull<TaskWorkLink>) -> Result<(), ()> { queue_file(link, crate::current) }

fn drain_mounts(_: usize) { vfs::mount::drain_delayed_mounts(); }
fn drain_files(_: usize) { vfs::file::drain_delayed_files(); }

static DELAYED_MNTPUT: StaticWork = StaticWork::new(drain_mounts, 0);
static DELAYED_FPUT: StaticWork = StaticWork::new(drain_files, 0);

static MOUNT_HOOKS: Hooks<Mount> = Hooks::new(queue, || DELAYED_MNTPUT.schedule());
static FILE_HOOKS: Hooks<FileHandle> = Hooks::new(queue, || DELAYED_FPUT.schedule());

/// Install intrusive task-work admission and worker wakeups before VFS publication.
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

    #[repr(C)]
    struct Embedded {
        link: TaskWorkLink,
        runs: AtomicUsize,
    }

    unsafe fn run_embedded(link: *mut TaskWorkLink, task: *const ()) {
        assert!(!task.is_null());
        // SAFETY: link is the first repr(C) field of this live test owner.
        let owner = unsafe { &*link.cast::<Embedded>() };
        owner.runs.fetch_add(1, Ordering::Relaxed);
    }

    #[test]
    fn final_file_put_in_hardirq_or_softirq_bypasses_the_interrupted_user_task() {
        let owner = Task::new(23007, "file-put", SchedClass::Normal { weight: 1024 });
        owner.kernel_thread.store(false, Ordering::Release);
        preempt::irq_enter();
        let hard = queue_file(NonNull::dangling(), || Some(&owner));
        preempt::irq_exit();

        preempt::preempt_count_add(preempt::SOFTIRQ_OFFSET);
        let soft = queue_file(NonNull::dangling(), || Some(&owner));
        preempt::preempt_count_sub(preempt::SOFTIRQ_OFFSET);

        assert!(hard.is_err());
        assert!(soft.is_err());
        assert!(!crate::task_work::pending(&owner));
    }

    #[test]
    fn final_file_put_uses_its_embedded_node_on_the_owner_task() {
        let owner = Task::new(23008, "file-put", SchedClass::Normal { weight: 1024 });
        owner.kernel_thread.store(false, Ordering::Release);
        let work = Embedded { link: TaskWorkLink::new(run_embedded), runs: AtomicUsize::new(0) };

        assert!(queue_file(NonNull::from(&work.link), || Some(&owner)).is_ok());
        assert!(crate::task_work::pending(&owner));
        super::super::dispatch_as(&owner, &owner, false);
        assert_eq!(work.runs.load(Ordering::Relaxed), 1);
    }
}
