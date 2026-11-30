//! Adapt the mount's reserved callback to task work or the kworker pool.
use super::{add_current, Arc, Box, Callback, Node, Task, TaskWork};
use crate::live::workqueue::StaticWork;
use vfs::mount::{Mount, MountTaskWork};

impl Callback for Mount {
    fn run(self: Arc<Self>, _: &Task, _: TaskWork) { self.cleanup(); }
}

impl MountTaskWork for Node {
    fn queue(self: Box<Self>, mount: Arc<Mount>) -> Result<(), Arc<Mount>> {
        add_current(TaskWork(self), mount).map_err(|(_, mount)| mount)
    }
}

fn reserve() -> Option<Box<dyn MountTaskWork>> {
    let TaskWork(node) = TaskWork::try_new()?;
    Some(node)
}

fn drain(_: usize) { vfs::mount::drain_delayed_mounts(); }

static DELAYED_MNTPUT: StaticWork = StaticWork::new(drain, 0);

/// Connect VFS final mount puts to sleepable contexts before mount creation.
/// # C: O(1)
pub fn install_mount_cleanup() {
    vfs::mount::set_mount_cleanup_hooks(reserve, || DELAYED_MNTPUT.schedule());
}
