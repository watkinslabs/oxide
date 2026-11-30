//! Mount retirement and deferred filesystem teardown.

use alloc::{boxed::Box, sync::Arc};
use crate::irq_lock::IrqLock;
use super::{Mount, MountClass};

/// A reserved owner-thread callback. Rejection transfers the mount to the caller.
pub trait MountTaskWork: Send + Sync {
    /// Queue cleanup for the current task. # C: O(1)
    fn queue(self: Box<Self>, mount: Arc<Mount>) -> Result<(), Arc<Mount>>;
}

type Make = fn() -> Option<Box<dyn MountTaskWork>>;
type Wake = fn();

static HOOKS: IrqLock<Option<(Make, Wake)>, MountClass> = IrqLock::new(None);
static DELAYED: IrqLock<Option<Arc<Mount>>, MountClass> = IrqLock::new(None);

/// Install executor hooks before mount creation. Wake any earlier retirements.
/// # C: O(1)
pub fn set_mount_cleanup_hooks(make: Make, wake: Wake) {
    HOOKS.with(|hooks| *hooks = Some((make, wake)));
    if DELAYED.with(|head| head.is_some()) { wake(); }
}

pub(super) fn reserve_task_work() -> Option<Box<dyn MountTaskWork>> {
    let (make, _) = HOOKS.with(|hooks| *hooks)?;
    make()
}

pub(super) fn retire(mount: &Arc<Mount>) {
    mount.sb.unlink_mount(mount.mnt_id);
    let token = mount.cleanup_task.lock().take();
    let owned = match token {
        Some(token) => match token.queue(mount.clone()) {
            Ok(()) => return,
            Err(mount) => mount,
        },
        None => mount.clone(),
    };
    let first = DELAYED.with(|head| {
        let previous = head.take();
        let first = previous.is_none();
        *owned.delayed_next.lock() = previous;
        *head = Some(owned);
        first
    });
    if first {
        if let Some((_, wake)) = HOOKS.with(|hooks| *hooks) { wake(); }
    }
}

/// Run a detached batch in process context, outside the pending-list lock.
/// # C: O(retired mounts + filesystem shutdown)
pub fn drain_delayed_mounts() {
    let mut head = DELAYED.with(Option::take);
    while let Some(mount) = head {
        head = mount.delayed_next.lock().take();
        mount.cleanup();
    }
}

impl Mount {
    /// Complete a logically retired mount from its scheduled process callback.
    /// # C: O(filesystem shutdown)
    pub fn cleanup(self: Arc<Self>) {
        hal::kassert!(self.is_detached() && self.mnt_count() == 0, "cleanup requires a retired mount");
        let root = self.mnt_root.lock().take();
        let active = self.active.lock().take().expect("retired mount owns one active superblock");
        if let Some(root) = root { crate::dcache::dput(root); }
        drop(active);
    }
}
