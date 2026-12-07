//! Mount retirement and deferred filesystem teardown.
use alloc::sync::Arc;
use crate::cleanup::{Deferred, Hooks, Link, Linked};
use super::Mount;

static DELAYED: Deferred<Mount> = Deferred::new();

// SAFETY: this link belongs exclusively to the mount and survives logical retirement.
unsafe impl Linked for Mount {
    fn link(&self) -> &Link<Self> { &self.retirement }
    fn finish(mount: Arc<Self>) { mount.cleanup(); }
}

/// Publish executor hooks and wake any pre-install batch. # C: O(1)
pub fn set_mount_cleanup_hooks(hooks: &'static Hooks<Mount>) { DELAYED.install(hooks); }

/// Embed the callback link in the new object. # C: O(1)
pub(super) fn new_link() -> Link<Mount> { DELAYED.new_link() }

/// Publish the final put to its executor. # C: O(contention)
pub(super) fn retire(mount: &Arc<Mount>) { DELAYED.retire(mount.clone()); }

/// Release one detached batch in process context. # C: O(batch teardown)
pub fn drain_delayed_mounts() { drain_delayed_mounts_count(); }

pub(crate) fn drain_delayed_mounts_count() -> usize { DELAYED.drain(Mount::cleanup) }

impl Mount {
    /// Complete a logically retired mount from its scheduled process callback.
    /// # C: O(filesystem shutdown)
    pub fn cleanup(self: Arc<Self>) {
        hal::kassert!(self.is_detached() && self.mnt_count() == 0, "cleanup requires a retired mount");
        self.sb.unlink_mount(self.mnt_id);
        let root = self.mnt_root.lock().take();
        let active = self.active.lock().take().expect("retired mount owns one active superblock");
        if let Some(root) = root { crate::dcache::dput(root); }
        drop(active);
    }
}
