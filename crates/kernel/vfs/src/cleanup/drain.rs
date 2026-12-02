//! Explicit quiescence boundary over the existing deferred VFS owners.

/// Finish deferred file and mount teardown until both queues are empty.
///
/// The caller must provide lifecycle quiescence: concurrent producers can keep
/// either queue nonempty indefinitely. File teardown runs first because its
/// final mount-pin release can enqueue mount teardown.
/// # C: O(deferred file and mount teardown)
pub fn drain_delayed_cleanup() {
    loop {
        let files = crate::file::drain_delayed_files_count();
        let mounts = crate::mount::drain_delayed_mounts_count();
        if files == 0 && mounts == 0 { return; }
    }
}
