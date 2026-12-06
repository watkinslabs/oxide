//! Asynchronous ext4 page-cache look-ahead, matching Linux's async readahead.
//!
//! Linux submits readahead in the reader's context with the mapping pinned by
//! the caller's file reference, so neither the address space nor the inode can
//! be torn down under a fill. Oxide defers the fill to a worker; the queued job
//! therefore carries the same pin: the canonical mapping owner (`FileRmap`),
//! taken while the submitting caller still holds the inode, and fill admission
//! against final eviction (`begin_fill`) when it runs.

extern crate alloc;

use alloc::boxed::Box;
use alloc::sync::Arc;
use core::sync::atomic::Ordering;

use super::Ext4FrameStore;

pub(super) struct Job {
    store: Arc<Ext4FrameStore>,
    /// Address-space pin held for the job's lifetime; publication names it.
    mapping: Arc<vmm::FileRmap>,
    start: u64,
    pages: u64,
}

impl Job {
    /// Execute and retire the queued request. # C: O(pages / window) reads
    pub(super) fn run(self) {
        self.store.readahead_sync(&self.mapping, self.start, self.pages);
        self.store.readahead_queued.store(false, Ordering::Release);
    }
}

/// Build one job, or none when a request is already queued or the mapping
/// owner is gone. The submitter holds the inode, so the owner upgrade only
/// fails for a request with no live address space to fill. # C: O(1)
pub(super) fn prepare(store: &Ext4FrameStore, start: u64, pages: u64) -> Option<Job> {
    if pages == 0 { return None; }
    let mapping = store.rmap.lock().upgrade()?;
    if store.readahead_queued.swap(true, Ordering::AcqRel) { return None; }
    Some(Job { store: store.self_arc(), mapping, start, pages })
}

#[cfg(target_os = "oxide-kernel")]
fn run(raw: usize) {
    // SAFETY: `raw` is produced by `Box::into_raw` below and queued exactly
    // once; the workqueue invokes this function before the job is reclaimed.
    let job = unsafe { Box::from_raw(raw as *mut Job) };
    job.run();
}

pub(super) fn schedule(store: &Ext4FrameStore, start: u64, pages: u64) {
    let Some(job) = prepare(store, start, pages) else { return };
    let raw = Box::into_raw(Box::new(job));
    #[cfg(target_os = "oxide-kernel")]
    if sched::live::workqueue::queue_work(run, raw as usize) { return; }
    // Hosted tests have no kernel worker. Run synchronously so the behavior is
    // still tested rather than silently discarding the read-ahead request.
    // SAFETY: queue_work returned false, so ownership remains here.
    let job = unsafe { Box::from_raw(raw) };
    job.run();
}
