//! `oom_score_adj` ABI,  the badness function.

use core::sync::atomic::Ordering;

use crate::{Task, TaskState};

/// Linux `OOM_SCORE_ADJ_MIN`, `OOM_SCORE_ADJ_MAX`, and score divisor.
pub const OOM_SCORE_ADJ_MIN: i32 = -1000;
pub const OOM_SCORE_ADJ_MAX: i32 = 1000;
const OOM_SCORE_ADJ_SCALE: i64 = 1000;
/// PID of the globally protected init task.
pub(super) const INITIAL_PID: u32 = 1;
static MANAGED_PAGES: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Install the PMM-derived count of managed physical pages.  OOM score
/// adjustment is undefined without this Linux `totalpages` equivalent, so no
/// fallback estimate is used.
pub fn install_managed_pages(managed_pages: u64) {
    MANAGED_PAGES.store(managed_pages, Ordering::Release);
}

pub(super) fn managed_pages() -> u64 { MANAGED_PAGES.load(Ordering::Acquire) }

impl Task {
    /// Set the Linux OOM score adjustment. Values outside the kernel ABI
    /// range are rejected rather than clamped into a different policy.
    pub fn set_oom_score_adj(&self, adjustment: i32) -> bool {
        if !(OOM_SCORE_ADJ_MIN..=OOM_SCORE_ADJ_MAX).contains(&adjustment) { return false; }
        self.oom_score_adj.store(adjustment, Ordering::Release);
        true
    }

    /// Read this task's Linux OOM score adjustment. # C: O(1)
    pub fn oom_score_adj(&self) -> i32 { self.oom_score_adj.load(Ordering::Acquire) }

    /// Still on the process list as far as selection is concerned: a task that
    /// has become a zombie or been reaped has already released its mm, so the
    /// reference's iteration never reaches it. # C: O(1)
    pub(super) fn oom_alive(&self) -> bool {
        self.state() != TaskState::Zombie && !self.reaped.load(Ordering::Acquire)
    }

    /// Marked by an earlier out-of-memory event and not yet gone. # C: O(1)
    pub(super) fn oom_marked(&self) -> bool { self.oom_victim.load(Ordering::Acquire) }

    pub(super) fn oom_eligible(&self) -> bool { self.oom_alive() && !self.oom_marked() }

    pub(super) fn try_claim_oom_victim(&self) -> bool {
        self.oom_eligible()
            && self.oom_victim.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire).is_ok()
    }

    /// Never a candidate at any scope: the protected init task and kernel
    /// threads, which own no user memory to reclaim. # C: O(1)
    pub(super) fn oom_unkillable(&self) -> bool {
        self.kernel_thread.load(Ordering::Acquire) || self.visible_pid() == INITIAL_PID
    }
}

/// Count this mm's resident mappings, swap entries and page-table frames.
pub(super) fn badness(mm: &vmm::AddressSpace, adjustment: i32, managed_pages: u64) -> i128 {
    let counters = mm.accounting_snapshot();
    let rss = counters.rss_pages();
    i128::from(rss.total()) + i128::from(rss.swapents) + i128::from(counters.page_table_frames)
        + i128::from(adjustment) * i128::from(managed_pages / OOM_SCORE_ADJ_SCALE as u64)
}

/// Normalized task score for procfs. # C: O(1)
pub fn task_score(task: &Task) -> Option<u64> {
    let total = managed_pages();
    if total == 0 { return None; }
    let mm = task.clone_mm_for_oom()?;
    let score = badness(&mm, task.oom_score_adj(), total).max(0);
    Some((score * i128::from(OOM_SCORE_ADJ_SCALE) / i128::from(total)) as u64)
}
