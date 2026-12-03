// `commit=` — the periodic journal commit.
//
// The reference gives every journal a thread that sleeps until the running
// transaction is `commit=` seconds old and then commits it, so a machine that
// crashes loses at most that much work whether or not anything called `sync`.
// Nothing here has a per-journal thread, so one periodic timer walks the live
// mounts and commits the ones whose interval has elapsed. The interval stays
// per mount, exactly as the journal's own commit interval is.
//
// The same walk also paces `init_itable=`: lazy inode-table initialisation is
// the reference's other per-filesystem background job, and giving it a second
// registry of live mounts would be a second answer to "which filesystems are
// mounted" — free to disagree with this one.
//
// Module manifest:
// - due: the "which transaction is old enough" decision, with no registry and
//   no clock behind it.

pub mod due;

use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;

use crate::Mount;

/// Every mount whose journal this timer commits. `Weak`, so registering does
/// not keep a filesystem alive past its unmount; dead entries are pruned by the
/// walk that finds them.
static MOUNTS: sync::Spinlock<Vec<Registered>, sync::Superblock> =
    sync::Spinlock::new(Vec::new());

/// One registered mount and when this timer last committed its journal.
struct Registered {
    mount: Weak<Mount>,
    /// Monotonic timestamp of the last periodic commit. `None` until the first
    /// tick sees it — the registration path has no clock of its own, and a
    /// mount that has never been ticked has nothing old enough to commit.
    last_ns: Option<u64>,
    /// Lazy inode-table initialisation state: when the last group finished,
    /// how long that group earned as a pause, and which group to look from
    /// next. `None` timestamp = no group done yet, so the next may start at
    /// once.
    itable: ItableProgress,
    error_report: ErrorReportProgress,
}

/// How far lazy inode-table initialisation has got on one mount.
#[derive(Clone, Copy, Default)]
struct ItableProgress {
    /// Completion time of the last group. The next pause begins here, after
    /// the table write, rather than at the periodic tick that started it.
    last_ns: Option<u64>,
    wait_ns: u64,
    next_group: u32,
    /// Every group has been initialised; nothing left to walk.
    done: bool,
}

#[derive(Clone, Copy, Default)]
struct ErrorReportProgress {
    next_ns: Option<u64>,
    arm_initial: bool,
}

const NS_PER_SEC: u64 = 1_000_000_000;
const INITIAL_ERROR_REPORT_SEC: u64 = 5 * 60;

/// Register `mount`'s journal for periodic commits. Idempotent per mount.
/// # C: O(N_mounts)
/// Drive the periodic commit from the flusher's pass.
///
/// Registered with the block layer at mount, alongside the page-cache flush.
/// Until this existed `tick` had no caller outside its own tests: the registry
/// filled up at mount and nothing ever walked it, so the `commit=` interval
/// committed nothing and the only commits were the ones an operation performed
/// on its own stack.
/// # C: O(N_mounts) + O(dirty) per due mount
pub fn flush_pass() {
    let now_ns = timekeeper::monotonic_ns();
    let _ = vfs::writeback::background_writeback_pass(now_ns);
    tick(now_ns);
}

/// Register a mount with the periodic committer, and make sure the flusher
/// knows to visit it. Idempotent on both halves: a mount already registered is
/// skipped, and the block layer keeps one entry per flusher.
/// # C: O(N_mounts)
pub fn register(mount: &Arc<Mount>) {
    block::pagecache::register_fs_flusher(flush_pass);
    let has_errors = mount.error_record().count != 0;
    let mut g = MOUNTS.lock();
    if g.iter().any(|r| Weak::as_ptr(&r.mount) == Arc::as_ptr(mount)) { return; }
    g.push(Registered { mount: Arc::downgrade(mount), last_ns: None,
                        itable: ItableProgress::default(),
                        error_report: ErrorReportProgress { next_ns: None, arm_initial: has_errors } });
}

pub(crate) fn ensure_error_report(mount: &Mount) {
    let now_ns = timekeeper::monotonic_ns();
    let mut g = MOUNTS.lock();
    let seconds = mount.err_report_sec();
    if seconds == 0 { return; }
    let Some(r) = g.iter_mut().find(|r| r.mount.as_ptr() == mount as *const Mount) else { return };
    if r.error_report.next_ns.is_none() {
        r.error_report.arm_initial = false;
        r.error_report.next_ns = Some(now_ns.saturating_add(u64::from(seconds).saturating_mul(NS_PER_SEC)));
    }
}

pub(crate) fn reschedule_error_report_at(mount: &Mount, seconds: u32, now_ns: u64) {
    let mut g = MOUNTS.lock();
    let Some(r) = g.iter_mut().find(|r| r.mount.as_ptr() == mount as *const Mount) else { return };
    r.error_report.arm_initial = false;
    r.error_report.next_ns = (seconds != 0).then(||
        now_ns.saturating_add(u64::from(seconds).saturating_mul(NS_PER_SEC)));
}

/// Remove this mount from future walks and drain any already-selected work
/// before the caller releases the block device for reuse. # C: O(N_mounts)
pub(crate) fn unregister(mount: &Arc<Mount>) -> crate::mount::WritebackState {
    MOUNTS.lock().retain(|r| r.mount.as_ptr() != Arc::as_ptr(mount));
    // SAFETY: final filesystem teardown is in process context with no spinlock held.
    let mut active = unsafe { mount.background_active.lock() };
    core::mem::replace(&mut *active, crate::mount::WritebackState::Closed)
}

/// A snapshot can outlive registry removal. Serialize the active check with
/// the job itself, so unmount also waits for a job that already started.
/// # C: O(job)
fn while_active(mount: &Mount, job: impl FnOnce()) {
    // Both walks can be called by writeback. A busy mount has a worker already.
    let Some(active) = mount.background_active.try_lock() else { return };
    if *active == crate::mount::WritebackState::Writable && !mount.vfs_superblock().is_some_and(|sb| sb.sb_rdonly() || sb.is_frozen()) { job(); }
}

fn while_open(mount: &Mount, job: impl FnOnce()) {
    // SAFETY: the periodic worker is process context and holds no filesystem lock.
    let active = unsafe { mount.background_active.lock() };
    if *active != crate::mount::WritebackState::Closed { job(); }
}

/// Checkpoint retained transactions, then commit every registered journal whose
/// `commit=` interval has elapsed. The two operations intentionally belong to
/// adjacent passes: a newly published commit remains replayable until the next
/// background checkpoint owner runs.
///
/// `now_ns` is the timer subsystem's own monotonic time, which is why this
/// takes it rather than reading a clock: it is the same time base every other
/// periodic in the kernel is paced by.
/// # C: O(N_mounts) + O(dirty) per due mount
pub fn tick(now_ns: u64) {
    let (mounts, due, error_reports): (Vec<Arc<Mount>>, Vec<Arc<Mount>>, Vec<(Arc<Mount>, u64)>) = {
        let mut g = MOUNTS.lock();
        g.retain(|r| r.mount.strong_count() > 0);
        let mut mounts = Vec::new();
        let mut due = Vec::new();
        let mut error_reports = Vec::new();
        for r in g.iter_mut() {
            let Some(m) = r.mount.upgrade() else { continue };
            if r.error_report.arm_initial {
                r.error_report.arm_initial = false;
                let seconds = m.err_report_sec();
                if seconds != 0 {
                    r.error_report.next_ns = Some(now_ns.saturating_add(
                        INITIAL_ERROR_REPORT_SEC.saturating_mul(NS_PER_SEC)));
                }
            }
            if r.error_report.next_ns.is_some_and(|next| now_ns >= next) {
                let seconds = m.err_report_sec();
                r.error_report.next_ns = (seconds != 0).then(||
                    now_ns.saturating_add(u64::from(seconds).saturating_mul(NS_PER_SEC)));
                error_reports.push((Arc::clone(&m),
                    m.error_report_generation.load(core::sync::atomic::Ordering::Acquire)));
            }
            mounts.push(Arc::clone(&m));
            match r.last_ns {
                // First sighting: start this mount's interval now rather than
                // committing a transaction whose age is unknown.
                None => r.last_ns = Some(now_ns),
                // A batch that filled asked for this commit; its age has not
                // run out yet but its block budget has.
                Some(_) if m.batch_full.load(core::sync::atomic::Ordering::Acquire) => {
                    r.last_ns = Some(now_ns);
                    due.push(m);
                }
                Some(last) if due::is_due(last, now_ns, m.behaviour().commit_secs) => {
                    // Stamped whether or not the commit below succeeds: a
                    // persistently failing device would otherwise turn every
                    // tick into another attempt.
                    r.last_ns = Some(now_ns);
                    due.push(m);
                }
                Some(_) => {}
            }
        }
        (mounts, due, error_reports)
    };
    for (m, generation) in error_reports {
        // SAFETY: the timer walk runs in process context with no filesystem lock.
        let _report = unsafe { m.error_report_active.lock() };
        if m.error_report_generation.load(core::sync::atomic::Ordering::Acquire) == generation {
            while_open(&m, || m.report_error_history());
        }
    }
    // A journal commit and its checkpoint are separate owners. Complete work
    // retained by the previous pass before publishing any new commit, but do
    // not immediately checkpoint a transaction this pass just committed.
    // This keeps home-block writeback off the timer's commit critical path.
    for m in &mounts { while_active(m, || {
        let _ = m.flush_error_history();
        let _ = m.flush_superblock_update_active();
        let _ = m.checkpoint_pending_background();
    }); }
    // Outside the registry lock: a commit sleeps on device I/O, and holding a
    // spinlock across that would park every other mount's registration behind
    // this one's disk.
    for m in due {
        // Cleared before the attempt: a commit that fails must not leave the
        // request latched, or a persistently failing device turns every visit
        // into another commit of the same batch.
        while_active(&m, || {
            m.batch_full.store(false, core::sync::atomic::Ordering::Release);
            let _ = m.commit_batch_background();
        });
    }
    run_itable_init(now_ns);
}

/// Advance lazy inode-table initialisation by at most ONE group per mount per
/// tick. A group is a large write; the pause `init_itable=` names is what keeps
/// the whole job from being a device-wide stall, and doing several groups in
/// one tick would spend the pause before earning it.
/// # C: O(N_mounts) + O(itable bytes) per due mount
fn run_itable_init(now_ns: u64) {
    #[cfg(target_os = "oxide-kernel")]
    run_itable_init_measured(now_ns, timekeeper::monotonic_ns);
    #[cfg(not(target_os = "oxide-kernel"))]
    run_itable_init_measured(now_ns, || now_ns);
}

/// Run one due group per mount and price its pause from the exact duration of
/// the device operation. Keeping the clock injectable makes the production
/// timing boundary deterministic under hosted tests.
/// # C: O(N_mounts) + O(itable bytes) per due mount
fn run_itable_init_measured(now_ns: u64, mut clock: impl FnMut() -> u64) {
    let due: Vec<(Arc<Mount>, u32, u32)> = {
        let mut g = MOUNTS.lock();
        let mut due = Vec::new();
        for r in g.iter_mut() {
            let Some(m) = r.mount.upgrade() else { continue };
            if r.itable.done { continue; }
            // `noinit_itable` is what turns the job off entirely.
            let Some(mult) = m.behaviour().li_wait_mult else { continue };
            if !crate::itable_init::decide::is_due(r.itable.last_ns, r.itable.wait_ns, now_ns) {
                continue;
            }
            due.push((m, r.itable.next_group, mult));
        }
        due
    };
    for (m, from, mult) in due {
        let started_ns = clock();
        let mut outcome = None;
        let sb = m.vfs_superblock();
        if let Some(sb) = &sb { if !sb.sb_start_write_trylock() { continue; } }
        while_active(&m, || { outcome = Some(m.init_next_inode_table(from)); });
        if let Some(sb) = sb { sb.sb_end_write(); }
        let Some(outcome) = outcome else { continue };
        let finished_ns = clock().max(started_ns);
        let mut g = MOUNTS.lock();
        let Some(r) = g.iter_mut().find(|r| Weak::as_ptr(&r.mount) == Arc::as_ptr(&m)) else { continue };
        match outcome {
            // Nothing left to initialise: stop walking this mount's groups
            // rather than re-reading every descriptor on every tick.
            Ok(None) => r.itable.done = true,
            Ok(Some(n)) => {
                r.itable.next_group = n.saturating_add(1);
                r.itable.last_ns = Some(finished_ns);
                r.itable.wait_ns = crate::itable_init::decide::wait_after_group_ns(
                    finished_ns.saturating_sub(started_ns), mult);
            }
            // A group that could not be initialised is skipped, not retried
            // forever: the rest of the filesystem's groups still want doing.
            Err(_) => {
                r.itable.next_group = from.saturating_add(1);
                r.itable.last_ns = Some(finished_ns);
                r.itable.wait_ns = crate::itable_init::decide::wait_after_group_ns(
                    finished_ns.saturating_sub(started_ns), mult);
            }
        }
    }
}

/// Register the periodic commit with the timer subsystem. Called by the mount
/// path, so a kernel that never mounts an ext4 filesystem never arms it.
/// Idempotent. # C: O(1)
#[cfg(target_os = "oxide-kernel")]
pub fn arm() {
    use core::sync::atomic::{AtomicBool, Ordering};
    static DONE: AtomicBool = AtomicBool::new(false);
    if DONE.swap(true, Ordering::AcqRel) { return; }
    timer::register_periodic(due::TICK_PERIOD_NS, tick);
}

/// Hosted: there is no timer subsystem to arm, and the decision the tick would
/// make is driven directly. # C: O(1)
#[cfg(not(target_os = "oxide-kernel"))]
pub fn arm() {}

/// Exclusive right to run — or to be safe from — the periodic walk.
///
/// `tick` and `run_itable_init` walk EVERY registered mount, not the caller's,
/// and a mount registers itself the moment it is opened. So a case that drives
/// the walk advances the state of mounts belonging to cases running beside it:
/// it closes out a group another case started, stamping that mount's `last_ns`
/// with a timestamp that case never wrote, and it initialises inode tables a
/// case was about to make assertions about. Both were measured — 5 failures in
/// 400 runs of the whole binary across three cases, in two different modules.
///
/// Every case that drives the walk takes this, and so does every case whose
/// own mount must not be walked underneath it. Registration is NOT serialised:
/// other files hold live mounts throughout and that is harmless.
/// # C: O(wait)
#[cfg(test)]
pub(crate) fn test_walk_claim() -> std::sync::MutexGuard<'static, ()> {
    static WALK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    WALK.lock().unwrap_or_else(|e| e.into_inner())
}

#[cfg(test)]
mod tests;
