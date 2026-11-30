// Linux-style epoll interest and ready lists. Each EpItem owns one
// source callback; callbacks queue that item, while epoll_wait drains
// the ready list and requeues level-triggered items that remain ready.





use alloc::collections::VecDeque;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use sync::{Spinlock, TaskList as TaskListClass};
use vfs::{File, FileType, Ino, InodeRef};
use vfs::{InodeBuilder, default_inode_ops, mk_mode};
use irq_lock::EpollIrqLock;

// Module manifest:
//   policy   — pure epoll_ctl / ioctl decision rules (ungated, hosted-tested)
//   nest     — ep_loop_check graph walks feeding policy::nesting_admits
//   scan     — ready-list drain + level requeue for one epoll_wait batch
//   irq_lock — IRQ-safe callback state + preallocated ready-list capacity
//   fileops  — the epoll inode's i_fop: release, poll, fdinfo, EPIOC* ioctls
//   syscalls — the six ABI entry points: fd resolution, usercopy, mutation
#[path = "epoll/policy.rs"]
pub mod policy;
#[path = "epoll/nest.rs"]
mod nest;
#[path = "epoll/scan.rs"]
mod scan;
#[path = "epoll/irq_lock.rs"]
mod irq_lock;
#[path = "epoll/fileops.rs"]
mod fileops;
#[path = "epoll/syscalls.rs"]
mod syscalls;
pub use syscalls::{sys_epoll_create, sys_epoll_create1, sys_epoll_ctl, sys_epoll_pwait, sys_epoll_pwait2, sys_epoll_wait};
#[cfg(target_os = "oxide-kernel")]
pub use fileops::handle_epoll_ioctl;

/// epoll's reserved inode-number range. An instance's number is its slot index
/// folded into that range, so it can never become a neighbouring owner's.
use vfs::pseudo_ino::EPOLL as INO_REGION;

/// The clock every deadline in this module is expressed against.
/// # C: O(1)
pub(super) fn monotonic_ns() -> u64 {
    use hal::TimerOps;
    #[cfg(target_arch = "x86_64")]
    { hal_x86_64::X86TimerOps::monotonic_ns().0 }
    #[cfg(target_arch = "aarch64")]
    { hal_aarch64::ArmTimerOps::monotonic_ns().0 }
}

// Park / wake plumbing lives in `sched::live` so net/IPC layers
// (which don't depend on `fs`) can trigger epoll wakeups without a
// circular crate edge. See `sched::live::EPOLL_GLOBAL_WAIT` and
// `sched::live::notify_epoll_waiters`.

/// DIAG bound: cap on `[epoll-lvl]` lines so the busy-loop trace can't flood.
/// Gated behind the off-by-default `debug-epoll` feature (NOT `debug-boot`),
/// so it ships only when explicitly diagnosing a level-triggered epoll spin.
#[cfg(feature = "debug-epoll")]
pub(super) static EPOLL_DIAG_N: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// Consume one bounded epoll diagnostic slot.  This stays permanently behind
/// `debug-epoll`: it is a boot investigation aid, never production logging.
#[cfg(feature = "debug-epoll")]
pub(super) fn diag_slot() -> bool {
    EPOLL_DIAG_N.fetch_add(1, Ordering::Relaxed) < 1_024
}

#[cfg(target_arch = "x86_64")]
pub(super) const EPOLL_EVENT_SIZE: usize = 12;
#[cfg(target_arch = "aarch64")]
pub(super) const EPOLL_EVENT_SIZE: usize = 16;

#[cfg(target_arch = "x86_64")]
pub(super) const EPOLL_DATA_OFF: usize = 4;
#[cfg(target_arch = "aarch64")]
pub(super) const EPOLL_DATA_OFF: usize = 8;

/// `EP_MAX_EVENTS = INT_MAX / sizeof(struct epoll_event)`:
/// `epoll_wait`'s `maxevents` upper bound, rejected with EINVAL beyond this —
/// guards the `maxevents * sizeof(epoll_event)` output-buffer size against
/// overflow on the ABI's ioctl/copy path.
pub(super) const EP_MAX_EVENTS: i32 = i32::MAX / EPOLL_EVENT_SIZE as i32;

pub struct EpItem {
    pub fd: i32,
    /// Unique per-epitem subscription id (Linux registers a wait-queue callback
    /// per epitem, NOT per epoll instance). Keying the inode's `PollSubscribers`
    /// on this — not `ep.id` — is what lets ONE epoll watch several fds that
    /// share a `PollSubscribers` source without one ADD replacing another's
    /// registration, and lets a `DEL` of one such fd not orphan the others'
    /// wake (the missing-wake that stalled socket-activated userdbd).
    pub sub_id: u32,
    /// Watched open file description captured at ADD. Linux epoll keys an
    /// interest to the file description, not to a later fd-number lookup in the
    /// caller's table; fd reuse after ADD must not retarget the interest.
    pub file: Weak<File>,
    pub poll_source: Option<Arc<vfs::PollSubscribers>>,
    /// Uid whose `max_user_watches` budget this interest is charged against;
    /// released exactly once, by `detach`.
    charged_uid: u32,
    state: EpollIrqLock<EpItemState>,
    pub queued: AtomicBool,
    /// `debug-displaystack` records only interests created by Mutter.  The
    /// owner is captured at ADD time because a source callback runs in the
    /// publisher's task, not the epoll waiter's task.
    #[cfg(all(target_os = "oxide-kernel", feature = "debug-displaystack"))]
    display_owner: bool,
    ep: alloc::sync::Weak<EpollData>,
    callback: Arc<EpItemNotify>,
}

pub struct EpItemState {
    pub events: u32,
    pub data:   u64,
    pub active: bool,
    pub armed:  bool,
}

struct EpItemNotify { item: alloc::sync::Weak<EpItem> }

impl vfs::EpollNotify for EpItemNotify {
    fn notify(&self) {
        if let Some(item) = self.item.upgrade() {
            #[cfg(feature = "debug-displaystack")]
            {
                #[cfg(target_os = "oxide-kernel")]
                if item.display_owner {
                    klog::write_raw(b"[EP-NOTIFY fd=");
                    klog::write_dec_u64(item.fd as u64);
                    if let Some(file) = item.file.upgrade() {
                        klog::write_raw(b" ino=");
                        klog::write_hex_u64(file.inode().ino());
                    }
                    klog::write_raw(b"]\n");
                }
            }
            EpItem::queue(&item, true);
        }
    }
}

impl vfs::FileEpollLink for EpItemNotify {
    fn release(&self) {
        if let Some(item) = self.item.upgrade() { EpItem::detach(&item); }
    }
}

impl EpItem {
    /// Allocate one interest object and its source-specific callback. # C: O(1)
    pub(super) fn new(ep: &Arc<EpollData>, fd: i32, sub_id: u32, events: u32, data: u64, file: Arc<File>, poll_source: Option<Arc<vfs::PollSubscribers>>) -> Arc<Self> {
        let weak_ep = Arc::downgrade(ep);
        #[cfg(all(target_os = "oxide-kernel", feature = "debug-displaystack"))]
        let display_owner = sched::live::current()
            .map(|task| task.with_exe_path(|path| path.map(|path| {
                path.contains("gnome-shell") || path.contains("mutter")
            }).unwrap_or(false)))
            .unwrap_or(false);
        Arc::new_cyclic(|item| Self {
            fd, sub_id, file: Arc::downgrade(&file), poll_source,
            charged_uid: ep.owner_uid,
            state: EpollIrqLock::new(EpItemState { events, data, active: true, armed: true }),
            queued: AtomicBool::new(false),
            #[cfg(all(target_os = "oxide-kernel", feature = "debug-displaystack"))]
            display_owner,
            ep: weak_ep,
            callback: Arc::new(EpItemNotify { item: item.clone() }),
        })
    }

    /// Weak callback registered under this epitem's subscription id. # C: O(1)
    pub(super) fn callback(&self) -> alloc::sync::Weak<dyn vfs::EpollNotify> {
        Arc::downgrade(&(self.callback.clone() as Arc<dyn vfs::EpollNotify>))
    }

    /// Weak backlink registered on the watched open file description. # C: O(1)
    pub(super) fn file_link(&self) -> alloc::sync::Weak<dyn vfs::FileEpollLink> {
        Arc::downgrade(&(self.callback.clone() as Arc<dyn vfs::FileEpollLink>))
    }

    /// True when `file` is this interest's original open description. # C: O(1)
    pub(super) fn file_is(&self, file: &Arc<File>) -> bool {
        Weak::ptr_eq(&self.file, &Arc::downgrade(file))
    }

    /// Effective Linux readiness, including unrequested ERR/HUP. # C: backend
    pub(super) fn ready(&self, events: u32) -> u32 {
        let Some(file) = self.file.upgrade() else { return 0; };
        let raw = file.poll();
        (raw & events) | (raw & (vfs::POLL_ERR | vfs::POLL_HUP))
    }

    /// Put this epitem on its epoll ready list at most once. # C: O(1)
    pub(super) fn queue(item: &Arc<Self>, wake: bool) {
        // A callback that interrupts an in-flight queue of this same item sees
        // the published queued bit and returns without touching its state lock.
        if item.queued.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire).is_err() { return; }
        let state = item.state.lock();
        if !state.active || !state.armed {
            item.queued.store(false, Ordering::Release);
            return;
        }
        let Some(ep) = item.ep.upgrade() else { item.queued.store(false, Ordering::Release); return; };
        ep.ready.lock().push_back(Arc::clone(item));
        drop(state);
        #[cfg(feature = "debug-epoll")]
        if diag_slot() {
            klog::write_raw(b"[EPQ ep="); klog::write_dec_u64(ep.id as u64);
            klog::write_raw(b" fd="); klog::write_dec_u64(item.fd as u64);
            klog::write_raw(b" wake="); klog::write_dec_u64(wake as u64);
            klog::write_raw(b"]\n");
        }
        if wake {
            ep.poll_subs.notify_mask(vfs::POLL_IN);
            #[cfg(target_os = "oxide-kernel")]
            ep.waiters.wake_all();
        }
    }


    /// Idempotently unlink an interest from source, watched file, and epoll
    /// lists. Used by DEL, epoll release, and watched-file final fput.
    /// # C: O(N_entries + N_ready + N_file_links)
    pub(super) fn detach(item: &Arc<Self>) {
        {
            let mut state = item.state.lock();
            if !state.active { return; }
            state.active = false;
            state.armed = false;
        }
        vfs::epoll_limits::release_watches(item.charged_uid, 1);
        if let Some(subs) = item.poll_source.as_ref() { subs.unsubscribe(item.sub_id); }
        if let Some(file) = item.file.upgrade() { file.epoll_unlink(item.sub_id); }
        if let Some(ep) = item.ep.upgrade() {
            ep.entries.lock().retain(|entry| !Arc::ptr_eq(entry, item));
            ep.ready.lock().retain(|entry| !Arc::ptr_eq(entry, item));
        }
        item.queued.store(false, Ordering::Release);
    }
}

pub(super) use policy::{EPOLLET, EPOLLEXCLUSIVE, EPOLLONESHOT,
                        EPOLL_CTL_ADD, EPOLL_CTL_DEL, EPOLL_CTL_MOD};

/// Per-inode epoll state (Linux `i_private`).
pub struct EpollData {
    pub id:      u32,
    /// Real uid the interests of this instance are charged to. Linux keys the
    /// `max_user_watches` counter on the `user_struct` captured at
    /// `epoll_create`, not on the caller of each `epoll_ctl`.
    pub owner_uid: u32,
    /// Thread that called `epoll_create`, for diagnostics only. The shared
    /// trace budget retires long before a late instance is created, so the
    /// `EPADD` line that would otherwise name the owner is not there when a
    /// stuck instance is finally reported.
    #[cfg(feature = "debug-epoll")]
    pub owner_pid: u32,
    /// `EPIOCSPARAMS`/`EPIOCGPARAMS` busy-poll parameters.
    pub busy_poll_usecs:  AtomicU32,
    pub busy_poll_budget: AtomicU32,
    pub prefer_busy_poll: AtomicU32,
    pub entries: Spinlock<Vec<Arc<EpItem>>, TaskListClass>,
    ready:       EpollIrqLock<VecDeque<Arc<EpItem>>>,
    poll_subs:   Arc<vfs::PollSubscribers>,
    /// F181: per-EpollData WaitList (Arc'd so subscribers can hold
    /// Weak). epoll_wait parks here; F181-aware event sites wake
    /// only the EpollData that subscribed via `epoll_ctl(ADD)`.
    /// Kernel-only — hosted tests don't run the scheduler.
    #[cfg(target_os = "oxide-kernel")]
    pub waiters: Arc<sched::live::WaitList>,
}

impl EpollData {
    /// Level-interest fallback for sources that publish NO readiness callback.
    ///
    /// Real epoll implementations have no counterpart: the ready list is
    /// strictly driven by wait-queue wakeups from insert/modify/level
    /// re-injection, with no timer, workqueue, or rescan of the interest tree
    /// at all. Every readiness transition is a wakeup, so a source with no
    /// wakeup is simply broken and visibly so.
    ///
    /// This kernel still has a handful of pollable objects whose mask moves
    /// with no `PollSubscribers` behind it, so dropping the fallback outright
    /// would turn "slow" into "hangs" for them:
    ///   - `crates/drivers/drm/src/node/publication.rs:42` — `/dev/dri/cardN`
    ///     KMS/page-flip events (mutter's frame loop).
    ///   - `crates/kernel/devfs/src/misc.rs:113` — `/dev/kmsg` new records.
    ///   - `crates/kernel/modules/src/linux_chrdev/core.rs:208` — module chrdevs.
    ///   - `crates/kernel/modules/src/linux_debugfs_file.rs:115` — module
    ///     debugfs files that supply a `->poll`.
    ///   - `crates/kernel/tracefs/src/ring.rs:423` — `trace_pipe`.
    /// They are tracked in `scratch/audit-net-sec.md`; each one wired removes a
    /// line from that list, and the fallback disappears when the list empties.
    ///
    /// It covers EVERY level-triggered interest, wired or not. Level-triggered
    /// means "ready now", not "an edge arrived": the reference re-polls a level
    /// interest and requeues it on that answer, and never treats a delivered
    /// callback as a substitute for readiness.
    ///
    /// This pass used to skip interests whose ADD found a source
    /// (`poll_source.is_some()`), so that it could not paper over a missing
    /// `notify` on a source that has a subscriber list — the failure mode that
    /// hid the tty/pty/FIFO/mqueue defect. That made a lost notification
    /// permanent instead: nothing else looks at the interest again, and a task
    /// slept on a readable fd for the rest of the boot. The diagnostic is kept
    /// by the `EPSTUCK` sweep, which names such an interest from outside the
    /// stuck task, where it can actually be seen.
    ///
    /// ET entries are excluded: only their own source callback creates a
    /// post-ADD edge. # C: O(N_entries) scan, O(N_unwired) polls
    pub(super) fn rescan_levels(&self) {
        let entries = self.entries.lock().clone();
        for item in entries {
            let (active, armed, events) = {
                let state = item.state.lock();
                (state.active, state.armed, state.events)
            };
            let queue = active && armed
                && events & EPOLLET == 0 && item.ready(events) != 0;
            if queue {
                #[cfg(feature = "debug-epoll")]
                if diag_slot() {
                    // Names an fd this pass had to queue, i.e. one whose
                    // readiness no source callback had delivered.
                    klog::write_raw(b"[EPRESCAN ep="); klog::write_dec_u64(self.id as u64);
                    klog::write_raw(b" fd="); klog::write_dec_u64(item.fd as u64);
                    klog::write_raw(b"]\n");
                }
                EpItem::queue(&item, false);
            }
        }
    }

    /// Earliest monotonic deadline at which a timer-backed interest can become
    /// ready without a source callback. # C: O(N_entries)
    pub(super) fn next_poll_deadline(&self) -> Option<u64> {
        let entries = self.entries.lock().clone();
        entries.iter().filter_map(|item| {
            let live = { let state = item.state.lock(); state.active && state.armed };
            if !live { return None; }
            item.file.upgrade().and_then(|file| file.poll_deadline_ns())
        }).min()
    }

    /// Materialize timer expiry as a ready-list edge. This is the timer-backed
    /// equivalent of a source callback and therefore includes EPOLLET items.
    /// # C: O(N_entries)
    pub(super) fn queue_expired_deadlines(&self, now_ns: u64) {
        let entries = self.entries.lock().clone();
        for item in entries {
            let (active, armed, events) = {
                let state = item.state.lock();
                (state.active, state.armed, state.events)
            };
            let expired = active && armed
                && item.file.upgrade().and_then(|file| file.poll_deadline_ns()).is_some_and(|d| d <= now_ns)
                && item.ready(events) != 0;
            if expired { EpItem::queue(&item, false); }
        }
    }

    #[cfg(target_os = "oxide-kernel")]
    /// Install the current task on the wait list while holding the ready lock.
    /// # Safety: caller is current in process context and yields immediately on true.
    /// # C: O(1)
    /// # Lk: EpollData.ready then WaitList.waiters
    pub(super) unsafe fn prepare_park(&self, observed_global: u64, deadline_ns: u64) -> bool {
        let ready = self.ready.lock();
        if !ready.is_empty() || GLOBAL_EPOLL_GEN.load(Ordering::Acquire) != observed_global { return false; }
        // `epoll_wait` coalesces exactly like poll/select: the deadline sleep
        // uses an accuracy-derived slack window rather than an exact wakeup,
        // letting the timer subsystem batch nearby deadlines together.
        let slack_ns = sched::hrtimeout::select_estimate_accuracy(deadline_ns);
        // SAFETY: caller is current in process context; ready lock serializes callback/global wake against park preparation.
        unsafe { self.waiters.prepare_to_wait_interruptible_with_deadline_range(deadline_ns, slack_ns); }
        drop(ready);
        true
    }

    #[cfg(target_os = "oxide-kernel")]
    fn wake_rescan(&self) {
        let ready = self.ready.lock();
        self.waiters.wake_all();
        drop(ready);
    }
}

/// Name an epoll instance that has a task parked on it, an empty ready list,
/// and an interest that is READY anyway.
///
/// This is the state a lost wakeup leaves behind, and it has to be observed
/// from OUTSIDE the stuck task. An earlier probe checked the same condition
/// inside `rescan_levels`, which only runs while a task is going round its wait
/// loop -- a task parked forever never reaches it again, so that probe was
/// structurally unable to see the very case it was written for, and its zero
/// count was not evidence of absence. Any epoll still looping sweeps every
/// instance, so a stuck one is named by whoever is still running.
/// # C: O(N_epolls x N_entries), rate limited
#[cfg(all(target_os = "oxide-kernel", feature = "debug-epoll"))]
pub(super) fn sweep_stuck_epolls(now_ns: u64) {
    use core::sync::atomic::AtomicU64;
    /// One sweep a second across the machine: the state is persistent, so
    /// catching it does not need every pass, and a per-pass walk of every
    /// interest would itself change the timing being measured.
    const SWEEP_INTERVAL_NS: u64 = 1_000_000_000;
    static LAST_NS: AtomicU64 = AtomicU64::new(0);
    let last = LAST_NS.load(Ordering::Relaxed);
    if now_ns < last.saturating_add(SWEEP_INTERVAL_NS) { return; }
    if LAST_NS.compare_exchange(last, now_ns, Ordering::AcqRel, Ordering::Relaxed).is_err() { return; }
    for ep in epolls_snapshot() {
        if !ep.waiters.has_waiters() { continue; }
        if !ep.ready.lock().is_empty() { continue; }
        let entries = ep.entries.lock().clone();
        for item in entries {
            if item.queued.load(Ordering::Acquire) { continue; }
            let state = item.state.lock();
            let (live, events) = (state.active && state.armed, state.events);
            drop(state);
            // Edge-triggered interests are SUPPOSED to sit ready and unqueued
            // once their edge has been consumed -- only a fresh edge requeues
            // them, exactly as `rescan_levels` treats them. Counting those read
            // 635 hits on a boot that passed.
            if !live { continue; }
            let ready = item.ready(events);
            if ready == 0 { continue; }
            // Edge-triggered interests sit ready-and-unqueued legitimately
            // once their edge is consumed, so they are tagged rather than
            // treated as level losses: only one that stays in this state
            // across sweeps, on a consumer that always drains, is a lost edge.
            let et = events & EPOLLET != 0;
            // Report what is ready as well as that something is: an interest
            // whose only readiness is ERR/HUP is a different claim from one
            // whose requested mask is satisfied.
            let requested = ready & events;
            klog::write_raw(b"[EPSTUCK pid=");
            klog::write_dec_u64(ep.owner_pid as u64);
            klog::write_raw(b" ep=");
            klog::write_dec_u64(ep.id as u64);
            klog::write_raw(b" fd=");
            klog::write_dec_u64(item.fd as u64);
            klog::write_raw(b" ev=");
            klog::write_hex_u64(events as u64);
            klog::write_raw(b" list=");
            klog::write_hex_u64(item.poll_source.as_ref()
                .map(|subs| Arc::as_ptr(subs) as u64).unwrap_or(0));
            klog::write_raw(b" gen=");
            klog::write_dec_u64(item.poll_source.as_ref()
                .map(|subs| subs.generation()).unwrap_or(0));
            klog::write_raw(b" pos=");
            klog::write_dec_u64(item.file.upgrade().map(|f| f.pos()).unwrap_or(0));
            klog::write_raw(b" ready=");
            klog::write_hex_u64(ready as u64);
            klog::write_raw(if et { b" et" } else if requested != 0 { b" want-satisfied" } else { b" err-hup-only" });
            klog::write_raw(b"]\n");
        }
    }
}

static EPOLLS: Spinlock<Vec<Option<Arc<EpollData>>>, TaskListClass>
    = Spinlock::new(Vec::new());

/// Every live epoll instance. The nesting walks need to find the epolls that
/// watch a given instance, which is the reverse of the interest list.
/// # C: O(N_epoll_instances)
pub(super) fn epolls_snapshot() -> Vec<Arc<EpollData>> {
    EPOLLS.lock().iter().filter_map(|e| e.as_ref().cloned()).collect()
}

/// F181: broadcast wake registered with sched at boot via
/// `install_epoll_broadcast`. Walks every live EpollData and
/// wakes its per-instance waitlist. Kernel-only — hosted tests
/// don't run epoll_wait.
/// # C: O(N_epoll_instances)
/// Diagnostic generation for global wake/rescan requests. This is deliberately
/// not part of EPOLLET edge identity: a keyless wake says only that epoll
/// instances should rescan, not that every watched file became ready again.
/// Real edge-producing objects must notify their own `PollSubscribers`.
pub static GLOBAL_EPOLL_GEN: AtomicU64 = AtomicU64::new(0);

#[cfg(target_os = "oxide-kernel")]
pub fn broadcast_wake_all_epolls() {
    GLOBAL_EPOLL_GEN.fetch_add(1, Ordering::AcqRel);
    let snapshot: Vec<Arc<EpollData>> = EPOLLS.lock().iter().filter_map(|e| e.as_ref().cloned()).collect();
    for ep in snapshot { ep.wake_rescan(); }
}

/// Bump only the global rescan sequence without manufacturing an epitem edge.
/// # C: O(1)
#[cfg(target_os = "oxide-kernel")]
pub fn bump_global_epoll_gen() {
    GLOBAL_EPOLL_GEN.fetch_add(1, Ordering::AcqRel);
}

/// One-shot boot wiring: tell sched how to broadcast epoll wakes
/// without taking a fs dependency.
/// # C: O(1)
#[cfg(target_os = "oxide-kernel")]
pub fn install_epoll_broadcast() {
    sched::live::set_epoll_broadcast_hook(broadcast_wake_all_epolls);
    sched::live::set_epoll_gen_bump_hook(bump_global_epoll_gen);
}

static NEXT_EPOLL_ID: AtomicU32 = AtomicU32::new(0);
/// Monotonic per-epitem subscription id source (see `EpItem::sub_id`).
pub(super) static NEXT_SUB_ID: AtomicU32 = AtomicU32::new(1);

/// `make_epoll_inode()` — a CharDev pseudo-inode; registered in the global
/// table so epoll_ctl/wait reach its state by id. # C: O(1)
pub fn make_epoll_inode() -> InodeRef {
    let id = NEXT_EPOLL_ID.fetch_add(1, Ordering::Relaxed);
    let poll_subs = Arc::new(vfs::PollSubscribers::new());
    let owner_uid = sched::current()
        .map(|c| c.security.creds.ruid.load(Ordering::Acquire)).unwrap_or(0);
    let data = Arc::new(EpollData {
        id,
        owner_uid,
        #[cfg(feature = "debug-epoll")]
        owner_pid: sched::current().map(|c| c.tid as u32).unwrap_or(0),
        busy_poll_usecs:  AtomicU32::new(0),
        busy_poll_budget: AtomicU32::new(0),
        prefer_busy_poll: AtomicU32::new(0),
        entries: Spinlock::new(Vec::new()),
        ready: EpollIrqLock::new(VecDeque::new()),
        poll_subs: Arc::clone(&poll_subs),
        #[cfg(target_os = "oxide-kernel")]
        waiters: Arc::new(sched::live::WaitList::new()),
    });
    {
        let mut g = EPOLLS.lock();
        if g.len() <= id as usize { g.resize_with(id as usize + 1, || None); }
        g[id as usize] = Some(Arc::clone(&data));
    }
    InodeBuilder::new(INO_REGION.at(id as Ino),
        mk_mode(FileType::CharDev, 0), default_inode_ops(), Arc::new(fileops::EpollFileOps))
        .poll_subs_arc(poll_subs)
        .private(data)
        .build()
}

/// # C: O(1)
pub(super) fn epoll_inode_of(file: &alloc::sync::Arc<vfs::File>) -> Option<Arc<EpollData>> {
    epoll_data_of_inode(file.inode())
}

/// "Is this an epoll file?" is Linux `is_file_epoll` — a comparison against the
/// one `eventpoll_fops`, so nothing but an epoll file can ever answer yes. The
/// inode NUMBER cannot stand in for that: a number space is shared with every
/// other subsystem that mints inodes, and `/dev/input/eventN` picks its own
/// numbers out of the same range. Guessing by number let an evdev fd resolve to
/// a live, unrelated epoll instance, so `epoll_ctl` mutated it and every evdev
/// ioctl was answered by `ep_eventpoll_ioctl` with EINVAL. Identity is the
/// inode's own `EpollData`, which only `make_epoll_inode` installs.
/// # C: O(1)
fn epoll_data_of_inode(inode: &vfs::InodeRef) -> Option<Arc<EpollData>> {
    inode.i_private().clone().downcast::<EpollData>().ok()
}

#[cfg(test)]
#[path = "epoll/identity_tests.rs"]
mod identity_tests;

#[cfg(test)]
#[path = "epoll/deadline_tests.rs"]
mod deadline_tests;

#[cfg(test)]
#[path = "epoll/callback_tests.rs"]
mod callback_tests;
