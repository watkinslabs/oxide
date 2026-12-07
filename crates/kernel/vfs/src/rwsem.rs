use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use sync::{LockClass, Spinlock};

const WRITER: u32 = 1 << 31;
const READERS: u32 = !WRITER;

/// `(lock key, waiting as writer, owner word at the moment it parked)`.
type ParkHook = fn(usize, bool, u32);
type ScheduleHook = fn();
type WakeHook = fn(usize, bool);

static PARK_HOOK: AtomicU64 = AtomicU64::new(0);
static SCHEDULE_HOOK: AtomicU64 = AtomicU64::new(0);
static WAKE_HOOK: AtomicU64 = AtomicU64::new(0);

fn load_hook<T>(slot: &AtomicU64) -> Option<T> where T: Copy {
    let raw = slot.load(Ordering::Acquire);
    if raw == 0 { return None; }
    // SAFETY: each slot is written only by set_inode_rwsem_wait_hooks with the matching fn type.
    Some(unsafe { core::mem::transmute_copy::<u64, T>(&raw) })
}

/// Install scheduler wait hooks for VFS sleeping-rwsem contention. # C: O(1)
pub(crate) fn set_vfs_rwsem_wait_hooks(park: ParkHook, schedule: ScheduleHook, wake: WakeHook) {
    PARK_HOOK.store(park as usize as u64, Ordering::Release);
    SCHEDULE_HOOK.store(schedule as usize as u64, Ordering::Release);
    WAKE_HOOK.store(wake as usize as u64, Ordering::Release);
}

/// Clear process-global VFS rwsem wait hooks for hosted tests. # C: O(1)
pub(crate) fn clear_vfs_rwsem_wait_hooks() {
    PARK_HOOK.store(0, Ordering::Release);
    SCHEDULE_HOOK.store(0, Ordering::Release);
    WAKE_HOOK.store(0, Ordering::Release);
}

/// Linux-shaped sleeping rwsem shared by `inode->i_rwsem` and `sb->s_umount`.
pub struct VfsRwsem<C: LockClass> {
    state: AtomicU32,
    writers_waiting: AtomicU32,
    wait_lock: Spinlock<(), C>,
    owner: sync::RwsemOwner,
    cell: UnsafeCell<()>,
}

// SAFETY: rwsem state grants either shared immutable access or one exclusive mutable access to cell.
unsafe impl<C: LockClass> Sync for VfsRwsem<C> {}
// SAFETY: the protected unit value and synchronization state can move between execution contexts.
unsafe impl<C: LockClass> Send for VfsRwsem<C> {}

impl<C: LockClass> VfsRwsem<C> {
    /// # C: O(1)
    pub const fn new() -> Self {
        Self { state: AtomicU32::new(0), writers_waiting: AtomicU32::new(0), wait_lock: Spinlock::new(()), owner: sync::RwsemOwner::new(), cell: UnsafeCell::new(()) }
    }

    fn key(&self) -> usize { self as *const Self as usize }

    fn claim_reader(&self, observed: u32) -> bool {
        self.state.compare_exchange(observed, observed + 1, Ordering::Acquire, Ordering::Relaxed).is_ok()
    }

    fn claim_writer(&self) -> bool {
        self.state.compare_exchange(0, WRITER, Ordering::Acquire, Ordering::Relaxed).is_ok()
    }

    fn park(&self, gate: sync::Guard<'_, (), C>, writer: bool) {
        let park = load_hook::<ParkHook>(&PARK_HOOK);
        let schedule = load_hook::<ScheduleHook>(&SCHEDULE_HOOK);
        match (park, schedule) {
            (Some(park), Some(schedule)) => {
                park(self.key(), writer, self.owner.word());
                drop(gate);
                schedule();
            }
            _ => {
                drop(gate);
                core::hint::spin_loop();
            }
        }
    }

    /// Acquire shared, parking behind an active or queued writer. # C: O(contention)
    pub fn read(&self) -> VfsRwsemReadGuard<'_, C> {
        loop {
            // Linux's rwsem takes the ordinary reader path by atomically
            // adding the reader bias.  The wait lock is only needed once the
            // count says that a writer is active/queued or the count is at
            // its limit.  Keeping that lock out of the uncontended path is
            // important for ext4 lookup_slow, whose parent i_rwsem is shared
            // for every blocking directory lookup.
            let state = self.state.load(Ordering::Acquire);
            if state & WRITER == 0
                && state & READERS != READERS
                && self.writers_waiting.load(Ordering::Acquire) == 0
            {
                if self.state.compare_exchange_weak(
                    state,
                    state + 1,
                    Ordering::Acquire,
                    Ordering::Relaxed,
                ).is_ok() {
                    self.owner.set_reader();
                    return VfsRwsemReadGuard { lock: self };
                }
                continue;
            }
            let gate = self.wait_lock.lock();
            let state = self.state.load(Ordering::Relaxed);
            if state & WRITER == 0
                && state & READERS != READERS
                && self.writers_waiting.load(Ordering::Relaxed) == 0
            {
                // Fast readers change state without wait_lock. Preserve their
                // increments and releases when claiming from the slow path.
                if self.claim_reader(state) {
                    drop(gate);
                    self.owner.set_reader();
                    return VfsRwsemReadGuard { lock: self };
                }
                drop(gate);
                continue;
            }
            self.park(gate, false);
        }
    }

    /// Acquire exclusive, parking until readers and writer drain. # C: O(contention)
    pub fn write(&self) -> VfsRwsemWriteGuard<'_, C> {
        let mut queued = false;
        loop {
            let gate = self.wait_lock.lock();
            if !queued {
                self.writers_waiting.fetch_add(1, Ordering::Relaxed);
                queued = true;
            }
            if self.claim_writer() {
                self.writers_waiting.fetch_sub(1, Ordering::Relaxed);
                self.owner.set_writer();
                drop(gate);
                return VfsRwsemWriteGuard {
                    lock: self,
                    #[cfg(feature = "debug-resolve-cost")]
                    _hold_cost: crate::resolve_cost::writer_hold(),
                };
            }
            self.park(gate, true);
        }
    }

    fn wake(&self) {
        if let Some(wake) = load_hook::<WakeHook>(&WAKE_HOOK) {
            wake(self.key(), self.writers_waiting.load(Ordering::Relaxed) != 0);
        }
    }

    fn read_unlock(&self) {
        // Readers do not serialize with one another on release.  Only the
        // final reader needs the wait lock to publish a wakeup to a queued
        // writer; this is the same split as Linux's atomic rwsem count plus
        // wait-queue handoff.
        let state = self.state.fetch_sub(1, Ordering::AcqRel);
        if state == 1 {
            let gate = self.wait_lock.lock();
            self.wake();
            drop(gate);
        }
    }

    fn write_unlock(&self) {
        let gate = self.wait_lock.lock();
        self.owner.clear();
        self.state.store(0, Ordering::Release);
        self.wake();
        drop(gate);
    }

    /// Reader/writer snapshot for hosted lock-contract tests. # C: O(1)
    #[cfg(test)]
    pub fn debug_state(&self) -> (u32, bool) {
        let state = self.state.load(Ordering::Acquire);
        (state & READERS, state & WRITER != 0)
    }
}

pub struct VfsRwsemReadGuard<'a, C: LockClass> { lock: &'a VfsRwsem<C> }
impl<C: LockClass> Drop for VfsRwsemReadGuard<'_, C> { fn drop(&mut self) { self.lock.read_unlock(); } }
impl<C: LockClass> core::ops::Deref for VfsRwsemReadGuard<'_, C> {
    type Target = ();
    fn deref(&self) -> &Self::Target {
        // SAFETY: successful shared acquisition excludes writers until this guard drops.
        unsafe { &*self.lock.cell.get() }
    }
}

pub struct VfsRwsemWriteGuard<'a, C: LockClass> {
    lock: &'a VfsRwsem<C>,
    #[cfg(feature = "debug-resolve-cost")]
    _hold_cost: crate::resolve_cost::Span,
}
impl<C: LockClass> Drop for VfsRwsemWriteGuard<'_, C> { fn drop(&mut self) { self.lock.write_unlock(); } }
impl<C: LockClass> core::ops::Deref for VfsRwsemWriteGuard<'_, C> {
    type Target = ();
    fn deref(&self) -> &Self::Target {
        // SAFETY: successful exclusive acquisition is the sole cell accessor until this guard drops.
        unsafe { &*self.lock.cell.get() }
    }
}
impl<C: LockClass> core::ops::DerefMut for VfsRwsemWriteGuard<'_, C> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        // SAFETY: successful exclusive acquisition is the sole cell accessor until this guard drops.
        unsafe { &mut *self.lock.cell.get() }
    }
}

#[cfg(test)]
#[path = "rwsem/tests/admission.rs"]
mod admission_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicU32, Ordering};
    use std::sync::{Condvar, Mutex, OnceLock};
    use std::thread;
    use std::time::Duration;

    struct WaitState { parked: u32, wake: bool }

    fn state() -> &'static (Mutex<WaitState>, Condvar) {
        static STATE: OnceLock<(Mutex<WaitState>, Condvar)> = OnceLock::new();
        STATE.get_or_init(|| (Mutex::new(WaitState { parked: 0, wake: false }), Condvar::new()))
    }

    fn serial() -> &'static Mutex<()> {
        static SERIAL: OnceLock<Mutex<()>> = OnceLock::new();
        SERIAL.get_or_init(|| Mutex::new(()))
    }

    fn park_reader(_key: usize, _writer: bool, _owner: u32) {
        let (lock, cv) = state();
        let mut state = lock.lock().unwrap();
        state.parked += 1;
        cv.notify_all();
    }


    fn schedule() {
        let (lock, cv) = state();
        let mut state = lock.lock().unwrap();
        while !state.wake { state = cv.wait(state).unwrap(); }
    }

    fn wake(_key: usize, _writers_waiting: bool) {
        let (lock, cv) = state();
        let mut state = lock.lock().unwrap();
        state.wake = true;
        cv.notify_all();
    }

    fn reset() {
        let (lock, _) = state();
        *lock.lock().unwrap() = WaitState { parked: 0, wake: false };
        set_vfs_rwsem_wait_hooks(park_reader, schedule, wake);
    }

    fn wait_for_parks(count: u32) {
        let (lock, cv) = state();
        let state = lock.lock().unwrap();
        let (state, timeout) = cv.wait_timeout_while(state, Duration::from_secs(2), |s| s.parked < count).unwrap();
        assert!(!timeout.timed_out(), "rwsem waiter did not park");
        assert!(state.parked >= count);
    }

    #[test]
    fn contended_reader_parks_then_wakes() {
        let _serial = serial().lock().unwrap();
        reset();
        let sem = Arc::new(VfsRwsem::<sync::Inode>::new());
        let writer = sem.write();
        let peer = Arc::clone(&sem);
        let reader = thread::spawn(move || { let _guard = peer.read(); });
        wait_for_parks(1);
        drop(writer);
        reader.join().unwrap();
        assert_eq!(sem.debug_state(), (0, false));
        clear_vfs_rwsem_wait_hooks();
    }

    #[test]
    fn queued_writer_excludes_later_reader() {
        let _serial = serial().lock().unwrap();
        static ORDER: AtomicU32 = AtomicU32::new(0);
        reset();
        ORDER.store(0, Ordering::Release);
        let sem = Arc::new(VfsRwsem::<sync::Inode>::new());
        let first_reader = sem.read();
        let writer_sem = Arc::clone(&sem);
        let writer = thread::spawn(move || {
            let _guard = writer_sem.write();
            assert_eq!(ORDER.fetch_add(1, Ordering::AcqRel), 0);
        });
        wait_for_parks(1);
        let reader_sem = Arc::clone(&sem);
        let reader = thread::spawn(move || {
            let _guard = reader_sem.read();
            assert_eq!(ORDER.fetch_add(1, Ordering::AcqRel), 1);
        });
        wait_for_parks(2);
        drop(first_reader);
        writer.join().unwrap();
        reader.join().unwrap();
        assert_eq!(ORDER.load(Ordering::Acquire), 2);
        clear_vfs_rwsem_wait_hooks();
    }

    #[test]
    fn caller_selects_the_canonical_lockdep_class() {
        fn rank<C: sync::LockClass>(_: &VfsRwsem<C>) -> u16 { C::rank() }
        let inode = VfsRwsem::<sync::Inode>::new();
        let umount = VfsRwsem::<sync::Superblock>::new();
        assert_eq!(rank(&inode), sync::Inode::rank());
        assert_eq!(rank(&umount), sync::Superblock::rank());
        assert_ne!(rank(&inode), rank(&umount));
    }
}
