use core::cell::UnsafeCell;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use sync::{lock_order::{self, Mode}, AddressSpace as AddressSpaceClass, Mmap, Spinlock};

const WRITER: u32 = 1 << 31;
const READERS: u32 = !WRITER;

/// `(lock key, waiting as writer, owner word at the moment it parked)`.
type ParkHook = fn(usize, bool, u32);
type ScheduleHook = fn();
type WakeHook = fn(usize, bool);

static PARK_HOOK: AtomicU64 = AtomicU64::new(0);
static SCHEDULE_HOOK: AtomicU64 = AtomicU64::new(0);
static WAKE_HOOK: AtomicU64 = AtomicU64::new(0);

fn load_hook<T: Copy>(slot: &AtomicU64) -> Option<T> {
    let raw = slot.load(Ordering::Acquire);
    if raw == 0 { return None; }
    // SAFETY: each slot is written only by set_mmap_rwsem_wait_hooks with the matching fn type.
    Some(unsafe { core::mem::transmute_copy::<u64, T>(&raw) })
}

/// Install scheduler wait hooks for mmap rwsem contention.
/// # C: O(1)
pub fn set_mmap_rwsem_wait_hooks(park: ParkHook, schedule: ScheduleHook, wake: WakeHook) {
    PARK_HOOK.store(park as usize as u64, Ordering::Release);
    SCHEDULE_HOOK.store(schedule as usize as u64, Ordering::Release);
    WAKE_HOOK.store(wake as usize as u64, Ordering::Release);
}

/// Clear process-global mmap rwsem wait hooks for hosted tests.
/// # C: O(1)
#[cfg(test)]
pub fn clear_mmap_rwsem_wait_hooks() {
    PARK_HOOK.store(0, Ordering::Release);
    SCHEDULE_HOOK.store(0, Ordering::Release);
    WAKE_HOOK.store(0, Ordering::Release);
}

/// Per-mm sleepable mmap reader/writer semaphore.
pub struct MmapRwsem<T> {
    state: AtomicU32,
    writers_waiting: AtomicU32,
    wait_lock: Spinlock<(), AddressSpaceClass>,
    owner: sync::RwsemOwner,
    cell: UnsafeCell<T>,
}

// SAFETY: state grants either shared immutable access or one exclusive mutable accessor.
unsafe impl<T: Send + Sync> Sync for MmapRwsem<T> {}
// SAFETY: the protected value and synchronization state can move between execution contexts.
unsafe impl<T: Send> Send for MmapRwsem<T> {}

impl<T> MmapRwsem<T> {
    /// # C: O(1)
    pub const fn new(value: T) -> Self {
        Self {
            state: AtomicU32::new(0),
            writers_waiting: AtomicU32::new(0),
            wait_lock: Spinlock::new(()),
            owner: sync::RwsemOwner::new(),
            cell: UnsafeCell::new(value),
        }
    }

    fn key(&self) -> usize { self as *const Self as usize }

    fn park(&self, gate: sync::Guard<'_, (), AddressSpaceClass>, writer: bool) {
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
                sync::relax();
            }
        }
    }

    /// Acquire shared, sleeping behind an active or queued writer.
    /// # C: O(contention)
    /// # Sleeps: yes, on contention after runtime hooks are installed
    #[cfg_attr(feature = "debug-lockdep", track_caller)]
    pub fn read(&self) -> MmapReadGuard<'_, T> {
        lock_order::acquire::<Mmap, _>(self, Mode::Read, false);
        loop {
            let gate = self.wait_lock.lock();
            let state = self.state.load(Ordering::Relaxed);
            if state & WRITER == 0
                && state & READERS != READERS
                && self.writers_waiting.load(Ordering::Relaxed) == 0
            {
                self.state.store(state + 1, Ordering::Release);
                self.owner.set_reader();
                drop(gate);
                return MmapReadGuard { lock: self };
            }
            self.park(gate, false);
        }
    }

    /// Killable shared acquisition, matching `mmap_read_lock_killable`.
    /// `interrupted` is checked before each wait and after every wake; an
    /// interrupted caller never owns a partial reader reservation.
    /// # C: O(contention)
    #[cfg_attr(feature = "debug-lockdep", track_caller)]
    pub fn read_killable(&self, interrupted: fn() -> bool)
        -> Result<MmapReadGuard<'_, T>, ()>
    {
        lock_order::acquire::<Mmap, _>(self, Mode::Read, false);
        loop {
            if interrupted() { lock_order::release::<Mmap, _>(self); return Err(()); }
            let gate = self.wait_lock.lock();
            let state = self.state.load(Ordering::Relaxed);
            if state & WRITER == 0
                && state & READERS != READERS
                && self.writers_waiting.load(Ordering::Relaxed) == 0
            {
                self.state.store(state + 1, Ordering::Release);
                self.owner.set_reader();
                drop(gate);
                return Ok(MmapReadGuard { lock: self });
            }
            self.park(gate, false);
        }
    }

    /// Acquire exclusive, sleeping until readers and the writer drain.
    /// # C: O(contention)
    /// # Sleeps: yes, on contention after runtime hooks are installed
    #[cfg_attr(feature = "debug-lockdep", track_caller)]
    pub fn write(&self) -> MmapWriteGuard<'_, T> {
        lock_order::acquire::<Mmap, _>(self, Mode::Write, false);
        let mut queued = false;
        loop {
            let gate = self.wait_lock.lock();
            if !queued {
                self.writers_waiting.fetch_add(1, Ordering::Relaxed);
                queued = true;
            }
            if self.state.load(Ordering::Relaxed) == 0 {
                self.writers_waiting.fetch_sub(1, Ordering::Relaxed);
                self.state.store(WRITER, Ordering::Release);
                self.owner.set_writer();
                drop(gate);
                return MmapWriteGuard { lock: self };
            }
            self.park(gate, true);
        }
    }

    /// Take an uncontended read without waiting on the gate or a writer. # C: O(1)
    #[cfg_attr(feature = "debug-lockdep", track_caller)]
    pub fn try_read(&self) -> Option<MmapReadGuard<'_, T>> {
        let gate = self.wait_lock.try_lock()?;
        let state = self.state.load(Ordering::Relaxed);
        if state & WRITER != 0 || state & READERS == READERS
            || self.writers_waiting.load(Ordering::Relaxed) != 0 { return None; }
        self.state.store(state + 1, Ordering::Release);
        self.owner.set_reader();
        drop(gate);
        lock_order::acquire::<Mmap, _>(self, Mode::Read, true);
        Some(MmapReadGuard { lock: self })
    }

    /// Take an uncontended write without waiting on the gate or any owner. # C: O(1)
    #[cfg_attr(feature = "debug-lockdep", track_caller)]
    pub fn try_write(&self) -> Option<MmapWriteGuard<'_, T>> {
        let gate = self.wait_lock.try_lock()?;
        if self.state.load(Ordering::Relaxed) != 0 || self.writers_waiting.load(Ordering::Relaxed) != 0 { return None; }
        self.state.store(WRITER, Ordering::Release);
        self.owner.set_writer();
        drop(gate);
        lock_order::acquire::<Mmap, _>(self, Mode::Write, true);
        Some(MmapWriteGuard { lock: self })
    }

    fn wake(&self) {
        if let Some(wake) = load_hook::<WakeHook>(&WAKE_HOOK) {
            wake(self.key(), self.writers_waiting.load(Ordering::Relaxed) != 0);
        }
    }

    fn read_unlock(&self) {
        lock_order::release::<Mmap, _>(self);
        let gate = self.wait_lock.lock();
        let state = self.state.load(Ordering::Relaxed);
        self.state.store(state - 1, Ordering::Release);
        if state == 1 { self.wake(); }
        drop(gate);
    }

    fn write_unlock(&self) {
        lock_order::release::<Mmap, _>(self);
        let gate = self.wait_lock.lock();
        self.owner.clear();
        self.state.store(0, Ordering::Release);
        self.wake();
        drop(gate);
    }

    /// Reader/writer snapshot for hosted lock-contract tests.
    /// # C: O(1)
    #[cfg(test)]
    pub fn debug_state(&self) -> (u32, bool) {
        let state = self.state.load(Ordering::Acquire);
        (state & READERS, state & WRITER != 0)
    }
}

pub struct MmapReadGuard<'a, T> { lock: &'a MmapRwsem<T> }

impl<T> Drop for MmapReadGuard<'_, T> {
    fn drop(&mut self) { self.lock.read_unlock(); }
}

impl<T> Deref for MmapReadGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &Self::Target {
        // SAFETY: successful shared acquisition excludes writers until this guard drops.
        unsafe { &*self.lock.cell.get() }
    }
}

pub struct MmapWriteGuard<'a, T> { lock: &'a MmapRwsem<T> }

impl<T> Drop for MmapWriteGuard<'_, T> {
    fn drop(&mut self) { self.lock.write_unlock(); }
}

impl<T> Deref for MmapWriteGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &Self::Target {
        // SAFETY: successful exclusive acquisition is the sole cell accessor until this guard drops.
        unsafe { &*self.lock.cell.get() }
    }
}

impl<T> DerefMut for MmapWriteGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        // SAFETY: successful exclusive acquisition is the sole mutable cell accessor until this guard drops.
        unsafe { &mut *self.lock.cell.get() }
    }
}

/// Process-global wait hooks: hosted tests that contend one of these locks
/// serialize on this. # C: O(1)
#[cfg(test)]
pub(crate) fn test_serial() -> &'static std::sync::Mutex<()> {
    static SERIAL: std::sync::OnceLock<std::sync::Mutex<()>> = std::sync::OnceLock::new();
    SERIAL.get_or_init(|| std::sync::Mutex::new(()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::sync::Arc;
    use std::sync::{Condvar, Mutex, OnceLock};
    use std::thread;
    use std::time::Duration;

    struct WaitState { parked: u32, wake: bool, owner: u32 }

    fn state() -> &'static (Mutex<WaitState>, Condvar) {
        static STATE: OnceLock<(Mutex<WaitState>, Condvar)> = OnceLock::new();
        STATE.get_or_init(|| (Mutex::new(WaitState { parked: 0, wake: false, owner: 0 }), Condvar::new()))
    }

    fn serial() -> &'static Mutex<()> { super::test_serial() }

    fn park_reader(_key: usize, _writer: bool, owner: u32) {
        let (lock, cv) = state();
        let mut state = lock.lock().unwrap();
        state.parked += 1;
        state.owner = owner;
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
        *lock.lock().unwrap() = WaitState { parked: 0, wake: false, owner: 0 };
        set_mmap_rwsem_wait_hooks(park_reader, schedule, wake);
    }

    std::thread_local! { static ID: core::cell::Cell<u32> = const { core::cell::Cell::new(0) }; }
    fn thread_id() -> u32 { ID.with(|id| id.get()) }

    fn parked_owner() -> u32 { state().0.lock().unwrap().owner }

    fn wait_for_parks(count: u32) {
        let (lock, cv) = state();
        let state = lock.lock().unwrap();
        let (_state, timeout) = cv.wait_timeout_while(state, Duration::from_secs(2), |s| s.parked < count).unwrap();
        assert!(!timeout.timed_out(), "mmap waiter did not park");
    }

    /// A waiter hands its park hook the owner that blocks it: the writer's id,
    /// or the last reader's id flagged reader-owned; a writer release clears it.
    #[test]
    fn a_parked_waiter_names_the_owner_that_blocks_it() {
        let _serial = serial().lock().unwrap();
        reset();
        sync::rwsem_owner::set_current_id_hook(thread_id);
        let sem = Arc::new(MmapRwsem::new(()));
        ID.with(|id| id.set(71));
        let writer = sem.write();
        let peer = Arc::clone(&sem);
        let reader = thread::spawn(move || { ID.with(|id| id.set(72)); let _guard = peer.read(); });
        wait_for_parks(1);
        assert_eq!(sync::rwsem_owner::decode(parked_owner()), Some((71, false)));
        drop(writer);
        reader.join().unwrap();
        reset();
        let held = sem.read();
        let peer = Arc::clone(&sem);
        let writer = thread::spawn(move || { ID.with(|id| id.set(73)); let _guard = peer.write(); });
        wait_for_parks(1);
        assert_eq!(sync::rwsem_owner::decode(parked_owner()), Some((71, true)));
        drop(held);
        writer.join().unwrap();
        assert_eq!(sync::rwsem_owner::decode(sem.owner.word()), None, "writer release clears the owner");
        sync::rwsem_owner::clear_current_id_hook();
        clear_mmap_rwsem_wait_hooks();
    }

    #[test]
    fn contended_fault_reader_parks_until_vma_writer_releases() {
        let _serial = serial().lock().unwrap();
        reset();
        let sem = Arc::new(MmapRwsem::new(0u32));
        let writer = sem.write();
        let peer = Arc::clone(&sem);
        let reader = thread::spawn(move || { let _guard = peer.read(); });
        let (lock, cv) = state();
        let state = lock.lock().unwrap();
        let (state, timeout) = cv.wait_timeout_while(state, Duration::from_secs(2), |s| s.parked == 0).unwrap();
        assert!(!timeout.timed_out(), "mmap reader spun instead of parking");
        drop(state);
        drop(writer);
        reader.join().unwrap();
        assert_eq!(sem.debug_state(), (0, false));
        clear_mmap_rwsem_wait_hooks();
    }

    #[test]
    fn try_paths_never_wait_for_the_internal_gate_or_a_conflicting_owner() {
        let _serial = serial().lock().unwrap();
        let sem = MmapRwsem::new(0u32);
        let gate = sem.wait_lock.lock();
        assert!(sem.try_read().is_none() && sem.try_write().is_none());
        drop(gate);
        let writer = sem.try_write().unwrap();
        assert!(sem.try_read().is_none() && sem.try_write().is_none());
        drop(writer);
        let read = sem.try_read().unwrap();
        assert!(sem.try_write().is_none());
        sem.writers_waiting.store(1, Ordering::Release);
        assert!(sem.try_read().is_none());
        sem.writers_waiting.store(0, Ordering::Release);
        drop(read);
        assert!(sem.try_write().is_some());
    }

    #[cfg(feature = "debug-lockdep")]
    #[test]
    fn dependency_checks_cover_the_logical_mmap_guard_and_spinlocks() {
        use core::cell::Cell;
        use sync::{lock_order::{cycle_count, set_hook, TaskLocks}, lockdep::Ctx};
        std::thread_local! {
            static ENABLED: Cell<bool> = const { Cell::new(false) };
            static TASK: TaskLocks = const { TaskLocks::new() };
        }
        let _serial = serial().lock().unwrap();
        set_hook(|ev| ENABLED.with(|on| {
            if on.get() { TASK.with(|task| task.observe(ev, Ctx::Process)); }
        }));
        ENABLED.with(|on| on.set(true));
        let sem = MmapRwsem::new(());
        let page_table = Spinlock::<(), sync::PageTable>::new(());
        let count = cycle_count();
        {
            let _m = sem.read();
            drop(page_table.lock());
        }
        {
            let _p = page_table.lock();
            assert!(sem.try_write().is_some());
        }
        assert_eq!(cycle_count(), count, "successful trylock adds no incoming dependency");
        assert!(sem.read_killable(interrupted).is_err());
        {
            let _p = page_table.lock();
            drop(sem.write());
        }
        assert!(cycle_count() > count, "opposite blocking order closes the observed dependency");
        ENABLED.with(|on| on.set(false));
    }

    fn interrupted() -> bool { true }

    #[test]
    fn killable_reader_returns_interrupted_before_taking_the_lock() {
        let _serial = serial().lock().unwrap();
        reset();
        let sem = MmapRwsem::new(0u32);
        assert!(sem.read_killable(interrupted).is_err());
        assert_eq!(sem.debug_state(), (0, false));
        clear_mmap_rwsem_wait_hooks();
    }
}
