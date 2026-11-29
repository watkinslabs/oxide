//! Process-owned timers keyed by their public ID. The backend lock serializes
//! reservation, publication, expiry and removal. IDs advance independently of
//! storage and a failed create after reservation still consumes its ID.
use alloc::vec::Vec;
use syscall::errno::Errno;
use crate::timer_model::PosixTimer;

const MAX_ID: usize = i32::MAX as usize;

#[derive(Default)]
pub struct TimerTable {
    next_id: usize,
    entries: Vec<(usize, PosixTimer)>,
}

impl TimerTable {
    fn position(&self, id: usize) -> Result<usize, usize> {
        self.entries.binary_search_by_key(&id, |&(key, _)| key)
    }

    /// Reserve storage and choose the public ID before validating the
    /// notification or copying out. Caller holds the backend lock through
    /// insertion or cancellation. # C: O((1 + collisions) log N), plus O(N) on growth
    pub(crate) fn reserve(&mut self, requested: Option<u32>) -> Result<usize, Errno> {
        self.entries.try_reserve(1).map_err(|_| Errno::Eagain)?;
        if let Some(id) = requested {
            let id = id as usize;
            if id > MAX_ID { return Err(Errno::Einval); }
            if self.position(id).is_ok() { return Err(Errno::Ebusy); }
            self.next_id = (id + 1) & MAX_ID;
            return Ok(id);
        }
        let start = self.next_id;
        loop {
            let id = self.next_id;
            self.next_id = (id + 1) & MAX_ID;
            if self.position(id).is_err() { return Ok(id); }
            if self.next_id == start { return Err(Errno::Eagain); }
        }
    }

    /// A blocked thread can own one private CPU sleep, outside the public ID
    /// range and independent of the process's allocation cursor. # C: O(N)
    pub(crate) fn arm_sleep(&mut self, tid: u32, timer: PosixTimer) -> Option<usize> {
        let id = MAX_ID + 1 + tid as usize;
        self.entries.try_reserve(1).ok()?;
        self.insert(id, timer);
        Some(id)
    }

    /// Publish a reserved key before releasing the backend lock. # C: O(N)
    pub(crate) fn insert(&mut self, id: usize, timer: PosixTimer) {
        let index = self.position(id).expect_err("timer key already owned");
        self.entries.insert(index, (id, timer));
    }

    /// Binary search by timer ID. # C: O(log N)
    pub(crate) fn get(&self, id: usize) -> Option<&PosixTimer> {
        self.position(id).ok().map(|index| &self.entries[index].1)
    }

    /// Borrow the timer at the matching key. # C: O(log N)
    pub(crate) fn get_mut(&mut self, id: usize) -> Option<&mut PosixTimer> {
        self.position(id).ok().map(|index| &mut self.entries[index].1)
    }

    /// Visit live timers in key order. # C: O(1) per item, O(N) for the full walk
    pub(crate) fn iter_mut(&mut self) -> impl Iterator<Item = (usize, &mut PosixTimer)> {
        self.entries.iter_mut().map(|(id, t)| (*id, t))
    }

    /// Locate the ID and shift the remaining suffix. # C: O(N)
    pub(crate) fn remove(&mut self, id: usize) -> Option<PosixTimer> {
        self.position(id).ok().map(|index| self.entries.remove(index).1)
    }

    /// Exec releases all timers. The shared process owner retains its cursor. # C: O(N)
    pub(crate) fn clear(&mut self) { self.entries = Vec::new(); }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::timer_model::{ClockSpec, Notify};

    fn timer() -> PosixTimer { PosixTimer::allocate(ClockSpec::Monotonic, Notify::None) }

    #[test]
    fn sparse_restore_collision_and_wrap() {
        let mut slots = TimerTable::default();
        let zero = slots.reserve(None).unwrap();
        slots.insert(zero, timer());
        let max = slots.reserve(Some(i32::MAX as u32)).unwrap();
        slots.insert(max, timer());
        assert_eq!(slots.entries.len(), 2);
        assert_eq!(slots.reserve(Some(i32::MAX as u32)), Err(Errno::Ebusy));
        assert_eq!(slots.reserve(Some(u32::MAX)), Err(Errno::Einval));
        assert_eq!(slots.reserve(None), Ok(1));
        slots.remove(zero);
        assert_eq!(slots.reserve(None), Ok(2));
        slots.clear();
        assert_eq!(slots.reserve(None), Ok(3));
        assert!(slots.get(max).is_none());
    }

    #[test]
    fn private_cpu_sleep_does_not_consume_a_timer_id() {
        let mut slots = TimerTable::default();
        let id = slots.arm_sleep(80, timer()).unwrap();
        assert!(id > MAX_ID);
        assert_eq!(slots.reserve(None), Ok(0));
        slots.remove(id);
        assert_eq!(slots.reserve(None), Ok(1));
    }
}
