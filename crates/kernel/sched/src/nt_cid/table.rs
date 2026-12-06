//! Client-id allocator: one id space for processes and threads (`31f§4`).
//!
//! Ids are slot indexes times `CID_GRANULE`; the first slot is `FIRST_INDEX`,
//! so no id is below `FIRST_INDEX * CID_GRANULE` and every id has its low two
//! bits clear. A lookup divides by the granule, so `id | 1..3` names the same
//! slot. A freed slot joins the tail of a FIFO free list and is reused only
//! once `REUSE_THRESHOLD` slots are free and the table is full, so a just-freed
//! id is not handed out again soon. Growth is ×1.5 from `INITIAL_CAPACITY`.
extern crate alloc;
use alloc::vec::Vec;

/// Spacing between ids; the low two bits of every id are clear.
pub const CID_GRANULE: u32 = 4;
/// First slot index; the first id is `FIRST_INDEX * CID_GRANULE`.
pub const FIRST_INDEX: u32 = 8;
/// Free slots required before a freed slot is reused instead of growing.
pub const REUSE_THRESHOLD: u32 = 256;
/// Logical capacity of the first growth.
pub const INITIAL_CAPACITY: u32 = 512;

enum Slot<T> { Live(Option<T>), Free { next: u32 } }

/// One shared process/thread id space; `T` is the slot owner.
pub struct CidTable<T> {
    slots: Vec<Slot<T>>,
    capacity: u32,
    next_free: u32,
    last_free: u32,
    num_free: u32,
}

impl<T> Default for CidTable<T> { fn default() -> Self { Self::new() } }

impl<T> CidTable<T> {
    /// An empty table. # C: O(1)
    pub const fn new() -> Self { Self { slots: Vec::new(), capacity: 0, next_free: 0, last_free: 0, num_free: 0 } }

    /// Allocate an id bound to `owner` (`None` = reserved, bound later).
    /// `None` when the id space is exhausted. # C: O(1) amortized
    pub fn alloc(&mut self, owner: Option<T>) -> Option<u32> {
        let used = self.slots.len() as u32;
        let index = if used < self.capacity {
            self.slots.push(Slot::Live(owner));
            used + FIRST_INDEX
        } else if self.next_free != 0 && self.num_free >= REUSE_THRESHOLD {
            let index = self.next_free;
            let slot = &mut self.slots[(index - FIRST_INDEX) as usize];
            let Slot::Free { next } = *slot else { return None; };
            self.next_free = next;
            if next == 0 { self.last_free = 0; }
            self.num_free -= 1;
            *slot = Slot::Live(owner);
            index
        } else {
            let grown = if self.capacity == 0 { INITIAL_CAPACITY } else { self.capacity.checked_add(self.capacity / 2)? };
            if u64::from(grown + FIRST_INDEX) * u64::from(CID_GRANULE) > u64::from(u32::MAX) { return None; }
            self.capacity = grown;
            self.slots.try_reserve((grown - used) as usize).ok()?;
            self.slots.push(Slot::Live(owner));
            used + FIRST_INDEX
        };
        Some(index * CID_GRANULE)
    }

    /// Bind a reserved or live id to `owner`. `false` if `id` is not live.
    /// # C: O(1)
    pub fn bind(&mut self, id: u32, owner: T) -> bool {
        match self.slot_mut(id) { Some(Slot::Live(slot)) => { *slot = Some(owner); true } _ => false }
    }

    /// Release `id`; its slot joins the tail of the free list. Returns the
    /// previous owner (dropped by the caller outside any lock). # C: O(1)
    pub fn free(&mut self, id: u32) -> Option<T> {
        let index = id / CID_GRANULE;
        let old = match self.slot_mut(id) {
            Some(slot @ Slot::Live(_)) => core::mem::replace(slot, Slot::Free { next: 0 }),
            _ => return None,
        };
        if self.last_free != 0 {
            if let Slot::Free { next } = &mut self.slots[(self.last_free - FIRST_INDEX) as usize] { *next = index; }
        } else {
            self.next_free = index;
        }
        self.last_free = index;
        self.num_free += 1;
        match old { Slot::Live(owner) => owner, Slot::Free { .. } => None }
    }

    /// Owner of `id` (low two bits ignored); `None` if free, reserved or never
    /// allocated. # C: O(1)
    pub fn get(&self, id: u32) -> Option<&T> {
        let index = (id / CID_GRANULE).checked_sub(FIRST_INDEX)? as usize;
        match self.slots.get(index)? { Slot::Live(owner) => owner.as_ref(), Slot::Free { .. } => None }
    }

    /// Whether `id` is allocated (reserved or bound). # C: O(1)
    pub fn allocated(&self, id: u32) -> bool {
        let Some(index) = (id / CID_GRANULE).checked_sub(FIRST_INDEX) else { return false; };
        matches!(self.slots.get(index as usize), Some(Slot::Live(_)))
    }

    /// Live (allocated, reserved or bound) ids. # C: O(1)
    pub fn live(&self) -> u32 { self.slots.len() as u32 - self.num_free }

    fn slot_mut(&mut self, id: u32) -> Option<&mut Slot<T>> {
        let index = (id / CID_GRANULE).checked_sub(FIRST_INDEX)? as usize;
        self.slots.get_mut(index)
    }
}
