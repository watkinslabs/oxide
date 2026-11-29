//! Linux-style static lock class keys. Instances initialized at one source
//! site share a key across allocation, movement and destruction. Explicitly
//! classed locks use their declared type across distinct initialization sites.
use core::panic::Location;
use core::sync::atomic::{AtomicPtr, AtomicU16, Ordering};
use crate::{lockdep::MAX_CLASS_RANK, LockClass};

pub(crate) const CLASSES: usize = 2048;
const SITES: usize = CLASSES - MAX_CLASS_RANK;
static SLOTS: [AtomicPtr<Location<'static>>; SITES] =
    [const { AtomicPtr::new(core::ptr::null_mut()) }; SITES];
const UNSET: u16 = u16::MAX;

pub(crate) struct Key {
    site: Option<&'static Location<'static>>,
    id: AtomicU16,
}

impl Key {
    #[track_caller]
    pub(crate) const fn new() -> Self {
        Self { site: Some(Location::caller()), id: AtomicU16::new(UNSET) }
    }
    pub(crate) const fn declared() -> Self {
        Self { site: None, id: AtomicU16::new(UNSET) }
    }
    pub(crate) fn id<C: LockClass>(&self) -> u16 {
        let Some(site) = self.site else { return C::rank() };
        let cached = self.id.load(Ordering::Relaxed);
        if cached != UNSET { return cached; }
        let mut hash = site.line().wrapping_mul(31).wrapping_add(site.column());
        for byte in site.file().bytes() { hash = hash.wrapping_mul(31).wrapping_add(byte as u32); }
        let ptr = core::ptr::from_ref(site).cast_mut();
        for offset in 0..SITES {
            let index = (hash as usize + offset) % SITES;
            let slot = &SLOTS[index];
            let mut existing = slot.load(Ordering::Acquire);
            if existing.is_null() {
                existing = match slot.compare_exchange(existing, ptr, Ordering::AcqRel, Ordering::Acquire) {
                    Ok(_) => ptr, Err(other) => other,
                };
            }
            // SAFETY: each slot stores only a static caller Location and is never reset.
            if existing == ptr || unsafe { *existing == *site } {
                let id = (MAX_CLASS_RANK + index) as u16;
                self.id.store(id, Ordering::Relaxed);
                return id;
            }
        }
        UNSET
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{PageTable, TaskList};

    fn family() -> Key { Key::new() }

    #[test]
    fn class_follows_initialization_site_across_instances() {
        let first = family();
        let second = family();
        let unrelated = Key::new();
        assert_eq!(first.id::<TaskList>(), second.id::<TaskList>());
        assert_ne!(first.id::<TaskList>(), unrelated.id::<TaskList>());
        assert_eq!(Key::declared().id::<PageTable>(), PageTable::rank());
    }
}
