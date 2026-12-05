//! One manager's map between driver-side object pointers and the objects
//! they stand for (`31gi§6`). Entries hold a weak target; a grabbed entry
//! also owns a reference. Threads map by task and processes by thread
//! group, so every handle to one of them reaches one pointer.

use alloc::{collections::BTreeMap, sync::{Arc, Weak}, vec::Vec};
use crate::{thread_group::ThreadGroup, Task};
use super::super::{NtObject, NtObjectType};

/// Identity a pointer is mapped against.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct KernelKey { kind: u8, addr: usize }

const KEY_OBJECT: u8 = 0;
const KEY_THREAD: u8 = 1;
const KEY_PROCESS: u8 = 2;

impl KernelKey {
    /// Key of thread `task`. # C: O(1)
    pub fn thread(task: &Task) -> Self { Self { kind: KEY_THREAD, addr: task as *const Task as usize } }
    fn process(group: &ThreadGroup) -> Self { Self { kind: KEY_PROCESS, addr: group as *const ThreadGroup as usize } }
    fn object(object: &NtObject) -> Self { Self { kind: KEY_OBJECT, addr: object as *const NtObject as usize } }
}

/// What a map entry stands for, held weakly.
#[derive(Clone)]
pub enum KernelTarget { Object(Weak<NtObject>), Thread(Weak<Task>), Process(Weak<ThreadGroup>) }

/// A strong reference to a map entry's target.
pub enum KernelRef { Object(Arc<NtObject>), Thread(Arc<Task>), Process(Arc<ThreadGroup>) }

impl KernelRef {
    /// Death notice of the referenced identity. # C: O(1)
    fn death(&self) -> &super::death::KernelObjectDeath {
        match self {
            Self::Object(object) => &object.kernel_death,
            Self::Thread(task) => task.nt_object.death(),
            Self::Process(group) => group.nt_process_object.death(),
        }
    }
}

impl KernelTarget {
    /// The mappable identity behind `object`: events, files, devices and
    /// device files by object; threads by task; processes by thread group.
    /// `None` for every other type. # C: O(1)
    pub fn of(object: &Arc<NtObject>) -> Option<Self> {
        match object.kind() {
            NtObjectType::Event | NtObjectType::File | NtObjectType::Device => Some(Self::Object(Arc::downgrade(object))),
            NtObjectType::Thread => object.task().map(|task| Self::Thread(Arc::downgrade(&task))),
            NtObjectType::Process => object.task().map(|task| Self::Process(Arc::downgrade(&task.thread_group))),
            _ => None,
        }
    }

    /// Identity this target is mapped against. # C: O(1)
    pub fn key(&self) -> KernelKey {
        match self {
            Self::Object(weak) => KernelKey { kind: KEY_OBJECT, addr: weak.as_ptr() as usize },
            Self::Thread(weak) => KernelKey { kind: KEY_THREAD, addr: weak.as_ptr() as usize },
            Self::Process(weak) => KernelKey { kind: KEY_PROCESS, addr: weak.as_ptr() as usize },
        }
    }

    fn upgrade(&self) -> Option<KernelRef> {
        match self {
            Self::Object(weak) => weak.upgrade().map(KernelRef::Object),
            Self::Thread(weak) => weak.upgrade().map(KernelRef::Thread),
            Self::Process(weak) => weak.upgrade().map(KernelRef::Process),
        }
    }

    fn alive(&self) -> bool {
        match self {
            Self::Object(weak) => weak.strong_count() != 0,
            Self::Thread(weak) => weak.strong_count() != 0,
            Self::Process(weak) => weak.strong_count() != 0,
        }
    }
}

/// Key of an object the caller holds: the identity `KernelTarget::of` maps.
/// # C: O(1)
pub fn key_of(object: &NtObject) -> KernelKey {
    match object.kind() {
        NtObjectType::Thread => object.task().map_or(KernelKey::object(object), |task| KernelKey::thread(&task)),
        NtObjectType::Process => object.task().map_or(KernelKey::object(object), |task| KernelKey::process(&task.thread_group)),
        _ => KernelKey::object(object),
    }
}

struct Entry { target: KernelTarget, owned: Option<KernelRef>, seq: u64 }

/// Pointer ↔ object map of one manager.
#[derive(Default)]
pub struct KernelObjects { by_ptr: BTreeMap<u64, Entry>, seq: u64 }

impl KernelObjects {
    /// Newest pointer mapped to `key`, 0 when none. # C: O(N)
    pub fn ptr_of(&self, key: KernelKey) -> u64 {
        self.by_ptr.iter().filter(|(_, entry)| entry.target.key() == key)
            .max_by_key(|(_, entry)| entry.seq).map_or(0, |(ptr, _)| *ptr)
    }

    /// Map `ptr` to `target`; false when `ptr` is already mapped. # C: O(log N)
    pub fn set(&mut self, target: KernelTarget, ptr: u64) -> bool {
        if self.by_ptr.contains_key(&ptr) { return false; }
        self.seq += 1;
        // The caller holds the target, so this upgrade is never its last reference.
        if let Some(live) = target.upgrade() { live.death().note_mapped(); }
        self.by_ptr.insert(ptr, Entry { target, owned: None, seq: self.seq });
        true
    }

    /// Make the entry for `ptr` own its target; false when unmapped,
    /// already owned or the target is gone. # C: O(log N)
    pub fn grab(&mut self, ptr: u64) -> bool {
        let Some(entry) = self.by_ptr.get_mut(&ptr) else { return false; };
        if entry.owned.is_some() { return false; }
        entry.owned = entry.target.upgrade();
        entry.owned.is_some()
    }

    /// Drop the entry's ownership; the reference is returned so the caller
    /// releases it outside its lock. `None` when unmapped or not owned.
    /// # C: O(log N)
    pub fn release(&mut self, ptr: u64) -> Option<KernelRef> { self.by_ptr.get_mut(&ptr)?.owned.take() }

    /// Strong reference to the target of `ptr`. # C: O(log N)
    pub fn target(&self, ptr: u64) -> Option<KernelRef> { self.by_ptr.get(&ptr)?.target.upgrade() }


    /// Unmap every unowned entry whose target is gone; their pointers, in
    /// ascending order, each owe the host one FREE. Run by the reclaim a
    /// target's death schedules. # C: O(N)
    pub fn sweep(&mut self) -> Vec<u64> {
        let dead: Vec<u64> = self.by_ptr.iter().filter(|(_, entry)| entry.owned.is_none() && !entry.target.alive())
            .map(|(ptr, _)| *ptr).collect();
        for ptr in &dead { self.by_ptr.remove(ptr); }
        dead
    }

    /// Empty the map; owned references are returned for release outside
    /// the caller's lock. # C: O(N)
    pub fn drain(&mut self) -> Vec<KernelRef> {
        core::mem::take(&mut self.by_ptr).into_values().filter_map(|entry| entry.owned).collect()
    }
}
