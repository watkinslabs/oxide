//! The one NT client-id owner (`31f§4`): process ids on `ThreadGroup`,
//! thread ids on `Task`, both from one `CidTable`.
//!
//! An id is bound to its object weakly and freed by the object's final
//! release (`ClientId::drop`), so it resolves exactly while anything — a
//! handle, an IRP requester, a zombie — still references the process or
//! thread, and never names a later one. Linux pid/tid are untouched.
extern crate alloc;
use alloc::sync::{Arc, Weak};
use core::sync::atomic::{AtomicU32, Ordering};
use sync::{NtClientIds, Spinlock};

use super::table::CidTable;
use crate::registry::RegIrq;
use crate::{thread_group::ThreadGroup, Task};

/// Object an id names.
enum CidOwner { Process(Weak<ThreadGroup>), Thread(Weak<Task>) }

/// Taken with IRQs masked: a final `Task` put may run in any context that
/// can drop the last `Arc` (`06§3.6`).
static CIDS: Spinlock<CidTable<CidOwner>, NtClientIds> = Spinlock::new(CidTable::new());

/// Id slot embedded in its object; 0 = none yet. Dropping it frees the id.
pub struct ClientId(AtomicU32);

impl ClientId {
    /// An empty slot. # C: O(1)
    pub const fn new() -> Self { Self(AtomicU32::new(0)) }
    /// The bound id, 0 if none was ever assigned. # C: O(1)
    pub fn get(&self) -> u32 { self.0.load(Ordering::Acquire) }
}

impl Default for ClientId { fn default() -> Self { Self::new() } }

impl Drop for ClientId {
    fn drop(&mut self) {
        let id = *self.0.get_mut();
        if id != 0 { release(id); }
    }
}

/// An id allocated before its object exists (a TEB is built before its
/// task). Dropped unbound, the id is freed.
pub struct Reservation(u32);

impl Reservation {
    /// The reserved id. # C: O(1)
    pub fn id(&self) -> u32 { self.0 }
    /// Make the id `task`'s thread id. `false` (id freed) if the task already
    /// has one. # C: O(1); # Lk: NtClientIds
    pub fn bind_thread(self, task: &Arc<Task>) -> bool {
        let id = self.take();
        bind(&task.nt_cid, id, CidOwner::Thread(Arc::downgrade(task)))
    }
    /// Make the id `group`'s process id. # C: O(1); # Lk: NtClientIds
    pub fn bind_process(self, group: &Arc<ThreadGroup>) -> bool {
        let id = self.take();
        bind(&group.nt_cid, id, CidOwner::Process(Arc::downgrade(group)))
    }
    fn take(self) -> u32 { let id = self.0; core::mem::forget(self); id }
}

impl Drop for Reservation { fn drop(&mut self) { release(self.0); } }

/// Reserve an id for an object about to be built. `None` when the id space
/// is exhausted. # C: O(1) amortized; # Lk: NtClientIds
pub fn reserve() -> Option<Reservation> {
    CIDS.lock_irqsave::<RegIrq>().alloc(None).map(Reservation)
}

/// `task`'s NT thread id, assigned on first use. 0 on exhaustion, or for a
/// task never published to the registry that has no id bound yet.
/// # C: O(log N_tasks) first use, O(1) after; # Lk: NtClientIds, REG
pub fn thread_id(task: &Task) -> u32 {
    let current = task.nt_cid.get();
    if current != 0 { return current; }
    match crate::registry::lookup(task.tid).filter(|found| core::ptr::eq(Arc::as_ptr(found), task)) {
        Some(owner) => assign_thread(&owner),
        None => 0,
    }
}

/// Assign `task`'s thread id now (publication of an NT task). # C: O(1)
/// amortized; # Lk: NtClientIds
pub fn assign_thread(task: &Arc<Task>) -> u32 {
    ensure(&task.nt_cid, || CidOwner::Thread(Arc::downgrade(task)))
}

/// `group`'s NT process id, assigned on first use; 0 only on exhaustion.
/// # C: O(1) amortized; # Lk: NtClientIds
pub fn process_id(group: &Arc<ThreadGroup>) -> u32 {
    ensure(&group.nt_cid, || CidOwner::Process(Arc::downgrade(group)))
}

/// The thread `id` names while its object is referenced; a process id or
/// a free id names no thread. # C: O(1); # Lk: NtClientIds
pub fn lookup_thread(id: u32) -> Option<Arc<Task>> {
    match CIDS.lock_irqsave::<RegIrq>().get(id)? { CidOwner::Thread(task) => task.upgrade(), CidOwner::Process(_) => None }
}

/// The process `id` names while its object is referenced; a thread id or a
/// free id names no process. # C: O(1); # Lk: NtClientIds
pub fn lookup_process(id: u32) -> Option<Arc<ThreadGroup>> {
    match CIDS.lock_irqsave::<RegIrq>().get(id)? { CidOwner::Process(group) => group.upgrade(), CidOwner::Thread(_) => None }
}

/// Whether `id` is allocated (bound or reserved). # C: O(1); # Lk: NtClientIds
pub fn allocated(id: u32) -> bool { CIDS.lock_irqsave::<RegIrq>().allocated(id) }

/// Ids currently allocated (bound or reserved). # C: O(1); # Lk: NtClientIds
pub fn live_ids() -> u32 { CIDS.lock_irqsave::<RegIrq>().live() }

fn ensure(slot: &ClientId, owner: impl FnOnce() -> CidOwner) -> u32 {
    let current = slot.get();
    if current != 0 { return current; }
    let Some(id) = CIDS.lock_irqsave::<RegIrq>().alloc(Some(owner())) else { return 0; };
    match slot.0.compare_exchange(0, id, Ordering::AcqRel, Ordering::Acquire) {
        Ok(_) => id,
        Err(winner) => { release(id); winner }
    }
}

fn bind(slot: &ClientId, id: u32, owner: CidOwner) -> bool {
    if slot.0.compare_exchange(0, id, Ordering::AcqRel, Ordering::Acquire).is_err() { release(id); return false; }
    let _ = CIDS.lock_irqsave::<RegIrq>().bind(id, owner);
    true
}

fn release(id: u32) {
    // The previous owner's `Weak` drops after the lock is released.
    let old = CIDS.lock_irqsave::<RegIrq>().free(id);
    drop(old);
}

/// NT thread id of published Linux thread `tid` (a kernel-internal key);
/// 0 if no such task. # C: O(log N_tasks); # Lk: REG, NtClientIds
pub fn thread_id_of_tid(tid: u32) -> u32 { crate::registry::lookup(tid).map_or(0, |task| assign_thread(&task)) }

/// NT process id of Linux thread group `tgid` (a kernel-internal key); 0 if
/// no member is published. # C: O(log N_tasks); # Lk: REG, NtClientIds
pub fn process_id_of_tgid(tgid: u32) -> u32 {
    let member = crate::registry::lookup(tgid).or_else(|| crate::registry::thread_group_members(tgid).into_iter().next());
    member.map_or(0, |task| process_id(&task.thread_group))
}

/// Linux tid (kernel-internal key) of the thread NT id `id` names.
/// # C: O(1); # Lk: NtClientIds
pub fn tid_of(id: u32) -> Option<u32> { lookup_thread(id).map(|task| task.tid) }

/// Linux tgid (kernel-internal key) of the process NT id `id` names.
/// # C: O(1); # Lk: NtClientIds
pub fn tgid_of(id: u32) -> Option<u32> { lookup_process(id).map(|group| group.leader_pid().tid) }
