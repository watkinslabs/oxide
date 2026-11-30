//! Canonical quota cache publication, logical-user admission and retirement.
use alloc::{collections::BTreeMap, sync::Arc, vec::Vec};
use sync::Spinlock;
use super::{Dquot, DquotRef, DquotLimits, DquotUsage, QuotaId, QuotaType, KResult};

struct DquotSetLockClass;
impl sync::LockClass for DquotSetLockClass { fn rank() -> u16 { 34 } fn name() -> &'static str { "DquotSetLockClass" } }

/// Per-filesystem dquot table keyed by [`QuotaId`]. Filesystems store this in
/// their own superblock-private state; no parallel file-specific side channel.
pub struct DquotSet {
    map: Spinlock<BTreeMap<QuotaId, DquotRef>, DquotSetLockClass>,
}

impl DquotSet {
    /// Empty dquot table. # C: O(1)
    pub fn new() -> Self { Self { map: Spinlock::new(BTreeMap::new()) } }
    /// Lookup an existing dquot. # C: O(log N)
    pub fn lookup(&self, id: QuotaId) -> Option<DquotRef> {
        self.map.lock().get(&id).cloned()
    }
    /// Lookup or create the canonical dquot for `id`. # C: O(log N)
    pub fn get_or_create(&self, id: QuotaId) -> DquotRef {
        self.get_or_insert_with(id, Dquot::new)
    }
    /// Lookup or create using the filesystem hook allocator. # C: O(log N)
    pub fn get_or_insert_with(&self, id: QuotaId, make: impl FnOnce(QuotaId) -> DquotRef) -> DquotRef {
        let mut map = self.map.lock();
        if let Some(dq) = map.get(&id) { return dq.clone(); }
        let dq = make(id);
        map.insert(id, dq.clone());
        dq
    }
    /// Publish a logical user with its cache lookup, before backend IO.
    /// Recheck class admission under the same lock quota-off uses to retire entries.
    /// Allocation hooks execute outside the cache lock. # C: O(log N) + allocation
    pub(in crate::quota) fn acquire_with(&self, id: QuotaId, allowed: impl Fn() -> bool,
        make: impl FnOnce(QuotaId) -> DquotRef) -> KResult<DquotRef>
    {
        {
            let map = self.map.lock();
            if !allowed() { return Err(super::VfsError::Esrch); }
            if let Some(dq) = map.get(&id) { dq.acquire_ref(); return Ok(dq.clone()); }
        }
        let candidate = make(id);
        let result = {
            let mut map = self.map.lock();
            if !allowed() { return Err(super::VfsError::Esrch); }
            let dq = map.entry(id).or_insert_with(|| candidate.clone());
            dq.acquire_ref();
            dq.clone()
        };
        drop(candidate);
        Ok(result)
    }
    /// Install limits on the canonical dquot for `id`. # C: O(log N)
    pub fn set_limits(&self, id: QuotaId, limits: DquotLimits) -> DquotRef {
        let dq = self.get_or_create(id);
        dq.set_limits(limits);
        dq
    }
    /// Charge the canonical dquot for `id`. # C: O(log N)
    pub fn charge(&self, id: QuotaId, delta: DquotUsage) -> KResult<DquotRef> {
        let dq = self.get_or_create(id);
        dq.charge(delta)?;
        Ok(dq)
    }
    /// Release usage from the canonical dquot for `id`. # C: O(log N)
    pub fn release(&self, id: QuotaId, delta: DquotUsage) -> KResult<()> {
        let dq = self.get_or_create(id);
        dq.release(delta)
    }
    /// True when this exact dquot is still the canonical cache entry. # C: O(log N)
    pub fn contains_exact(&self, dq: &DquotRef) -> bool {
        let map = self.map.lock();
        let Some(cur) = map.get(&dq.id) else { return false; };
        Arc::ptr_eq(cur, dq)
    }
    /// True when every cached dquot in this class has no active Linux users. # C: O(N)
    pub fn kind_quiesced(&self, kind: QuotaType) -> bool {
        self.map.lock().iter().all(|(id, dq)| id.kind != kind || dq.active_refs() == 0)
    }
    /// Remove this exact dquot after successful final release. # C: O(log N)
    pub fn remove_exact(&self, dq: &DquotRef) {
        let mut map = self.map.lock();
        if map.get(&dq.id).is_some_and(|cur| Arc::ptr_eq(cur, dq)) { map.remove(&dq.id); }
    }
    /// Remove this exact dquot iff no Linux users remain. # C: O(log N)
    pub fn remove_inactive_exact(&self, dq: &DquotRef) -> bool {
        let mut map = self.map.lock();
        let Some(cur) = map.get(&dq.id) else { return false; };
        if !Arc::ptr_eq(cur, dq) || dq.active_refs() != 0 { return false; }
        map.remove(&dq.id);
        true
    }
    /// Reinstall an inactive dquot whose final backend drop failed. # C: O(log N)
    pub(in crate::quota) fn reinsert_inactive(&self, dq: DquotRef) {
        if dq.active_refs() != 0 { return; }
        let mut map = self.map.lock();
        map.entry(dq.id).or_insert(dq);
    }
    /// Snapshot every dquot for one quota class. # C: O(N)
    pub fn by_kind(&self, kind: QuotaType) -> Vec<DquotRef> {
        self.map.lock().iter().filter_map(|(id, dq)| if id.kind == kind { Some(dq.clone()) } else { None }).collect()
    }
    /// True when any cached dquot remains for one quota class. # C: O(N)
    pub fn has_kind(&self, kind: QuotaType) -> bool {
        self.map.lock().keys().any(|id| id.kind == kind)
    }
    /// True when no dquots remain cached. # C: O(1)
    pub fn is_empty(&self) -> bool { self.map.lock().is_empty() }
    /// Lowest resident id for `kind` at or after `start`. # C: O(N)
    pub fn next_id(&self, kind: QuotaType, start: u32) -> Option<u32> {
        self.map.lock().keys().filter(|id| id.kind == kind && id.id >= start).map(|id| id.id).next()
    }
    /// Drop every cached dquot for one quota class. # C: O(N)
    pub fn remove_kind(&self, kind: QuotaType) {
        self.map.lock().retain(|id, _| id.kind != kind);
    }
}

impl Default for DquotSet {
    fn default() -> Self { Self::new() }
}
