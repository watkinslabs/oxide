// Per-namespace numbering of one PID identity.
//
// A PID identity carries a DISTINCT number in every namespace of the chain it
// belongs to: one for its own namespace, one for that namespace's parent, and
// so on up to the initial namespace. `mappings[0]` is the innermost (own
// namespace) entry and the last is the initial namespace, so the level of an
// entry counted from the initial namespace is `len - 1 - index`.
//
// Numbers are drawn from the namespace that owns them, so a nested namespace
// numbers its tasks from 1 the way a fresh system does, and every number an
// identity took is returned when the identity is dropped.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use namespace_identity::{NamespaceKind, NamespacePin, NamespaceRef, PidNumberError};

use super::identity::PidIdentity;

/// One namespace's number for a PID identity.
pub struct PidMapping {
    // A PID identity keeps every namespace it is numbered in alive.  This is
    // lifetime ownership only: unlike NamespaceRef, it does not retain active
    // namespace-tree membership.
    pub(super) namespace: NamespacePin,
    pub(super) nr: u32,
    /// Whether dropping the identity returns `nr` to the namespace. False for
    /// a number the identity recorded but did not take (the initial task's
    /// number, which is permanent, and any number already held).
    pub(super) owned: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PidMappingError {
    AlreadyConfigured,
    Empty,
    InvalidNumber,
    NamespaceKind,
    Ancestry,
    /// Requested number is already naming a live identity in that namespace.
    Exists,
    /// Namespace has no free number left.
    Exhausted,
}

impl PidIdentity {
    /// Number this identity in `namespace` and in every ancestor, innermost
    /// first. `set_tid[i]` names the number at level `i` counted from the
    /// innermost namespace; levels the caller did not name are allocated.
    /// A failure at any level returns every number already taken.
    /// # C: O(depth log N_held)
    pub fn alloc_mappings(&self, namespace: &NamespaceRef, set_tid: &[u32])
        -> Result<Box<[u32]>, PidMappingError>
    {
        let chain = ancestor_chain(namespace)?;
        if set_tid.len() > chain.len() { return Err(PidMappingError::InvalidNumber); }
        let mut taken: Vec<(NamespacePin, u32)> = Vec::with_capacity(chain.len());
        for (level, owner) in chain.iter().enumerate() {
            let requested = set_tid.get(level).copied().unwrap_or(0);
            let outcome = if requested != 0 {
                owner.pid_numbers().reserve(requested).map(|()| requested)
            } else {
                owner.pid_numbers().alloc()
            };
            match outcome {
                Ok(nr) => taken.push((owner.clone(), nr)),
                Err(error) => {
                    for (owner, nr) in taken.iter() { owner.pid_numbers().free(*nr); }
                    return Err(number_error(error));
                }
            }
        }
        let numbers: Box<[u32]> = taken.iter().map(|(_, nr)| *nr).collect();
        let mappings = taken.into_iter().map(|(owner, nr)| PidMapping {
            namespace: owner, nr, owned: true }).collect();
        self.install_mappings(mappings).map_err(|error| {
            self.free_pending(&chain, &numbers);
            error
        })?;
        Ok(numbers)
    }

    /// Record numbers this identity was stamped with outside the allocator —
    /// the initial task and the kernel threads the boot path names directly.
    /// Each number is claimed in its namespace so the allocator cannot hand it
    /// out again; a number already held is recorded without being claimed.
    /// `numbers[0]` belongs to `namespace`, each following one to its parent.
    /// # C: O(depth log N_held)
    pub fn configure_mappings(&self, namespace: &NamespaceRef, numbers: &[u32])
        -> Result<(), PidMappingError>
    {
        if numbers.is_empty() { return Err(PidMappingError::Empty); }
        if numbers.iter().any(|nr| *nr == 0) { return Err(PidMappingError::InvalidNumber); }
        let chain = ancestor_chain(namespace)?;
        if chain.len() != numbers.len() { return Err(PidMappingError::Ancestry); }
        let mut mappings = Vec::with_capacity(numbers.len());
        for (owner, nr) in chain.iter().zip(numbers.iter()) {
            let owned = owner.pid_numbers().reserve(*nr).is_ok();
            mappings.push(PidMapping {
                namespace: owner.clone(), nr: *nr, owned });
        }
        let reclaim: Vec<(usize, u32)> = mappings.iter().enumerate()
            .filter(|(_, mapping)| mapping.owned)
            .map(|(level, mapping)| (level, mapping.nr)).collect();
        self.install_mappings(mappings).map_err(|error| {
            for (level, nr) in reclaim { chain[level].pid_numbers().free(nr); }
            error
        })
    }

    /// The number this identity carries as seen from `namespace`; 0 when
    /// `namespace` does not number it at all (it is not an ancestor-or-self of
    /// the identity's own namespace). # C: O(depth)
    pub fn nr_in(&self, namespace: &NamespaceRef) -> u32 {
        let Some(mappings) = self.mapping_entries() else { return 0 };
        for mapping in mappings.iter() {
            if NamespacePin::ptr_eq_ref(&mapping.namespace, namespace) { return mapping.nr; }
        }
        0
    }

    /// Namespace-visible number with the initial-namespace fallback used by
    /// pre-mapping kernel tasks and hosted fixtures. # C: O(depth)
    pub fn nr_in_or_tid(&self, namespace: &NamespaceRef) -> u32 {
        let nr = self.nr_in(namespace);
        if nr != 0 { nr } else if namespace.is_initial() { self.tid } else { 0 }
    }

    /// Namespace-number chain with the same initial-namespace fallback.
    /// # C: O(depth)
    pub fn nr_chain_from_or_tid(&self, namespace: &NamespaceRef) -> Vec<u32> {
        let chain = self.nr_chain_from(namespace);
        if !chain.is_empty() { chain }
        else if namespace.is_initial() { alloc::vec![self.tid] }
        else { Vec::new() }
    }

    /// Namespace-visible thread number for one exact live namespace owner.
    /// # C: O(depth)
    pub fn visible_tid(&self, namespace: &NamespaceRef) -> Option<u32> {
        match self.nr_in(namespace) { 0 => None, nr => Some(nr) }
    }

    /// Numbers from `namespace`'s level inward to this identity's own, the
    /// order `/proc/<pid>/status` reports them. Empty when `namespace` does
    /// not number this identity. # C: O(depth)
    pub fn nr_chain_from(&self, namespace: &NamespaceRef) -> Vec<u32> {
        let Some(mappings) = self.mapping_entries() else { return Vec::new() };
        let mut index = None;
        for (position, mapping) in mappings.iter().enumerate() {
            if NamespacePin::ptr_eq_ref(&mapping.namespace, namespace) {
                index = Some(position);
                break;
            }
        }
        let Some(index) = index else { return Vec::new() };
        (0..=index).rev().map(|position| mappings[position].nr).collect()
    }

    /// Namespace owners this identity is numbered in, innermost first.
    /// # C: O(depth)
    pub fn namespaces(&self) -> Vec<NamespacePin> {
        let Some(mappings) = self.mapping_entries() else { return Vec::new() };
        let mut owners = Vec::with_capacity(mappings.len());
        for mapping in mappings.iter() {
            owners.push(mapping.namespace.clone());
        }
        owners
    }

    /// Namespace-qualified numbers this exact thread owns. Registry
    /// publication uses these as the PID-namespace point-lookup keys.
    /// # C: O(depth)
    pub(crate) fn mapping_keys(&self) -> Vec<(u64, u32)> {
        let Some(mappings) = self.mapping_entries() else { return Vec::new() };
        mappings.iter().map(|mapping|
            (mapping.namespace.id().as_u64(), mapping.nr)).collect()
    }

    /// Depth of the namespace chain this identity is numbered in; 0 before any
    /// numbering is published. # C: O(1)
    pub fn depth(&self) -> usize {
        self.mapping_entries().map_or(0, <[PidMapping]>::len)
    }

    /// Whether numbers were published. # C: O(1)
    pub fn mappings_configured(&self) -> bool {
        !self.mappings.load(Ordering::Acquire).is_null()
    }

    /// Return every number this identity took to the namespace that owns it.
    /// # C: O(depth log N_held)
    pub(super) fn release_numbers(&mut self) {
        let slot = self.mappings.get_mut();
        if slot.is_null() { return; }
        // SAFETY: PidIdentity destruction is exclusive, and this pointer was
        // produced once by Box::into_raw in install_mappings.
        let mappings = unsafe { Box::from_raw(core::mem::replace(slot, core::ptr::null_mut())) };
        for mapping in mappings.iter() {
            if !mapping.owned { continue }
            mapping.namespace.pid_numbers().free(mapping.nr);
        }
    }

    fn install_mappings(&self, mappings: Vec<PidMapping>) -> Result<(), PidMappingError> {
        let candidate = Box::into_raw(Box::new(mappings));
        match self.mappings.compare_exchange(core::ptr::null_mut(), candidate,
            Ordering::Release, Ordering::Acquire)
        {
            Ok(_) => Ok(()),
            Err(_) => {
                // SAFETY: failed publication leaves candidate owned only by
                // this call; no reader could have observed its pointer.
                unsafe { drop(Box::from_raw(candidate)); }
                Err(PidMappingError::AlreadyConfigured)
            }
        }
    }

    #[inline]
    fn mapping_entries(&self) -> Option<&[PidMapping]> {
        let ptr = self.mappings.load(Ordering::Acquire);
        if ptr.is_null() { return None; }
        // SAFETY: successful installation never replaces the allocation, and
        // exclusive PidIdentity destruction cannot overlap this shared borrow.
        Some(unsafe { &*ptr }.as_slice())
    }

    fn free_pending(&self, chain: &[NamespacePin], numbers: &[u32]) {
        for (owner, nr) in chain.iter().zip(numbers.iter()) { owner.pid_numbers().free(*nr); }
    }
}

/// `namespace` and every ancestor, innermost first. # C: O(depth)
fn ancestor_chain(namespace: &NamespaceRef) -> Result<Vec<NamespacePin>, PidMappingError> {
    if namespace.kind() != NamespaceKind::Pid { return Err(PidMappingError::NamespaceKind); }
    let mut chain = Vec::new();
    let mut owner = Some(namespace.pin());
    while let Some(current) = owner {
        owner = current.parent();
        chain.push(current);
    }
    Ok(chain)
}

fn number_error(error: PidNumberError) -> PidMappingError {
    match error {
        PidNumberError::NotPidNamespace => PidMappingError::NamespaceKind,
        PidNumberError::OutOfRange => PidMappingError::InvalidNumber,
        PidNumberError::InUse => PidMappingError::Exists,
        PidNumberError::Exhausted => PidMappingError::Exhausted,
    }
}
