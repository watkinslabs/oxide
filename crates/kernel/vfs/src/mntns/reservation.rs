use alloc::sync::Arc;

use crate::fs::KResult;

use super::MntNamespaceRef;

/// Owner-retaining mount reservation. Uncommitted drop aborts the reservation.
pub struct MountReservation {
    namespace: MntNamespaceRef,
    num: u64,
    complete: bool,
}

impl MountReservation {
    /// Reserve slots against the exact retained namespace owner. # C: O(1)
    pub fn reserve(namespace: &MntNamespaceRef, num: u64) -> KResult<Self> {
        namespace.counts.reserve(num)?;
        Ok(Self { namespace: Arc::clone(namespace), num, complete: false })
    }

    /// Numeric mount-table key valid while this reservation pins its owner.
    /// # C: O(1)
    pub fn namespace_id(&self) -> u64 { self.namespace.id() }

    /// Commit reserved slots into the live mount count. # C: O(1)
    pub fn commit(mut self) {
        self.namespace.counts.commit(self.num);
        self.complete = true;
    }
}

impl Drop for MountReservation {
    fn drop(&mut self) {
        if self.complete || self.num == 0 { return; }
        self.namespace.counts.abort(self.num);
    }
}
