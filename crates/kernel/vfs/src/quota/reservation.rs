//! Prepared reservation release retains actual active quota references.
use alloc::sync::Arc;
use crate::{KResult, SuperBlock, VfsError};
use super::{DquotRef, DquotUsage, DquotWarns, Kqid, MAXQUOTAS};

/// No independent accounting image: current usage remains in each dquot.
/// The caller must retain its filesystem quota-activation read guard and
/// exclusive ownership of the released reservation until this object drops.
/// The superblock reference pins teardown; it does not itself exclude quota-off.
pub struct PreparedReservedRelease {
    sb: Arc<SuperBlock>,
    refs: [Option<DquotRef>; MAXQUOTAS],
    bytes: u64,
}

/// Acquire all active quota references before the caller publishes a mapping
/// change. Failure or dropping the plan leaves usage unchanged. # C: O(MAXQUOTAS log N)+FS
pub fn prepare_reserved_space_release(sb: Arc<SuperBlock>, ids: [Kqid; MAXQUOTAS], bytes: u64)
    -> KResult<PreparedReservedRelease>
{
    if ids.iter().enumerate().any(|(slot, id)| id.slot() != slot) { return Err(VfsError::Einval); }
    let mut prepared = PreparedReservedRelease { sb, refs: core::array::from_fn(|_| None), bytes };
    if bytes == 0 { return Ok(prepared); }
    for id in ids {
        if !prepared.sb.s_dquot.is_enabled(id.kind) { continue; }
        let dq = prepared.sb.s_dquot.dqget(id)?;
        let valid = dq.usage().reserved_space >= bytes;
        prepared.refs[id.slot()] = Some(dq);
        if !valid { return Err(VfsError::Einval); }
    }
    Ok(prepared)
}

impl PreparedReservedRelease {
    /// Finish only in-core reservation accounting. No acquisition, storage
    /// callback, dirtying or warning transport runs here. Flush the returned
    /// warnings after dropping metadata/mapping locks. # C: O(MAXQUOTAS)
    pub fn complete(self) -> DquotWarns {
        let mut warnings = DquotWarns::new();
        let delta = DquotUsage { space: 0, reserved_space: self.bytes, inodes: 0 };
        for dq in self.refs.iter().flatten() {
            let outcome = dq.release_checked(delta, self.sb.s_dquot.is_enforced(dq.id().kind));
            hal::kassert!(outcome.result.is_ok(), "prepared quota reservation lost its owning bytes");
            warnings.prepare(dq.id(), outcome.warn, self.sb.s_dev as u32);
        }
        warnings
    }
}

impl Drop for PreparedReservedRelease {
    fn drop(&mut self) {
        // Activation exclusion must still be held. Without it, a final dqput
        // during quota-off may invoke the filesystem's release/write callbacks.
        for dq in self.refs.iter_mut().filter_map(Option::take) { self.sb.s_dquot.dqput(dq); }
    }
}

#[cfg(test)]
#[path = "reservation/tests.rs"]
mod tests;
