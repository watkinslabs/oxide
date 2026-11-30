//! Hidden class preparation under the existing superblock lifecycle owner.
use alloc::sync::Arc;
use crate::{SuperBlock, KResult, VfsError};
use super::{DquotOperations, DquotRef, Kqid, MemDqinfo, QuotaType};

/// Capability for acquiring canonical dquots before a class becomes visible.
/// Only the serialized activation scope constructs this owner.
pub struct QuotaActivation<'a> { sb: &'a SuperBlock, kind: QuotaType }
impl QuotaActivation<'_> {
    /// Acquire a real cached/pinned dquot through the normal backend owner. # C: O(log N)+FS
    pub fn acquire(&self, id: u32) -> KResult<DquotRef> {
        self.sb.s_dquot.dqget_allowed(Kqid { kind: self.kind, id }, ||
            !self.sb.s_dquot.is_enabled(self.kind) && !self.sb.s_dquot.is_closing(self.kind))
    }
}

/// Prepare hooks, records and resident accounting, then publish the enabled bit.
/// The caller owns `s_umount` exclusively, or owns an unpublished superblock.
/// A filesystem also excludes its ordinary accounting writers through this scope.
/// Failed cleanup retains the existing closing state for quota-off retry.
/// # C: O(cached class dquots)+prepare+FS
pub fn quota_on_prepared(sb: &SuperBlock, kind: QuotaType, fmt: u32,
    ops: Arc<dyn DquotOperations>, info: MemDqinfo,
    prepare: impl FnOnce(&QuotaActivation<'_>) -> KResult<()>) -> KResult<()>
{
    if sb.s_dquot.is_enabled(kind) || sb.s_dquot.is_closing(kind) { return Err(VfsError::Ebusy); }
    // A suspended class can retain cached reservation accounting. Retire that
    // lifetime before reloading persisted counters and hydrating current stores.
    if sb.s_dquot.operations(kind).is_some() {
        sb.s_dquot.wait_for_kind_quiesced(kind);
        for dq in sb.s_dquot.dquots().by_kind(kind) {
            if let Err(error) = sb.s_dquot.drop_inactive_dquot(dq) {
                sb.s_dquot.close_unpublished(kind);
                return Err(error);
            }
        }
    }
    sb.s_dquot.prepare_class(kind, fmt, ops, info);
    if let Err(error) = prepare(&QuotaActivation { sb, kind }) {
        if !sb.s_dquot.dquots().kind_quiesced(kind) {
            sb.s_dquot.close_unpublished(kind);
            return Err(error);
        }
        for dq in sb.s_dquot.dquots().by_kind(kind) {
            if let Err(cleanup) = sb.s_dquot.drop_inactive_dquot(dq) {
                sb.s_dquot.close_unpublished(kind);
                return Err(cleanup);
            }
        }
        if let Some(ops) = sb.s_dquot.operations(kind) {
            if let Err(cleanup) = ops.free_file_info(kind) {
                sb.s_dquot.close_unpublished(kind);
                return Err(cleanup);
            }
        }
        sb.s_dquot.clear_info(kind);
        sb.s_dquot.clear_operations(kind);
        return Err(error);
    }
    sb.s_dquot.enable(kind, fmt);
    Ok(())
}

#[cfg(test)]
mod tests;
