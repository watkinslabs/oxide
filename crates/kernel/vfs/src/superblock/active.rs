//! One active filesystem reference. Metadata observers retain ordinary Arcs.

use alloc::sync::Arc;
use super::SuperBlock;
use crate::KResult;

/// Keeps a mounted filesystem operational until the owner releases its use.
/// The final release can run writeback and backend teardown in process context.
#[must_use]
pub struct ActiveSuper(Option<Arc<SuperBlock>>);

impl ActiveSuper {
    /// Acquire a separate active use without resurrecting a retired instance.
    /// # C: O(1)
    pub fn acquire(sb: &Arc<SuperBlock>) -> Option<Self> {
        sb.grab_active().then(|| Self::adopt(sb.clone()))
    }

    /// Bridge a legacy mount constructor whose successful result transfers
    /// exactly one active use, from a fresh fill or an sget hit.
    /// # C: constructor dependent
    pub fn from_legacy_mount(build: impl FnOnce() -> KResult<Arc<SuperBlock>>) -> KResult<Self> {
        build().map(Self::adopt)
    }

    /// # C: O(1)
    pub(crate) fn adopt(sb: Arc<SuperBlock>) -> Self { Self(Some(sb)) }

    /// Borrow metadata while this active use remains held.
    /// # C: O(1)
    pub fn sb(&self) -> &Arc<SuperBlock> { self.0.as_ref().expect("owned active superblock") }

    /// Return the active use through a legacy mount constructor's raw result.
    /// # C: O(1)
    pub(crate) fn into_legacy(mut self) -> Arc<SuperBlock> {
        self.0.take().expect("owned active superblock")
    }
}

impl core::ops::Deref for ActiveSuper {
    type Target = SuperBlock;
    fn deref(&self) -> &SuperBlock { self.sb() }
}

impl Drop for ActiveSuper {
    fn drop(&mut self) {
        if let Some(sb) = self.0.take() { sb.deactivate_super(); }
    }
}
