//! A transferable reference to a live filesystem inode.
use super::InodeRef;

/// Owns one logical inode reference in addition to keeping its allocation live.
pub struct InodeHold(Option<InodeRef>);

impl InodeHold {
    /// Take responsibility for an existing count, including a new inode's birth. # C: O(1)
    pub fn adopt(inode: InodeRef) -> Self {
        debug_assert!(inode.i_count() != 0, "adopting an uncounted inode");
        Self(Some(inode))
    }

    /// Obtain a separate count from an already-held live inode. # C: O(1)
    pub fn acquire(inode: &InodeRef) -> Self {
        inode.igrab();
        Self::adopt(inode.clone())
    }

    /// Acquire a logical reference from a storage snapshot if eviction has
    /// not begun. # C: O(1) uncontended
    pub fn try_acquire(inode: &InodeRef) -> Option<Self> {
        let _state = inode.i_lock.lock();
        Self::try_acquire_locked(inode)
    }

    /// Called with i_lock held across both the state check and count increment.
    pub(crate) fn try_acquire_locked(inode: &InodeRef) -> Option<Self> {
        if inode.is_freeing() { None } else { Some(Self::acquire(inode)) }
    }

    /// Observe the allocation while this reference is held. # C: O(1)
    pub fn inode(&self) -> &InodeRef { self.0.as_ref().expect("live inode reference") }

    /// Transfer the count to a raw owner which will eventually call iput. # C: O(1)
    pub fn into_inode(mut self) -> InodeRef { self.0.take().expect("live inode reference") }
}

impl core::ops::Deref for InodeHold {
    type Target = InodeRef;
    fn deref(&self) -> &InodeRef { self.inode() }
}

impl AsRef<InodeRef> for InodeHold {
    fn as_ref(&self) -> &InodeRef { self.inode() }
}

impl Clone for InodeHold {
    fn clone(&self) -> Self { Self::acquire(self.inode()) }
}

impl core::fmt::Debug for InodeHold {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("InodeHold").field(&self.ino()).finish()
    }
}

impl Drop for InodeHold {
    fn drop(&mut self) {
        if let Some(inode) = self.0.take() { crate::file::iput(inode); }
    }
}
