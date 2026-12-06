use alloc::sync::Arc;
use core::num::NonZeroUsize;
use core::ptr::NonNull;

use crate::inode::{Inode, InodeRef};

use super::PollSubscribers;

/// Shared owner of a poll-subscriber set.
///
/// Composite sources embed the set in their state object so the inode and its
/// private state retain one allocation instead of manufacturing a second owner.
pub trait PollSource: Send + Sync + 'static {
    /// Embedded subscriber set. # C: O(1)
    fn subscribers(&self) -> &PollSubscribers;
}

impl PollSource for PollSubscribers {
    fn subscribers(&self) -> &PollSubscribers { self }
}

const INODE_OWNER_TAG: usize = 1;

/// One-word source stored by an inode.
///
/// Direct sources own one `Arc`; embedded sources borrow from `i_private`,
/// which the same inode owns. Exported references retain the inode before the
/// embedded pointer can escape. # C: O(1)
pub(crate) struct PollSourceSlot(NonNull<PollSubscribers>);

// SAFETY: the pointer targets a Send+Sync subscriber set retained by this slot
// or by the containing inode's Send+Sync private owner.
unsafe impl Send for PollSourceSlot {}
// SAFETY: all access through a slot is shared PollSubscribers access.
unsafe impl Sync for PollSourceSlot {}

impl PollSourceSlot {
    pub(crate) fn owned(source: Arc<PollSubscribers>) -> Self {
        let ptr = NonNull::new(Arc::into_raw(source) as *mut PollSubscribers)
            .expect("Arc pointer is non-null");
        assert!(ptr.addr().get() & INODE_OWNER_TAG == 0, "poll source alignment");
        Self(ptr)
    }

    pub(crate) fn embedded(source: &PollSubscribers) -> Self {
        let ptr = NonNull::from(source);
        assert!(ptr.addr().get() & INODE_OWNER_TAG == 0, "poll source alignment");
        Self(ptr.map_addr(|addr| {
            // SAFETY: setting a low alignment bit cannot produce zero.
            unsafe { NonZeroUsize::new_unchecked(addr.get() | INODE_OWNER_TAG) }
        }))
    }

    fn is_embedded(&self) -> bool { self.0.addr().get() & INODE_OWNER_TAG != 0 }

    fn ptr(&self) -> NonNull<PollSubscribers> {
        self.0.map_addr(|addr| {
            // SAFETY: the original aligned pointer was non-null before tagging.
            unsafe { NonZeroUsize::new_unchecked(addr.get() & !INODE_OWNER_TAG) }
        })
    }

    pub(crate) fn subscribers(&self) -> &PollSubscribers {
        // SAFETY: direct slots retain the allocation; embedded slots are
        // fields of the same inode's live `i_private` owner.
        unsafe { self.ptr().as_ref() }
    }

    pub(crate) fn reference(&self, inode: &InodeRef) -> PollSourceRef {
        if self.is_embedded() {
            PollSourceRef::from_inode(Arc::clone(inode), self.ptr())
        } else {
            let ptr = self.ptr().as_ptr();
            // SAFETY: this direct slot owns a live Arc count for `ptr`.
            unsafe { Arc::increment_strong_count(ptr); }
            // SAFETY: the increment above created the count transferred here.
            PollSourceRef::from(unsafe { Arc::from_raw(ptr) })
        }
    }
}

impl Drop for PollSourceSlot {
    fn drop(&mut self) {
        if !self.is_embedded() {
            // SAFETY: `owned` transferred exactly one Arc count into this slot.
            unsafe { drop(Arc::from_raw(self.ptr().as_ptr())); }
        }
    }
}

/// Shared poll source retained either by its direct owner or its inode. # C: O(1)
pub struct PollSourceRef {
    owner: NonNull<()>,
    subs:  NonNull<PollSubscribers>,
}

// SAFETY: owner counts are shared Arc counts and PollSubscribers is Send+Sync.
unsafe impl Send for PollSourceRef {}
// SAFETY: access is shared-only and both retained owner types are Sync.
unsafe impl Sync for PollSourceRef {}

impl PollSourceRef {
    fn from_inode(inode: InodeRef, subs: NonNull<PollSubscribers>) -> Self {
        let owner = NonNull::new(Arc::into_raw(inode) as *mut Inode as *mut ())
            .expect("Arc pointer is non-null");
        assert!(owner.addr().get() & INODE_OWNER_TAG == 0, "inode owner alignment");
        let owner = owner.map_addr(|addr| {
            // SAFETY: setting a low alignment bit cannot produce zero.
            unsafe { NonZeroUsize::new_unchecked(addr.get() | INODE_OWNER_TAG) }
        });
        Self { owner, subs }
    }

    fn owns_inode(&self) -> bool { self.owner.addr().get() & INODE_OWNER_TAG != 0 }

    fn owner_ptr(&self) -> NonNull<()> {
        self.owner.map_addr(|addr| {
            // SAFETY: both owner constructors start from aligned non-null Arcs.
            unsafe { NonZeroUsize::new_unchecked(addr.get() & !INODE_OWNER_TAG) }
        })
    }

    /// Stable subscriber-set address for identity checks. # C: O(1)
    pub fn identity(&self) -> *const () { self.subs.as_ptr().cast() }
}

impl From<Arc<PollSubscribers>> for PollSourceRef {
    fn from(source: Arc<PollSubscribers>) -> Self {
        let ptr = NonNull::new(Arc::into_raw(source) as *mut PollSubscribers)
            .expect("Arc pointer is non-null");
        assert!(ptr.addr().get() & INODE_OWNER_TAG == 0, "poll source alignment");
        Self { owner: ptr.cast(), subs: ptr }
    }
}

impl Clone for PollSourceRef {
    fn clone(&self) -> Self {
        if self.owns_inode() {
            // SAFETY: this reference retains a live Arc<Inode> count.
            unsafe { Arc::increment_strong_count(self.owner_ptr().as_ptr().cast::<Inode>()); }
        } else {
            // SAFETY: this reference retains a live Arc<PollSubscribers> count.
            unsafe { Arc::increment_strong_count(self.owner_ptr().as_ptr().cast::<PollSubscribers>()); }
        }
        Self { owner: self.owner, subs: self.subs }
    }
}

impl Drop for PollSourceRef {
    fn drop(&mut self) {
        if self.owns_inode() {
            // SAFETY: the inode constructor transferred one Arc count here.
            unsafe { drop(Arc::from_raw(self.owner_ptr().as_ptr().cast::<Inode>())); }
        } else {
            // SAFETY: the direct constructor transferred one Arc count here.
            unsafe { drop(Arc::from_raw(self.owner_ptr().as_ptr().cast::<PollSubscribers>())); }
        }
    }
}

impl core::ops::Deref for PollSourceRef {
    type Target = PollSubscribers;

    fn deref(&self) -> &PollSubscribers {
        // SAFETY: either retained owner keeps this subscriber set live.
        unsafe { self.subs.as_ref() }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{FileType, InodeBuilder, default_file_ops, default_inode_ops, mk_mode};

    struct EmbeddedSource(PollSubscribers);
    impl PollSource for EmbeddedSource {
        fn subscribers(&self) -> &PollSubscribers { &self.0 }
    }

    #[test]
    fn inode_slot_stays_one_word() {
        assert_eq!(core::mem::size_of::<Option<PollSourceSlot>>(),
                   core::mem::size_of::<Arc<PollSubscribers>>());
    }

    #[test]
    fn embedded_reference_retains_the_inode_owner() {
        let source = Arc::new(EmbeddedSource(PollSubscribers::new()));
        let witness = Arc::clone(&source);
        let inode = InodeBuilder::new(1, mk_mode(FileType::Regular, 0),
            default_inode_ops(), default_file_ops()).private_poll_source(source).build();
        assert_eq!(Arc::strong_count(&witness), 2);
        let retained = Inode::poll_source(&inode).expect("embedded source");
        assert!(core::ptr::eq(&*retained, &witness.0));
        let clone = retained.clone();
        drop(inode);
        assert_eq!(Arc::strong_count(&witness), 2);
        drop(clone);
        drop(retained);
        assert_eq!(Arc::strong_count(&witness), 1);
    }
}
