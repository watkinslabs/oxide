//! Publish the old and new geometry of each changed VMA together under its
//! reverse-map owner's lock. The mmap write guard serializes the forward tree.
use super::VmaTree;
use crate::{AddressSpace, AnonVma, FileRmap, Vma, VmaBacking, VmaFlags, VmaProt};
use alloc::{collections::BTreeMap, sync::{Arc, Weak}, vec::Vec};
use hal::UserVirtAddr;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Span {
    pub start: u64,
    pub end: u64,
    pub first: u64,
    pub may_write: bool,
}

pub(super) struct Links {
    anon: Option<(Arc<AnonVma>, Span)>,
    file: Option<(Arc<FileRmap>, Span)>,
}

impl Links {
    fn from(v: &Vma) -> Self {
        let span = Span { start: v.start.as_u64(), end: v.end.as_u64(), first: v.anon_pgoff, may_write: false };
        let anon = v.anon_vma.as_ref().map(|owner| (owner.clone(), span));
        let file = match (&v.file_rmap, &v.backing) {
            (Some(owner), VmaBacking::File { off, .. }) => Some((owner.clone(), Span {
                first: off / hal::PAGE_SIZE_BYTES,
                may_write: v.flags.contains(VmaFlags::SHARED) && v.may_prot.contains(VmaProt::WRITE),
                ..span
            })),
            _ => None,
        };
        Self { anon, file }
    }

    fn is_empty(&self) -> bool { self.anon.is_none() && self.file.is_none() }
}

type Batch<T> = BTreeMap<usize, (Arc<T>, Vec<u64>, Vec<Span>)>;

fn collect<T>(batch: &mut Batch<T>, old: Option<(Arc<T>, Span)>, new: Option<(Arc<T>, Span)>) {
    if let (Some((a, x)), Some((b, y))) = (&old, &new) {
        if Arc::ptr_eq(a, b) && x == y { return; }
    }
    if let Some((owner, span)) = old {
        batch.entry(Arc::as_ptr(&owner) as usize).or_insert_with(|| (owner, Vec::new(), Vec::new())).1.push(span.start);
    }
    if let Some((owner, span)) = new {
        batch.entry(Arc::as_ptr(&owner) as usize).or_insert_with(|| (owner, Vec::new(), Vec::new())).2.push(span);
    }
}

impl VmaTree {
    pub(super) fn mark(&mut self, key: UserVirtAddr) {
        if self.owner.is_some() {
            let old = self.map.get(&key).map(Links::from);
            if old.as_ref().is_some_and(|links| !links.is_empty()) {
                self.before.entry(key).or_insert(old);
            }
        }
    }

    pub(super) fn mark_insert(&mut self, key: UserVirtAddr, new: &Vma) {
        if self.owner.is_some() {
            let old = self.map.get(&key).map(Links::from);
            if old.as_ref().is_some_and(|links| !links.is_empty()) || !Links::from(new).is_empty() {
                self.before.entry(key).or_insert(old);
            }
        }
    }

    pub(super) fn publish(&mut self) {
        let Some(owner) = &self.owner else { return; };
        let mut anon = Batch::new();
        let mut file = Batch::new();
        for (key, old) in core::mem::take(&mut self.before) {
            let new = self.map.get(&key).map(Links::from);
            let (a, b) = old.map(|l| (l.anon, l.file)).unwrap_or_default();
            let (c, d) = new.map(|l| (l.anon, l.file)).unwrap_or_default();
            collect(&mut anon, a, c);
            collect(&mut file, b, d);
        }
        for (_, (rmap, old, new)) in anon { rmap.replace(owner, &old, &new); }
        for (_, (rmap, old, new)) in file { rmap.replace(owner, &old, &new); }
    }

    /// Bind a newly constructed mm or a completed fork tree. # C: O(N log N)
    pub(crate) fn bind_owner(&mut self, mm: Weak<AddressSpace>) {
        debug_assert!(self.owner.is_none());
        self.owner = Some(mm);
        self.before.extend(self.map.keys().map(|key| (*key, None)));
        self.publish();
    }
}
