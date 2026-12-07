// userfaultfd(2) view of the VMA tree — the per-VMA context set/clear plus the
// read-only lookups the fault path and every UFFDIO_* handler need.
//
// Query registration under the VMA lock and copy only the requested fields.
// Fork installs a separate child registration for monitors tracking forks.
//
// The registration is the ONE owner of "which modes are armed on this range":
// the mode flags and the context pointer are written together by
// [`AddressSpace::set_uffd`] and dropped together by
// [`AddressSpace::clear_uffd`]. Per-PAGE write-protect state is likewise owned
// by the page-table leaf alone (`hal::pt_walker` uffd walks), never mirrored
// into a range list that could disagree with what the CPU walks.

use alloc::sync::Arc;
use alloc::vec::Vec;

use hal::UserVirtAddr;

use crate::uffd::UffdContext;
use crate::vma::{FileBacking, Vma, VmaBacking, VmaFlags, VmaProt};

use super::AddressSpace;

/// The uffd-relevant facts about one VMA, lifted out so every ladder can be
/// decided without holding the tree lock.
pub struct UffdVma {
    flags: VmaFlags,
    pkey: u8,
    pub start: u64,
    pub end:   u64,
    /// The protection an installed page inherits.
    pub prot:  VmaProt,
    /// Whether the mapping may ever become writable.
    pub may_write: bool,
    /// Whether the mapping is writable NOW.
    pub write: bool,
    /// Whether the mapping is private-anonymous.
    pub anonymous: bool,
    /// Whether the backing is memory-backed shared storage whose pages ARE the
    /// file (the only file-backed shape a minor fault is meaningful on: the
    /// page can already be resident in the backing while absent from the page
    /// table).
    pub shmem: bool,
    /// Whether the mapping is shared.
    pub shared: bool,
    /// Whether the mapping is locked.
    pub locked: bool,
    /// The registration mode flags armed on this VMA, always a subset of
    /// [`VmaFlags::UFFD_MASK`].
    pub modes: VmaFlags,
    /// The registered context, or `None`.
    pub ctx: Option<Arc<dyn UffdContext>>,
    /// Backing file object and its offset at `start`, for the minor-fault and
    /// continue paths.
    pub file: Option<(Arc<dyn FileBacking>, u64)>,
    /// Snapshot of Linux `vm_file`, independent of the page-backing arm.
    pub vm_file: Option<crate::vma::VmaFileRef>,
    /// The anonymous-page owner, when one has been established.
    pub anon_vma: Option<Arc<crate::anon_vma::AnonVma>>,
}

impl UffdVma {
    /// File offset backing `va`, or `None` for a mapping with no file object.
    /// # C: O(1)
    pub fn file_off(&self, va: u64) -> Option<u64> {
        self.file.as_ref().map(|(_, off)| off + (va - self.start))
    }
}

/// A validated destination (and optional source) under the mmap guard.
/// Backing selection may sleep before commit. The final invalidation check,
/// PTE changes and accounting share the page-table lock.
pub struct UffdPage<'a> {
    mm: &'a AddressSpace,
    pub dst: &'a Vma,
    pub src: Option<&'a Vma>,
    snapshot: crate::file_rmap::FileFaultSnapshot<'a>,
}

impl UffdPage<'_> {
    pub fn commit<T>(&self, op: impl FnOnce() -> T) -> Option<T> {
        let _pt = self.mm.lock_page_table();
        (self.snapshot.current() && !self.dst.uffd.as_ref().is_some_and(|c| c.change_pending())).then(op)
    }

    pub fn account_install(&self) {
        self.mm.accounting.install_pte(self.dst);
    }
}

impl UffdVma {
    fn matches(&self, live: &Vma) -> bool {
        let same_backing = match (&self.file, &live.backing) {
            (Some((saved, off)), VmaBacking::File { backing, off: current }) =>
                off == current && Arc::ptr_eq(saved, backing),
            (None, VmaBacking::Anonymous) => self.anonymous,
            _ => false,
        };
        let same_file = match (&self.vm_file, &live.vm_file) {
            (Some(a), Some(b)) => crate::vma::VmaFileRef::ptr_eq(a, b),
            (None, None) => true,
            _ => false,
        };
        self.start == live.start.as_u64() && self.end == live.end.as_u64() &&
            self.flags == live.flags && self.prot == live.prot && self.pkey == live.pkey &&
            crate::uffd::uffd_ptr_eq(&self.ctx, &live.uffd) && same_backing && same_file
    }
}

/// One fault-path registration hit: the context to deliver to and the modes
/// armed on the VMA that owns `va`.
pub struct UffdHit {
    pub ctx: Arc<dyn UffdContext>,
    pub modes: VmaFlags,
}

impl AddressSpace {
    /// `UFFDIO_REGISTER`: bind `ctx` to every VMA fragment overlapping
    /// `[start, end)` and arm exactly `modes` there, so faults in the range
    /// route to the fd. Re-registering a range REPLACES its mode set.
    /// # C: O(K log N)
    pub fn set_uffd(&self, start: u64, end: u64, ctx: Arc<dyn UffdContext>, modes: VmaFlags) {
        let (Some(s), Some(e)) = (UserVirtAddr::new(start), UserVirtAddr::new(end)) else { return };
        self.has_uffd.store(true, core::sync::atomic::Ordering::Release);
        self.vmas.write().set_uffd_range(s, e, Some(ctx), modes);
    }

    /// Fast-path guard: `true` iff any uffd range was ever registered on this
    /// AS. The fault handler checks this before [`Self::uffd_for`] so no-uffd
    /// processes skip the extra vmas read-lock per fault.
    /// # C: O(1)
    pub fn maybe_uffd(&self) -> bool {
        self.has_uffd.load(core::sync::atomic::Ordering::Acquire)
    }

    /// `UFFDIO_UNREGISTER`: drop the context and every mode flag over
    /// `[start, end)`.
    /// # C: O(K log N)
    pub fn clear_uffd(&self, start: u64, end: u64) {
        let (Some(s), Some(e)) = (UserVirtAddr::new(start), UserVirtAddr::new(end)) else { return };
        self.vmas.write().set_uffd_range(s, e, None, VmaFlags::empty());
    }

    /// Fault-path lookup: the context registered on the VMA containing `va`
    /// plus the modes armed there. Clones the Arc out and RELEASES the read
    /// lock before returning — the caller BLOCKS, and must never hold the vmas
    /// lock across a park. `None` when the VMA has no uffd registration.
    /// # C: O(log N)
    pub fn uffd_for(&self, va: UserVirtAddr) -> Option<UffdHit> {
        let g = self.vmas.read();
        let v = g.find_containing(va)?;
        let ctx = v.uffd.clone()?;
        Some(UffdHit { ctx, modes: v.flags & VmaFlags::UFFD_MASK })
    }

    /// Lookup of the VMA containing `va`, reporting the registration
    /// `find_vma` cannot.
    /// # C: O(log N)
    pub fn uffd_vma_at(&self, va: UserVirtAddr) -> Option<UffdVma> {
        let g = self.vmas.read();
        g.find_containing(va).map(project)
    }

    /// Every VMA overlapping `[start, end)`, for the registration scan. Holes
    /// are simply absent.
    /// # C: O(N)
    pub fn uffd_vmas_in(&self, start: u64, end: u64) -> Vec<UffdVma> {
        self.with_uffd_vmas_in(start, end, |views| views)
    }

    /// Recheck the ioctl's authorization and mapping identity after any monitor
    /// copy. Keep the same live VMAs through frame selection and PTE publication.
    pub fn with_uffd_page<T>(&self, dst: u64, expected: &UffdVma,
        source: Option<(u64, &UffdVma)>, anon_owner: bool, op: impl FnOnce(UffdPage<'_>) -> T,
    ) -> Option<T> {
        let dst = UserVirtAddr::new(dst)?;
        let mut tree = self.vmas.write();
        let src_addr = match source {
            Some((va, snapshot)) => {
                let va = UserVirtAddr::new(va)?;
                if !snapshot.matches(tree.find_containing(va)?) { return None; }
                Some(va)
            }
            None => None,
        };
        let live = tree.find_containing_mut(dst)?;
        if !expected.matches(live) { return None; }
        if anon_owner { self.ensure_anon_owner(live); }
        let live = tree.find_containing(dst)?;
        let src = src_addr.and_then(|va| tree.find_containing(va));
        let snapshot = crate::file_rmap::FileFaultSnapshot::new(live.file_rmap.as_deref());
        Some(op(UffdPage { mm: self, dst: live, src, snapshot }))
    }

    /// Validate and apply range operations against one stable mapping layout.
    pub fn with_uffd_vmas_in<T>(&self, start: u64, end: u64, op: impl FnOnce(Vec<UffdVma>) -> T) -> T {
        let tree = self.vmas.read();
        let views: Vec<_> = tree.iter().filter(|v| v.end.as_u64() > start && v.start.as_u64() < end)
            .map(project).collect();
        op(views)
    }

    /// Invalidate `[start, end)` on every other CPU running this address
    /// space. The local CPU is flushed by the walk itself; peers must be told
    /// or a stale writable entry outlives a write-protect.
    /// # C: O((end - start) / 4096)
    pub fn uffd_shootdown_range(&self, start: u64, end: u64) {
        let mask = self.cpumask_full();
        let mut va = start;
        while va < end {
            hal::tlb::shootdown_others_va(va, mask.as_words());
            va += hal::PAGE_SIZE_BYTES;
        }
    }
}

impl AddressSpace {
    /// Charge an impending change over `[start, end)` against every DISTINCT
    /// monitor covering it that tracks `kind`, and return them so the change
    /// can be announced once it is done.
    ///
    /// Taken before the change becomes visible: from here until the matching
    /// [`uffd_change_complete`] every resolve on those contexts is refused,
    /// which is what stops a monitor from filling pages into a range that is
    /// being discarded or unmapped under it.
    /// # C: O(N_vmas)
    pub fn uffd_change_begin(&self, start: u64, end: u64, kind: crate::uffd::UffdEventKind)
        -> Vec<Arc<dyn UffdContext>> {
        self.uffd_change_begin_locked(&self.vmas.read(), start, end, kind)
    }

    pub(super) fn uffd_change_begin_locked(&self, tree: &crate::VmaTree, start: u64, end: u64,
        kind: crate::uffd::UffdEventKind) -> Vec<Arc<dyn UffdContext>> {
        let mut out: Vec<Arc<dyn UffdContext>> = Vec::new();
        if !self.maybe_uffd() { return out; }
        let Some(first) = hal::UserVirtAddr::new(start) else { return out };
        for v in tree.intersecting(first, end) {
            let Some(ctx) = v.uffd.as_ref() else { continue };
            if !ctx.wants_event(kind) { continue; }
            if out.iter().any(|c| Arc::ptr_eq(c, ctx)) { continue; }
            ctx.change_begin();
            out.push(Arc::clone(ctx));
        }
        out
    }
}

/// Announce a completed change to every monitor charged for it, blocking on
/// each until it has read the message, and release the charges.
///
/// Not a method: it must be callable once the address space it named may
/// already have had the range removed from it, and it needs no address space
/// at all — only the contexts.
/// # C: O(N_watchers) + block
pub fn uffd_change_complete(watchers: Vec<Arc<dyn UffdContext>>, ev: crate::uffd::UffdEvent) {
    for ctx in watchers { ctx.change_complete(ev); }
}

/// Carry the parent's userfaultfd registrations into a freshly built `child`
/// address space, and announce the fork to every monitor that tracks mappings.
///
/// Two rules, both observable:
///
/// - A monitor that did not ask to be told about forks gets NOTHING in the
///   child. Its registration covers addresses in one address space; letting it
///   silently cover a second hands it faults from a process it has no record
///   of, and leaves every resolve ambiguous between the two.
/// - A monitor that did ask gets a SEPARATE context for the child — one per
///   distinct parent context however many VMAs carry it, and exactly one
///   announcement for it. The announcement blocks the forking thread until the
///   monitor has read it, so the child never runs before the monitor knows it
///   exists.
///
/// Called once the child's tree and reverse maps are published, and with no VMA
/// lock held: the announcement blocks.
/// # C: O(N_vmas * N_ctxs)
pub fn dup_uffd_registrations(parent: &AddressSpace, child: &Arc<AddressSpace>) {
    if !parent.maybe_uffd() { return; }
    let regs: Vec<(u64, u64, VmaFlags, Arc<dyn UffdContext>)> = {
        let g = parent.vmas.read();
        g.iter()
            .filter_map(|v| v.uffd.clone()
                .map(|c| (v.start.as_u64(), v.end.as_u64(), v.flags & VmaFlags::UFFD_MASK, c)))
            .collect()
    };
    if regs.is_empty() { return; }
    // One child context per DISTINCT parent context, whatever the VMA count.
    let mut pairs: Vec<(Arc<dyn UffdContext>, Option<Arc<dyn UffdContext>>)> = Vec::new();
    for (_, _, _, ctx) in &regs {
        if pairs.iter().any(|(p, _)| Arc::ptr_eq(p, ctx)) { continue; }
        let kid = ctx.fork_dup(Arc::downgrade(child));
        pairs.push((Arc::clone(ctx), kid));
    }
    for (start, end, modes, ctx) in &regs {
        let Some((_, Some(kid))) = pairs.iter().find(|(p, _)| Arc::ptr_eq(p, ctx)) else { continue };
        child.set_uffd(*start, *end, Arc::clone(kid), *modes);
    }
    for (parent_ctx, kid) in &pairs {
        if kid.is_some() { parent_ctx.change_complete(crate::uffd::UffdEvent::Fork); }
    }
}

/// # C: O(1)
fn project(v: &crate::vma::Vma) -> UffdVma {
    let file = match &v.backing {
        VmaBacking::File { backing, off } => Some((Arc::clone(backing), *off)),
        _ => None,
    };
    UffdVma {
        flags: v.flags, pkey: v.pkey,
        start: v.start.as_u64(),
        end:   v.end.as_u64(),
        prot:  v.prot,
        may_write: v.may_prot.contains(VmaProt::WRITE),
        write: v.prot.contains(VmaProt::WRITE),
        anonymous: matches!(v.backing, VmaBacking::Anonymous),
        shmem: file.as_ref().is_some_and(|(b, _)| b.is_shmem()),
        shared: v.flags.contains(VmaFlags::SHARED),
        locked: v.flags.contains(VmaFlags::LOCKED),
        modes: v.flags & VmaFlags::UFFD_MASK,
        ctx: v.uffd.clone(),
        file,
        vm_file: v.vm_file.clone(),
        anon_vma: v.anon_vma.as_ref().map(Arc::clone),
    }
}
