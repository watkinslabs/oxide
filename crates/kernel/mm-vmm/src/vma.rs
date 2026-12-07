// VMA types per `11§4`.
//
// `Vma` is the per-region descriptor held by `VmaTree` (`tree.rs`).
// File backing is a placeholder (`VmaBacking::File { off }`) until the
// VFS lands; once `Arc<File>` exists this variant gains the inode ref
// per `11§4`. `rss` is per-VMA resident-page count; updates land with
// the page-fault handler in a later P1-N.

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use alloc::sync::Arc;
use hal::UserVirtAddr;

use crate::{file_rmap::FileRmap, PhysCacheMode};

// Module manifest: clone = fork/split VMA copy; backing = the mapped-object
// surface (`FileBacking`) and its `vm_operations_struct` hooks; gup = remote
// page-walk admission (`RemoteAccess`).
mod clone;
mod backing;
mod mmap_setup;
mod gup;
mod nt;
pub use nt::NtProtect;
pub use backing::{FileBacking, FileBackingError, SharedFrame};
pub use mmap_setup::FileMmapSetup;
pub use gup::RemoteAccess;

bitflags::bitflags! {
    /// VMA protection bits per `11§4`. R/W/X only at the VMA layer;
    /// the COW write-protect bit is a PTE-level concern (`11§7`).
    #[derive(Copy, Clone, Debug, Eq, PartialEq, Default, Hash)]
    pub struct VmaProt: u8 {
        const READ  = 1 << 0;
        const WRITE = 1 << 1;
        const EXEC  = 1 << 2;
    }
}

impl VmaProt {
    /// Translate to `hal::PageFlags` for an installed PTE. A PROT_NONE
    /// leaf is retained supervisor-only. Other user mappings carry USER.
    /// # C: O(1)
    pub fn to_page_flags(self) -> hal::PageFlags {
        let mut pf = if self.is_empty() { hal::PageFlags::empty() } else { hal::PageFlags::USER };
        if self.contains(Self::READ)  { pf |= hal::PageFlags::READ;  }
        if self.contains(Self::WRITE) { pf |= hal::PageFlags::WRITE; }
        if self.contains(Self::EXEC)  { pf |= hal::PageFlags::EXEC;  }
        pf
    }

    /// True iff this VMA permits the requested access kind. Used
    /// by `handle_page_fault` per `11§5`.
    /// # C: O(1)
    pub fn permits(self, access: FaultAccess) -> bool {
        match access {
            // The installed ARM user descriptors allow data reads for writable
            // or executable user pages. Match that permission on first fault.
            #[cfg(target_arch = "aarch64")]
            FaultAccess::Read  => !self.is_empty(),
            #[cfg(not(target_arch = "aarch64"))]
            FaultAccess::Read  => self.contains(Self::READ),
            FaultAccess::Dump  => self.contains(Self::READ),
            FaultAccess::Write => self.contains(Self::WRITE),
            FaultAccess::Exec  => self.contains(Self::EXEC),
        }
    }
}

/// Access kind that produced a page fault, per `11§5`.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum FaultAccess {
    /// Forced kernel read on behalf of the core dumper.
    Dump,
    Read,
    Write,
    Exec,
}

/// Page-fault classification handed to `AddressSpace::handle_page_fault`
/// per `11§5`. v1 covers `NotPresent` (demand fault); `Write` (COW
/// upgrade) lands with the per-page metadata + refcount path in P3.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum FaultKind {
    /// CPU translation walk found no present PTE for this VA.
    NotPresent { access: FaultAccess },
    /// Present PTE rejected the access (write to RO, exec on NX).
    /// COW resolves the writable variant; v1 returns EFAULT for
    /// non-COW protection mismatches → SIGSEGV upstream.
    Protection { access: FaultAccess },
}

bitflags::bitflags! {
    /// VMA flags per `11§4`. `SHARED`/`PRIVATE` are mutually exclusive
    /// at construction; not enforced here (caller per `15§6.2 mmap`).
    #[derive(Copy, Clone, Debug, Eq, PartialEq, Default, Hash)]
    pub struct VmaFlags: u32 {
        const SHARED    = 1 << 0;
        const PRIVATE   = 1 << 1;
        const ANONYMOUS = 1 << 2;
        const GROWSDOWN = 1 << 3;
        const LOCKED    = 1 << 4;
        /// mseal(2): the mapping is sealed — mprotect/munmap/mremap/
        /// mmap(MAP_FIXED) over it fail with EPERM. Never cleared.
        const SEALED    = 1 << 5;
        /// madvise(MADV_DONTFORK): the child does NOT inherit this VMA
        /// (Linux VM_DONTCOPY). Cleared by MADV_DOFORK.
        const DONTFORK  = 1 << 6;
        /// madvise(MADV_WIPEONFORK): the child inherits the VMA but its
        /// pages read as fresh zeros (Linux VM_WIPEONFORK; anon-private
        /// only). Cleared by MADV_KEEPONFORK. systemd's random-util
        /// depends on this being FUNCTIONAL, not a hint.
        const WIPEONFORK = 1 << 7;
        /// userfaultfd(2) UFFDIO_REGISTER MODE_MISSING (Linux
        /// `VM_UFFD_MISSING`): a NotPresent fault in this VMA is routed
        /// to the registered `uffd` context instead of being zero-filled.
        const UFFD_MISSING = 1 << 8;
        /// madvise(MADV_RANDOM): prefer minimal readahead.
        const RAND_READ = 1 << 9;
        /// madvise(MADV_SEQUENTIAL): prefer sequential readahead.
        const SEQ_READ = 1 << 10;
        /// madvise(MADV_DONTDUMP): exclude from core dump.
        const DONTDUMP = 1 << 11;
        /// madvise(MADV_MERGEABLE): KSM-merge candidate.
        const MERGEABLE = 1 << 12;
        /// madvise(MADV_HUGEPAGE): transparent hugepage preference.
        const HUGEPAGE = 1 << 13;
        /// madvise(MADV_NOHUGEPAGE): transparent hugepage opt-out.
        const NOHUGEPAGE = 1 << 14;
        /// A SysV shared-memory attachment (`shmat`). Linux identifies these
        /// by `vma->vm_ops == &shm_vm_ops`; this kernel has no per-VMA ops
        /// table, so the marker is a flag. It is what makes `shm_nattch`
        /// track VMA lifetime (`crate::vm_ops`) and what `shmdt` matches on.
        const SYSVSHM = 1 << 15;
        /// mlock2(MLOCK_ONFAULT) / mlockall(MCL_ONFAULT) (Linux
        /// `VM_LOCKONFAULT`): the range is locked, but pages are pinned as
        /// they fault in rather than being prefaulted. Only ever set
        /// alongside `LOCKED`; the pair is [`VmaFlags::LOCKED_MASK`].
        const LOCKONFAULT = 1 << 16;
        /// userfaultfd(2) `UFFDIO_REGISTER` MODE_WP: a write to a page in this
        /// VMA carrying the per-page write-protect marker is routed to the
        /// registered `uffd` context instead of resolving as a normal write
        /// fault. The per-PAGE half of that state lives in the page-table leaf;
        /// this flag is only the per-VMA registration.
        const UFFD_WP = 1 << 17;
        /// userfaultfd(2) `UFFDIO_REGISTER` MODE_MINOR: a not-present fault on
        /// a page the VMA's backing already holds resident is routed to the
        /// registered `uffd` context instead of being mapped straight in.
        const UFFD_MINOR = 1 << 18;
        /// A mapping of secret memory: pages that are absent from the
        /// kernel's linear map. The reference identifies these by the VMA's
        /// operations table, which this kernel does not have per VMA, so the
        /// marker is a flag — the same shape [`VmaFlags::SYSVSHM`] uses. It is
        /// what refuses a pin of such a page and what stops the mapping from
        /// being unlocked.
        const SECRETMEM = 1 << 19;
        /// Windows NT reserved address space: the VMA exists for later
        /// MEM_COMMIT, but faults must not instantiate pages yet.
        const NT_RESERVED = 1 << 20;
        /// Windows section view. The VMM owns this marker so the NT unmap
        /// path cannot release an unrelated Linux mapping at the same VA.
        const NT_SECTION_VIEW = 1 << 21;
        /// Windows MEM_WRITE_WATCH ownership is attached to this VMA; dirty
        /// pages remain in the canonical per-mm VMM state. Its own bit: a
        /// marker shared with [`VmaFlags::NT_SECTION_VIEW`] makes every
        /// section view answer as a watched allocation and every watched
        /// allocation answer as a section view.
        const NT_WRITE_WATCH = 1 << 22;
        /// The section view this VMA belongs to is an image view, laid out
        /// section by section from a PE. A query of such an address reports
        /// an image region rather than a plain mapped one.
        const NT_IMAGE_VIEW = 1 << 23;
        /// Windows placeholder allocation: born from a placeholder, so a
        /// release may return it to one.
        const NT_PLACEHOLDER = 1 << 24;
        /// Windows free placeholder: reserved address space that only a
        /// replacing allocation or view may occupy; never committed.
        const NT_FREE_PLACEHOLDER = 1 << 25;
    }
}

impl VmaFlags {
    /// Every userfaultfd registration-mode flag. A VMA carries flags from this
    /// set together with a context, or carries neither; fork drops the whole
    /// mask with the context so no child is left holding a mode flag whose
    /// context it does not have.
    pub const UFFD_MASK: VmaFlags = VmaFlags::UFFD_MISSING
        .union(VmaFlags::UFFD_WP).union(VmaFlags::UFFD_MINOR);

    /// Linux `VM_LOCKED_MASK` — the mlock-family flag pair. Every mlock
    /// transition clears the whole mask before adding the new state, and
    /// fork/mremap drop the mask outright, so a stale `LOCKONFAULT` can never
    /// survive a plain `mlock()` over the same range.
    pub const LOCKED_MASK: VmaFlags = VmaFlags::LOCKED.union(VmaFlags::LOCKONFAULT);
}

/// Flag set for the user-stack VMA installed by `sys_execve` per
/// `docs/31§5` ("Stack: 8 MiB initial, MAP_GROWSDOWN, MAP_STACK").
/// Centralised so the kernel call site and the hosted regression
/// test agree on the contract: `GROWSDOWN` must be present or the
/// page-fault auto-extend path (`try_grow_stack`) refuses to grow
/// the stack and any task overflowing its initial frame SIGSEGV's.
/// B43: dhcpcd-aarch64 hit this exact failure pre-fix.
pub const EXEC_STACK_VMA_FLAGS: VmaFlags = VmaFlags::PRIVATE
    .union(VmaFlags::ANONYMOUS)
    .union(VmaFlags::GROWSDOWN);

#[cfg(test)]
mod exec_stack_flags_tests {
    use super::{EXEC_STACK_VMA_FLAGS, VmaFlags};

    /// B43 regression: execve's stack VMA must carry `GROWSDOWN` so
    /// `try_grow_stack` extends it on a fault below `vma.start`.
    /// Pre-B43 the flag was missing; this test would have caught it.
    #[test]
    fn exec_stack_flags_include_growsdown() {
        assert!(EXEC_STACK_VMA_FLAGS.contains(VmaFlags::GROWSDOWN),
            "execve stack VMA must be GROWSDOWN — see docs/31§5");
        assert!(EXEC_STACK_VMA_FLAGS.contains(VmaFlags::PRIVATE));
        assert!(EXEC_STACK_VMA_FLAGS.contains(VmaFlags::ANONYMOUS));
        assert!(!EXEC_STACK_VMA_FLAGS.contains(VmaFlags::SHARED));
    }
}

/// VMA backing per `11§4`. `File` carries the file/inode ref via
/// `Arc<dyn FileBacking>` (read-side path through page cache;
/// writeback rides the dirty-tracking work).
/// `Special` covers vDSO / vvar / hugetlb regions which never merge.
///
/// `KernelBytes` is a v1-only bridge until VFS lands per `16`:
/// kernel-side data backs the VMA via a refcounted `Arc<[u8]>`.
/// Used by the ELF loader (`31`) to map PT_LOAD segments from a
/// boot-embedded blob; the demand-page handler copies bytes from
/// `data` into the freshly-allocated user page on each fault.
/// `data.len()` may be smaller than the VMA's byte length — bytes
/// past the slice length zero-fill (PT_LOAD's `p_memsz > p_filesz`
/// = BSS tail).
///
/// `Arc<[u8]>` (not `&'static [u8]`): on fork(2) the child VMA tree
/// clones each VMA, bumping the Arc refcount, so child KernelBytes
/// remain valid even when the parent AS drops. The pre-Arc design
/// stashed boxes in the parent AS's `staged_bytes` Vec and handed
/// out `&'static [u8]` views; child VMAs cloned the slice ref and
/// dangled when the parent dropped first (use-after-free latent
/// bug). Arc gives correct refcount-based lifetime.
#[derive(Clone)]
pub enum VmaBacking {
    Anonymous,
    File { backing: alloc::sync::Arc<dyn FileBacking>, off: u64 },
    KernelBytes { data: alloc::sync::Arc<[u8]>, off: usize },
    /// Shared kernel-owned physical frame. The page-fault handler
    /// installs `pa` directly into the user PT — no copy, no per-
    /// task frame allocation. Used for the vvar page so a single
    /// kernel write (via HHDM) propagates to every user mapping.
    KernelFrame { pa: u64 },
    /// Refcounted, non-contiguous kernel pages mapped in VMA order.
    /// `off` is a byte offset into the page vector, rebased when a VMA is split.
    KernelPages { pages: alloc::sync::Arc<[u64]>, off: usize },
    /// Contiguous device physical range (Linux `remap_pfn_range` / VM_PFNMAP).
    /// The page-fault handler maps page at VMA offset `O` to `base_pa + O`
    /// directly — no PMM frame alloc, no refcount, no copy. Used for
    /// `/dev/fbN`: userspace writes hit the real scanout memory.
    PhysRange { base_pa: u64, cache: PhysCacheMode },
    Special,
}

/// Type-erased owner of the open file description that established a VMA.
///
/// This is Linux `vm_area_struct::vm_file`, deliberately independent of the
/// page-backing strategy: a device VMA may fault through a file object, map a
/// refcounted kernel page array, or remap an unrefcounted PFN range, but all
/// three retain the same open description until the last VMA fragment retires.
/// The marker lives in VMM so VMM does not depend on VFS; VFS's `FileHandle`
/// satisfies it through the blanket implementation.
pub trait VmaFile: Send + Sync {}
impl<T: Send + Sync> VmaFile for T {}

/// One VMA owner without imposing `Arc` on the subsystem that owns it.
/// Ordinary MM owners use `Shared`; VFS supplies its one-pointer logical file
/// reference through `from_raw_owner`, avoiding an adapter allocation.
pub enum VmaFileRef {
    Shared(Arc<dyn VmaFile>),
    Raw {
        ptr: core::ptr::NonNull<()>,
        clone_raw: unsafe fn(core::ptr::NonNull<()>) -> core::ptr::NonNull<()>,
        drop_raw: unsafe fn(core::ptr::NonNull<()>),
    },
}

// SAFETY: Shared carries an Arc to a Send+Sync owner. Raw constructors promise
// the same property and supply thread-safe clone/drop operations.
unsafe impl Send for VmaFileRef {}
unsafe impl Sync for VmaFileRef {}

impl VmaFileRef {
    pub fn shared<T: VmaFile + 'static>(owner: Arc<T>) -> Self { Self::Shared(owner) }

    /// Whether both values retain the same open-description owner. # C: O(1)
    pub fn ptr_eq(left: &Self, right: &Self) -> bool {
        match (left, right) {
            (Self::Shared(a), Self::Shared(b)) => Arc::ptr_eq(a, b),
            (Self::Raw { ptr: a, .. }, Self::Raw { ptr: b, .. }) => a == b,
            _ => false,
        }
    }

    /// # Safety
    /// `ptr` must own one live Send+Sync reference. The callbacks must clone
    /// and release exactly that reference representation and remain valid for
    /// every copy of this value.
    pub unsafe fn from_raw_owner(
        ptr: core::ptr::NonNull<()>,
        clone_raw: unsafe fn(core::ptr::NonNull<()>) -> core::ptr::NonNull<()>,
        drop_raw: unsafe fn(core::ptr::NonNull<()>),
    ) -> Self {
        Self::Raw { ptr, clone_raw, drop_raw }
    }
}

impl Clone for VmaFileRef {
    fn clone(&self) -> Self {
        match self {
            Self::Shared(owner) => Self::Shared(Arc::clone(owner)),
            Self::Raw { ptr, clone_raw, drop_raw } => Self::Raw {
                // SAFETY: Raw's constructor contract applies to every clone.
                ptr: unsafe { clone_raw(*ptr) }, clone_raw: *clone_raw, drop_raw: *drop_raw,
            },
        }
    }
}

impl Drop for VmaFileRef {
    fn drop(&mut self) {
        if let Self::Raw { ptr, drop_raw, .. } = self {
            // SAFETY: this value owns exactly one raw reference.
            unsafe { drop_raw(*ptr); }
        }
    }
}

/// Single virtual memory area. `start` ≤ `va` < `end` covers this VMA.
/// Per `11§4`. `rss` is the per-VMA resident-page count.
///
/// `anon_vma` is the rmap reverse-link for the mapping's anonymous family.
/// `anon_pages` records whether that family has received a page; reclaim does
/// not clear it, so the mapping's private-data classification remains stable.
pub struct Vma {
    pub start: UserVirtAddr,
    pub end:   UserVirtAddr,
    pub prot:  VmaProt,
    pub may_prot: VmaProt,
    /// Linux `vma_pkey(vma)`: the sole protection-key owner for every leaf
    /// installed from this mapping. Key zero is the initial/default key.
    pub pkey: u8,
    pub flags: VmaFlags,
    pub backing: VmaBacking,
    /// Linux `vm_file`: open-description lifetime and merge identity,
    /// orthogonal to the pages selected by `backing`.
    pub vm_file: Option<VmaFileRef>,
    pub rss: AtomicU64,
    /// Family page index at start, stable across split, fork and relocation.
    pub(crate) anon_pgoff: u64,
    pub anon_vma: Option<Arc<crate::anon_vma::AnonVma>>,
    pub anon_pages: AtomicBool,
    /// File-backed counterpart of `anon_vma`: one shared inode owner whose
    /// interval edges name MAP_SHARED mappings. Never synthesized from inode
    /// numbers or VAs.
    pub file_rmap: Option<Arc<FileRmap>>,
    /// Linux `vm_area_struct::anon_name`, set by
    /// `prctl(PR_SET_VMA, PR_SET_VMA_ANON_NAME, ...)`.
    pub anon_name: Option<Arc<str>>,
    /// userfaultfd(2) `vm_userfaultfd_ctx` — the fd's inode state, set on
    /// `UFFDIO_REGISTER(MODE_MISSING)` (see `flags & UFFD_MISSING`). The
    /// fault handler calls `missing_fault` on a NotPresent fault here.
    /// `None` for the overwhelming majority of VMAs.
    pub uffd: Option<Arc<dyn crate::uffd::UffdContext>>,
    /// Linux `vm_area_struct::vm_policy` — the NUMA policy `mbind(2)` installed
    /// over this range. `None` is Linux's NULL `vm_policy`, which makes
    /// allocation fall back to the task policy and makes
    /// `get_mempolicy(MPOL_F_ADDR)` report `MPOL_DEFAULT`.
    pub mempolicy: Option<crate::mempolicy::MemPolicy>,
    /// Origin of the complete Windows section view. VMA splits retain this
    /// value so query/unmap operate on the view, not one fragment.
    pub mapping_origin: Option<UserVirtAddr>,
    /// Windows page and allocation protection words; zero when unrecorded.
    pub nt_protect: NtProtect,
}

impl core::fmt::Debug for Vma {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Vma")
            .field("start", &self.start)
            .field("end", &self.end)
            .field("prot", &self.prot)
            .field("may_prot", &self.may_prot)
            .field("pkey", &self.pkey)
            .field("flags", &self.flags)
            .field("backing", &self.backing)
            .field("vm_file", &self.vm_file.is_some())
            .field("rss", &self.rss.load(Ordering::Relaxed))
            .field("anon_vma_id", &self.anon_vma.as_ref().map(|a| a.id))
            .field("anon_pages", &self.anon_pages.load(Ordering::Relaxed))
            .field("file_rmap", &self.file_rmap.is_some())
            .field("anon_name", &self.anon_name)
            .field("uffd", &self.uffd.is_some())
            .field("mempolicy", &self.mempolicy)
            .field("mapping_origin", &self.mapping_origin)
            .field("nt_protect", &self.nt_protect)
            .finish()
    }
}

impl Vma {
    /// Construct a VMA. Caller must ensure `start < end`; `VmaTree::insert`
    /// rejects degenerate ranges with `Inval`.
    /// # C: O(1)
    pub fn new(
        start: UserVirtAddr,
        end:   UserVirtAddr,
        prot:  VmaProt,
        flags: VmaFlags,
        backing: VmaBacking,
    ) -> Self {
        Self::new_with_may(start, end, prot, VmaProt::READ | VmaProt::WRITE | VmaProt::EXEC,
            flags, backing)
    }

    /// Construct a VMA with Linux `VM_MAY*` rights.
    /// # C: O(1)
    pub fn new_with_may(
        start: UserVirtAddr,
        end:   UserVirtAddr,
        prot:  VmaProt,
        may_prot: VmaProt,
        flags: VmaFlags,
        backing: VmaBacking,
    ) -> Self {
        // Linux leaves `anon_vma` absent until the first anonymous page is
        // faulted. An untouched mmap/munmap pair therefore allocates no rmap
        // owner at all; the fault path installs it under the mmap writer.
        let anon_vma = None;
        let file_rmap = match &backing {
            VmaBacking::File { backing, .. } => backing.file_rmap(),
            _ => None,
        };
        let anon_pgoff = match &backing { VmaBacking::File { off, .. } => *off, _ => start.as_u64() } / hal::PAGE_SIZE_BYTES;
        Self {
            anon_pgoff, start, end, prot, may_prot, pkey: 0, flags, backing,
            vm_file: None,
            rss: AtomicU64::new(0),
            anon_vma,
            anon_pages: AtomicBool::new(false),
            file_rmap,
            anon_name: None,
            uffd: None,
            mempolicy: None,
            mapping_origin: None,
            nt_protect: NtProtect::NONE,
        }
    }

    /// Family page number of the base page containing this address. # C: O(1)
    pub fn anon_page_index(&self, va: UserVirtAddr) -> Option<u64> {
        if !self.contains(va) { return None; }
        self.anon_pgoff.checked_add((va.as_u64() - self.start.as_u64()) / hal::PAGE_SIZE_BYTES)
    }

    /// # C: O(1)
    pub fn contains(&self, va: UserVirtAddr) -> bool {
        let v = va.as_u64();
        v >= self.start.as_u64() && v < self.end.as_u64()
    }

    /// True iff this VMA permits the access kind that triggered the
    /// fault, per `11§5`. Forced dump reads consult mapping-time rights.
    /// # C: O(1)
    pub fn permits(&self, access: FaultAccess) -> bool {
        if access == FaultAccess::Dump {
            return (self.prot | self.may_prot).contains(VmaProt::READ)
                && !self.flags.intersects(VmaFlags::SECRETMEM | VmaFlags::NT_RESERVED)
                && !matches!(self.backing, VmaBacking::PhysRange { .. } | VmaBacking::Special);
        }
        self.prot.permits(access)
    }

    /// PTE permissions for this VMA, including its canonical key. # C: O(1)
    pub fn page_flags(&self) -> hal::PageFlags { self.prot.to_page_flags().with_pkey(self.pkey) }

    /// Byte length of the VMA range.
    /// # C: O(1)
    pub fn len_bytes(&self) -> u64 {
        self.end.as_u64() - self.start.as_u64()
    }

    /// True iff `self` and `next` are mergeable per `11§4`: abutting
    /// (`self.end == next.start`), identical prot/flags/backing kind,
    /// and (for file-backed) contiguous file offsets. `Special`
    /// regions never merge.
    /// # C: O(1)
    pub fn mergeable_with_next(&self, next: &Vma) -> bool {
        if self.end != next.start { return false; }
        if self.prot != next.prot { return false; }
        if self.may_prot != next.may_prot { return false; }
        if self.mapping_origin != next.mapping_origin { return false; }
        if self.nt_protect != next.nt_protect { return false; }
        if self.anon_pgoff.checked_add(self.len_bytes() / hal::PAGE_SIZE_BYTES) != Some(next.anon_pgoff) {
            return false;
        }
        let same_family = match (&self.anon_vma, &next.anon_vma) {
            (Some(a), Some(b)) => Arc::ptr_eq(a, b),
            (None, None) => true,
            _ => false,
        };
        if !same_family && (self.anon_pages.load(Ordering::Relaxed) || next.anon_pages.load(Ordering::Relaxed)) {
            return false;
        }
        if self.pkey != next.pkey { return false; }
        if self.flags != next.flags { return false; }
        match (&self.vm_file, &next.vm_file) {
            (Some(a), Some(b)) if VmaFileRef::ptr_eq(a, b) => {}
            (None, None) => {}
            _ => return false,
        }
        if self.anon_name != next.anon_name { return false; }
        // Different userfaultfd registrations never coalesce (Linux
        // `is_mergeable_vma` compares `vm_userfaultfd_ctx`). The flag
        // check above already blocks registered↔unregistered; this
        // blocks two ranges bound to distinct uffd fds.
        if !crate::uffd::uffd_ptr_eq(&self.uffd, &next.uffd) { return false; }
        // Linux `can_vma_merge_after` → `mpol_equal(vma_policy(vma), policy)`:
        // two ranges under different mbind(2) policies never coalesce, or the
        // survivor would silently acquire the other's policy.
        if !crate::mempolicy::mpol_equal(&self.mempolicy, &next.mempolicy) { return false; }
        match (&self.backing, &next.backing) {
            (VmaBacking::Anonymous, VmaBacking::Anonymous) => true,
            (VmaBacking::File { backing: ab, off: a },
             VmaBacking::File { backing: bb, off: b }) => {
                if !alloc::sync::Arc::ptr_eq(ab, bb) { return false; }
                a.checked_add(self.len_bytes()).map_or(false, |aend| aend == *b)
            }
            // KernelBytes-backed segments don't merge: each PT_LOAD
            // is a distinct slice; merging would require carrying the
            // join in the backing variant. Match Special's behaviour.
            (VmaBacking::KernelBytes { .. }, VmaBacking::KernelBytes { .. }) => false,
            (VmaBacking::KernelBytes { .. }, _) | (_, VmaBacking::KernelBytes { .. }) => false,
            (VmaBacking::KernelFrame { .. }, _) | (_, VmaBacking::KernelFrame { .. }) => false,
            (VmaBacking::KernelPages { .. }, _) | (_, VmaBacking::KernelPages { .. }) => false,
            (VmaBacking::Special, _) | (_, VmaBacking::Special) => false,
            _ => false,
        }
    }

}
