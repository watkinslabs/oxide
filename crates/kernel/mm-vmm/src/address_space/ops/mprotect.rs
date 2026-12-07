use core::ops::Range;
use core::sync::atomic::{AtomicPtr, Ordering};
use hal::UserVirtAddr;
use crate::tree::VmaTree;
use crate::vma::{Vma, VmaFlags, VmaProt};
use crate::{Error, KResult};
use super::super::layout::{end_of, end_of_raw, validate_aligned, validate_len};
use super::super::AddressSpace;

/// Machine operations for the address space whose mapping lock is held.
pub struct MprotectBackend {
    pub change: fn(&AddressSpace, &MprotectStep) -> Option<Range<u64>>,
    pub flush: fn(&AddressSpace, Range<u64>),
}

static BACKEND: AtomicPtr<MprotectBackend> = AtomicPtr::new(core::ptr::null_mut());

/// Install machine operations before the first user mm becomes active. # C: O(1)
pub fn install_mprotect_backend(backend: &'static MprotectBackend) {
    BACKEND.store(core::ptr::from_ref(backend).cast_mut(), Ordering::Release);
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum MprotectGrow { None, Down, Up }

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MprotectStep {
    pub start: UserVirtAddr,
    pub len: usize,
    pub prot: VmaProt,
    pub pkey: u8,
    pub private_anon_reuse: bool,
    pub shared_dirty_reuse: bool,
}

impl AddressSpace {
    /// Change permissions and preserve the key of each covered VMA. # C: O(K * N_vmas + pages)
    pub fn mprotect(&self, addr: UserVirtAddr, len: usize, prot: VmaProt) -> KResult<()> {
        self.mprotect_user(addr, len, prot, false, &mut |v| v.pkey)
    }

    /// Apply permissions with the process personality and key policy. # C: O(K * N_vmas + pages)
    pub fn mprotect_user(&self, addr: UserVirtAddr, len: usize, prot: VmaProt,
        read_implies_exec: bool, key_for: &mut dyn FnMut(&Vma) -> u8) -> KResult<()> {
        self.mprotect_checked(addr, len, prot, read_implies_exec, MprotectGrow::None, |_| true,
            &mut |_, _| Ok(()), &mut |_, v| key_for(v), |_| {})
    }

    /// Check that an NT range belongs to one allocation, change it to `prot`
    /// with page word `page` (0 records none), and report the first page's
    /// original protection and word under the same mapping guard.
    /// # C: O(K * N_vmas + pages)
    pub fn mprotect_region(&self, addr: UserVirtAddr, len: usize, prot: VmaProt, page: u8) -> KResult<(VmaProt, u8)> {
        validate_len(len)?;
        validate_aligned(addr)?;
        let end = end_of(addr, len as u64)?;
        let mut tree = self.vmas.write();
        let first = tree.find_containing(addr).ok_or(Error::Fault)?;
        if first.flags.contains(VmaFlags::NT_RESERVED) { return Err(Error::Inval); }
        let old = (first.prot, first.nt_protect.page);
        let origin = first.mapping_origin;
        let mut cursor = first.end;
        while cursor < end {
            let v = tree.find_containing(cursor).ok_or(Error::Inval)?;
            if v.flags.contains(VmaFlags::NT_RESERVED) || origin.is_none() || origin != v.mapping_origin { return Err(Error::Inval); }
            cursor = v.end;
        }
        self.protect_locked(&mut tree, addr, end, prot, false, &mut |_, _| Ok(()), &mut |v| v.pkey, |_| {})?;
        if page != 0 { tree.edit_range(addr, end, |v| v.nt_protect.page = page); }
        Ok(old)
    }

    /// Apply per-VMA access checks before each committed prefix step. The phase
    /// observer records page-table time without controlling publication. # C: O(K * N_vmas + pages)
    pub fn mprotect_checked(&self, addr: UserVirtAddr, len: usize, prot: VmaProt,
        read_implies_exec: bool, grow: MprotectGrow,
        key_allocated: impl FnOnce(&mut super::super::pkeys::PkeyState) -> bool,
        security: &mut dyn FnMut(&Vma, VmaProt) -> KResult<()>,
        key_for: &mut dyn FnMut(&mut super::super::pkeys::PkeyState, &Vma) -> u8,
        phase: impl FnMut(bool)) -> KResult<()> {
        validate_len(len)?;
        validate_aligned(addr)?;
        let end = end_of(addr, len as u64).map_err(|_| Error::NoMem)?;
        let mut tree = self.vmas.write();
        // SAFETY: `tree` is this mm's VMA write guard and remains live across the complete pkey-state operation.
        unsafe { self.pkeys().with_state_locked(|st| {
            if !key_allocated(st) { return Err(Error::Inval); }
            let addr = match grow {
                MprotectGrow::None => addr,
                MprotectGrow::Down => {
                    let first = tree.find_containing(addr).or_else(|| tree.map.range(addr..end).next().map(|(_, v)| v))
                        .ok_or(Error::NoMem)?;
                    if !first.flags.contains(VmaFlags::GROWSDOWN) { return Err(Error::Inval); }
                    first.start
                }
                MprotectGrow::Up => {
                    tree.find_containing(addr).ok_or(Error::NoMem)?;
                    return Err(Error::Inval);
                }
            };
            self.protect_locked(&mut tree, addr, end, prot, read_implies_exec, security,
                &mut |v| key_for(st, v), phase)
        }) }
    }

    /// Serialize allocation and release of user protection keys with mapping
    /// changes that validate and install them. # C: O(1) plus callback
    pub fn update_pkey_allocation<T>(&self, f: impl FnOnce(super::super::pkeys::PkeyArch,
        &mut super::super::pkeys::PkeyState) -> T) -> T {
        let _mapping = self.vmas.write();
        let arch = self.pkeys().arch();
        // SAFETY: `_mapping` is this mm's VMA write guard and excludes every pkey-state mutator.
        unsafe { self.pkeys().with_state_locked(|st| f(arch, st)) }
    }

    /// Commit pages of an NT reservation without exposing an intermediate
    /// permission/commit-state mismatch; `page` is the committed pages' word
    /// (0 records none). A free placeholder is never committed.
    /// # C: O(K * N_vmas + pages)
    pub fn commit_reserved(&self, addr: UserVirtAddr, len: usize, prot: VmaProt, page: u8) -> KResult<()> {
        validate_len(len)?;
        validate_aligned(addr)?;
        let end = end_of(addr, len as u64)?;
        let mut tree = self.vmas.write();
        let vma = tree.find_containing(addr).ok_or(Error::Fault)?;
        if !vma.flags.contains(VmaFlags::NT_RESERVED) || vma.flags.contains(VmaFlags::NT_FREE_PLACEHOLDER)
            || end > vma.end { return Err(Error::Inval); }
        self.protect_locked(&mut tree, addr, end, prot, false, &mut |_, _| Ok(()), &mut |v| v.pkey, |_| {})?;
        tree.edit_range(addr, end, |v| {
            v.flags.remove(VmaFlags::NT_RESERVED);
            if page != 0 { v.nt_protect.page = page; }
        });
        Ok(())
    }

    /// Return pages of an NT allocation to the reserved state: no access and
    /// uncommitted, committed and already-reserved pages alike. The caller
    /// discards the frames through the page-table owner afterwards; the range
    /// admits no fault from the moment this returns.
    /// # C: O(K * N_vmas + pages)
    pub fn decommit_reserved(&self, addr: UserVirtAddr, len: usize) -> KResult<()> {
        validate_len(len)?;
        validate_aligned(addr)?;
        let end = end_of(addr, len as u64)?;
        let mut tree = self.vmas.write();
        self.protect_locked(&mut tree, addr, end, VmaProt::empty(), false, &mut |_, _| Ok(()), &mut |v| v.pkey, |_| {})?;
        tree.update_flags_range(addr, end, VmaFlags::NT_RESERVED, VmaFlags::empty());
        Ok(())
    }

    pub(super) fn protect_locked(&self, tree: &mut VmaTree, addr: UserVirtAddr, end: UserVirtAddr,
        requested: VmaProt, read_implies_exec: bool, security: &mut dyn FnMut(&Vma, VmaProt) -> KResult<()>,
        key_for: &mut dyn FnMut(&Vma) -> u8, mut phase: impl FnMut(bool)) -> KResult<()> {
        // SAFETY: only static machine operations may be published in BACKEND.
        let backend = unsafe { BACKEND.load(Ordering::Acquire).as_ref() };
        #[cfg(target_os = "oxide-kernel")]
        if backend.is_none() { return Err(Error::Io); }
        let mut changed: Option<Range<u64>> = None;
        let mut cursor = addr.as_u64();
        let result = (|| {
            while cursor < end.as_u64() {
                let cursor_va = UserVirtAddr::new(cursor).ok_or(Error::Inval)?;
                let vma = tree.find_containing(cursor_va).ok_or(Error::NoMem)?;
                let mut prot = requested;
                if read_implies_exec && requested.contains(VmaProt::READ)
                    && vma.may_prot.contains(VmaProt::EXEC)
                {
                    prot |= VmaProt::EXEC;
                }
                let key = key_for(vma);
                if !vma.may_prot.contains(prot)
                    || self.mdwe_denies_transition(vma.prot, prot)
                {
                    return Err(Error::Access);
                }
                if let Err(security_error) = security(vma, prot) {
                    return Err(security_error);
                }
                // Linux checks MDWE before `mprotect_fixup` checks VM_SEALED.
                if vma.flags.contains(VmaFlags::SEALED) {
                    return Err(Error::Perm);
                }
                let step_end = vma.end.as_u64().min(end.as_u64());
                if vma.prot == prot && vma.pkey == key { cursor = step_end; continue; }
                // Linux `vm_ops->may_split`: a partial mprotect of a mapping whose
                // object refuses splitting is EINVAL, decided before any fragment
                // exists.
                if (cursor > vma.start.as_u64() || end.as_u64() < vma.end.as_u64())
                    && !crate::vm_ops::vma_may_split(vma)
                {
                    return Err(Error::Inval);
                }
                if let crate::VmaBacking::File { backing, .. } = &vma.backing {
                    let size = backing.huge_page_size();
                    if size != 0 && ((cursor | step_end) & (size - 1)) != 0 { return Err(Error::Inval); }
                }
                let normal = matches!(vma.backing, crate::VmaBacking::Anonymous | crate::VmaBacking::File { .. });
                let reuse = normal && !vma.prot.is_empty() && !vma.flags.contains(VmaFlags::NT_WRITE_WATCH);
                let shared = vma.flags.contains(VmaFlags::SHARED);
                let step = MprotectStep { start: cursor_va, len: (step_end - cursor) as usize, prot, pkey: key,
                    private_anon_reuse: reuse && !shared, shared_dirty_reuse: reuse && shared };
                tree.mprotect_range_with_pkey(
                    cursor_va, UserVirtAddr::new(step_end).expect("validated user range"), prot, Some(key))?;
                if let Some(machine) = backend {
                    phase(true);
                    if let Some(range) = (machine.change)(self, &step) {
                        match &mut changed {
                            None => changed = Some(range),
                            Some(total) => { total.start = total.start.min(range.start); total.end = total.end.max(range.end); }
                        }
                    }
                    phase(false);
                }
                // No perf mmap listener means there is no reason to walk the VMA
                // range just to have notify() return immediately. Linux invokes
                // perf_event_mmap only when an event is subscribed.
                if crate::mmap_event::enabled() {
                    for vma in tree.iter().filter(|v| {
                        v.end.as_u64() > step.start.as_u64()
                            && v.start.as_u64() < step_end
                    }) {
                        let (name, dev, ino, pgoff) = match &vma.backing {
                            crate::VmaBacking::File { backing, off } => (
                                backing.map_path().unwrap_or(&[]), backing.dev(), backing.ino(),
                                *off / hal::PAGE_SIZE_BYTES,
                            ),
                            _ => (&[][..], 0, 0, 0),
                        };
                        crate::mmap_event::notify(
                            vma.start.as_u64(), vma.end.as_u64() - vma.start.as_u64(),
                            pgoff, vma.prot, vma.flags, name, dev, ino,
                        );
                    }
                }
                cursor = step_end;
            }
            Ok(())
        })();
        if let (Some(machine), Some(range)) = (backend, changed) {
            phase(true);
            (machine.flush)(self, range);
            phase(false);
        }
        result
    }

    /// True if any VMA in `[addr, addr+len)` is mseal'd. The syscall layer
    /// (sys_mprotect/munmap/mremap) checks this and returns EPERM when true,
    /// per mseal(2). Kernel-internal teardown (exec/exit) bypasses it — only
    /// userspace ops are sealed, matching Linux.
    /// # C: O(K)
    pub fn range_sealed(&self, addr: UserVirtAddr, len: usize) -> bool {
        match end_of_raw(addr, len as u64) {
            Ok(end) => self.vmas.read().any_sealed_raw_end(addr, end),
            Err(_)  => false,
        }
    }

    /// True if `[addr, addr+len)` would cut a VMA whose mapped object refuses
    /// to be split (Linux `vm_ops->may_split`). The syscall layer checks this
    /// and returns EINVAL; a range covering whole VMAs is never refused.
    /// # C: O(K)
    pub fn range_refuses_split(&self, addr: UserVirtAddr, len: usize) -> bool {
        match end_of_raw(addr, len as u64) {
            Ok(end) => self.vmas.read().refuses_split_raw_end(addr, end),
            Err(_)  => false,
        }
    }

    /// Whether every VMA covering `[addr, addr+len)` permits `prot` (Linux
    /// `VM_MAY*`). Used by `mprotect` to apply `personality(READ_IMPLIES_EXEC)`
    /// only where Linux's per-VMA `VM_MAYEXEC` gate would.
    /// # C: O(K)
    pub fn range_may(&self, addr: UserVirtAddr, len: usize, prot: VmaProt) -> bool {
        match end_of_raw(addr, len as u64) {
            Ok(end) => self.vmas.read().range_may_raw_end(addr, end, prot),
            Err(_)  => false,
        }
    }

    /// mseal(2): seal `[start, end)` so later userspace mprotect/munmap/
    /// mremap/MAP_FIXED/destructive-madvise fail with EPERM. `Err(Inval)` is
    /// reserved for the one condition `do_mseal` reports as ENOMEM: the range
    /// is not fully mapped. Argument validation belongs to `vmm::mseal`, which
    /// the shim has already run — passing an unvalidated range here would
    /// collapse EINVAL into ENOMEM. Idempotent; there is no unseal.
    /// # C: O(K log N)
    pub fn mseal_range(&self, start: UserVirtAddr, end: UserVirtAddr) -> KResult<()> {
        self.vmas.write().seal_range(start, end)
    }

    /// Audit hook: invariant 1 (non-overlap, `11§2`). Used by tests
    /// and by `debug-vmm` per `11§13`.
    /// # C: O(N)
    pub fn audit(&self) -> KResult<()> {
        self.vmas.read().audit_no_overlap()
    }

}
