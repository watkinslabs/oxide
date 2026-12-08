use super::*;

const PAGE_BYTES: u64 = hal::PAGE_SIZE_BYTES;

fn mdwe_admit_current(prot: VmaProt) -> Result<vmm::MdweAdmission, i64> {
    use syscall::errno::Errno;
    if let Some(cur) = sched::live::current() {
        // SAFETY: syscall dispatch holds the current task's mm slot stable.
        if let Some(mm) = unsafe { cur.mm_ref() } {
            return mm.mdwe_admit_new_mapping(prot)
                .map_err(|_| -(Errno::Eacces.as_i32() as i64));
        }
    }
    match with(|as_| as_.mdwe_admit_new_mapping(prot)) {
        Some(Ok(admission)) => Ok(admission),
        Some(Err(_)) => Err(-(Errno::Eacces.as_i32() as i64)),
        None => Err(-(Errno::Enosys.as_i32() as i64)),
    }
}

/// Install one Linux mmap request into the current address space.
/// # C: O(N_vmas + len / PAGE_SIZE)
pub fn glue_mmap(
    addr: u64,
    len: u64,
    prot: u64,
    flags: u64,
    fd: i64,
    file_off: u64,
    backing: Option<alloc::sync::Arc<dyn vmm::FileBacking>>,
    phys_range: Option<(u64, vmm::PhysCacheMode)>,
    // A REFCOUNTED kernel RAM frame shared into userspace (io_uring ring).
    // Distinct from `phys_range` (PhysRange / remap_pfn_range) which is
    // UNREFCOUNTED device memory: a kframe must map as `VmaBacking::KernelFrame`
    // so the fault path inc_ref's the struct-page and AS-teardown dec's it —
    // otherwise the mapping is invisible to the frame's refcount/mapcount and
    // the owner freeing its ref (e.g. closing the io_uring fd) frees the page
    // WHILE userspace still maps it (free-while-mapped UAF → heap corruption;
    // the root cause the corruption hunt traced, state.md).
    kframe: Option<u64>,
    kpages: Option<alloc::sync::Arc<[u64]>>,
    may_prot: VmaProt,
    // Flags the FILE being mapped imposes on the VMA, independent of the
    // syscall's own flags — the mapping-time half of a file whose pages carry
    // a property the caller cannot ask for or decline (secretmem's
    // never-swapped, never-dumped pages).
    file_vma_flags: VmaFlags,
) -> Result<u64, i64> {
    glue_mmap_with_file(addr, len, prot, flags, fd, file_off, None, backing,
        phys_range, kframe, kpages, may_prot, file_vma_flags)
}

/// Canonical fd-backed mmap entry. `vm_file` is Linux's VMA-level open-file
/// owner and remains present regardless of whether pages come from a file
/// fault backend, kernel page array, or PFN range.
/// # C: VMA placement, in-transaction leaf teardown of a MAP_FIXED overlap, and up to one fault per page when populating.
#[allow(clippy::too_many_arguments)]
pub fn glue_mmap_with_file(
    addr: u64,
    len: u64,
    prot: u64,
    flags: u64,
    fd: i64,
    file_off: u64,
    vm_file: Option<vmm::VmaFileRef>,
    backing: Option<alloc::sync::Arc<dyn vmm::FileBacking>>,
    phys_range: Option<(u64, vmm::PhysCacheMode)>,
    kframe: Option<u64>,
    kpages: Option<alloc::sync::Arc<[u64]>>,
    may_prot: VmaProt,
    file_vma_flags: VmaFlags,
) -> Result<u64, i64> {
    use syscall::errno::Errno;
    use crate::mmap_flags::{
        mmap_address_hint, should_populate, validate_glue_admission, MAP_FIXED,
        MAP_FIXED_NOREPLACE, MAP_GROWSDOWN, MAP_LOCKED,
    };
    // A kframe is admission-equivalent to a phys mapping (explicit PA backing,
    // page-aligned offset, not anon).
    let admission = validate_glue_admission(flags, len, file_off, backing.is_some(), phys_range.is_some() || kframe.is_some() || kpages.is_some())?;
    let is_anon = admission.is_anon;
    let is_shared = admission.is_shared;
    let len_aligned = admission.len_aligned;
    let populate = should_populate(flags);

    // File-backed mmap requires a backing from the caller and a
    // page-aligned offset; anonymous mmap rejects a backing.
    let _ = fd;
    let want_fixed = flags & MAP_FIXED != 0;
    let want_no_replace = flags & MAP_FIXED_NOREPLACE != 0;
    let hint = mmap_address_hint(addr, len_aligned as u64, flags)?;
    let requested_prot = prot_from_linux(prot);
    // Linux: MAP_STACK is a NO-OP hint (mmap UAPI: "provided for
    // compatibility"), NOT an alias for MAP_GROWSDOWN — treating it as
    // GROWSDOWN armed the 8 MiB auto-extend under every pthread stack, so a
    // stray fault in a hole below one silently extended the stack over the
    // hole instead of SIGSEGV-ing. Only an explicit MAP_GROWSDOWN grows.
    let want_grows_down = flags & MAP_GROWSDOWN != 0;
    // MAP_FIXED is destructive per 11§6. The VMM `Fixed` placement tears the
    // overlap down (leaves, frames, TLB) and inserts the new VMA in ONE mmap
    // write transaction; a separate munmap first would let a concurrent mmap
    // be handed the range and then be silently replaced.
    let mdwe_admission = if want_fixed && !want_no_replace {
        Some(mdwe_admit_current(requested_prot)?)
    } else {
        None
    };
    // MAP_FIXED is not an advisory hint: the VMM must either place the VMA
    // exactly there (replacing any overlap; a sealed overlap is EPERM) or fail.
    // Falling back to another hole corrupts ELF loader layout because ld.so
    // computes later segment addresses relative to the requested base.
    let placement = match (want_no_replace, want_fixed, hint) {
        (true, _, Some(address)) => vmm::MmapPlacement::FixedNoReplace(address),
        (false, true, Some(address)) => vmm::MmapPlacement::Fixed(address),
        (false, false, hint) => vmm::MmapPlacement::Advisory(hint),
        _ => return Err(-(Errno::Einval.as_i32() as i64)),
    };
    let mut vma_flags = if is_shared {
        if is_anon { VmaFlags::SHARED | VmaFlags::ANONYMOUS }
        else       { VmaFlags::SHARED }
    } else if is_anon {
        VmaFlags::PRIVATE | VmaFlags::ANONYMOUS
    } else {
        VmaFlags::PRIVATE
    };
    // MAP_GROWSDOWN: stack-style auto-grow on PF within Linux's
    // 64 KiB guard distance below vma.start (used by pthread stacks
    // and ld.so's main stack).
    if want_grows_down { vma_flags |= VmaFlags::GROWSDOWN; }
    if (flags & MAP_LOCKED) != 0 { vma_flags |= VmaFlags::LOCKED; }
    vma_flags |= file_vma_flags;
    // Linux `do_mmap`: MAP_LOCKED needs `can_do_mlock()`, and any mapping that
    // ends up VM_LOCKED — including one that only inherits it from an
    // `mlockall(MCL_FUTURE)` `def_flags` policy — is charged against
    // RLIMIT_MEMLOCK before the VMA exists.
    if let Some(cur) = sched::live::current() {
        // SAFETY: syscall dispatcher context; the running task on this CPU is the sole writer of its mm slot.
        let mm = unsafe { cur.mm_ref() };
        let future_locked = mm.map(|m| m.mlock_future_policy().0).unwrap_or(false);
        let mm_locked = mm.map(|m| m.accounting_snapshot().locked_virtual_bytes).unwrap_or(0);
        let (limit, _max) = cur.rlimit(sched::rlimit::rlim::MEMLOCK);
        let e = crate::mmap_flags::mmap_lock_admission(
            (flags & MAP_LOCKED) != 0,
            vma_flags.contains(VmaFlags::LOCKED) || future_locked,
            len_aligned as u64, mm_locked, limit, cur.has_cap(sched::cap::IPC_LOCK));
        if let Err(e) = e { return Err(-(e.as_i32() as i64)); }
    }
    // Linux `__mmap_region` -> `may_expand_vm`: RLIMIT_AS bounds the mm's TOTAL
    // mapped size and charges the NET growth (`map->pglen - vms->nr_pages`):
    // the bytes a MAP_FIXED replacement takes over are not new, so re-mapping
    // a range over itself is free.
    let replaced = match (want_fixed && !want_no_replace, hint) {
        (true, Some(start)) => current_mapped_bytes_in(start, len_aligned as u64),
        _ => 0,
    };
    admit_current_as_growth(len_aligned as u64 - replaced)?;
    let vma_backing = match (kframe, kpages, phys_range, backing) {
        // The two kernel-backed forms are mutually exclusive ownership
        // contracts: one VMA cannot carry both a single frame and a page run.
        (Some(_), Some(_), _, _) => return Err(-(Errno::Einval.as_i32() as i64)),
        // Refcounted shared kernel RAM frame (single page, io_uring ring):
        // map_kernel_frame inc_ref's on fault, AS-teardown dec's — so the
        // page cannot be freed while a user mapping survives.
        (Some(pa), None, _, _)       => VmaBacking::KernelFrame { pa },
        (None, Some(pages), _, _) => VmaBacking::KernelPages { pages, off: 0 },
        (None, None, Some((pa, cache)), _) => VmaBacking::PhysRange { base_pa: pa + file_off, cache },
        (None, None, None, Some(b))  => VmaBacking::File { backing: b, off: file_off },
        (None, None, None, None)     => VmaBacking::Anonymous,
    };
    // mmap into the current task's AS, not the boot global —
    // post-execve the running CR3 targets `cur.mm`, not the global.
    let r = if let Some(cur) = sched::live::current() {
        // SAFETY: caller is the syscall dispatcher; preempt-off; running task on this CPU is the sole writer of mm slot.
        if let Some(mm) = unsafe { cur.mm_ref() } {
            match mdwe_admission {
                Some(admission) => mm.mmap_with_may_at_admitted_file(
                    placement, len_aligned, requested_prot, may_prot,
                    vma_flags, vma_backing.clone(), vm_file.clone(), admission,
                ),
                None => mm.mmap_with_may_at_file(
                    placement, len_aligned, requested_prot, may_prot,
                    vma_flags, vma_backing.clone(), vm_file.clone(),
                ),
            }
        } else {
            match with(|as_| match mdwe_admission {
                Some(admission) => as_.mmap_with_may_at_admitted_file(
                    placement, len_aligned, requested_prot, may_prot,
                    vma_flags, vma_backing.clone(), vm_file.clone(), admission,
                ),
                None => as_.mmap_with_may_at_file(
                    placement, len_aligned, requested_prot, may_prot,
                    vma_flags, vma_backing.clone(), vm_file.clone(),
                ),
            }) {
                Some(r) => r,
                None    => return Err(-(Errno::Enosys.as_i32() as i64)),
            }
        }
    } else {
        match with(|as_| match mdwe_admission {
            Some(admission) => as_.mmap_with_may_at_admitted_file(
                placement, len_aligned, requested_prot, may_prot,
                vma_flags, VmaBacking::Anonymous, vm_file.clone(), admission,
            ),
            None => as_.mmap_with_may_at_file(
                placement, len_aligned, requested_prot, may_prot,
                vma_flags, VmaBacking::Anonymous, vm_file.clone(),
            ),
        }) {
            Some(r) => r,
            None    => return Err(-(Errno::Enosys.as_i32() as i64)),
        }
    };
    match r {
        Ok(uva) => {
            let future_populate = sched::live::current().and_then(|cur| {
                // SAFETY: syscall runs against the current task's stable mm slot.
                unsafe { cur.mm_ref() }.map(|mm| {
                    let (locked, onfault) = mm.mlock_future_policy();
                    locked && !onfault
                })
            }).unwrap_or(false);
            if populate || future_populate {
                let _ = populate_current_range(uva, len_aligned, prot_from_linux(prot));
            }
            Ok(uva.as_u64())
        }
        // errno fidelity (Linux do_mmap): bad args are EINVAL; only genuine
        // exhaustion (no hole / no frame) is ENOMEM.
        Err(vmm::MmapError::Exists) => Err(-(Errno::Eexist.as_i32() as i64)),
        Err(vmm::MmapError::Vmm(vmm::Error::Inval)) => Err(-(Errno::Einval.as_i32() as i64)),
        Err(vmm::MmapError::Vmm(vmm::Error::Access)) => Err(-(Errno::Eacces.as_i32() as i64)),
        // mseal(2): MAP_FIXED over a sealed range.
        Err(vmm::MmapError::Vmm(vmm::Error::Perm)) => Err(-(Errno::Eperm.as_i32() as i64)),
        Err(vmm::MmapError::Vmm(_)) => Err(-(Errno::Enomem.as_i32() as i64)),
    }
}

/// Bytes of `[start, start+len)` the running task's mm already maps.
/// # C: O(log N + K)
fn current_mapped_bytes_in(start: UserVirtAddr, len: u64) -> u64 {
    if let Some(cur) = sched::live::current() {
        // SAFETY: syscall runs against the current task's stable mm slot.
        if let Some(mm) = unsafe { cur.mm_ref() } { return mm.mapped_bytes_in(start, len); }
    }
    with(|as_| as_.mapped_bytes_in(start, len)).unwrap_or(0)
}

/// Populate the current task's user page tables over `[start,start+len)`.
/// # C: O(len / PAGE_SIZE)
pub fn populate_current_range(start: UserVirtAddr, len: usize, prot: VmaProt) -> Result<(), vmm::Error> {
    if let Some(cur) = sched::live::current() {
        // SAFETY: running task on this CPU; single-mutator mm slot per `13§5`.
        if let Some(mm) = unsafe { cur.mm_ref() } {
            return populate_range(mm, start, len, prot);
        }
    }
    with(|as_| populate_range(as_, start, len, prot)).unwrap_or(Ok(()))
}

pub(super) fn populate_range(mm: &AddressSpace, start: UserVirtAddr, len: usize, prot: VmaProt) -> Result<(), vmm::Error> {
    use super::fault::do_handle;
    let access = if prot.contains(VmaProt::READ) {
        FaultAccess::Read
    } else if prot.contains(VmaProt::WRITE) {
        FaultAccess::Write
    } else if prot.contains(VmaProt::EXEC) {
        FaultAccess::Exec
    } else {
        return Ok(());
    };
    let hhdm = HHDM_OFFSET.load(Ordering::Acquire);
    let mut va = start.as_u64();
    let end = va.saturating_add(len as u64);
    while va < end {
        if let Some(uva) = UserVirtAddr::new(va) {
            // MAP_POPULATE prefault runs the Linux `__mm_populate` /
            // `__get_user_pages` path, which does not set `FAULT_FLAG_USER`.
            do_handle(mm, uva, FaultKind::NotPresent { access }, hhdm, false)?;
        }
        va = va.saturating_add(PAGE_BYTES);
    }
    Ok(())
}
