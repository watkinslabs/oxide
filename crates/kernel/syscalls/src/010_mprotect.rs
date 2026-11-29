// 010 mprotect — one syscall, one file (docs/53 §0). Moved verbatim from proc.rs.
#![cfg(target_os = "oxide-kernel")]

use syscall::SyscallArgs;
use hal::UserVirtAddr;
use syscall::errno::Errno;

/// `sys_mprotect(addr, len, prot)` — slot 10. Linux `mprotect` is
/// `do_mprotect_pkey(start, len, prot, -1)`; slot 329 is the same body with a
/// real key, so both share [`do_mprotect_pkey`] and cannot drift.
/// # C: O(len / PAGE_SIZE)
pub fn sys_mprotect(args: &SyscallArgs) -> i64 { do_mprotect_pkey(args, crate::pkey::PKEY_KEEP) }

/// `do_mprotect_pkey`. Updates the VMA's `prot` field and
/// walks the live page tables to flip W/X bits + flush the TLB per `11§6` via
/// `pmm::user_as::mprotect_pages`.
///
/// `pkey` order is load-bearing: Linux validates the address, length and prot
/// FIRST and only then rejects an unallocated key, so `pkey_mprotect` with a
/// bad key AND a misaligned address reports the alignment error.
/// # C: O(len / PAGE_SIZE)
pub fn do_mprotect_pkey(args: &SyscallArgs, pkey: i32) -> i64 {
    use pmm::mmap_flags::{validate_prot, PROT_GROWSDOWN, PROT_GROWSUP};
    let addr = args.a0;
    let prot = args.a2;
    if (prot & (PROT_GROWSDOWN | PROT_GROWSUP)) == (PROT_GROWSDOWN | PROT_GROWSUP) {
        return -(Errno::Einval.as_i32() as i64);
    }
    let page_mask = hal::PAGE_SIZE_BYTES - 1;
    if (addr & page_mask) != 0 { return -(syscall::errno::Errno::Einval.as_i32() as i64); }
    if args.a1 == 0 { return 0; }
    // Linux PAGE_ALIGNs len up after the alignment/no-op checks. A len in
    // the top page of usize wraps the +0xfff to 0 and is ENOMEM.
    let len  = match (args.a1 as usize).checked_add(page_mask as usize) { Some(v) => v & !(page_mask as usize), None => return -(Errno::Enomem.as_i32() as i64) };
    if len == 0 { return 0; }
    if let Err(e) = validate_prot(prot) { return e; }
    let cur = match sched::live::current() { Some(c) => c, None => return 0 };
    // SAFETY: mm slot single-mutator per `13§5`.
    let mm = match unsafe { cur.mm_ref() } { Some(m) => m.clone(), None => return 0 };
    // Linux takes `mmap_write_lock` and then refuses a key userspace never
    // allocated, before any VMA is touched so a bad key cannot partially apply.
    let pkey_arch = mm.pkeys().arch();
    let pkey_abi = crate::pkey::with_mm(crate::pkey::ARCH, pkey_arch);
    if !mm.pkeys().with_state(|st| crate::pkey::pkey_mprotect_allows(&pkey_abi, st, pkey)) {
        return -(Errno::Einval.as_i32() as i64);
    }
    let ua = match UserVirtAddr::new(addr) {
        Some(u) => u, None => return -(Errno::Enomem.as_i32() as i64),
    };
    let (ua, len) = match mprotect_range_for_grow(&mm, ua, len, prot) {
        Ok(r) => r,
        Err(e) => return -(e.as_i32() as i64),
    };
    let requested = pmm::user_as::prot_from_linux(prot);
    // `arch_override_mprotect_pkey`: an explicit key from `pkey_mprotect` is
    // never overridden, but a plain `mprotect` to execute-only takes this
    // mm's execute-only key (allocating it on first use), and one leaving
    // execute-only gives it back. The decision reads each VMA it runs over,
    // so it runs inside the walk rather than once for the whole range.
    let prot_exec_only = requested == vmm::VmaProt::EXEC;
    let mut rights = crate::pkey::LiveRights;
    let mut key_for = |v: &vmm::Vma| -> u8 {
        mm.pkeys().with_state(|st| vmm::pkeys::arch_override_mprotect_pkey(
            &pkey_arch, st, prot_exec_only,
            vmm::pkeys::VmaKeyView { pkey: v.pkey, access_is_exec_only: v.prot == vmm::VmaProt::EXEC },
            pkey, &mut rights)) as u8
    };
    #[cfg(feature = "debug-syscost")]
    let vma_phase = crate::syscost_phase::Phase::start(crate::syscost_phase::PH_MPROTECT_VMA);
    let outcome = match mm.mprotect_user_with_security(
        ua, len, requested, sched::personality::read_implies_exec(cur),
        &mut |vma, prot| match &vma.backing {
            vmm::VmaBacking::File { backing, .. } => backing.mprotect(
                vma.flags.contains(vmm::VmaFlags::SHARED), prot.contains(vmm::VmaProt::EXEC),
                vma.anon_vma.is_some() && prot.contains(vmm::VmaProt::EXEC)
                    && !vma.prot.contains(vmm::VmaProt::EXEC))
                .map_err(|_| vmm::Error::Access),
            vmm::VmaBacking::Anonymous
                if prot.contains(vmm::VmaProt::EXEC) && !vma.prot.contains(vmm::VmaProt::EXEC) => {
                let is_heap = vma.start.as_u64() >= mm.start_brk()
                    && vma.end.as_u64() <= mm.brk();
                let permission = if is_heap {
                    "execheap"
                } else if vma.flags.contains(vmm::VmaFlags::GROWSDOWN) {
                    "execstack"
                } else {
                    "execmem"
                };
                selinux_runtime::check::process_permission(permission)
                    .map_err(|_| vmm::Error::Access)
            },
            _ => Ok(()),
        }, &mut key_for,
    ) {
        Ok(outcome) => outcome,
        Err(_) => return -(Errno::Enomem.as_i32() as i64),
    };
    #[cfg(feature = "debug-syscost")]
    drop(vma_phase);
    #[cfg(feature = "debug-faultdiag")]
    {
        klog::write_raw(b"[mprotect-vma] addr=");
        klog::write_hex_u64(ua.as_u64());
        klog::write_raw(b" root=");
        klog::write_hex_u64(mm.root_pa());
        klog::write_raw(b" tid=");
        klog::write_dec_u64(cur.tid as u64);
        klog::write_raw(b" len=");
        klog::write_hex_u64(len as u64);
        klog::write_raw(b" steps=");
        klog::write_dec_u64(outcome.steps.len() as u64);
        klog::write_raw(b" err=");
        klog::write_raw(if outcome.error.is_some() { b"yes" } else { b"no" });
        klog::write_raw(b" n=");
        klog::write_dec_u64(mm.vma_count() as u64);
        klog::write_raw(b"\n");
    }
    #[cfg(feature = "debug-syscost")]
    let pte_phase = crate::syscost_phase::Phase::start(crate::syscost_phase::PH_MPROTECT_PTES);
    for step in &outcome.steps {
        // SAFETY: each step was committed under this mm's VMA write lock; the
        // active page tables belong to the running task and the PMM walker
        // flushes every stale permission before returning.
        unsafe {
            pmm::user_as::mprotect_pages(
                mm.root_pa(), step.start.as_u64(), step.len, step.prot, step.pkey,
            );
        }
    }
    #[cfg(feature = "debug-syscost")]
    drop(pte_phase);
    match outcome.error {
        None => 0,
        Some(vmm::Error::Access) => -(Errno::Eacces.as_i32() as i64),
        Some(vmm::Error::Perm) => -(Errno::Eperm.as_i32() as i64),
        // Linux: an unmapped hole inside the range is ENOMEM.
        Some(_) => -(Errno::Enomem.as_i32() as i64),
    }
}

fn mprotect_range_for_grow(
    mm: &vmm::AddressSpace,
    ua: UserVirtAddr,
    len: usize,
    prot: u64,
) -> Result<(UserVirtAddr, usize), Errno> {
    use pmm::mmap_flags::{PROT_GROWSDOWN, PROT_GROWSUP};
    let end = ua.as_u64().checked_add(len as u64).ok_or(Errno::Enomem)?;
    if (prot & PROT_GROWSDOWN) != 0 {
        let probe = UserVirtAddr::new(end.saturating_sub(1)).ok_or(Errno::Enomem)?;
        let vma = mm.find_vma(probe).ok_or(Errno::Enomem)?;
        if vma.start.as_u64() >= end { return Err(Errno::Enomem); }
        if !vma.flags.contains(vmm::VmaFlags::GROWSDOWN) { return Err(Errno::Einval); }
        let new_len = end.checked_sub(vma.start.as_u64()).ok_or(Errno::Enomem)? as usize;
        return Ok((vma.start, new_len));
    }
    let first = mm.find_vma(ua).ok_or(Errno::Enomem)?;
    if first.start.as_u64() > ua.as_u64() { return Err(Errno::Enomem); }
    if (prot & PROT_GROWSUP) != 0 {
        return Err(Errno::Einval);
    }
    Ok((ua, len))
}
