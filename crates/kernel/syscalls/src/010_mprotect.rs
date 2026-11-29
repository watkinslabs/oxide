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
/// the addressed mm’s synchronized page-table backend.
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
    let ua = match UserVirtAddr::new(addr) {
        Some(u) => u, None => return -(Errno::Enomem.as_i32() as i64),
    };
    let grow = if prot & PROT_GROWSDOWN != 0 { vmm::MprotectGrow::Down }
        else if prot & PROT_GROWSUP != 0 { vmm::MprotectGrow::Up } else { vmm::MprotectGrow::None };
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
    let vma_phase = crate::syscost_phase::Phase::start(crate::syscost_phase::PH_MPROTECT_TRANSACTION);
    #[cfg(feature = "debug-syscost")]
    let mut pte_phase = None;
    let outcome = mm.mprotect_checked(
        ua, len, requested, sched::personality::read_implies_exec(cur), grow,
        || mm.pkeys().with_state(|st| crate::pkey::pkey_mprotect_allows(&pkey_abi, st, pkey)),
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
        }, &mut key_for, |_enter| {
            #[cfg(feature = "debug-syscost")]
            if _enter { pte_phase = Some(crate::syscost_phase::Phase::start(crate::syscost_phase::PH_MPROTECT_PTES)); }
            else { drop(pte_phase.take()); }
        },
    );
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
        klog::write_raw(b" err=");
        klog::write_raw(if outcome.is_err() { b"yes" } else { b"no" });
        klog::write_raw(b" n=");
        klog::write_dec_u64(mm.vma_count() as u64);
        klog::write_raw(b"\n");
    }
    match outcome {
        Ok(()) => 0,
        Err(vmm::Error::Access) => -(Errno::Eacces.as_i32() as i64),
        Err(vmm::Error::Perm) => -(Errno::Eperm.as_i32() as i64),
        // Linux: an unmapped hole inside the range is ENOMEM.
        Err(vmm::Error::Inval) => -(Errno::Einval.as_i32() as i64),
        Err(_) => -(Errno::Enomem.as_i32() as i64),
    }
}
