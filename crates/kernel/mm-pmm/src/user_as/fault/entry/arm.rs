use super::*;

/// # C: O(log N_vmas) + O(walk depth) on demand-page; O(1) reject
pub fn user_fault_handler(esr: u64, far: u64, regs: &hal_aarch64::SvcFrame) -> bool {
    let elr = regs.elr_el1;
    use hal::{fault_class::aarch64::from_el0, uregs::aarch64::untagged_addr};
    let user_mode = from_el0(esr);
    let addr = untagged_addr(far);
    let kind = match classify_arm_abort(esr, addr) {
        Some(k) => k,
        None if user_mode => return force_user_fault_arm(esr, far, regs, None),
        None => return false,
    };
    // Linux `FAULT_FLAG_USER`: EC 0x20/0x24 are instruction/data aborts from a
    // LOWER exception level (EL0 user); 0x21/0x25 are the same-EL (kernel
    // uaccess) forms, which clear the flag.
    let failure = match handle(addr, kind, user_mode, elr, regs) {
        Ok(())  => return true,
        Err(f)  => f,
    };
    #[cfg(feature = "debug-displaystack")]
    if let Some(cur) = sched::live::current() {
        // SAFETY: the synchronous EL0 fault runs against the current task;
        // this trace only snapshots the task-owned AddressSpace VMA tree.
        if let Some(mm) = unsafe { cur.mm_ref() } { dump_arm_vmas(mm); }
    }
    // Retained executable-stack fault provenance.  The same display-stack
    // feature that traces wait/futex calls records the exception class and
    // exact EL0/EL1 return PC when a child fails during desktop startup.
    // This is diagnostic-only and absent from production builds.
    #[cfg(feature = "debug-displaystack")]
    if let Some(cur) = sched::live::current() {
        klog::write_raw(b"[FAULT-ARM-CTX] tid=");
        klog::write_dec_u64(cur.tid as u64);
        klog::write_raw(b" vpid=");
        klog::write_dec_u64(cur.security.vtgid.load(Ordering::Acquire) as u64);
        klog::write_raw(b" esr=");
        klog::write_hex_u64(esr);
        klog::write_raw(b" ec=");
        klog::write_hex_u64((esr >> 26) & 0x3F);
        klog::write_raw(b" far=");
        klog::write_hex_u64(far);
        klog::write_raw(b" elr=");
        klog::write_hex_u64(elr);
        klog::write_raw(b"\n");
    }
    // D339: distinguish a missing VMA from a page-table/fault-fill failure
    // for the ARM userspace translation fault that blocks target verification.
    #[cfg(feature = "debug-faultdiag")]
    if let Some(cur) = sched::live::current() {
        // SAFETY: the current task's mm is read under the active-task
        // single-mutator invariant while handling its synchronous fault.
        if let Some(mm) = unsafe { cur.mm_ref() } {
            klog::write_raw(b"[FAULT-ARM-VMA] far=");
            klog::write_hex_u64(far);
            klog::write_raw(b" root=");
            klog::write_hex_u64(mm.root_pa());
            if let Some(v) = hal::UserVirtAddr::new(addr).and_then(|va| mm.find_vma(va)) {
                klog::write_raw(b" hit start=");
                klog::write_hex_u64(v.start.as_u64());
                klog::write_raw(b" end=");
                klog::write_hex_u64(v.end.as_u64());
                klog::write_raw(b" prot=");
                klog::write_hex_u64(v.prot.bits() as u64);
                klog::write_raw(b" flags=");
                klog::write_hex_u64(v.flags.bits() as u64);
            } else {
                klog::write_raw(b" miss");
            }
            klog::write_raw(b"\n");
        }
    }
    // debug-cow probe 2: fatal fault — dump VA/VMA/PTE before SIGSEGV.
    // (ELR / FAR / ESR map to the rip / cr2 / err columns.)
    #[cfg(feature = "debug-cow")]
    segv_dump(elr, far, esr);
    // Same SIGSEGV-on-user-fault contract as x86. ESR EC bits 26..31
    // distinguish lower-EL (user) from same-EL (kernel-mode user-buf
    // access): EC=0x20/0x24 are EL0 (user), EC=0x21/0x25 are EL1
    // same-EL (kernel-side). Only terminate the task on the EL0 case.
    if user_mode {
        signal::trace_user_fault_arm(esr, far, regs);
        return force_user_fault_arm(esr, far, regs, Some(failure));
    }
    false
}
