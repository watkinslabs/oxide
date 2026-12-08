// Synchronous-fault -> signal delivery, split out of user_as.rs per `08§7`.
//
// This file used to hand-write a `siginfo_t` onto the user stack and rewrite
// the live fault frame to jump straight at the handler — a SECOND, parallel
// signal path that never touched the pending queue. Consequences: `signalfd`
// and `rt_sigtimedwait` could never observe a fault signal, si_code was always
// SEGV_MAPERR whatever the fault was, the frame carried no ucontext so a
// handler that returned resumed with garbage registers, and the `force_sig_info`
// ladder (a blocked or ignored fault signal must be forcibly unblocked and reset
// to SIG_DFL, not dropped) never ran.
//
// Now there is ONE path: classify the trap (`hal::fault_class`), queue it via
// `sched::live::force_sig_fault` (Linux `force_sig_fault`), and let the fault
// vector's existing `oxide_irq_exit_to_user` epilogue run the return-to-user
// work loop, which builds a real `rt_sigframe` through the same builder every
// other signal uses. The `coredump_then_terminate` path below survives only for
// the callers that have no live user frame to return through.

/// Linux `force_sig_fault(sig, code, addr)` for an unresolved USER-MODE
/// exception: classify the trap, queue the signal with its full `_sigfault`
/// record against the faulting thread, and return so the fault vector's
/// `oxide_irq_exit_to_user` epilogue delivers it through the ONE
/// return-to-user work loop.
///
/// `vec` is the IDT vector, `err` its error code (`#PF` bits, else 0) and `pc`
/// the faulting RIP. Returns `true` unconditionally — "resume to user mode",
/// which is what lets the work loop run. The signal is already pending, so
/// either a handler frame is built or the SIG_DFL fatal action ends the group;
/// neither outcome comes back here.
///
/// `failure` is the demand-page resolver's reason, present for a `#PF` the
/// resolver refused and absent for a trap that never reached it. The hardware
/// status word cannot tell an absent mapping from a mapping whose backing
/// could not supply the page, so the reason — not the error code — picks the
/// signal (`vmm::fault_signal`).
/// # C: O(1)
#[cfg(target_arch = "x86_64")]
pub fn force_user_fault_x86(regs: &mut hal_x86_64::PtRegs, cr2: u64,
                            failure: Option<vmm::fault_signal::FaultFailure>) -> bool {
    let (vec, err, pc) = (regs.vector, regs.error, regs.rip);
    use hal::fault_class::x86_64 as fc;
    if (vec == fc::TRAP_GP || vec == fc::TRAP_NP) && nt_protection_fault(regs) { return true; }
    if vec == fc::TRAP_PF && nt_gs_base_repaired(regs) { return true; }
    // A floating-point trap's condition is in the FPU status, read before
    // anything can run on this FPU; with no unmasked flag raised the trap is
    // spurious and the instruction is retried without a report.
    let math = (vec == fc::TRAP_MF || vec == fc::TRAP_XF).then(hal_x86_64::fpu_status);
    let (arch_cls, addr) = if vec == fc::TRAP_PF { (fc::page_fault_at(err, cr2), cr2) }
                           else if let Some(st) = math { let Some(cls) = fc::math_error(vec, st) else { return true; }; (cls, pc) }
                           else { (fc::trap(vec), fc::trap_addr(vec, pc)) };
    let Some(cls) = resolver_signal(failure, arch_cls) else { return true; };
    // A Windows thread reports this through its own exception dispatcher, and
    // must not see a signal first: the runtime's __except probes depend on the
    // exception arriving before any disposition is reset. Nothing else about
    // the fault changes — the same trap, the same classification decision.
    use sched::nt_exception::fault::x86_64 as nt;
    let raised = if vec == fc::TRAP_PF { Some(nt::page_fault(err, cr2, pc)) }
                 else if let Some(st) = math { nt::math_error(vec, st, pc) }
                 else { nt::trap(vec, pc) };
    if sched::nt_exception::fault::publish_for_current(raised) { return true; }
    let sp = regs.rsp;
    #[cfg(feature = "debug-vmahist")]
    sched::diag::vmahist::fatal_fault(signum_from(cls.signo).as_u8() as u32, addr,
        [pc, sp, regs.rax, regs.rbx, regs.rcx, regs.rdx, regs.rsi, regs.rdi, regs.rbp, regs.r8]);
    sched::signal_report::report_user_fault(signum_from(cls.signo).as_u8() as u32, addr, pc, sp, err, vma_at(pc));
    raise(cls, addr);
    true
}

/// A Windows thread's user `#GP`/`#NP`: the software interrupts with a native
/// NT gate (debug service, assertion, fast-fail), a privileged instruction,
/// or an access violation (`sched::nt_exception::fault::protection`). The
/// decode may move the interrupted PC — past a completed debug service, or to
/// the breakpoint's resume address before the context is captured. `false`
/// for a thread without the NT personality, which takes the signal.
/// # C: O(INSN_BYTES + page faults)
#[cfg(target_arch = "x86_64")]
fn nt_protection_fault(regs: &mut hal_x86_64::PtRegs) -> bool {
    use sched::nt_exception::fault::{self as nt, protection::{self as gp, Protection}};
    if !nt::current_is_nt() { return false; }
    let mut insn = [0u8; gp::INSN_BYTES];
    // Only a zero error code consults the bytes; a short read leaves the
    // readable prefix, which is all the decode inspects.
    let len = if regs.error == 0 {
        // SAFETY: `insn` is a live kernel buffer of `INSN_BYTES`; the copy
        // recovers user faults through the exception table.
        gp::INSN_BYTES - unsafe { uaccess::raw_copy_from_user(insn.as_mut_ptr(), regs.rip, gp::INSN_BYTES) }
    } else { 0 };
    let interrupted = gp::Interrupted { pc: regs.rip, rax: regs.rax, rcx: regs.rcx,
                                        cs64: regs.cs == hal_x86_64::USER_CS_SELECTOR };
    match gp::decode(regs.error, interrupted, &insn[..len]) {
        Protection::Resume { advance } => { regs.rip = regs.rip.wrapping_add(advance); true }
        Protection::Raise { raised, advance, first_chance } => {
            if !nt::publish_chance(raised, first_chance) { return false; }
            regs.rip = regs.rip.wrapping_add(advance);
            true
        }
    }
}

/// An unresolved `#PF` of a Windows thread whose GS base no longer names its
/// TEB, at a `gs:`-prefixed instruction: restore the base and retry instead
/// of raising (`sched::nt_exception::fault::gs_base`). The saved switch
/// context is updated with the live register, as `ARCH_SET_GS` does.
/// # C: O(INSN_BYTES + page faults)
#[cfg(target_arch = "x86_64")]
fn nt_gs_base_repaired(regs: &hal_x86_64::PtRegs) -> bool {
    use sched::nt_exception::fault::{gs_base, protection::INSN_BYTES};
    let Some(task) = sched::live::current().filter(|task| task.is_nt_personality()) else { return false; };
    let teb = task.nt_teb();
    // SAFETY: fault path at CPL 0; reads the shadow user GS base only.
    let base = unsafe { hal_x86_64::get_user_gs_base() };
    let mut insn = [0u8; INSN_BYTES];
    // SAFETY: `insn` is a live kernel buffer of `INSN_BYTES`; the copy
    // recovers user faults through the exception table.
    let len = INSN_BYTES - unsafe { uaccess::raw_copy_from_user(insn.as_mut_ptr(), regs.rip, INSN_BYTES) };
    if !gs_base::repairs(regs.error, regs.cs == hal_x86_64::USER_CS_SELECTOR, base, teb, &insn[..len]) { return false; }
    // SAFETY: `teb` is this thread's user TEB address; the shadow GS base is
    // promoted to the live base by the exit `swapgs`, and the switch context
    // is single-mutator for the running task.
    unsafe {
        hal_x86_64::set_user_gs_base(teb);
        let ctx: *mut hal_x86_64::ContextX86_64 = task.arch_ctx_ptr();
        (*ctx).gs_base = teb;
    }
    true
}

/// Handle one trapped user cache operation. Keep the EL0 permission check and
/// cache instruction on the same mapping. A missing page is faulted outside
/// the locks and the original SYS instruction retried from its saved PC.
#[cfg(all(target_arch = "aarch64", target_os = "oxide-kernel"))]
#[no_mangle]
extern "C" fn oxide_arm_user_cache_maint(op: hal_aarch64::user_cache::UserCacheOp, tagged: u64) -> bool {
    use hal_aarch64::user_cache::CacheAccess;
    use hal::siginfo::code::{SEGV_ACCERR, SEGV_MAPERR};
    let Some(task) = sched::live::current() else { return false };
    // SAFETY: a synchronous user trap owns this task and its active user mm through the return.
    let mm = unsafe { task.mm_ref() };
    let va = hal::UserVirtAddr::new(hal::uregs::aarch64::untagged_addr(tagged));
    let mut code = SEGV_MAPERR;
    if let (Some(mm), Some(va)) = (mm, va) {
        let result = mm.with_mapping_pte(va, |vma| {
            if vma.prot.is_empty() { return CacheAccess::Fault; }
            // SAFETY: with_mapping_pte pins the active mapping and leaf; SYS decoding checked the PE.
            unsafe { op.on_present(va) }
        }).unwrap_or(CacheAccess::NeedsPage);
        if result == CacheAccess::Done { return true; }
        if result == CacheAccess::Unsupported { return false; }
        if result == CacheAccess::NeedsPage {
            let fault = vmm::FaultKind::NotPresent { access: vmm::FaultAccess::Read };
            if matches!(super::fault::do_handle(mm, va, fault, super::hhdm_offset(), false), Ok(()) | Err(vmm::Error::Again)) { return false; }
        }
        if mm.has_vma_at_or_above(va) { code = SEGV_ACCERR; }
    }
    sched::live::force_sig_fault(sched::Signum::Sigsegv, code, tagged, 0);
    false
}

/// aarch64 form. `esr` is ESR_EL1, `far` FAR_EL1 (the faulting address for the
/// abort classes) and `regs` the exception's saved state. `failure` carries the same
/// resolver reason as the x86 form and is consulted through the same one
/// mapping — the two architectures do not each own a copy of this decision.
/// # C: O(1)
#[cfg(target_arch = "aarch64")]
pub fn force_user_fault_arm(esr: u64, far: u64, regs: &hal_aarch64::SvcFrame,
                            failure: Option<vmm::fault_signal::FaultFailure>) -> bool {
    let elr = regs.elr_el1;
    use hal::fault_class::aarch64 as fc;
    let Some(cls) = resolver_signal(failure, fc::sync(esr)) else { return true; };
    // The abort classes report FAR_EL1; every other synchronous EL0 exception
    // (BRK, illegal state, FP) names the instruction that raised it.
    let addr = if fc::from_el0(esr) || matches!(fc::ec(esr), fc::EC_PC_ALIGN | fc::EC_SP_ALIGN)
               { far } else { elr };
    // The reference reports ESR in the `error` position on this arch.
    sched::signal_report::report_user_fault(signum_from(cls.signo).as_u8() as u32, addr, elr, regs.sp_el0, esr, vma_at(elr));
    raise(cls, addr);
    true
}

/// Fold the resolver's failure reason into the hardware classification.
///
/// `None` in, `Some(arch)` out: a synchronous trap that never went through the
/// demand-page resolver (`#UD`, `#DE`, a BRK) is classified by the
/// architecture alone. `Some(reason)` in: the ONE mapping in
/// `vmm::fault_signal` decides, and it may answer `None` — no signal, resume
/// userspace, re-take the fault. Both architectures call this; neither owns a
/// second copy of the mapping.
/// # C: O(1)
fn resolver_signal(failure: Option<vmm::fault_signal::FaultFailure>,
                   arch: hal::fault_class::FaultSignal)
    -> Option<hal::fault_class::FaultSignal>
{
    let sig = match failure {
        None    => Some(arch),
        Some(f) => vmm::fault_signal::signal_for(f, arch),
    };
    // A fill that could not obtain memory raises no signal on the faulting
    // task — it runs the out-of-memory selector, which kills the process
    // consuming the machine, and then re-takes the instruction so it can use
    // what that process releases. Skipping the selector is what turns a
    // pressure spike into an unbounded refault loop: nothing else on this path
    // can change the answer the retry gets.
    if failure.is_some_and(vmm::fault_signal::invokes_out_of_memory) {
        // Out of memory with nothing left that may be killed is not a
        // condition userspace can be told about: every survivor is protected,
        // so the retry would spin the same instruction forever.
        crate::kassert!(sched::oom::pagefault_out_of_memory() != sched::oom::FaultOutcome::Deadlocked,
                        "out of memory and no killable process");
    }
    sig
}

/// Resolve the mapping covering `ip` in the faulting task's own mm, for the
/// unhandled-fault report's `print_vma_addr` tail. `None` when there is no
/// current task or the address is unmapped (the report then omits the tail).
/// # C: O(log N)
fn vma_at(ip: u64) -> Option<sched::signal_report::VmaAddr> {
    use vmm::vma::VmaBacking;
    let cur = sched::live::current()?;
    // SAFETY: synchronous fault dispatch on the faulting task's own CPU, so `cur` is the running task and its mm slot has no concurrent mutator; the query is read-only.
    let mm = unsafe { cur.mm_ref() }?;
    let v = mm.find_vma(hal::UserVirtAddr::new(ip)?)?;
    let start = v.start.as_u64();
    // The MAPPING's file, never the process's executable: a fault inside a
    // shared library belongs to that library, and the file-relative offset is
    // only meaningful against the file it is an offset into. The name is copied
    // by value inside `vma_addr_from` because it is borrowed from the backing
    // under the mm lock while the report is emitted after that borrow ends.
    let file = match &v.backing {
        VmaBacking::File { backing, off } => backing.map_path().map(|p| (p, *off)),
        _ => None,
    };
    Some(sched::signal_report::vma_addr_from(start, v.end.as_u64(), ip, file))
}

/// Queue one classified fault signal. A signo the classifier could not map
/// still becomes SIGSEGV rather than nothing — an unhandled user-mode
/// exception that raised no signal would spin the faulting instruction forever.
/// # C: O(1)
fn raise(cls: hal::fault_class::FaultSignal, addr: u64) {
    let sig = signum_from(cls.signo);
    if cls.code == hal::siginfo::code::SEGV_PKUERR {
        sched::live::force_sig_pkey_fault(sig, addr, fault_pkey(addr) as i32);
    } else {
        sched::live::force_sig_fault(sig, cls.code, addr, 0);
    }
}

/// `siginfo.si_pkey` is meaningful only for an access rejected by the
/// protection-key mechanism. The VMA is the sole mapping-level key owner,
/// including a key changed by `pkey_mprotect`; ordinary faults retain zero.
/// # C: O(log N_vmas)
fn fault_pkey(addr: u64) -> u32 {
    let Some(cur) = sched::live::current() else { return 0; };
    // SAFETY: synchronous fault dispatch runs on the faulting task; the VMA
    // lookup is read-only and the task's mm remains live for this handler.
    let Some(mm) = (unsafe { cur.mm_ref() }) else { return 0; };
    hal::UserVirtAddr::new(addr).and_then(|uva| mm.find_vma(uva))
        .map_or(0, |vma| vma.pkey as u32)
}

/// Map a classifier signo onto the typed `Signum`. The classifier only ever
/// produces the five `_sigfault` signals; anything else is a bug in the table
/// and is reported as SIGSEGV rather than silently dropped.
/// # C: O(1)
fn signum_from(signo: u8) -> sched::signum::Signum {
    use sched::signum::Signum;
    match signo {
        s if s == Signum::Sigill.as_u8()  => Signum::Sigill,
        s if s == Signum::Sigtrap.as_u8() => Signum::Sigtrap,
        s if s == Signum::Sigbus.as_u8()  => Signum::Sigbus,
        s if s == Signum::Sigfpe.as_u8()  => Signum::Sigfpe,
        _ => Signum::Sigsegv,
    }
}

/// Diagnostic dump for an unresolved user-mode fault. Runs BEFORE the signal
/// is queued so a crash under a debug build still names the faulting register
/// state; the fault itself is reported through `force_user_fault_x86`.
#[cfg(target_arch = "x86_64")]
pub(super) fn trace_user_fault_x86(regs: &hal_x86_64::PtRegs, cr2: u64) {
    let (vec, err, rip) = (regs.vector, regs.error, regs.rip);
    let _ = (vec, err, rip, cr2); // consumed only by the cfg-gated dumps below
    #[cfg(any(feature = "debug-irq", feature = "debug-faultdiag"))]
    {
        klog::write_raw(b"[FAULT] sigsegv: kill tid=");
        if let Some(c) = sched::live::current() { klog::write_dec_u64(c.tid as u64); }
        klog::write_raw(b" vec=");      klog::write_hex_u64(vec);
        klog::write_raw(b" err=");      klog::write_hex_u64(err);
        klog::write_raw(b" rip=");      klog::write_hex_u64(rip);
        klog::write_raw(b" cr2=");      klog::write_hex_u64(cr2);
        klog::write_raw(b"\n");
        // B45: dump every general-purpose register the stub captured.
        // Lets us name the bad register on a #GP without re-attaching
        // gdb. Kernel-mode trips get their dump from
        // oxide_fault_print_rust (which only fires when the handler
        // returns false); the SIGSEGV path diverges before that block
        // runs, so we mirror the dump here.
        {
            let g = regs;
            klog::write_raw(b"[FAULT] rax=");  klog::write_hex_u64(g.rax);
            klog::write_raw(b" rbx=");          klog::write_hex_u64(g.rbx);
            klog::write_raw(b" rcx=");          klog::write_hex_u64(g.rcx);
            klog::write_raw(b" rdx=");          klog::write_hex_u64(g.rdx);
            klog::write_raw(b"\n[FAULT] rsi="); klog::write_hex_u64(g.rsi);
            klog::write_raw(b" rdi=");          klog::write_hex_u64(g.rdi);
            klog::write_raw(b" rbp=");          klog::write_hex_u64(g.rbp);
            klog::write_raw(b"\n[FAULT] r8=");  klog::write_hex_u64(g.r8);
            klog::write_raw(b" r9=");           klog::write_hex_u64(g.r9);
            klog::write_raw(b" r10=");          klog::write_hex_u64(g.r10);
            klog::write_raw(b" r11=");          klog::write_hex_u64(g.r11);
            klog::write_raw(b"\n[FAULT] r12="); klog::write_hex_u64(g.r12);
            klog::write_raw(b" r13=");          klog::write_hex_u64(g.r13);
            klog::write_raw(b" r14=");          klog::write_hex_u64(g.r14);
            klog::write_raw(b" r15=");          klog::write_hex_u64(g.r15);
            klog::write_raw(b"\n");
        }
    }
}

/// aarch64 form of [`trace_user_fault_x86`].
#[cfg(target_arch = "aarch64")]
pub(super) fn trace_user_fault_arm(esr: u64, far: u64, regs: &hal_aarch64::SvcFrame) {
    let _ = (esr, far, regs); // consumed only by the cfg-gated dumps below
    #[cfg(any(feature = "debug-irq", feature = "debug-boot"))]
    {
        use core::sync::atomic::Ordering;
        klog::write_raw(b"[FAULT-ARM] tid=");
        if let Some(c) = sched::live::current() {
            klog::write_dec_u64(c.tid as u64);
            klog::write_raw(b" vpid=");
            klog::write_dec_u64(c.security.vtgid.load(Ordering::Acquire) as u64);
            klog::write_raw(b" last_nr=");
            klog::write_dec_u64(c.last_syscall_nr.load(Ordering::Relaxed) as u64);
            c.with_exe_path(|path| if let Some(path) = path {
                klog::write_raw(b" exe=");
                klog::write_raw(path.as_bytes());
            });
        }
        klog::write_raw(b" esr=");      klog::write_hex_u64(esr);
        klog::write_raw(b" ec=");       klog::write_hex_u64((esr >> 26) & 0x3f);
        klog::write_raw(b" dfsc=");     klog::write_hex_u64(esr & 0x3f);
        klog::write_raw(b" far=");      klog::write_hex_u64(far);
        klog::write_raw(b" elr=");      klog::write_hex_u64(regs.elr_el1);
        klog::write_raw(b" sp=");       klog::write_hex_u64(regs.sp_el0);
        klog::write_raw(b"\n");
    }
}
