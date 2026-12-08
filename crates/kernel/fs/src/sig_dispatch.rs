// Signal-handler dispatch per docs/27§5. ARCH-NEUTRAL orchestration only:
// this file owns the sigmask blocking + alternate-stack selection (sched) and
// routes to the per-arch signal-frame builder/restorer in the HAL crates
// (`hal_x86_64::signal`, `hal_aarch64::signal`). The arch-specific Linux
// `rt_sigframe` layout + register save/restore lives in those crates
// (docs/52, docs/20 HAL boundary) — NOT #[cfg]-gated here.
//
// The full Linux rt_sigframe (siginfo_t + ucontext_t with the full register
// set) is built, so SA_SIGINFO handlers (the Go runtime, glibc/musl crash
// handlers, profilers) are invoked `handler(sig, &siginfo, &ucontext)` and
// rt_sigreturn restores the full register set (not just rip/rsp/rflags).

#![cfg(target_os = "oxide-kernel")]

use core::sync::atomic::Ordering;
use sched::sigaltstack as sas;

/// Linux `SA_RESTORER`: userspace supplied the signal-return trampoline.
const SA_RESTORER: u64 = 0x0400_0000;
/// Linux `SA_NODEFER` — do not add the delivered signal to the handler's
/// blocked mask.
const SA_NODEFER: u64 = 0x4000_0000;
/// Linux `SA_ONSTACK` — run the handler on the `sigaltstack(2)` stack.
const SA_ONSTACK: u64 = 0x0800_0000;

/// Linux `struct pt_regs` — the interrupted user register frame this delivery
/// reads and rewrites. ONE type per arch, built identically by every entry
/// path (syscall, IRQ, exception), so a signal delivered from an interrupt
/// return goes through the same builder as one delivered from a syscall
/// return. Before B1471 the x86_64 builder reached implicitly for the syscall
/// save block, which is why delivery was impossible from any other path.
#[cfg(target_arch = "x86_64")]
pub type UserRegs = hal_x86_64::PtRegs;
/// See the x86_64 alias. aarch64 already shared one 288-byte frame shape
/// across the SVC, IRQ, fault, undef and software-step vectors.
#[cfg(target_arch = "aarch64")]
pub type UserRegs = hal_aarch64::SvcFrame;

/// The interrupted task's user stack pointer (Linux
/// `current_user_stack_pointer()`). Sole arch boundary for that read, shared
/// by signal delivery and `sigaltstack(2)` so the two can never disagree about
/// whether the caller is standing on the alternate stack.
/// # SAFETY: `regs` is the live entry frame owned by the calling return path.
/// # C: O(1)
pub unsafe fn current_user_sp(regs: *mut UserRegs) -> u64 {
    #[cfg(target_arch = "x86_64")]
    // SAFETY: caller's contract — `regs` is the live entry frame for this
    // return and is exclusively owned by this CPU for the call.
    unsafe { hal_x86_64::current_user_sp(regs) }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: same contract; the 288-byte frame's `sp_el0` slot holds the
    // interrupted EL0 stack pointer.
    unsafe { hal_aarch64::svc_frame_user_sp(regs) }
}

/// Select Linux arm64's signal-return continuation. `SA_RESTORER` preserves
/// the user-supplied trampoline verbatim; without it, the current mm owns the
/// vDSO `__kernel_rt_sigreturn` address.
#[cfg(target_arch = "aarch64")]
pub fn aarch64_restorer(restorer: u64, sa_flags: u64) -> Option<u64> {
    if sa_flags & SA_RESTORER != 0 { Some(restorer) }
    else {
        sched::live::current()
            // SAFETY: current task's mm is stable for this dispatch tail.
            .and_then(|c| unsafe { c.mm_ref() })
            .map(|mm| mm.vdso_rt_sigreturn())
            .filter(|value| *value != 0)
    }
}

/// Arch-neutral signal delivery: pick the handler stack, compute the mask the
/// frame records and the mask the handler runs under, then route to the
/// per-arch frame builder. Returns `sig` on aarch64 (the dispatch retval seeds
/// user x0 = the handler's first AAPCS64 arg, since the SVC restore loads x0
/// from the retval slot, docs/54 §2.3); x86_64 ignores the return (rdi is
/// seeded via the saved slot).
///
/// `payload` is the SA_SIGINFO siginfo an `SA_SIGINFO` handler reads;
/// `sa_flags`/`sa_mask` are the installed `sigaction(2)` state Linux's
/// `handle_signal` consumes (SA_ONSTACK, SA_NODEFER, the handler's hold-off
/// mask). The ONE entry point — a variant that dropped the flags would deliver
/// signals that silently ignore SA_ONSTACK and `sa_mask`.
/// `regs` is the interrupted user frame — the syscall frame on a syscall
/// return, the IRQ/exception frame on an interrupt return. Linux passes the
/// same `struct pt_regs` from every entry path into `handle_signal`.
/// # SAFETY: caller is a return-to-user path on the running task's per-task
/// kernel stack; `regs` is that path's live frame; active CR3/TTBR0 is the
/// running task's user AS.
/// # C: O(1)
#[inline]
pub unsafe fn deliver_with_info(regs: *mut UserRegs, handler: u64, restorer: u64, sig: u32,
                                saved_ret: u64, restart: bool,
                                payload: Option<hal::SigPayload>, sa_flags: u64, sa_mask: u64) -> u64 {
    #[cfg(target_arch = "x86_64")]
    if sa_flags & SA_RESTORER == 0 {
        // Linux x64_setup_rt_frame returns -EFAULT before get_sigframe when
        // SA_RESTORER is absent; signal_setup_done then forces SIGSEGV.
        bad_sigframe();
    }
    #[cfg(target_arch = "aarch64")]
    let restorer = aarch64_restorer(restorer, sa_flags)
        .unwrap_or_else(|| sched::live::terminate_current_with_signal(
            sched::live::Signum::Sigsegv.as_u8()));
    // SAFETY: caller's contract — `regs` is the live entry frame.
    let user_sp = unsafe { current_user_sp(regs) };
    let cur = sched::live::current();
    // Linux order (`handle_signal`): `setup_rt_frame` — including
    // `get_sigframe`'s `access_ok` — runs BEFORE `signal_delivered` installs
    // the handler's blocked mask and resets an SS_AUTODISARM stack, so a
    // delivery that cannot write its frame leaves no half-applied state.
    let alt = match &cur { Some(c) => altstack_for(c, user_sp, sa_flags), None => hal::AltStack::default() };
    if !sigframe_writable(user_sp, alt) { bad_sigframe(); }
    let frame_mask = match &cur {
        Some(c) => { let m = setup_masks(c, sig, sa_flags, sa_mask); disarm_autodisarm(c); m }
        None    => 0,
    };
    #[cfg(target_arch = "x86_64")]
    {
        // SAFETY: return-to-user path; `regs` is the caller's live entry
        // frame; `fpu_snapshot` has just synced the running task's live FPU
        // state into the buffer.
        let ok = unsafe {
            with_fpu(cur, Fpu::Snapshot, |fpu| {
                (hal_x86_64::build_signal_frame(regs, handler, restorer, sig, saved_ret, restart,
                                                frame_mask, payload, alt, fpu), false)
            })
        };
        if !ok { bad_sigframe(); }
        // Linux `handle_signal` → `fpu__clear_user_states`: the handler starts
        // with user xstate at init and PKRU at the default rights; the frame
        // just written carries the interrupted state for `rt_sigreturn`.
        if let Some(c) = cur { sched::fpu_user::clear_user_states(c); }
        0
    }
    #[cfg(target_arch = "aarch64")]
    {
        let frame = regs;
        let payload = payload.map(|p| hal::uregs::aarch64::handler_payload(p, sig, sa_flags));
        // SAFETY: return-to-user path; `frame` is the caller's live entry
        // frame; `fpu_snapshot` has just synced the live FP/SIMD state.
        let ok = unsafe {
            with_fpu(cur, Fpu::Snapshot, |fpu| {
                (hal_aarch64::build_signal_frame(frame, handler, restorer, sig, saved_ret, restart,
                                                 frame_mask, payload, alt, fpu), false)
            })
        };
        if !ok { bad_sigframe(); }
        sig as u64
    }
}

/// Linux `get_sigframe`'s `access_ok(user->sigframe, …)` (arm64) /
/// `user_access_begin(frame, sizeof(*frame))` (x86_64). The interrupted SP is
/// user-chosen, so without this the delivery `write_volatile`s a signal frame
/// wherever the process pointed its stack — including kernel VAs, which EL1 /
/// CPL0 write through happily (B1459).
///
/// `validate_user_buf` (range + alignment), NOT the VMA-walking
/// `validate_user_buf_writable`: `access_ok` deliberately proves only that the
/// span is user space. A frame legitimately lands on the page below a
/// `MAP_GROWSDOWN` stack VMA's current `start`, which has no VMA yet — Linux
/// lets `unsafe_put_user` fault and `expand_downwards` grow the stack, and a
/// VMA precondition here would `force_sigsegv` those deliveries instead.
/// # C: O(1)
fn sigframe_writable(user_sp: u64, alt: hal::AltStack) -> bool {
    #[cfg(target_arch = "x86_64")]
    let range = hal_x86_64::sigframe_range(user_sp, alt);
    #[cfg(target_arch = "aarch64")]
    let range = hal_aarch64::sigframe_range(user_sp, alt);
    match range {
        Some((ptr, len, align)) => crate::userbuf::validate_user_buf(ptr, len, align).is_ok(),
        None => false,
    }
}

/// Linux `signal_setup_done(failed)` → `force_sigsegv(ksig->sig)`. Our
/// terminator is unconditional where Linux first resets SIGSEGV to SIG_DFL and
/// re-enters delivery; the second attempt fails identically, so both end at a
/// SIGSEGV-killed task. Same path `rt_sigreturn` takes on a bad frame.
fn bad_sigframe() -> ! {
    sched::live::terminate_current_with_signal(sched::live::Signum::Sigsegv.as_u8())
}

/// Linux `sigmask_to_save()` + `signal_delivered()`. Returns the mask the
/// signal frame records (what `rt_sigreturn` will restore) and installs the
/// mask the handler runs under.
///
/// The frame gets the SAVED mask whenever `rt_sigsuspend`/`pselect6` armed one
/// — that is the whole point of `TIF_RESTORE_SIGMASK`: the handler runs with
/// the suspend mask, and `sigreturn` drops back to the caller's original one.
/// The handler's mask is the live mask OR `sa_mask` OR (unless SA_NODEFER) the
/// signal itself, so `sigaction(2)`'s promised hold-off is real.
/// # C: O(1)
fn setup_masks(cur: &sched::Task, sig: u32, sa_flags: u64, sa_mask: u64) -> u64 {
    let frame_mask = cur.sigmask_to_save();
    let mut blocked = cur.sigmask.load(Ordering::Acquire) | sa_mask;
    if sa_flags & SA_NODEFER == 0 {
        if let Some(bit) = sched::signum::bit_for(sig) { blocked |= bit; }
    }
    cur.set_current_blocked(blocked);
    frame_mask
}

/// Linux `sigsp()` + `save_altstack_ex()`. Decides whether this delivery
/// switches to the alternate stack and hands the arch builder the `uc_stack`
/// contents `rt_sigreturn` will restore. Pure — the `SS_AUTODISARM` mutation
/// is `disarm_autodisarm`, so the frame's `access_ok` can run first.
/// # C: O(1)
fn altstack_for(cur: &sched::Task, user_sp: u64, sa_flags: u64) -> hal::AltStack {
    let cur_alt = cur.altstack();
    hal::AltStack {
        sp:      cur_alt.sp,
        size:    cur_alt.size,
        // `uc_stack.ss_flags` is what `sigaltstack(2)` would report right now,
        // so `restore_altstack` at sigreturn re-arms the same state.
        flags:   sas::sas_ss_flags(user_sp, cur_alt),
        use_alt: sas::use_alt_stack(user_sp, cur_alt, sa_flags & SA_ONSTACK != 0),
    }
}

/// `signal_delivered`: `if (current->sas_ss_flags & SS_AUTODISARM)
/// sas_ss_reset(current);` — unconditional on whether this delivery actually
/// switched stacks, so an armed SS_AUTODISARM stack is disarmed by ANY
/// successful delivery and re-armed from `uc_stack` at sigreturn.
/// # C: O(1)
fn disarm_autodisarm(cur: &sched::Task) {
    if cur.altstack().flags & sas::SS_AUTODISARM != 0 {
        cur.set_altstack(sas::reset());
    }
}

/// Arch-neutral `rt_sigreturn` body: route to the per-arch restorer, store the
/// restored sigmask, re-arm the alternate stack from `uc_stack`, and return
/// the interrupted syscall's retval (becomes user rax/x0 after the dispatch
/// epilogue). Malformed frames force SIGSEGV.
/// # SAFETY: caller is the rt_sigreturn syscall dispatch on the running task's
/// per-task kernel stack; `regs` is that dispatch's live entry frame.
/// # C: O(1)
#[inline]
pub unsafe fn rt_sigreturn(regs: *mut UserRegs) -> i64 {
    #[cfg(target_arch = "x86_64")]
    {
        // SAFETY: caller's contract — `regs` is the live syscall entry frame.
        let Some((ptr, len, align)) = (unsafe { hal_x86_64::rt_sigreturn_frame_range(regs) }) else {
            return bad_rt_sigframe();
        };
        if crate::userbuf::validate_user_buf_readable(ptr, len, align).is_err() {
            return bad_rt_sigframe();
        }
    }
    #[cfg(target_arch = "aarch64")]
    let frame = regs;
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: rt_sigreturn dispatch tail; `frame` is the live saved SVC frame.
        let Some((ptr, len, align)) = (unsafe { hal_aarch64::rt_sigreturn_frame_range(frame) }) else {
            return bad_rt_sigframe();
        };
        if crate::userbuf::validate_user_buf_readable(ptr, len, align).is_err() {
            return bad_rt_sigframe();
        }
    }
    let cur = sched::live::current();
    #[cfg(target_arch = "x86_64")]
    // SAFETY: rt_sigreturn dispatch tail; hal owns the arch restore and fills
    // the task's own FPU save area, which no other CPU may touch while this
    // task runs.
    let restored = unsafe { with_fpu(cur, Fpu::Reload, |fpu| { let r = hal_x86_64::restore_signal_frame(regs, fpu);
        let dirty = matches!(r, Some((_, _, _, true))); (r, dirty) }) };
    #[cfg(target_arch = "aarch64")]
    // SAFETY: rt_sigreturn dispatch tail; `frame` is the live saved SVC frame.
    let restored = unsafe { with_fpu(cur, Fpu::Reload, |fpu| { let r = hal_aarch64::restore_signal_frame(frame, fpu);
        let dirty = matches!(r, Some((_, _, _, true))); (r, dirty) }) };
    match restored {
        Some((sigmask, ret, alt, _)) => {
            if let Some(c) = cur {
                c.set_current_blocked(sigmask);
                // SAFETY: `regs` is this rt_sigreturn's live entry frame.
                unsafe { restore_altstack(regs, c, alt); }
            }
            ret
        }
        None => sched::live::terminate_current_with_signal(sched::live::Signum::Sigsegv.as_u8()),
    }
}

/// Which end of the signal round trip is touching the FPU save area.
enum Fpu {
    /// Delivery: sync the LIVE hardware registers into the area, then let `f`
    /// read them out into the frame.
    Snapshot,
    /// `rt_sigreturn`: let `f` rebuild the area from the user's frame, then
    /// load it back into the hardware.
    Reload,
}

/// Run `f` over the current task's per-arch FPU/SIMD save area.
///
/// [`Fpu::Snapshot`] first syncs the live hardware registers into it — Linux
/// `copy_fpstate_to_sigframe` / `fpsimd_save_and_flush_current_state`. The
/// kernel is built soft-float (`07§3`), so between syscall entry and here the
/// user's FP registers are untouched in hardware while the buffer is stale
/// from the last context switch; without the sync the frame would carry
/// whatever the task's registers held when it was last descheduled.
///
/// [`Fpu::Reload`] loads the area back afterwards, and holds a
/// [`PreemptGuard`] across the pair — Linux's `fpregs_lock()`, which is
/// literally `preempt_disable()`. Without it a tick landing between "`f`
/// rebuilt the image" and "the image reached the registers" lets `switch`'s
/// `fpu_save` overwrite the rebuilt buffer with the HANDLER's live registers,
/// and the task resumes with the handler's SIMD state — the exact corruption
/// this whole path exists to prevent, in a ~10-instruction window. The
/// delivery side needs no guard: a `fpu_save` from a preempting switch writes
/// the same bytes (nothing has run that could change the user's registers),
/// and guarding it would put the frame write — which may legitimately fault
/// in a `MAP_GROWSDOWN` stack page — inside a non-preemptible section.
///
/// Task-less deliveries (the boot path before `init`) get an empty slice,
/// which each HAL answers with Linux's legal "no FPU context" frame.
/// # SAFETY: syscall dispatch tail on the running task's own kernel stack, so
/// this CPU is the sole accessor of that task's save area (`13§5`); the FPU
/// registers belong to the running task.
/// # C: O(n) in the save-area size
unsafe fn with_fpu<R>(cur: Option<&sched::Task>, mode: Fpu,
                      f: impl FnOnce(&mut [u8]) -> (R, bool)) -> R {
    let Some(c) = cur else { return f(&mut []).0 };
    // SAFETY: running task on this CPU; the `fpu_state` slot is single-mutator per `13§5`, and the HAL types' layout matches `ArchFpuBuf`'s 64-byte-aligned backing.
    let buf = unsafe { (*c.security.fpu_state.get()).as_mut_ptr() };
    if let Fpu::Snapshot = mode {
        let _g = sched::preempt::PreemptGuard::new();
        // SAFETY: same slot; the running task owns the live FPU registers, and this is exactly the sync `ptrace_fpu::snapshot_current` performs at a ptrace stop.
        unsafe {
            #[cfg(target_arch = "x86_64")]
            hal_x86_64::fpu_save(buf as *mut hal_x86_64::FpuStateX86_64);
            #[cfg(target_arch = "aarch64")]
            hal_aarch64::fpu_save(buf as *mut hal_aarch64::FpuStateAArch64);
        }
    }
    // SAFETY: `buf` is the base of a `sched::ARCH_FPU_SIZE` byte allocation owned by this task, and this CPU is its sole accessor for the duration of the dispatch tail.
    let slice = unsafe { core::slice::from_raw_parts_mut(buf, sched::ARCH_FPU_SIZE) };
    match mode {
        Fpu::Snapshot => f(slice).0,
        Fpu::Reload => {
            let _g = sched::preempt::PreemptGuard::new();
            let (r, reload) = f(slice);
            // Only when `f` says the buffer now holds a validated image. On a
            // rejected frame it may be half-written, and `xrstor64` #GPs on a
            // malformed header — Linux likewise reaches the hardware only
            // through its own validated path.
            if reload {
                // SAFETY: the image was just validated and written by the HAL restore; the guard above keeps `switch` from overwriting it before it reaches the registers.
                unsafe {
                    #[cfg(target_arch = "x86_64")]
                    hal_x86_64::fpu_restore(buf as *const hal_x86_64::FpuStateX86_64);
                    #[cfg(target_arch = "aarch64")]
                    hal_aarch64::fpu_restore(buf as *const hal_aarch64::FpuStateAArch64);
                }
            }
            r
        }
    }
}
/// Linux `restore_altstack`: re-apply the `uc_stack` the frame carried, which
/// is how an `SS_AUTODISARM` stack comes back after its handler returns.
/// Linux squashes every error but EFAULT here, so a nonsensical `uc_stack`
/// leaves the current one alone rather than killing the task.
/// # C: O(1)
/// # SAFETY: `regs` is the rt_sigreturn caller's live entry frame.
unsafe fn restore_altstack(regs: *mut UserRegs, cur: &sched::Task, alt: hal::AltStack) {
    let req = sas::AltStack { sp: alt.sp, size: alt.size, flags: alt.flags };
    // SAFETY: forwarded contract — `regs` is the live entry frame.
    let sp = unsafe { current_user_sp(regs) };
    if let Ok(Some(new)) = sas::apply(sp, cur.altstack(), req) {
        cur.set_altstack(new);
    }
}

#[inline]
fn bad_rt_sigframe() -> i64 {
    sched::live::terminate_current_with_signal(sched::live::Signum::Sigsegv.as_u8())
}
