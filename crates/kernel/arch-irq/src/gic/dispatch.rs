use core::sync::atomic::{AtomicU64, Ordering};

use super::lpi::LPI_BASE;
use super::regs::SPURIOUS_INTID;
use crate::gic_platform::{iar_intid, GicVersion};


/// Per-CPU tick counter incremented by the timer-IRQ dispatcher.
#[cfg(target_arch = "aarch64")]
pub static TICK_COUNT: AtomicU64 = AtomicU64::new(0);

/// Last INTID acknowledged by the Rust dispatcher (debug aid).
#[cfg(target_arch = "aarch64")]
pub static LAST_INTID: core::sync::atomic::AtomicU32 =
    core::sync::atomic::AtomicU32::new(0);

/// Count of PL011 RX/RT IRQs (INTID 33) the dispatcher has handled.
#[cfg(target_arch = "aarch64")]
pub static UART_IRQ_FIRES: AtomicU64 = AtomicU64::new(0);

/// Acknowledge the highest-priority pending interrupt: `ICC_IAR1_EL1` on the
/// redistributor model, the banked `GICC_IAR` on the memory-mapped model.
/// Returns the raw value, which `eoi` must receive unchanged.
///
/// # SAFETY: pair with an in-progress IRQ at EL1.
/// # C: O(1)
#[cfg(all(target_arch = "aarch64", target_os = "oxide-kernel"))]
unsafe fn iar() -> u32 {
    // SAFETY: per fn contract; the memory-mapped interface is up when selected.
    if super::chip::is_v2() { return unsafe { super::v2::ack() }; }
    let v: u64;
    // SAFETY: ICC_IAR1_EL1 is a privileged sysreg legal at EL1; per fn contract.
    unsafe {
        core::arch::asm!(
            "mrs {v}, s3_0_c12_c12_0",
            v = out(reg) v,
            options(nomem, nostack, preserves_flags),
        );
    }
    v as u32
}

/// End-of-interrupt: `ICC_EOIR1_EL1` or the banked `GICC_EOIR`.
///
/// # SAFETY: must mirror a prior `iar()` with its raw value.
/// # C: O(1)
#[cfg(all(target_arch = "aarch64", target_os = "oxide-kernel"))]
unsafe fn eoi(raw: u32) {
    // SAFETY: per fn contract; the memory-mapped interface is up when selected.
    if super::chip::is_v2() { return unsafe { super::v2::eoi(raw) }; }
    // SAFETY: ICC_EOIR1_EL1 is privileged sysreg, legal at EL1; per fn contract.
    unsafe {
        core::arch::asm!(
            "msr s3_0_c12_c12_1, {v:x}",
            v = in(reg) raw as u64,
            options(nomem, nostack, preserves_flags),
        );
    }
}

/// Rust IRQ dispatcher invoked from `oxide_irq_vector_handler`.
/// Acknowledges, dispatches by INTID, then completes the interrupt.
///
/// # SAFETY: invoked only from the asm vector entry with IRQs masked.
/// # C: O(1)
/// # Ctx: IRQ
#[cfg(all(target_arch = "aarch64", target_os = "oxide-kernel"))]
#[no_mangle]
unsafe extern "C" fn oxide_arm_irq_dispatch() {
    // Linux `irq_enter`: hardirq-account the whole dispatcher. While the
    // HARDIRQ field is set, no `preempt_enable` pair inside any handler can
    // fire `schedule()` — so a context switch can never happen on the per-CPU
    // IRQ stack this dispatcher runs on. Dropped (`irq_exit`) before the
    // softirq drain below, exactly as Linux `irq_exit`→`invoke_softirq`.
    sched::preempt::irq_enter();
    // SAFETY: dispatcher runs inside an in-progress IRQ; GIC was mapped+enabled before any IRQ unmask.
    let raw = unsafe { iar() };
    let model = if super::chip::is_v2() { GicVersion::V2 } else { GicVersion::V3 };
    let acked = iar_intid(model, raw);
    LAST_INTID.store(acked.unwrap_or(SPURIOUS_INTID), Ordering::Relaxed);
    // INTIDs 1020..=1023 are special: nothing to handle, nothing to complete.
    if let Some(intid) = acked {
        TICK_COUNT.fetch_add(1, Ordering::Relaxed);
        // F39 + F56-08: count MSI deliveries via either the legacy
        // GICv2m SPI range or the GICv3 LPI range (≥ 8192).
        if crate::intid_is_v2m(intid) || intid >= LPI_BASE {
            crate::MSI_FIRES.fetch_add(1, Ordering::Relaxed);
            // /proc/interrupts per-CPU line count: SPI intid 32.. → device
            // line idx = intid-32 (LPIs ≥8192 exceed NLINES → skipped).
            crate::irqstat::hit_msi(intid);
            // Route only to the owning MSI handler. Unregistered device
            // interrupts are not converted into shared softirq guesses.
            match crate::msi_suspend::begin(intid) {
                crate::msi_suspend::Dispatch::Run(in_flight) => {
                    let _ = crate::invoke_arm_spi_handler(intid);
                    drop(in_flight);
                }
                crate::msi_suspend::Dispatch::Wake => power::pm_system_irq_wakeup(intid),
                crate::msi_suspend::Dispatch::Suspended
                | crate::msi_suspend::Dispatch::Absent => {}
            }
            let _ = crate::invoke_arm_spi_line_handler(intid);
        }
        // CNTV virtual timer INTID is 27 on QEMU virt. Reload TVAL
        // so the level-triggered line drops and re-arms for the next
        // period; otherwise the IRQ would re-fire immediately on
        // eret. Period is published by `arm_timer::timer_periodic`.
        if intid == crate::gicdef::CNTV_PPI { crate::irqstat::hit_timer(); }
        if intid == crate::gicdef::CNTV_PPI {
            let p = hal_aarch64::timer::period() as u64;
            if p != 0 {
                // SAFETY: CNTV_TVAL_EL0 is an unprivileged sysreg; writing it advances CVAL past the current count, deasserting the line.
                unsafe {
                    core::arch::asm!("msr cntv_tval_el0, {v:x}", v = in(reg) p, options(nomem, nostack, preserves_flags));
                }
            }
            // Per-CPU heartbeat + cross-CPU hard-lockup scan, every CPU's
            // virtual-timer tick (APs tick on INTID 27 too) — so a frozen
            // BSP is observed by an AP and vice-versa.
            sched::diag::percpu::tick();
        }
        if intid == 33 {
            let _ = crate::invoke_arm_irq_handler(intid);
            let _ = crate::invoke_arm_irq_line_handler(intid);
            UART_IRQ_FIRES.fetch_add(1, Ordering::Relaxed);
        }
        if intid != 27
            && intid != 33
            && !crate::intid_is_v2m(intid)
            && intid >= super::ids::PPI_BASE
            && intid < LPI_BASE
        {
            let _ = crate::invoke_arm_irq_handler(intid);
            let _ = crate::invoke_arm_irq_line_handler(intid);
        }
        // SAFETY: mirrors the acknowledge above with its raw value.
        unsafe { eoi(raw); }
        // Timer-hook work is BSP-only. APs arm their own CNTV (above,
        // per-CPU reload stays) and reach here too; they only resched.
        if intid == crate::gicdef::CNTV_PPI {
            // /proc/stat per-CPU cputime accounting runs on EVERY CPU when its
            // own CNTV timer fires (Linux per-CPU kcpustat). Was the timer
            // taken from EL0 (user)? SPSR_EL1 mode bits 3:0 == 0 (EL0t) = user.
            // SAFETY: SPSR_EL1 holds the interrupted PSTATE until eret; reading it in the IRQ handler returns that state.
            let from_user = unsafe {
                let spsr: u64;
                core::arch::asm!("mrs {}, spsr_el1", out(reg) spsr, options(nomem, nostack, preserves_flags));
                (spsr & 0xf) == 0
            };
            sched::cpustat::account_timer_irq(from_user);
            // Shared with the x86 dispatcher via `crate::tick` (Linux
            // `tick_do_timer_cpu`). This used to compare a LOGICAL cpu id
            // against `boot_cpu_id()`, which is the boot HARDWARE id — correct
            // only because the boot MPIDR happens to be 0 (`skizm.md` 3.2).
            if crate::tick::is_timekeeper() {
                // SAFETY: IRQ dispatcher context, IRQs masked.
                unsafe { crate::tick_poll(from_user); }
                // Global wall-timer queue: one CPU only.
                crate::deadline::service_wall_timers();
            }
            // Per-CPU, and BEFORE the re-arm: expired blocking waits are woken
            // here so the deadline programmed below is the next unserviced one.
            crate::deadline::service_wait_deadlines();
            // Per-CPU: arms THIS CPU's one-shot for its own running task. This
            // was inside the `is_bsp` block, so APs never programmed a deadline
            // and a task running on an AP got no one-shot at all.
            crate::deadline::rearm_local();
        }
        if intid == super::sgi::RESCHED_SGI {
            // Cross-CPU resched IPI: the wake list is consumed below on this
            // IRQ stack, then IRQ exit performs the requested switch.
            crate::irqstat::hit_resched();
            sched::preempt::set_need_resched();
        }
        if intid == super::sgi::CALL_FUNCTION_SGI {
            crate::call_fn::service();
        }
    }
    // Linux's target CPU activates its claimed ttwu list from the IPI path,
    // not from `finish_task_switch`.  This dispatcher owns the per-CPU IRQ
    // stack, so both an IPI wake and a local wake deferred by an IRQ handler
    // avoid extending the interrupted task's deepest switch stack.
    let _ = sched::live::ttwu::service_current_cpu();
    // Linux `irq_exit`: drop the hardirq field before returning to the
    // interrupted stack. The vector calls the softirq handoff only after that
    // return, so `call_on_irq_stack` starts from an empty hard-IRQ stack.
    // Runs on the spurious path too, so the hardirq count can never leak.
    sched::preempt::irq_exit();
    // The actual switch happens at IRQ exit via
    // `oxide_irq_exit_to_user` → the return-to-user work loop (one engine);
    // only requested it by setting need_resched above.
}

/// Invoke the softirq drain after the vector restored the interrupted stack.
/// `call_on_irq_stack` now starts at the hard-IRQ stack top instead of adding
/// NET_RX below the still-live hard-IRQ dispatcher frame.
///
/// # SAFETY: vector assembly calls only after EOI, `irq_exit`, and restoring
/// the interrupted frame stack; local IRQ state remains masked.
/// # C: O(pending softirqs)
/// # Ctx: IRQ-exit, interrupted stack
#[cfg(all(target_arch = "aarch64", target_os = "oxide-kernel"))]
#[no_mangle]
unsafe extern "C" fn oxide_arm_irq_after_dispatch() {
    // SAFETY: `oxide_arm_softirq_drain` neither sleeps nor returns through the
    // interrupted frame; the HAL trampoline preserves the caller stack/DAIF.
    unsafe { hal_aarch64::call_on_irq_stack(oxide_arm_softirq_drain); }
    crate::call_fn::finish_cpu_offline_tail();
}

/// Softirq drain (Linux `invoke_softirq` -> `do_softirq_own_stack`) on a fresh
/// per-CPU IRQ stack after the hard-IRQ dispatcher returned to the interrupted
/// stack.
///
/// Arm64 runs `__do_softirq` through a fresh IRQ-stack invocation. Draining on
/// the interrupted task stack instead charges the full NET_RX tree to a deep
/// syscall or fault frame; draining before the vector restores that stack adds
/// it below a still-live hard-IRQ frame. This callback is therefore entered
/// only through the post-dispatch trampoline.
///
/// The hazard that motivated moving it — the dispatcher spills `x19`, the frame
/// base the vector's `mov sp, x19` consumes, at the FIXED `irq_stack_top - 8`,
/// so a task parking here would resume on a foreign frame base — is closed in
/// `schedule()`: a request made on this shared stack is carried by
/// `TIF_NEED_RESCHED` to IRQ return, where the interrupted task stack is active.
///
/// # SAFETY: called only by the post-dispatch IRQ-stack trampoline, with IRQs
/// masked and after EOI was issued.
/// # C: O(pending softirqs)
/// # Ctx: IRQ-exit, on the per-CPU IRQ stack
unsafe extern "C" fn oxide_arm_softirq_drain() {
    if !softirq::pending() { return; }
    // Check re-entrancy BEFORE unmasking, not after. `do_softirq` already
    // refuses to re-enter (it holds `SOFTIRQ_OFFSET` for the whole drain), but
    // returning from *inside* the unmasked window means every nesting level
    // opens a fresh one: a timer whose period is shorter than the drain then
    // re-enters on each level and the frames accumulate. Measured on aarch64
    // `-smp 2` before this check: ~94 nested `oxide_irq_vector_handler` frames,
    // ~348 bytes each, consuming an entire 32 KiB task stack — and doubling
    // THREAD_SIZE simply doubled the count, the signature of a runaway rather
    // than of frames being too large.
    // `in_interrupt()`, NOT `in_atomic()`: the latter also reports "on the IRQ
    // stack", which is exactly where this drain is supposed to run, so using it
    // here makes the drain a permanent no-op — softirqs never run, block
    // completions never land, and a task busy-waiting on I/O spins forever.
    // Re-entrancy is what we are guarding, and `do_softirq`'s `SOFTIRQ_OFFSET`
    // is what reports it.
    if sched::preempt::in_interrupt() { return; }
    // Drain with IRQs MASKED. The callback owns the fresh IRQ stack, but the
    // packet path can still use most of its 16 KiB budget; unmasking would let
    // the periodic timer nest another full vector below it.
    //
    // Masking bounds IRQ-stack usage to max(dispatcher, drain) instead of their
    // sum times the nesting depth. Once the frame sizes come down to Linux's
    // scale this can unmask again for latency.
    // SAFETY: EOI was issued by the dispatcher; do_softirq's in_interrupt guard
    // blocks re-entry, and IRQs stay masked exactly as the vector entered.
    unsafe { sched::bh::do_softirq(); }
    // A softirq can itself defer a local wake after the hard-IRQ service
    // above.  Consume it before this fresh IRQ stack returns to the task.
    let _ = sched::live::ttwu::service_current_cpu();
}

/// Linux `irqentry_exit` — the arm64 half. Called by the IRQ vector handler
/// (and by the default/fault vector on a RESOLVED exception) after the
/// dispatcher returns, with the whole 288 B entry frame.
///
/// `user_mode(regs)` picks the arm: an EL0 return runs the return-to-user work
/// loop; an EL1 return preempts the interrupted kernel context when
/// `sched::preempt::irqentry_exit_preempts` admits it. Both arms preserve the
/// masked-IRQ return contract expected by the exception epilogue.
///
/// # SAFETY: invoked only from the exception-exit asm with IRQs masked, the
/// hardirq accounting already dropped, and SP back on the interrupted task's
/// own kernel stack; `regs` is that frame, restored by `oxide_irq_resume_user`
/// (or the fault vector's `kernel_exit`) after this returns.
/// # C: O(1) plus the work serviced
/// # Ctx: exception-exit
#[cfg(all(target_arch = "aarch64", target_os = "oxide-kernel"))]
#[no_mangle]
unsafe extern "C" fn oxide_irq_exit_to_user(regs: *mut hal_aarch64::SvcFrame) {
    // SAFETY: forwarded exception-exit contract.
    unsafe { irqentry_exit(regs, sched::preempt::EntryKind::Exception); }
}

/// The IRQ vector's [`oxide_irq_exit_to_user`]: identical, except that an EL1
/// return ends an interrupt and may therefore preempt.
/// # SAFETY: invoked only from the IRQ vector's exit asm; contract as above.
/// # C: O(1) plus the work serviced
/// # Ctx: exception-exit
#[cfg(all(target_arch = "aarch64", target_os = "oxide-kernel"))]
#[no_mangle]
unsafe extern "C" fn oxide_irq_exit_from_irq(regs: *mut hal_aarch64::SvcFrame) {
    // SAFETY: forwarded IRQ-exit contract.
    unsafe { irqentry_exit(regs, sched::preempt::EntryKind::Irq); }
}

/// Linux `irqentry_exit`, aarch64 half, for both exit symbols.
/// # SAFETY: `regs` is the live entry frame on the interrupted task's stack,
/// IRQs masked, hardirq accounting already dropped.
/// # C: O(1) plus the work serviced
#[cfg(all(target_arch = "aarch64", target_os = "oxide-kernel"))]
unsafe fn irqentry_exit(regs: *mut hal_aarch64::SvcFrame, kind: sched::preempt::EntryKind) {
    if regs.is_null() { return; }
    // SAFETY: the exception-exit asm passes SP, the live 288 B entry frame.
    let spsr = unsafe { (*regs).spsr_el1 };
    if !hal::uregs::aarch64::user_mode(spsr) {
        #[cfg(feature = "debug-watchdog")]
        // SAFETY: same checked, live interrupted frame; ELR_EL1 is the
        // kernel PC the exception-return path is about to resume.
        sched::diag::note_interrupted_kernel_pc(unsafe { (*regs).elr_el1 }, unsafe { (*regs).x18_x29[1] });
        // Linux `arm64_exit_to_kernel_mode` -> `irqentry_exit_to_kernel_mode_preempt`.
        let irqs_off = spsr & hal::uregs::aarch64::PSR_I_BIT != 0;
        // SAFETY: outer exception return on the interrupted task's stack,
        // IRQs masked, hardirq/softirq accounting already dropped.
        unsafe { sched::live::irqentry_exit_cond_resched::<hal_aarch64::ArmIrqGate>(kind, irqs_off); }
        return;
    }
    // Snapshot BEFORE the loop: the loop consumes `need_resched` when it
    // schedules, and the rseq abort below must fire exactly when the thread
    // lost the CPU inside EL0 code — not on every interrupt return, which
    // would abort critical sections that were never preempted.
    let preempted = sched::preempt::should_resched();
    // SAFETY: forwarded contract — `regs` is the live entry frame and the
    // registered loop is the one installed at boot.
    unsafe { sched::exit_to_user::hook::run(regs as *mut u8); }
    // A slice-extension grant consumed this preemption without switching the
    // task, so its rseq critical section remains valid.
    let slice_granted = sched::live::current().is_some_and(|t|
        t.security.rseq_slice_granted.load(Ordering::Acquire));
    // `MEMBARRIER_CMD_PRIVATE_EXPEDITED_RSEQ` owes an abort on every target
    // whether or not the barrier preempted it, and a slice grant does not
    // excuse it — the barrier's whole promise is that no critical section
    // straddles it. Read-and-clear unconditionally so the latch cannot leak
    // into an unrelated later return.
    let forced = sched::rseq::take_force_fixup();
    if forced || (preempted && !slice_granted) {
        // The thread just lost the CPU inside EL0 code. If it was inside a
        // declared rseq critical section, invalidate it and restart at
        // `abort_ip` BEFORE the eret resumes, so the commit never runs against
        // per-cpu state another thread mutated in the gap.
        // SAFETY: `regs` is the live entry frame; its `elr_el1` slot is the PC the eret consumes, and the frame outlives this call.
        unsafe { sched::rseq::rseq_preempt_return(&mut (*regs).elr_el1); }
    }
}
