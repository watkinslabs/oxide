// CPU-exception fault handler per `22§4`.
//
// Module manifest:
//   stubs    — per-vector entry stubs + the regular/paranoid common paths.
//   paranoid — which vectors take the paranoid entry and their IST slots.
// This file is the manifest and public dispatch surface for x86_64
// exception handling.

pub mod paranoid;
mod stubs;
#[path = "fault_labels.rs"]
mod labels;

pub use stubs::vector_stub_addr;
use crate::pt_regs::PtRegs;

/// Optional fault handler. Default is `default_handler` which
/// returns `false` (= asm halts). Kernel installs a real handler
/// via `install_fault_handler` once VMM AddressSpace integration
/// is in. The returned `bool` is the recovery signal: `true` =
/// asm pops the frame and `iretq`s (CPU retries the faulting
/// instruction); `false` = asm halts forever.
pub type FaultHandler = fn(&PtRegs, u64) -> bool;

fn default_handler(_regs: &PtRegs, _cr2: u64) -> bool { false }

static FAULT_HANDLER: core::sync::atomic::AtomicPtr<()> =
    core::sync::atomic::AtomicPtr::new(default_handler as *const () as *mut ());

/// Kernel-installed hook that NAMES the kernel stack an address belongs to.
///
/// A guard-page hit reports `rsp` sitting on a slot boundary, and that alone
/// cannot say which stack overflowed: task stacks and the per-CPU interrupt
/// stack are slots of one allocator window. The reference classifies the
/// faulting address in its double-fault handler and prints the stack's name and
/// bounds; without it the same question has been answered by hand, from a
/// register dump, more than once.
///
/// Fills `(name, guard_lo, stack_lo, stack_hi)` and returns true when the
/// address is inside the window. Must not lock: it runs from the fault path.
#[derive(Copy, Clone)]
pub struct StackReport {
    pub name: &'static [u8],
    pub guard_lo: u64,
    pub stack_lo: u64,
    pub stack_hi: u64,
    /// Most-repeated code address on the dead stack, and how often. A stack
    /// consumed by one site repeating is unbounded nesting, not a deep chain —
    /// the two need opposite fixes, and a static depth walk cannot tell them
    /// apart because it measures a single pass.
    pub repeat_site: u64,
    pub repeat_count: u32,
}

impl StackReport {
    /// # C: O(1)
    pub const fn empty() -> Self {
        Self { name: b"", guard_lo: 0, stack_lo: 0, stack_hi: 0, repeat_site: 0, repeat_count: 0 }
    }
}

pub type StackNameHook = fn(va: u64, out: &mut StackReport) -> bool;

fn default_stack_name_hook(_va: u64, _o: &mut StackReport) -> bool { false }

static STACK_NAME_HOOK: core::sync::atomic::AtomicPtr<()> =
    core::sync::atomic::AtomicPtr::new(default_stack_name_hook as *const () as *mut ());

/// Install the stack-naming hook.
/// # SAFETY: caller guarantees `h` lives for the rest of the kernel's lifetime.
/// # C: O(1)
pub unsafe fn install_stack_name_hook(h: StackNameHook) {
    STACK_NAME_HOOK.store(h as *const () as *mut (), core::sync::atomic::Ordering::Release);
}

#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
fn current_stack_name_hook() -> StackNameHook {
    let p = STACK_NAME_HOOK.load(core::sync::atomic::Ordering::Acquire);
    // SAFETY: only ever written by install_stack_name_hook with a valid StackNameHook, or the default initialiser.
    unsafe { core::mem::transmute::<*mut (), StackNameHook>(p) }
}

/// Kernel-installed hook invoked from `oxide_fault_print_rust` BEFORE
/// the generic FaultHandler chain when the trap originates in user
/// mode (CS RPL == 3) and the vector is software-debug related.
/// Receives a mutable frame so the hook can clear RFLAGS.TF after a
/// PTRACE_SINGLESTEP #DB. Returns true if it consumed the trap and
/// the asm should `iretq` back to user (with the mutated frame).
pub type UserTrapHook = fn(regs: &mut PtRegs) -> bool;

fn default_user_trap_hook(_r: &mut PtRegs) -> bool { false }

static USER_TRAP_HOOK: core::sync::atomic::AtomicPtr<()> =
    core::sync::atomic::AtomicPtr::new(default_user_trap_hook as *const () as *mut ());

/// Install the user-trap hook (PTRACE_SINGLESTEP #DB delivery, etc.).
/// Returns the previous one so callers can compose / restore.
/// # SAFETY: caller guarantees `h` lives for the rest of the kernel's
/// lifetime; single-CPU pre-init context.
/// # C: O(1)
pub unsafe fn install_user_trap_hook(h: UserTrapHook) -> UserTrapHook {
    let new = h as *const () as *mut ();
    let prev = USER_TRAP_HOOK.swap(new, core::sync::atomic::Ordering::AcqRel);
    // SAFETY: `prev` was installed via this same fn (or default initialiser) which only writes valid `UserTrapHook` values; transmute is sound under that single-writer invariant.
    unsafe { core::mem::transmute::<*mut (), UserTrapHook>(prev) }
}

// Sole caller is `oxide_fault_print_rust`, which only exists on the kernel target.
#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
fn current_user_trap_hook() -> UserTrapHook {
    let p = USER_TRAP_HOOK.load(core::sync::atomic::Ordering::Acquire);
    // SAFETY: non-null by initialisation; written only via install_user_trap_hook with valid values.
    unsafe { core::mem::transmute::<*mut (), UserTrapHook>(p) }
}

/// Install a kernel-side fault handler. Returns the previous one
/// so callers can compose / restore.
/// # SAFETY: caller must guarantee `h` lives for the rest of the
/// kernel's lifetime; single-CPU pre-init context (no concurrent
/// faults during the swap).
/// # C: O(1)
pub unsafe fn install_fault_handler(h: FaultHandler) -> FaultHandler {
    let new = h as *const () as *mut ();
    let prev = FAULT_HANDLER.swap(new, core::sync::atomic::Ordering::AcqRel);
    // SAFETY: `prev` was installed via this same fn (or the default
    // initialiser) which only writes valid `FaultHandler` values;
    // the transmute is sound under that single-writer invariant.
    unsafe { core::mem::transmute::<*mut (), FaultHandler>(prev) }
}

#[cfg(any(test, all(target_arch = "x86_64", target_os = "oxide-kernel")))]
fn dispatch(regs: &PtRegs, cr2: u64) -> bool {
    let p = FAULT_HANDLER.load(core::sync::atomic::Ordering::Acquire);
    // SAFETY: non-null by initialisation; written only by `install_fault_handler` with valid `FaultHandler` values.
    let handler = unsafe { core::mem::transmute::<*mut (), FaultHandler>(p) };
    handler(regs, cr2)
}

/// NMI backtrace: dump this CPU's id + RIP/RSP/RFLAGS + GPRs. Called from
/// the vector-2 path on a cross-CPU backtrace poke. Print-only (caller
/// resumes). hal-x86_64 can't read the sched task (would be a dep cycle),
/// so the cross-CPU detector prints the task; this adds the exact RIP.
/// # C: O(1)
#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel", feature = "debug-watchdog"))]
fn nmi_backtrace(f: &PtRegs) {
    use hal::CpuOps;
    klog::write_primary_raw(b"[NMI-BT] cpu=");
    klog::write_primary_hex_u64(crate::X86CpuOps::current_cpu() as u64);
    klog::write_primary_raw(b" rip=");
    klog::write_primary_hex_u64(f.rip);
    klog::write_primary_raw(b" rsp=");
    klog::write_primary_hex_u64(f.rsp);
    klog::write_primary_raw(b" rflags=");
    klog::write_primary_hex_u64(f.rflags);
    klog::write_primary_raw(b" cs=");
    klog::write_primary_hex_u64(f.cs);
    klog::write_primary_raw(b"\n[NMI-BT] rbp="); klog::write_primary_hex_u64(f.rbp);
    klog::write_primary_raw(b" rbx=");           klog::write_primary_hex_u64(f.rbx);
    klog::write_primary_raw(b" r12=");           klog::write_primary_hex_u64(f.r12);
    klog::write_primary_raw(b" r13=");           klog::write_primary_hex_u64(f.r13);
    klog::write_primary_raw(b" r14=");           klog::write_primary_hex_u64(f.r14);
    klog::write_primary_raw(b" r15=");           klog::write_primary_hex_u64(f.r15);
    // When the poke lands with the CPU already in the kernel, the interrupted
    // RIP only ever names the syscall entry path — true of any task that is
    // spinning on a syscall, which is exactly the case worth diagnosing. The
    // frame the entry saved is this CPU's, at a fixed offset below its armed
    // syscall stack top, and it carries the USER instruction pointer: the
    // address of the `syscall` in the loop, which is what names the caller.
    if !f.from_user() {
        let regs = crate::current_pt_regs();
        if !regs.is_null() {
            // SAFETY: nmi_backtrace runs on the CPU whose per-CPU syscall
            // stack top this frame is derived from, and the interrupted task
            // owns that stack until it returns to user mode.
            let u = unsafe { &*regs };
            if u.from_user() {
                klog::write_primary_raw(b"\n[NMI-BT] user rip="); klog::write_primary_hex_u64(u.rip);
                klog::write_primary_raw(b" rsp=");                klog::write_primary_hex_u64(u.rsp);
                klog::write_primary_raw(b" nr=");                 klog::write_primary_hex_u64(u.rax);
            }
        }
    }
    klog::write_primary_raw(b"\n");
}

/// Snapshot the page-fault linear address while entry still masks IRQs.
/// # C: O(1)
/// # Ctx: synchronous x86 page-fault entry
#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
#[no_mangle]
pub extern "C" fn oxide_fault_capture_cr2() -> u64 {
    let value: u64;
    // SAFETY: x86 #PF entry invokes this with maskable IRQs disabled; CR2 is a privileged read.
    unsafe {
        core::arch::asm!("mov {}, cr2", out(reg) value, options(nomem, nostack, preserves_flags));
    }
    value
}

/// Rust side of the fault handler. Entry assembly passes its saved frame and
/// a CR2 snapshot before it permits nested interrupts.
/// # SAFETY: entry assembly passes a valid `PtRegs` and its pre-IRQ CR2 snapshot.
/// # C: O(constant)
/// # Ctx: synchronous exception; process page faults inherit IRQs enabled
#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
#[no_mangle]
unsafe extern "C" fn oxide_fault_print_rust(regs: *mut PtRegs, cr2: u64) -> bool {
    // SAFETY: stub-built PtRegs on the kernel stack, valid for read+write.
    let f = unsafe { &mut *regs };
    #[cfg(feature = "debug-faultdiag")]
    if f.from_user() && f.rip >= 0x180000000 && f.rip < 0x180100000 {
        klog::write_primary_raw(b"[WINDOWS-PE-FAULT-FRAME] rip=");
        klog::write_primary_hex_u64(f.rip);
        klog::write_primary_raw(b" cr2=");
        klog::write_primary_hex_u64(cr2);
        klog::write_primary_raw(b" rcx=");
        klog::write_primary_hex_u64(f.rcx);
        klog::write_primary_raw(b" rdx=");
        klog::write_primary_hex_u64(f.rdx);
        klog::write_primary_raw(b" rsp=");
        klog::write_primary_hex_u64(f.rsp);
        klog::write_primary_raw(b"\n");
    }
    // NMI (vector 2): cross-CPU backtrace poke from the hard-lockup
    // detector / sysrq. NMI is delivered through IF=0, so this lands even
    // on a CPU spinning in a spinlock deadlock with interrupts masked.
    // Print this CPU's RIP/regs then RESUME (return true → iretq): a poke
    // at a CPU that wasn't actually wedged must be non-destructive.
    if f.vector == crate::PT_REGS_VECTOR_NMI {
        #[cfg(feature = "debug-watchdog")]
        nmi_backtrace(f);
        return true;
    }
    // Kalloc corruption hunt (`debug-hw-watchpoint`): a KERNEL-mode #DB
    // (vector 1, CPL=0) with a DR0..DR3 data-watchpoint status bit set is a
    // write into a currently-armed just-freed HoleHdr. Print the writer's
    // rip + which watched word it hit, clear the consumed DR6 status, then
    // RESUME (return true → iretq): the goal is to catch the writer and keep
    // booting, not to halt. Runs before the generic handler chain so no
    // fault-handler install can shadow it (mirrors the vec==2 NMI inline).
    #[cfg(feature = "debug-hw-watchpoint")]
    if f.vector == 1 && (f.cs & 3) == 0 {
        // SAFETY: DR6/DR0/DR1 reads are privileged, legal at CPL=0; in fault
        // dispatch with IRQs masked, this CPU is the sole debug-reg reader.
        let dr6 = unsafe { crate::read_clear_dr6() };
        // SAFETY: DR0/DR1 reads are privileged, legal at CPL=0; the values are
        // only formatted into the trace, so a concurrent re-arm cannot be unsound.
        let (dr0, dr1) = unsafe { crate::read_dr0_dr1() };
        // DR6 bits 0-3 (B0-B3) name which watchpoint matched.
        if dr6 & 0b1111 != 0 {
            klog::write_primary_raw(b"[HWWP] freed-block WRITE rip=");
            klog::write_primary_hex_u64(f.rip);
            klog::write_primary_raw(b" dr6=");
            klog::write_primary_hex_u64(dr6);
            if dr6 & 0b0001 != 0 {
                klog::write_primary_raw(b" hit=size@");
                klog::write_primary_hex_u64(dr0);
            }
            if dr6 & 0b0010 != 0 {
                klog::write_primary_raw(b" hit=next@");
                klog::write_primary_hex_u64(dr1);
            }
            klog::write_primary_raw(b"\n");
            return true;
        }
    }
    // Early-handle user-mode software-debug traps (#DB, #BP) via the
    // installed UserTrapHook. The hook consumes the trap (returns true)
    // and may mutate the frame (clear RFLAGS.TF) before iretq resumes
    // the user task.
    if (f.cs & 3) == 3 && (f.vector == 1 || f.vector == 3) {
        if (current_user_trap_hook())(f) {
            return true;
        }
    }
    // Runaway guard, BEFORE the resolver is consulted. A fault already in
    // flight at this address on this kernel stack cannot be resolved by running
    // the same resolver again; doing so is what walked the stack down into its
    // guard page. Report and halt instead, with nothing but raw register values
    // — the resolver, the stack-name hook and the diagnostic dumps below all
    // touch memory, and the state that produced a runaway is the last state to
    // trust with that.
    // KERNEL-mode only. A user-mode fault carries the USER stack pointer, which
    // says nothing about kernel nesting, and cannot run away this way: it is
    // either resolved or turned into a signal, and either answer returns to
    // userspace rather than re-entering the dispatcher one frame deeper.
    let guard = (!f.from_user()).then(|| hal::fault_reentry::enter(
        fault_cpu, fault_key(f.vector, f.rip, cr2), f.rsp,
    ));
    if matches!(guard, Some(Err(_))) {
        // Same emit gate as the oops printer below: `debug-watchdog` is
        // default-on via the boot crates, so every shipped build carries this
        // line and a healthy boot emits none of it.
        #[cfg(any(feature = "debug-irq", feature = "debug-watchdog"))]
        {
            klog::write_primary_raw(b"[FAULT] BUG: runaway fault, same address re-entered on this stack - halting. vec=");
            klog::write_primary_hex_u64(f.vector);
            klog::write_primary_raw(b" rip=");
            klog::write_primary_hex_u64(f.rip);
            klog::write_primary_raw(b" cr2=");
            klog::write_primary_hex_u64(cr2);
            klog::write_primary_raw(b" rsp=");
            klog::write_primary_hex_u64(f.rsp);
            klog::write_primary_raw(b"\n");
        }
        return false;
    }

    // Consult the registered handler first. A resolved fault (e.g.
    // demand-page) is normal kernel operation per `11§5` — silent in
    // production, no log line. Only log loudly when we're about to
    // halt (handler returned false → unrecoverable).
    let mut handled = dispatch(f, cr2);
    if !handled && (f.cs & 3) == 0 && fixup_eligible(f.vector, cr2) {
        if let Some(fixup) = crate::exception_table::lookup(f.rip) {
            f.rip = fixup;
            handled = true;
        }
    }
    if !handled {
        // Default-ON oops: an unrecoverable fault must never halt the CPU
        // silently (that reads as a mysterious freeze). Gated under
        // debug-watchdog (default-on via the boot crates) OR debug-irq, so
        // every build prints vec/rip/cr2/GPRs before halting — zero bytes
        // on a healthy boot since this only runs when handled==false.
        #[cfg(any(feature = "debug-irq", feature = "debug-watchdog"))]
        {
            klog::write_primary_raw(b"[FAULT] vec=");
            klog::write_primary_hex_u64(f.vector);
            klog::write_primary_raw(b" (");
            klog::write_primary_raw(labels::vector_label(f.vector));
            klog::write_primary_raw(b") err=");
            klog::write_primary_hex_u64(f.error);
            klog::write_primary_raw(b" rip=");
            klog::write_primary_hex_u64(f.rip);
            klog::write_primary_raw(b" rflags=");
            klog::write_primary_hex_u64(f.rflags);
            if f.vector == 14 || f.vector == 8 {
                // #DF too: the page fault that escalated set CR2, and on a
                // guard-page hit that address IS the overflow. The reference
                // reads it in its double-fault handler for exactly this.
                klog::write_primary_raw(b" cr2=");
                klog::write_primary_hex_u64(cr2);
                if f.vector == 14 {
                    klog::write_primary_raw(b" pf=");
                    klog::write_primary_raw(labels::decode_pfec(f.error));
                }
            }
            klog::write_primary_raw(b"\n");
            // Name the stack. `rsp` first — on a guard-page hit it sits on the
            // slot boundary and is the reliable witness; CR2 is the byte that
            // was touched and can be below the guard page on a large frame.
            {
                let mut o = StackReport::empty();
                let hook = current_stack_name_hook();
                let hit = if hook(f.rsp, &mut o) { true }
                          else { (f.vector == 14 || f.vector == 8) && hook(cr2, &mut o) };
                if hit {
                    klog::write_primary_raw(b"[FAULT] BUG: ");
                    klog::write_primary_raw(o.name);
                    klog::write_primary_raw(b" stack guard page was hit (stack is ");
                    klog::write_primary_hex_u64(o.stack_lo);
                    klog::write_primary_raw(b"..");
                    klog::write_primary_hex_u64(o.stack_hi);
                    klog::write_primary_raw(b", guard ");
                    klog::write_primary_hex_u64(o.guard_lo);
                    klog::write_primary_raw(b", rsp=");
                    klog::write_primary_hex_u64(f.rsp);
                    klog::write_primary_raw(b", headroom=");
                    klog::write_primary_dec_u64(if f.rsp >= o.stack_lo && f.rsp <= o.stack_hi
                                        { f.rsp - o.stack_lo } else { 0 });
                    klog::write_primary_raw(b")\n");
                    // What filled it. One site repeating is unbounded nesting;
                    // many distinct sites is a genuinely deep chain.
                    klog::write_primary_raw(b"[FAULT] BUG: deepest repeated site ");
                    klog::write_primary_hex_u64(o.repeat_site);
                    klog::write_primary_raw(b" x");
                    klog::write_primary_dec_u64(o.repeat_count as u64);
                    klog::write_primary_raw(b"\n");
                }
            }
            // B45: full GPR dump when we're about to halt. Helps name
            // the bad register on a kernel-mode trip without needing
            // to re-attach gdb. User-mode trips also get this dump
            // before the SIGSEGV terminator (which logs its own line).
            {
                let g = &*f;
                klog::write_primary_raw(b"[FAULT] rax=");  klog::write_primary_hex_u64(g.rax);
                klog::write_primary_raw(b" rbx=");          klog::write_primary_hex_u64(g.rbx);
                klog::write_primary_raw(b" rcx=");          klog::write_primary_hex_u64(g.rcx);
                klog::write_primary_raw(b" rdx=");          klog::write_primary_hex_u64(g.rdx);
                klog::write_primary_raw(b"\n[FAULT] rsi="); klog::write_primary_hex_u64(g.rsi);
                klog::write_primary_raw(b" rdi=");          klog::write_primary_hex_u64(g.rdi);
                klog::write_primary_raw(b" rbp=");          klog::write_primary_hex_u64(g.rbp);
                klog::write_primary_raw(b" rsp=");          klog::write_primary_hex_u64(f.rsp);
                klog::write_primary_raw(b"\n[FAULT] r8=");  klog::write_primary_hex_u64(g.r8);
                klog::write_primary_raw(b" r9=");           klog::write_primary_hex_u64(g.r9);
                klog::write_primary_raw(b" r10=");          klog::write_primary_hex_u64(g.r10);
                klog::write_primary_raw(b" r11=");          klog::write_primary_hex_u64(g.r11);
                klog::write_primary_raw(b"\n[FAULT] r12="); klog::write_primary_hex_u64(g.r12);
                klog::write_primary_raw(b" r13=");          klog::write_primary_hex_u64(g.r13);
                klog::write_primary_raw(b" r14=");          klog::write_primary_hex_u64(g.r14);
                klog::write_primary_raw(b" r15=");          klog::write_primary_hex_u64(g.r15);
                klog::write_primary_raw(b"\n");
                // debug-heappoison: if any GPR points into a still-quarantined
                // (freed+poisoned) block, this fault is a use-after-free. The
                // block size names the victim type (ArcInner<File>/<Task>/dentry
                // …). No-op (returns None) unless kalloc's poison feature is on.
                let cands: [(&[u8], u64); 15] = [
                    (b"rax", g.rax), (b"rbx", g.rbx), (b"rcx", g.rcx), (b"rdx", g.rdx),
                    (b"rsi", g.rsi), (b"rdi", g.rdi), (b"rbp", g.rbp), (b"r8", g.r8),
                    (b"r9", g.r9), (b"r10", g.r10), (b"r11", g.r11), (b"r12", g.r12),
                    (b"r13", g.r13), (b"r14", g.r14), (b"r15", g.r15),
                ];
                for (name, v) in cands.iter() {
                    if let Some((base, size, free_ip)) = kalloc::uaf_lookup(*v) {
                        klog::write_primary_raw(b"[UAF] reg="); klog::write_primary_raw(name);
                        klog::write_primary_raw(b" ptr="); klog::write_primary_hex_u64(*v);
                        klog::write_primary_raw(b" IN FREED block base="); klog::write_primary_hex_u64(base);
                        klog::write_primary_raw(b" size="); klog::write_primary_dec_u64(size as u64);
                        klog::write_primary_raw(b" free_ip=");
                        if free_ip == kalloc::UAF_FREE_IP_UNKNOWN { klog::write_primary_raw(b"unknown"); }
                        else { klog::write_primary_raw(b"0x"); klog::write_primary_hex_u64(free_ip); }
                        klog::write_primary_raw(b"\n");
                    }
                }
                // B1347: the offset-0/8 corruptor also manifests as a fault on a
                // LIVE structure (xrstor #GP on a scribbled XSAVE header, #PF on a
                // scribbled pointer) BEFORE a kalloc op catches it. Dump the recent
                // kalloc-op ring + current IRQ seq so a hard IRQ in the write window
                // is visible on the fault path too (no-op unless dealloc-diag+armed).
                kalloc::dump_corruption_diag();
            }
        }
        #[cfg(not(any(feature = "debug-irq", feature = "debug-watchdog")))]
        { let _ = f; }
        // `oops=panic`: escalate an unrecoverable fault to a full panic, so
        // the panic path's reporting and the `panic=` restart apply. Without
        // it this CPU simply halts, which on a machine that then sits there
        // is indistinguishable from a wedge.
        if klog::oops::panic_on_oops() { klog::oops::escalate_oops(); }
    }
    handled
}

/// Which CPU's runaway records this fault belongs to. The initial APIC id is
/// read straight from the CPU, so the guard works before any per-CPU kernel
/// structure is up — a fault during early boot is exactly when it must.
/// # C: O(1)
#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
pub(crate) fn fault_cpu() -> usize { crate::cpuid::initial_apic_id() as usize }

/// What makes two faults "the same" for the runaway guard: a #PF repeats on its
/// faulting ADDRESS, everything else on the instruction that raised it.
/// # C: O(1)
pub fn fault_key(vector: u64, rip: u64, cr2: u64) -> u64 {
    if vector == VEC_PF { cr2 } else { rip }
}

/// Intel-SDM vector numbers the exception-table fixup path names.
pub const VEC_GP: u64 = 13;
pub const VEC_PF: u64 = 14;

/// May a kernel-mode fault at this vector be resolved by an
/// `__ex_table` fixup?
///
/// #PF is the uaccess case, and it stays restricted to a user-range `cr2`:
/// a kernel-address page fault inside a `rep movsb` is a kernel bug, not a
/// user pointer that went bad, and silently jumping to the fixup would hide
/// it.
///
/// #GP is the MSR case — the `rdmsr`/`wrmsr` of a register the CPU does not
/// implement raises #GP with no `cr2` to bound. Without this arm, probing a
/// model-specific register a hypervisor omits is unrecoverable: the CPU halts
/// in the oops printer instead of taking the recorded fixup, which is why the
/// capability probes that need it cannot be written at all.
/// # C: O(1)
pub fn fixup_eligible(vector: u64, cr2: u64) -> bool {
    match vector {
        VEC_PF => cr2 < hal::USER_VA_END,
        VEC_GP => true,
        _ => false,
    }
}

#[cfg(test)]
mod entry_tests {
    use super::*;
    extern crate std;

    #[test]
    fn nested_dispatch_and_worker_handoff_keep_the_original_trap_registers() {
        fn resolve(regs: &PtRegs, address: u64) -> bool {
            assert_eq!(regs.rcx, address);
            if regs.vector == 14 {
                let nested = PtRegs { rcx: address + 1, vector: 13, ..PtRegs::default() };
                // Resume the outer work on a distinct worker while a different
                // frame from the same task is dispatched on the original one.
                std::thread::scope(|scope| {
                    let resume = scope.spawn(|| assert_eq!(regs.rsp, 0x1234));
                    assert!(dispatch(&nested, address + 1));
                    resume.join().unwrap();
                });
                assert_eq!(regs.rcx, address);
            }
            true
        }
        let outer = PtRegs { rcx: 0x56, rsp: 0x1234, vector: 14, ..PtRegs::default() };
        // SAFETY: only this hosted test installs a handler, both functions are static.
        let previous = unsafe { install_fault_handler(resolve) };
        assert!(dispatch(&outer, 0x56));
        // SAFETY: every invocation completed and the saved handler is static.
        unsafe { install_fault_handler(previous); }
    }

    #[test]
    fn page_fault_entry_snapshots_cr2_before_interrupt_enable() {
        let asm = include_str!("fault/stubs.rs");
        let capture = asm.find("call oxide_fault_capture_cr2").unwrap();
        let forward = capture + asm[capture..].find("mov  rsi, rax").unwrap();
        let sti = forward + asm[forward..].find("    sti").unwrap();
        let dispatch = sti + asm[sti..].find("call oxide_fault_print_rust").unwrap();
        assert!(capture < forward && forward < sti && sti < dispatch);
    }

}
