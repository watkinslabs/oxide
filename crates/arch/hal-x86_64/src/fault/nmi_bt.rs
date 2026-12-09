// NMI backtrace for the cross-CPU stall detectors (`debug-watchdog`).

use crate::pt_regs::PtRegs;

/// NMI backtrace: dump this CPU's id + RIP/RSP/RFLAGS + GPRs. Called from
/// the vector-2 path on a backtrace poke; stored only, the tick prints it (the
/// UART lock may be held here). hal-x86_64 can't read the sched task (cycle),
/// so the cross-CPU detector prints the task; this adds the exact RIP.
/// # C: O(1)
pub(super) fn nmi_backtrace(f: &PtRegs) {
    use hal::CpuOps; klog::printk_nmi_enter();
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
    if !f.from_user() { emit_frames(b"\n[NMI-BT] trace=", f.rbp, f.rsp, NMI_FRAMES); }
    klog::write_primary_raw(b"\n"); klog::printk_nmi_exit();
}

/// NMI backtrace depth: enough to name the spinning call site.
const NMI_FRAMES: usize = 16;
/// Unrecoverable-fault call trace depth: an overflowed 16 KiB stack holds a
/// few hundred frames; the innermost show what nested.
const OOPS_FRAMES: usize = 128;

/// Call trace of an unrecoverable kernel-mode fault, printed before the CPU
/// halts, as `[FAULT] trace=<ret>,...` innermost first. # C: O(frames)
pub(super) fn oops_trace(f: &PtRegs) {
    if f.from_user() { return; }
    emit_frames(b"\n[FAULT] trace=", f.rbp, f.rsp, OOPS_FRAMES);
    klog::write_primary_raw(b"\n");
}

/// Kernel frame-pointer chain under the interrupted frame: `[fp]` = caller fp,
/// `[fp+8]` = return address. Every frame is checked against the known stack
/// it lies on before it is read (`stack_info::unwind`).
/// # C: O(frames)
fn emit_frames(prefix: &'static [u8], fp: u64, rsp: u64, max: usize) {
    use hal::CpuOps;
    let cpu = crate::X86CpuOps::current_cpu() as usize;
    let info_of = |a| super::stack_info::stack_info(cpu, a);
    klog::write_primary_raw(prefix);
    // SAFETY: `unwind` passes only addresses inside a known, mapped stack of
    // this CPU or the task-stack window, 8-aligned, so the load cannot fault.
    let read = |a: u64| unsafe { core::ptr::read_volatile(a as *const u64) };
    super::stack_info::unwind(super::stack_info::walk_start(rsp, fp, info_of), fp, max, info_of, read,
        |ret| { klog::write_primary_hex_u64(ret); klog::write_primary_raw(b","); });
}
