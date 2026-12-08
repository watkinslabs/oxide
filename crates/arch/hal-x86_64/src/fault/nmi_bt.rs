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
    if !f.from_user() { emit_frames(f.rbp, f.rsp); }
    klog::write_primary_raw(b"\n"); klog::printk_nmi_exit();
}

/// Kernel frame-pointer chain under the interrupted frame: `[fp]` = caller fp,
/// `[fp+8]` = return address. Bounded to the interrupted stack's 16 KiB above
/// `rsp` so the walk never leaves the mapped kernel stack.
/// # C: O(frames)
fn emit_frames(mut fp: u64, rsp: u64) {
    const KERNEL_HALF: u64 = 0xffff_8000_0000_0000;
    const MAX_FRAMES: usize = 16;
    const STACK_SPAN: u64 = 16 * 1024;
    klog::write_primary_raw(b"\n[NMI-BT] trace=");
    for _ in 0..MAX_FRAMES {
        if fp < KERNEL_HALF || fp % 8 != 0 || fp < rsp || fp + 16 > rsp.saturating_add(STACK_SPAN) { break; }
        // SAFETY: fp is 8-aligned and lies within 16 KiB above the interrupted
        // kernel rsp, which is the live mapped stack of the interrupted context.
        let (next, ret) = unsafe { (core::ptr::read_volatile(fp as *const u64), core::ptr::read_volatile((fp + 8) as *const u64)) };
        klog::write_primary_hex_u64(ret); klog::write_primary_raw(b",");
        if next <= fp { break; }
        fp = next;
    }
}

