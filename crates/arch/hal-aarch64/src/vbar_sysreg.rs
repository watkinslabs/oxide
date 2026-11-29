#[cfg(all(target_arch = "aarch64", target_os = "oxide-kernel"))]
use super::SvcFrame;

// EC and ISS decode for trapped EL0 system instructions.

#[cfg(any(test, all(target_arch = "aarch64", target_os = "oxide-kernel")))]
const AARCH64_INSN_BYTES: u64 = 4;
#[cfg(any(test, all(target_arch = "aarch64", target_os = "oxide-kernel")))]
const ESR_EC_SHIFT: u64 = 26;
#[cfg(any(test, all(target_arch = "aarch64", target_os = "oxide-kernel")))]
const ESR_EC_MASK: u64 = 0x3f;
#[cfg(any(test, all(target_arch = "aarch64", target_os = "oxide-kernel")))]
const ESR_EC_SYSREG_TRAP: u64 = 0x18;
#[cfg(any(test, all(target_arch = "aarch64", target_os = "oxide-kernel")))]
const SYSREG_ISS_DIR_READ: u64 = 1;
#[cfg(any(test, all(target_arch = "aarch64", target_os = "oxide-kernel")))]
const SYSREG_ISS_DIR_SHIFT: u64 = 0;
#[cfg(any(test, all(target_arch = "aarch64", target_os = "oxide-kernel")))]
const SYSREG_ISS_RT_SHIFT: u64 = 5;
#[cfg(any(test, all(target_arch = "aarch64", target_os = "oxide-kernel")))]
const SYSREG_ISS_RT_MASK: u64 = 0x1f;
#[cfg(any(test, all(target_arch = "aarch64", target_os = "oxide-kernel")))]
const SYSREG_ISS_CRN_SHIFT: u64 = 10;
#[cfg(any(test, all(target_arch = "aarch64", target_os = "oxide-kernel")))]
const SYSREG_ISS_CRM_SHIFT: u64 = 1;
#[cfg(any(test, all(target_arch = "aarch64", target_os = "oxide-kernel")))]
const SYSREG_ISS_OP1_SHIFT: u64 = 14;
#[cfg(any(test, all(target_arch = "aarch64", target_os = "oxide-kernel")))]
const SYSREG_ISS_OP2_SHIFT: u64 = 17;
#[cfg(any(test, all(target_arch = "aarch64", target_os = "oxide-kernel")))]
const SYSREG_ISS_OP0_SHIFT: u64 = 20;
#[cfg(any(test, all(target_arch = "aarch64", target_os = "oxide-kernel")))]
const SYSREG_OP0_MASK: u64 = 0x3;
#[cfg(any(test, all(target_arch = "aarch64", target_os = "oxide-kernel")))]
const SYSREG_OP_MASK: u64 = 0x7;
#[cfg(any(test, all(target_arch = "aarch64", target_os = "oxide-kernel")))]
const SYSREG_CR_MASK: u64 = 0xf;


#[cfg(any(test, all(target_arch = "aarch64", target_os = "oxide-kernel")))]
#[derive(Clone, Copy, Eq, PartialEq)]
struct SysReg {
    op0: u64,
    op1: u64,
    crn: u64,
    crm: u64,
    op2: u64,
}

// Only the handler reads CNTFRQ_EL0; the test below decodes CNTVCT_EL0.
#[cfg(all(target_arch = "aarch64", target_os = "oxide-kernel"))]
const SYSREG_CNTFRQ_EL0: SysReg = SysReg { op0: 3, op1: 3, crn: 14, crm: 0, op2: 0 };
/// `CTR_EL0`, the cache-type register Linux exposes through its trap hook.
#[cfg(any(test, all(target_arch = "aarch64", target_os = "oxide-kernel")))]
const SYSREG_CTR_EL0: SysReg = SysReg { op0: 3, op1: 3, crn: 0, crm: 0, op2: 1 };
#[cfg(any(test, all(target_arch = "aarch64", target_os = "oxide-kernel")))]
const SYSREG_CNTVCT_EL0: SysReg = SysReg { op0: 3, op1: 3, crn: 14, crm: 0, op2: 2 };

// Also emulated for EL0: `CNTPCT_EL0`. Denying counter access clears BOTH
// EL0PCTEN and EL0VCTEN, so a task under `prctl(PR_TSC_SIGSEGV)` traps here on
// the physical counter too; emulating that one while refusing the virtual one
// would leave the trap trivially side-steppable.
#[cfg(any(test, all(target_arch = "aarch64", target_os = "oxide-kernel")))]
const SYSREG_CNTPCT_EL0: SysReg = SysReg { op0: 3, op1: 3, crn: 14, crm: 0, op2: 1 };

#[cfg(all(target_arch = "aarch64", target_os = "oxide-kernel"))]
extern "C" {
    fn oxide_arm_undef_handler(frame_ptr: *mut u8) -> u64;
    fn oxide_arm_user_cache_maint(op: crate::user_cache::UserCacheOp, address: u64) -> bool;
    /// Non-zero when the current task ran `prctl(PR_SET_TSC, PR_TSC_SIGSEGV)`.
    /// The task-state owner lives above this crate, so the counter-read
    /// emulator asks by upcall rather than reaching into the scheduler.
    fn oxide_arm_counter_read_denied() -> u64;
    /// Deliver SIGSEGV to the current task for a denied counter read
    /// (Linux `cntvct_read_handler`'s `force_sig(SIGSEGV)` arm). Returns the
    /// saved user x0, like the undef handler.
    fn oxide_arm_counter_read_sigsegv(frame_ptr: *mut u8) -> u64;
}

#[cfg(any(test, all(target_arch = "aarch64", target_os = "oxide-kernel")))]
fn sysreg_ec(esr: u64) -> u64 {
    (esr >> ESR_EC_SHIFT) & ESR_EC_MASK
}

#[cfg(any(test, all(target_arch = "aarch64", target_os = "oxide-kernel")))]
fn sysreg_iss_reg(esr: u64) -> SysReg {
    SysReg {
        op0: (esr >> SYSREG_ISS_OP0_SHIFT) & SYSREG_OP0_MASK,
        op1: (esr >> SYSREG_ISS_OP1_SHIFT) & SYSREG_OP_MASK,
        crn: (esr >> SYSREG_ISS_CRN_SHIFT) & SYSREG_CR_MASK,
        crm: (esr >> SYSREG_ISS_CRM_SHIFT) & SYSREG_CR_MASK,
        op2: (esr >> SYSREG_ISS_OP2_SHIFT) & SYSREG_OP_MASK,
    }
}

#[cfg(any(test, all(target_arch = "aarch64", target_os = "oxide-kernel")))]
fn sysreg_iss_rt(esr: u64) -> u64 {
    (esr >> SYSREG_ISS_RT_SHIFT) & SYSREG_ISS_RT_MASK
}

#[cfg(any(test, all(target_arch = "aarch64", target_os = "oxide-kernel")))]
fn sysreg_iss_is_read(esr: u64) -> bool {
    ((esr >> SYSREG_ISS_DIR_SHIFT) & SYSREG_ISS_DIR_READ) == SYSREG_ISS_DIR_READ
}

#[cfg(any(test, all(target_arch = "aarch64", target_os = "oxide-kernel")))]
fn cache_op(esr: u64) -> Option<crate::user_cache::UserCacheOp> {
    let reg = sysreg_iss_reg(esr);
    if sysreg_ec(esr) == ESR_EC_SYSREG_TRAP && !sysreg_iss_is_read(esr)
        && (reg.op0, reg.op1, reg.crn, reg.op2) == (1, 3, 7, 1) {
        crate::user_cache::UserCacheOp::decode(reg.crm)
    } else { None }
}

#[cfg(any(test, all(target_arch = "aarch64", target_os = "oxide-kernel")))]
fn saved_rt(frame: &mut super::SvcFrame, rt: u64) -> Option<&mut u64> {
    match rt {
        0..=17 => Some(&mut frame.gp[rt as usize]),
        18 => Some(&mut frame.x18_x29[0]),
        19..=28 => Some(&mut frame.x19_x28[(rt - 19) as usize]),
        29 => Some(&mut frame.x18_x29[1]),
        30 => Some(&mut frame.x30),
        _ => None, // XZR
    }
}

#[cfg(all(target_arch = "aarch64", target_os = "oxide-kernel"))]
fn read_cntfrq_el0() -> u64 {
    let v: u64;
    // SAFETY: `mrs CNTFRQ_EL0` reads the architected counter frequency and has no memory side effects.
    unsafe { core::arch::asm!("mrs {v}, cntfrq_el0", v = out(reg) v, options(nomem, nostack, preserves_flags)); }
    v
}

#[cfg(all(target_arch = "aarch64", target_os = "oxide-kernel"))]
fn read_cntpct_el0() -> u64 {
    let v: u64;
    // SAFETY: `mrs CNTPCT_EL0` reads the architected physical counter and has no memory side effects.
    unsafe { core::arch::asm!("mrs {v}, cntpct_el0", v = out(reg) v, options(nomem, nostack, preserves_flags)); }
    v
}

#[cfg(all(target_arch = "aarch64", target_os = "oxide-kernel"))]
fn read_cntvct_el0() -> u64 {
    let v: u64;
    // SAFETY: `mrs CNTVCT_EL0` reads the architected virtual counter and has no memory side effects.
    unsafe { core::arch::asm!("mrs {v}, cntvct_el0", v = out(reg) v, options(nomem, nostack, preserves_flags)); }
    v
}

#[cfg(any(test, all(target_arch = "aarch64", target_os = "oxide-kernel")))]
fn advance(frame: &mut super::SvcFrame) {
    frame.elr_el1 = frame.elr_el1.wrapping_add(AARCH64_INSN_BYTES);
    frame.spsr_el1 &= !(hal::uregs::aarch64::PSR_BTYPE_MASK | hal::uregs::aarch64::PSR_SS_BIT);
}

/// True when an emulated instruction completed, so a ptrace step is pending at its successor.
/// # SAFETY: `frame` is the live, fully saved EL0 exception frame.
/// # C: O(fault resolution) on a cache miss, otherwise O(1)
/// # Ctx: synchronous EL0 exception, process context
#[cfg(all(target_arch = "aarch64", target_os = "oxide-kernel"))]
#[no_mangle]
pub unsafe extern "C" fn oxide_arm_sysreg_trap_handler(frame: *mut SvcFrame, esr: u64) -> bool {
    // SAFETY: caller passed the live lower-EL sync frame for this exception.
    let f = unsafe { &mut *frame };
    let rt = sysreg_iss_rt(esr);
    if let Some(op) = cache_op(esr).filter(|op| op.supported()) {
        let addr = saved_rt(f, rt).map_or(0, |r| *r);
        // SAFETY: the mm owner validates the user VA and operates under the PTE guard.
        if !unsafe { oxide_arm_user_cache_maint(op, addr) } { return false; }
    } else {
        let reg = sysreg_iss_reg(esr);
        let read = sysreg_ec(esr) == ESR_EC_SYSREG_TRAP && sysreg_iss_is_read(esr);
        let value = if read && reg == SYSREG_CTR_EL0 { crate::el0_access::user_ctr() }
        else if read && matches!(reg, SYSREG_CNTVCT_EL0 | SYSREG_CNTPCT_EL0 | SYSREG_CNTFRQ_EL0) {
            // SAFETY: counter permission is owned by the current task and read atomically.
            if unsafe { oxide_arm_counter_read_denied() } != 0 {
                // SAFETY: signal posting receives the interrupted thread's live EL0 frame.
                unsafe { oxide_arm_counter_read_sigsegv(frame.cast()); }
                return false;
            }
            if reg == SYSREG_CNTVCT_EL0 { read_cntvct_el0() }
            else if reg == SYSREG_CNTPCT_EL0 { read_cntpct_el0() } else { read_cntfrq_el0() }
        } else {
            // SAFETY: the undefined-instruction hook uses the same live exception frame.
            unsafe { oxide_arm_undef_handler(frame.cast()); }
            return false;
        };
        if let Some(r) = saved_rt(f, rt) { *r = value; }
    }
    advance(f);
    true
}

#[cfg(test)]
#[path = "vbar_sysreg/tests.rs"]
mod tests;
