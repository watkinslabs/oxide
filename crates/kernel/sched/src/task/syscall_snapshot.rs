//! Architectural syscall entry read from the task-owned kernel-stack frame.

use core::sync::atomic::Ordering;
use super::Task;

/// The syscall entry projected from the task's saved register frame for
/// `/proc/<pid>/syscall`. # C: O(1)
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SyscallSnapshot {
    pub nr: u32,
    pub args: [u64; 6],
    pub sp: u64,
    pub ip: u64,
}

impl Task {
    /// Read the syscall entry retained at the top of this task's entry stack.
    ///
    /// # Safety
    /// The caller must be this task or must have proved the task inactive and
    /// must retain the task while reading, so its entry stack cannot be freed
    /// or concurrently rewritten.
    /// # C: O(1)
    pub unsafe fn syscall_snapshot(&self) -> SyscallSnapshot {
        let top = self.entry_top.load(Ordering::Acquire);
        arch_snapshot(top).unwrap_or_default()
    }
}

#[cfg(target_arch = "x86_64")]
fn arch_snapshot(top: *mut u8) -> Option<SyscallSnapshot> {
    if top.is_null() { return None; }
    let p = top.wrapping_sub(core::mem::size_of::<hal_x86_64::PtRegs>()).cast::<hal_x86_64::PtRegs>();
    // SAFETY: caller's inactivity contract keeps the task-owned entry frame stable and live.
    let r = unsafe { core::ptr::read_volatile(p) };
    Some(SyscallSnapshot { nr: r.rax as u32, args: [r.rdi, r.rsi, r.rdx, r.r10, r.r8, r.r9], sp: r.rsp, ip: r.rip })
}

#[cfg(target_arch = "aarch64")]
fn arch_snapshot(top: *mut u8) -> Option<SyscallSnapshot> {
    let p = hal_aarch64::SvcFrame::at_stack_top(top)?;
    // SAFETY: caller's inactivity contract keeps the task-owned entry frame stable and live.
    let r = unsafe { core::ptr::read_volatile(p) };
    Some(SyscallSnapshot { nr: r.gp[8] as u32, args: [r.gp[0], r.gp[1], r.gp[2], r.gp[3], r.gp[4], r.gp[5]], sp: r.sp_el0, ip: r.elr_el1 })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn null_entry_stack_has_no_saved_call() {
        assert_eq!(arch_snapshot(core::ptr::null_mut()), None);
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn x86_entry_frame_is_the_procfs_snapshot() {
        let mut r = hal_x86_64::PtRegs::default();
        r.rax = 257; r.rdi = 1; r.rsi = 2; r.rdx = 3; r.r10 = 4; r.r8 = 5; r.r9 = 6;
        r.rsp = 0x7000; r.rip = 0x4000;
        let top = (&mut r as *mut hal_x86_64::PtRegs).wrapping_add(1).cast::<u8>();
        assert_eq!(arch_snapshot(top), Some(SyscallSnapshot { nr: 257, args: [1, 2, 3, 4, 5, 6], sp: 0x7000, ip: 0x4000 }));
    }

    #[cfg(target_arch = "aarch64")]
    #[test]
    fn arm_entry_frame_is_the_procfs_snapshot() {
        let mut r = hal_aarch64::SvcFrame::default();
        r.gp[..6].copy_from_slice(&[1, 2, 3, 4, 5, 6]); r.gp[8] = 56;
        r.sp_el0 = 0x7000; r.elr_el1 = 0x4000;
        let top = (&mut r as *mut hal_aarch64::SvcFrame).wrapping_add(1).cast::<u8>();
        assert_eq!(arch_snapshot(top), Some(SyscallSnapshot { nr: 56, args: [1, 2, 3, 4, 5, 6], sp: 0x7000, ip: 0x4000 }));
    }
}
