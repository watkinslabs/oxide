//! Native x86-64 transfer for the first Wine `RtlUnwind` boundary.

#![cfg(target_os = "oxide-kernel")]

use syscall::nt::{NtCall, NtService};

const STATUS_INVALID_PARAMETER: u64 = 0xc000_000d;
#[cfg(target_arch = "x86_64")]
const STATUS_NOT_SUPPORTED: u64 = 0xc000_00bb;
#[cfg(target_arch = "x86_64")]
const CONTEXT_BYTES: usize = 0x4d0;

/// Apply the non-local return described by the x64 `RtlUnwind` ABI.
/// # C: O(1) plus one user read
pub fn dispatch(call: NtCall) -> Option<u64> {
    if call.service == NtService::NtContinueEx {
        let Some(cur) = sched::live::current() else { return Some(STATUS_INVALID_PARAMETER); };
        if !cur.is_nt_personality() { return Some(STATUS_INVALID_PARAMETER); }
        let Some(alertable) = crate::nt_continue_policy::continue_ex_alertable(call.args.a1,
            |address| uaccess::get_user_u32(address).ok()) else { return Some(STATUS_INVALID_PARAMETER); };
        return Some(restore_context(&cur, call.args.a0, alertable));
    }
    if call.service == NtService::NtContinue {
        let Some(cur) = sched::live::current() else { return Some(STATUS_INVALID_PARAMETER); };
        if !cur.is_nt_personality() { return Some(STATUS_INVALID_PARAMETER); }
        if call.args.a1 > 1 { return Some(STATUS_INVALID_PARAMETER); }
        return Some(restore_context(&cur, call.args.a0, call.args.a1 != 0));
    }
    None
}





fn restore_context(current: &sched::Task, target: u64, test_alert: bool) -> u64 {
    if target == 0 || hal::UserVirtAddr::new(target).is_none() { return STATUS_INVALID_PARAMETER; }
    #[cfg(target_arch = "x86_64")]
    {
        let mut bytes = [0u8; CONTEXT_BYTES];
        if uaccess::copy_from_user(&mut bytes, target).is_err() { return STATUS_INVALID_PARAMETER; }
        let image = match crate::nt_context_image::decode(&bytes) {
            Ok(image) => image,
            Err(crate::nt_context_image::Error::Invalid) => return STATUS_INVALID_PARAMETER,
            Err(crate::nt_context_image::Error::Unsupported) => return STATUS_NOT_SUPPORTED,
        };
        let rip = image.registers[crate::nt_context_image::RestoreImage::RIP];
        let rsp = image.registers[crate::nt_context_image::RestoreImage::RSP];
        if hal::UserVirtAddr::new(rip).is_none() || hal::UserVirtAddr::new(rsp).is_none() { return STATUS_INVALID_PARAMETER; }
        if image.validate_user_return(hal_x86_64::USER_CS_SELECTOR, hal_x86_64::USER_SS_SELECTOR).is_err() {
            return STATUS_INVALID_PARAMETER;
        }
        // Linux validates the restored instruction and stack ranges against
        // the current mm before its return frame is committed. The NT path
        // uses the same canonical VMA owner so a CONTEXT cannot redirect a
        // task into data or an unwritable stack.
        let Some(mm) = current.clone_mm() else { return STATUS_INVALID_PARAMETER; };
        let Some(code) = hal::UserVirtAddr::new(rip).and_then(|address| mm.find_vma(address)) else {
            return STATUS_INVALID_PARAMETER;
        };
        if !code.prot.contains(vmm::VmaProt::EXEC) { return STATUS_INVALID_PARAMETER; }
        let Some(stack_byte) = rsp.checked_sub(1).and_then(hal::UserVirtAddr::new) else {
            return STATUS_INVALID_PARAMETER;
        };
        let Some(stack) = mm.find_vma(stack_byte) else { return STATUS_INVALID_PARAMETER; };
        if !stack.prot.contains(vmm::VmaProt::WRITE) { return STATUS_INVALID_PARAMETER; }
        if let Some(floating) = &image.floating {
            let mxcsr = u32::from_le_bytes(floating[24..28].try_into().unwrap());
            if mxcsr & !hal_x86_64::mxcsr_feature_mask() != 0 { return STATUS_INVALID_PARAMETER; }
        }
        let frame = hal_x86_64::current_pt_regs();
        if frame.is_null() { return STATUS_INVALID_PARAMETER; }
        // The debug group is a set of the thread's own debug registers,
        // refused before any other register changes.
        if let Some(debug) = image.debug {
            if sched::debugreg::x86::set_context_values(current, &debug).is_err() { return STATUS_INVALID_PARAMETER; }
            // SAFETY: `current` is the task running this system service.
            unsafe { sched::debugreg::x86::install_current(current) };
        }
        // SAFETY: the active syscall frame and current task FPU image are
        // single-owner state while this task executes the native syscall.
        let regs = unsafe { &mut *frame };
        if image.has_integer() {
            regs.rax = image.registers[crate::nt_context_image::RestoreImage::RAX];
            regs.rcx = image.registers[crate::nt_context_image::RestoreImage::RCX];
            regs.rdx = image.registers[crate::nt_context_image::RestoreImage::RDX];
            regs.rbx = image.registers[crate::nt_context_image::RestoreImage::RBX];
            regs.rbp = image.registers[crate::nt_context_image::RestoreImage::RBP];
            regs.rsi = image.registers[crate::nt_context_image::RestoreImage::RSI];
            regs.rdi = image.registers[crate::nt_context_image::RestoreImage::RDI];
            regs.r8 = image.registers[crate::nt_context_image::RestoreImage::R8];
            regs.r9 = image.registers[crate::nt_context_image::RestoreImage::R9];
            regs.r10 = image.registers[crate::nt_context_image::RestoreImage::R10];
            regs.r11 = image.registers[crate::nt_context_image::RestoreImage::R11];
            regs.r12 = image.registers[crate::nt_context_image::RestoreImage::R12];
            regs.r13 = image.registers[crate::nt_context_image::RestoreImage::R13];
            regs.r14 = image.registers[crate::nt_context_image::RestoreImage::R14];
            regs.r15 = image.registers[crate::nt_context_image::RestoreImage::R15];
        }
        if let Some(floating) = image.floating {
            current.debug_check_fpu_state("nt-continue");
            // SAFETY: current owns this aligned FPU buffer on this CPU; save
            // establishes the XSAVE header before the legacy image is replaced.
            unsafe {
                let state = (*current.security.fpu_state.get()).as_mut_ptr();
                hal_x86_64::fpu_save(state.cast::<hal_x86_64::FpuStateX86_64>());
                core::ptr::copy_nonoverlapping(floating.as_ptr(), state, floating.len());
                hal_x86_64::fpu_restore(state.cast::<hal_x86_64::FpuStateX86_64>());
            }
        }
        regs.rip = rip; regs.rsp = rsp;
        regs.rflags = hal::uregs::x86_64::sigreturn_eflags(regs.rflags, image.rflags as u64);
        if test_alert { current.nt_apc_queue.request_delivery(); }
        regs.rax
    }
    #[cfg(target_arch = "aarch64")]
    { let _ = (current, test_alert); STATUS_INVALID_PARAMETER }
}

