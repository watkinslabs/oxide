// x86_64 HAL impls per docs/20.
//
// Crate root is the manifest/export surface. Architecture code lives in
// submodules grouped by CPU, IRQ, timer, descriptor, and memory-management role.

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
extern crate alloc;

mod context;
mod cpu;
pub mod cpucaps;
pub mod clocksource;
mod cpuid;
mod cpuid_fault;
pub mod cpufreq;
#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
pub mod preempt_count;
pub mod pkru;
pub mod debugreg;
mod fault;
mod exception_table;
mod fpu;
mod gdt;
// Suspend-to-disk header and collision-safe restore plan (`32b§11`).
pub mod hibernate;
mod idt;
pub mod ioapic;
pub mod io;
mod irq;
mod irq_gate;
// LDTR programming for `modify_ldt(2)`: per-CPU GDT LDT descriptor + `lldt`.
pub mod ldt;
// Live DS/ES read and load for the per-thread data selector pair.
pub mod data_selectors;
#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
pub mod linux_retpoline;
mod mmu;
// Synchronous NT user-callback stack switch (`31fd`).
mod nt_callback;
mod machine;
mod pat;
pub mod mmu_ops;
pub mod msr;
pub mod pci;
mod pt_regs;
mod regs;
mod signal;
// Deep-sleep CPU state save/restore + the resume trampoline (`32a§9`).
pub mod suspend;
mod syscall;
mod timer;
mod tsd;
mod tss;
mod uaccess;
pub mod vmm;
// VMware backdoor port hypercall (vmmouse transport).
pub mod vmware;

pub use context::{ContextX86_64, ForkRegs};
pub use nt_callback::publish_entry_stack;
#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
pub use nt_callback::{nt_callback_enter, nt_callback_resume};
#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
pub use cpu::{rdmsr, rdmsr_safe, wrmsr, wrmsr_safe};
pub use cpu::{acpi_mwait, get_user_fs_base, get_user_gs_base, halt, mmio_barrier, safe_halt, set_user_fs_base, set_user_gs_base, writeback_invalidate_cache, X86CpuOps};
#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
pub use cpu::weak_wrmsr_fence;
pub use cpuid_fault::{cpuid_fault_kind, cpuid_fault_supported, cpuid_faulting_enabled, set_cpuid_faulting,
    misc_features_shadow, misc_features_with_fault, set_misc_features_shadow,
    CPUID_FAULT_AMD, CPUID_FAULT_INTEL, CPUID_FAULT_NONE};
pub use cpuid::{acpi_mwait_supported, initial_apic_id};
#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
pub use pkru::{arch_max_pkey, ospke_enabled, pkru_init_value, pkru_write_default, read_pkru, setup_pku, write_pkru};
pub use debugreg::{validate_addr as validate_dr_addr, validate_dr7, DebugRegs, Dr6Status,
    Dr7Error, HBP_NUM};
pub use fault::stack_info;
pub use fault::{
    fault_key, fixup_eligible, VEC_GP, VEC_PF,
    install_fault_handler, install_stack_name_hook, StackReport, install_user_trap_hook,
    vector_stub_addr, FaultHandler, UserTrapHook,
};
pub use fpu::{
    fpu_disable, fpu_enable, fpu_restore, fpu_save, fpu_status, mxcsr_feature_mask, mxcsr_mask_init,
    seed_initial_pkru, user_xfeatures, xsave_active, xsave_area_bytes, xsave_xcr0, xstate_init, XSAVE_MAX_BYTES,
    FpuStateX86_64, FPU_OWNER, FPU_STATE_BYTES,
};
#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
pub use fpu::xstate_component_layout;
pub use gdt::{install_kernel_gdt, load_kernel_gdt_for_ap, GdtPointer, GDT_LEN, KERNEL_DS,
    USER_CS, USER_CS_SELECTOR, USER_DS, USER_SS_SELECTOR};
pub use idt::{
    install_default as install_default_idt, install_ist_gates, load_idtr_for_ap, IdtEntry,
    IdtPointer, GATE_INT64_KERNEL, IDT_LEN, KERNEL_CS,
};
pub use irq::{
    call_on_irq_stack, on_irq_stack,
    current_stack_pointer,
    init_percpu_hardirq_stack,
    irq_stub_addr, VEC_MSI, VEC_MSI_POOL_FIRST, VEC_MSI_POOL_LAST, VEC_MSI_POOL_LEN,
    VEC_RESCHED, VEC_TIMER, VEC_CALL_FUNCTION,
};
pub use irq_gate::X86IrqGate;
pub use mmu::{
    flush_local_all, flush_local_va, va_to_indices, PteFlags, PteX86_64, PtIndices,
    ENTRIES_PER_TABLE, PD_SHIFT, PDPT_SHIFT, PML4_SHIFT, PT_SHIFT, PTE_PHYS_MASK,
};
pub use machine::X86MachineOps;
pub use pat::{enabled as pat_enabled, init_for_cpu as init_pat_for_cpu, LINUX_PAT};
pub use pt_regs::{PtRegs, PT_REGS_BYTES, PT_REGS_VECTOR_NMI, PT_REGS_VECTOR_SYSCALL};
#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
pub use regs::{read_clear_dr6, set_data_watchpoint};
#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel", feature = "debug-hw-watchpoint"))]
pub use regs::{arm_hole_watchpoint, disarm_hole_watchpoint, read_dr0_dr1};
pub use regs::{clear_cr4_fsgsbase, enable_cpu_features, enable_sse, read_cr0, read_cr3, read_cr4, read_efer};
pub use signal::{build_signal_frame, min_sigstksz, current_user_sp, sigframe_base, sigframe_range, restart_ignored_syscall, restart_via_restart_syscall, restore_signal_frame, rt_sigreturn_frame_range};
#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
pub use syscall::linux_current_task;
pub use syscall::{
    boot_syscall_kstack_top, current_kstack_top, current_pt_regs,
    init_percpu_syscall_kstack, install_syscall_msrs, set_linux_current_task, set_syscall_kstack,
    LINUX_CURRENT_TASK_OFFSET,
};
#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
pub use timer::read_rtc_unix_secs;
pub use clocksource::tsc_khz;
pub use timer::X86TimerOps;
pub use tsd::{cr4_with_tsd, set_tsd, CR4_TSD};
pub use tss::{
    install_tss, install_tss_for_cpu, set_rsp0, setup_ist_stacks, tss_base_addr, Tss64,
    TssFull, TssIoBitmap, TSS_SEL, IST_STACK_BYTES, KERNEL_TSS_LIMIT,
};
pub use tss::io_bitmap::{
    tss_update_io_bitmap, IO_BITMAP_BITS, IO_BITMAP_BYTES, IO_BITMAP_LONGS,
    IO_BITMAP_OFFSET_INVALID, IO_BITMAP_OFFSET_VALID_ALL, IO_BITMAP_OFFSET_VALID_MAP,
};
pub use uaccess::{raw_cmpxchg_user_u32, raw_cmpxchg_user_u64, raw_copy_from_user, raw_copy_to_user,
                  raw_get_user_u32, raw_get_user_u64, raw_put_user_u32, raw_put_user_u64};

#[cfg(test)]
mod tests;
