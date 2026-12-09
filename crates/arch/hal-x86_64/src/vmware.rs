// VMware backdoor low-bandwidth hypercall: `in eax, dx` on the backdoor port
// with the magic in EAX, command in ECX, argument in EBX. The hypervisor
// returns up to four result words in EAX/EBX/ECX/EDX and may clobber ESI/EDI.
// Only the I/O-port transport is implemented; callers gate on `HyperType`.

/// Low-bandwidth backdoor I/O port.
pub const PORT: u16 = 0x5658;
/// Backdoor magic: EAX input, and EBX reply of `CMD_GETVERSION`.
pub const MAGIC: u32 = 0x564D_5868;
/// Version query: EAX = version (`u32::MAX` = none), EBX = `MAGIC`.
pub const CMD_GETVERSION: u32 = 10;

/// Result registers of one backdoor hypercall.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct HypercallRegs {
    pub eax: u32,
    pub ebx: u32,
    pub ecx: u32,
    pub edx: u32,
}

/// Issue backdoor command `cmd` with argument `in1`.
/// # SAFETY: the running hypervisor implements the backdoor port (VMware or
/// KVM/QEMU vmport); on hardware without it the read reaches an unclaimed port.
/// # C: O(1) + one VM exit
#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
pub unsafe fn hypercall(cmd: u32, in1: u32) -> HypercallRegs {
    let (eax, ebx, ecx, edx): (u32, u64, u32, u32);
    // SAFETY: CPL=0 `in` from the backdoor port; RBX is reserved by the
    // compiler, so it is swapped through a scratch register around the access.
    unsafe {
        core::arch::asm!(
            "xchg {b}, rbx",
            "in eax, dx",
            "xchg {b}, rbx",
            b = inout(reg) u64::from(in1) => ebx,
            inout("eax") MAGIC => eax,
            inout("ecx") cmd => ecx,
            inout("edx") u32::from(PORT) => edx,
            out("esi") _,
            out("edi") _,
            options(nostack),
        );
    }
    HypercallRegs { eax, ebx: ebx as u32, ecx, edx }
}
