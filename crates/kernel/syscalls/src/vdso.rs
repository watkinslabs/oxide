// Native image and shared data-page inputs for ELF publication.
#![cfg(target_os = "oxide-kernel")]

#[cfg(target_arch = "x86_64")]
pub const VDSO_BLOB: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/vdso/vdso-x86_64.so"));
#[cfg(target_arch = "aarch64")]
pub const VDSO_BLOB: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/vdso/vdso-aarch64.so"));

#[cfg(target_arch = "x86_64")]
const MACHINE: u16 = elf::EM_X86_64;
#[cfg(target_arch = "aarch64")]
const MACHINE: u16 = elf::EM_AARCH64;

/// Publish native vDSO/vvar in the new image before exposing it to userspace.
/// # C: O(image + N_vmas)
pub fn map_into(mm: &vmm::AddressSpace) -> Option<u64> {
    elf_load::vdso::map_into(mm, VDSO_BLOB, MACHINE, crate::vvar::pa())
}
