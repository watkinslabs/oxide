// Complete vDSO image publication into the canonical address space.
use alloc::sync::Arc;
use hal::{UserVirtAddr, PAGE_SIZE_BYTES};
use vmm::{AddressSpace, VmaBacking, VmaFlags, VmaProt};

const PAGE: usize = PAGE_SIZE_BYTES as usize;

const ARM_SIGRETURN: &[u8] = b"__kernel_rt_sigreturn";

fn image_layout(blob: &[u8], machine: u16) -> Option<(usize, Option<u64>)> {
    let object = elf::parse_shared_object(blob, machine).ok()?;
    let image = &object.parsed;
    if image.elf_type != elf::ElfType::Dyn || image.loads.len() != 1 { return None; }
    let load = image.loads[0];
    if load.file_off != 0 || load.vaddr != 0 || load.file_sz != load.mem_sz
        || load.flags != (elf::PFlags::R | elf::PFlags::X) { return None; }
    let restorer = if machine == elf::EM_AARCH64 {
        let symbols = elf::collect_dynamic_symbols(blob, &object).ok()?;
        Some(symbols.iter().find(|s| s.name == ARM_SIGRETURN && s.value != 0 &&
            s.value.is_multiple_of(4) && s.value.checked_add(4).is_some_and(|end| end <= load.file_sz))?.value)
    } else { None };
    Some((blob.len().checked_add(PAGE - 1)? & !(PAGE - 1), restorer))
}

/// Publish the complete image and its preceding data page. # C: O(image + N_vmas)
pub fn map_into(mm: &AddressSpace, blob: &[u8], machine: u16, vvar_pa: u64) -> Option<u64> {
    if vvar_pa == 0 { return None; }
    let (total, restorer) = image_layout(blob, machine)?;
    let reserve = PAGE.checked_add(total)?;
    let vvar_va = mm.get_unmapped_area(reserve).ok()?.as_u64();
    let base = vvar_va.checked_add(PAGE_SIZE_BYTES)?;
    let end = base.checked_add(total as u64)?;
    let vvar_hint = UserVirtAddr::new(vvar_va)?;
    let image_hint = UserVirtAddr::new(base)?;
    // Preserve bytes outside PT_LOAD too: the mapped ELF header advertises
    // section names and headers used by debugger symbol readers.
    let data = Arc::<[u8]>::from(blob);
    mm.mmap(Some(vvar_hint), PAGE, VmaProt::READ, VmaFlags::PRIVATE,
        VmaBacking::KernelFrame { pa: vvar_pa }, true).ok()?;
    if mm.mmap(Some(image_hint), total, VmaProt::READ | VmaProt::EXEC, VmaFlags::PRIVATE,
        VmaBacking::KernelBytes { data, off: 0 }, true).is_err() {
        let _ = crate::nt_unmap::unmap_range(&mm, vvar_hint, PAGE);
        return None;
    }
    if let Some(offset) = restorer { mm.set_vdso_rt_sigreturn(base + offset); }
    mm.set_vdso_range(vvar_va, end);
    Some(base)
}

