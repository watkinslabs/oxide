//! Native lookup of exports from the kernel-provided ntdll runtime page.

#![cfg(target_os = "oxide-kernel")]

use alloc::vec::Vec;

const TEB_PEB_OFFSET: u64 = 0x60;
const PEB_LDR_OFFSET: u64 = 0x18;
const LDR_LOAD_LIST_OFFSET: u64 = 0x10;
const MODULE_BASE_OFFSET: u64 = 0x30;
const MODULE_SIZE_OFFSET: u64 = 0x40;
const MODULE_BASE_NAME_OFFSET: u64 = 0x58;








/// Resolve one export of the system runtime (ntdll) for a kernel-owned
/// return-to-user dispatcher. The runtime is the image the process start
/// mapped and recorded, so the answer does not depend on the loader lists the
/// runtime builds in user memory during its own initialization.
/// # C: O(export table)
pub(crate) fn system_routine(cur: &sched::Task, name: &[u8]) -> Option<u64> {
    let (base, size) = elf_load::pe_modules::runtime(support_root(cur)?)?;
    resolve_export(cur, base, size, Some(name), 0, 0).and_then(|address| callable_win32_export(cur, address))
}

fn module_info(cur: &sched::Task, module: u64) -> Option<(u32, bool)> {
    let peb = read_u64_checked(cur.nt_teb().checked_add(TEB_PEB_OFFSET)?)?;
    let ldr = read_u64_checked(peb.checked_add(PEB_LDR_OFFSET)?)?;
    if peb == 0 || ldr == 0 { return None; }
    let head = ldr.checked_add(LDR_LOAD_LIST_OFFSET)?;
    let entry = crate::nt_ldr_list::find_module(head, read_u64_checked, |entry| {
        entry.checked_add(MODULE_BASE_OFFSET).and_then(read_u64_checked) == Some(module)
    })?;
    let size = read_u32(entry.checked_add(MODULE_SIZE_OFFSET)?)?;
    let name = entry.checked_add(MODULE_BASE_NAME_OFFSET)?;
    (size != 0).then(|| (size, module_name_is_ntdll(name)))
}

/// Admit one address for a Win32 caller only when the NT process owns it and
/// its current address-space VMA is executable. The returned value is safe to
/// place in an import/procedure slot; arbitrary user pointers are rejected.
#[cfg(target_arch = "x86_64")]
fn callable_win32_export(cur: &sched::Task, address: u64) -> Option<u64> {
    let mm = cur.clone_mm()?;
    let vma = mm.find_vma(hal::UserVirtAddr::new(address)?)?;
    vma.prot.contains(vmm::VmaProt::EXEC).then_some(address)
}

#[cfg(not(target_arch = "x86_64"))]
fn callable_win32_export(_cur: &sched::Task, _address: u64) -> Option<u64> { None }


/// Address-space root the NT runtime support region is registered under. The
/// continuations and dispatchers live in a region of the kernel's own, not at
/// an offset from any module, so every consumer looks them up by this key.
/// # C: O(1)
pub(crate) fn support_root(cur: &sched::Task) -> Option<u64> {
    // SAFETY: cur is the running Task in a syscall path; its address space
    // cannot be torn down while this borrow of mm_ref is live.
    (unsafe { cur.mm_ref() }).map(|mm| mm.root_pa())
}

pub(crate) fn module_base_by_name(cur: &sched::Task, wanted: &[u8]) -> Option<u64> {
    let peb = read_u64_checked(cur.nt_teb().checked_add(TEB_PEB_OFFSET)?)?;
    let ldr = read_u64_checked(peb.checked_add(PEB_LDR_OFFSET)?)?;
    if peb == 0 || ldr == 0 { return None; }
    let head = ldr.checked_add(LDR_LOAD_LIST_OFFSET)?;
    let entry = crate::nt_ldr_list::find_module(head, read_u64_checked, |entry| {
        entry.checked_add(MODULE_BASE_NAME_OFFSET).is_some_and(|name| module_name_matches(name, wanted))
    })?;
    read_u64_checked(entry.checked_add(MODULE_BASE_OFFSET)?)
}

fn module_name_matches(descriptor: u64, wanted: &[u8]) -> bool {
    let mut raw = [0u8; 16];
    if uaccess::copy_from_user(&mut raw, descriptor).is_err() { return false; }
    let length = u16::from_le_bytes([raw[0], raw[1]]) as usize;
    let buffer = u64::from_le_bytes(raw[8..16].try_into().unwrap());
    if length != wanted.len() * 2 || buffer == 0 || length > 1024 { return false; }
    let mut value = Vec::new(); value.resize(length, 0);
    if uaccess::copy_from_user(&mut value, buffer).is_err() { return false; }
    value.chunks_exact(2).zip(wanted).all(|(wide, byte)| wide[0].to_ascii_lowercase() == byte.to_ascii_lowercase() && wide[1] == 0)
}

fn resolve_export(cur: &sched::Task, module: u64, module_size: u32, name: Option<&[u8]>, ordinal: u16, depth: u8) -> Option<u64> {
    if depth >= 16 { return None; }
    let mapped = resolve_mapped_export(cur, module, module_size, name, ordinal, depth)?;
    Some(mapped)
}

fn resolve_mapped_export(cur: &sched::Task, module: u64, module_size: u32, name: Option<&[u8]>, ordinal: u16, depth: u8) -> Option<u64> {
    let nt = module.checked_add(read_u32(module.checked_add(0x3c)?)? as u64)?;
    if read_u32(nt)? != 0x0000_4550 { return None; }
    let optional = nt.checked_add(24)?;
    if read_u16(optional)? != 0x020b { return None; }
    if read_u16_at(nt, 4)? != pe::IMAGE_FILE_MACHINE_AMD64 { return None; }
    let directories = read_u32(optional.checked_add(108)?)?;
    if directories == 0 { return None; }
    let export = optional.checked_add(112)?;
    let export_rva = read_u32(export)?;
    let export_size = read_u32(export.checked_add(4)?)?;
    let export_end = export_rva.checked_add(export_size)?;
    if export_rva == 0 || export_size < 40 || export_end > module_size { return None; }
    let directory = module.checked_add(export_rva as u64)?;
    let ordinal_base = read_u32(directory.checked_add(16)?)?;
    let function_count = read_u32(directory.checked_add(20)?)?;
    let name_count = read_u32(directory.checked_add(24)?)?;
    let functions = checked_table(module, read_u32(directory.checked_add(28)?)?, function_count, 4, module_size)?;
    let names = checked_table(module, read_u32(directory.checked_add(32)?)?, name_count, 4, module_size)?;
    let ordinals = checked_table(module, read_u32(directory.checked_add(36)?)?, name_count, 2, module_size)?;
    let function_index = if let Some(wanted) = name {
        let count = name_count.min(65_536);
        let mut found = None;
        for index in 0..count {
            let name_rva = read_u32(names.checked_add(index as u64 * 4)?)?;
            if name_rva >= module_size { return None; }
            if read_ascii_z(module.checked_add(name_rva as u64)?, module, module_size)? == wanted {
                found = Some(read_u16(ordinals.checked_add(index as u64 * 2)?)? as u32);
                break;
            }
        }
        found?
    } else {
        (ordinal as u32).checked_sub(ordinal_base)?
    };
    if function_index >= function_count { return None; }
    let function_rva = read_u32(functions.checked_add(function_index as u64 * 4)?)?;
    if function_rva == 0 || function_rva >= module_size { return None; }
    if function_rva >= export_rva && function_rva < export_end {
        let forwarder = read_ascii_z(module.checked_add(function_rva as u64)?, module, module_size)?;
        let dot = forwarder.iter().position(|byte| *byte == b'.')?;
        if dot == 0 || dot + 1 >= forwarder.len() { return None; }
        let mut dll = forwarder[..dot].to_vec();
        if dll.len() < 4 || !dll[dll.len() - 4..].eq_ignore_ascii_case(b".dll") { dll.extend_from_slice(b".dll"); }
        let target = module_base_by_name(cur, &dll)?;
        let (target_size, _) = module_info(cur, target)?;
        let symbol = &forwarder[dot + 1..];
        let (target_name, target_ordinal) = if let Some(number) = symbol.strip_prefix(b"#") {
            let mut value = 0u16;
            for byte in number { value = value.checked_mul(10)?.checked_add(byte.checked_sub(b'0')? as u16)?; }
            (None, value)
        } else { (Some(symbol), 0) };
        return resolve_export(cur, target, target_size, target_name, target_ordinal, depth + 1);
    }
    // Wine's x64 loader patches each callable EAT slot to its relay entry.
    // Dynamic lookup must therefore return the same patched slot that static
    // imports receive. The descriptor/offset table is only used by the native
    // RelayCall path to recover the immutable implementation target; deriving
    // a second callable address here permits the two views to diverge.
    module.checked_add(function_rva as u64)
}

fn checked_table(module: u64, rva: u32, count: u32, entry_bytes: u64, size: u32) -> Option<u64> {
    let bytes = (count as u64).checked_mul(entry_bytes)?;
    if rva == 0 || (rva as u64).checked_add(bytes)? > size as u64 { return None; }
    module.checked_add(rva as u64)
}

fn read_ascii_z(address: u64, module: u64, module_size: u32) -> Option<Vec<u8>> {
    let start = address.checked_sub(module)?;
    if start >= module_size as u64 { return None; }
    let mut value = Vec::new();
    for index in 0..core::cmp::min(4096, module_size as u64 - start) {
        let mut byte = [0u8; 1];
        uaccess::copy_from_user(&mut byte, address.checked_add(index)?).ok()?;
        if byte[0] == 0 { return Some(value); }
        value.push(byte[0]);
    }
    None
}


fn module_name_is_ntdll(descriptor: u64) -> bool {
    let mut raw = [0u8; 16];
    if uaccess::copy_from_user(&mut raw, descriptor).is_err() { return false; }
    let length = u16::from_le_bytes([raw[0], raw[1]]) as usize;
    let buffer = u64::from_le_bytes(raw[8..16].try_into().unwrap());
    if length == 0 || length > 1024 || length & 1 != 0 || buffer == 0 { return false; }
    let mut value = Vec::new(); value.resize(length, 0);
    if uaccess::copy_from_user(&mut value, buffer).is_err() { return false; }
    value.eq_ignore_ascii_case(b"n\0t\0d\0l\0l\0.\0d\0l\0l\0")
}



fn read_u64_checked(address: u64) -> Option<u64> {
    let mut raw = [0u8; 8];
    uaccess::copy_from_user(&mut raw, address).ok().map(|_| u64::from_le_bytes(raw))
}


fn read_u16_at(base: u64, offset: u64) -> Option<u16> {
    read_u16(base.checked_add(offset)?)
}

fn read_u16(address: u64) -> Option<u16> { uaccess::get_user_u32(address).ok().map(|value| value as u16) }
fn read_u32(address: u64) -> Option<u32> { uaccess::get_user_u32(address).ok() }
