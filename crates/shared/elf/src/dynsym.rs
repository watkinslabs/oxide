//! ELF64 dynamic symbol table reads for validated ET_DYN images.

use crate::parser::{ElfError, LoadSegment};
use crate::SharedObject;

const MAX_DYNAMIC_SYMBOLS: u64 = 65_536;

/// One validated dynamic symbol; a defined symbol's value is relative to
/// this object.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct DynamicSymbol<'a> { pub name: &'a [u8], pub value: u64, pub size: u64, pub defined: bool }

/// Read one symbol from the validated object's dynamic symbol table.
/// # C: O(1)
pub fn read_dynamic_symbol<'a>(file: &'a [u8], object: &SharedObject<'_>, index: u64) -> Result<DynamicSymbol<'a>, ElfError> {
    let dynamic = &object.dynamic;
    let loads = object.parsed.loads.as_slice();
    let table = dynamic.symtab_addr.ok_or(ElfError::Einval)?;
    let syment = dynamic.syment.ok_or(ElfError::Einval)?;
    if syment != 24 { return Err(ElfError::Einval); }
    let address = table.checked_add(index.checked_mul(syment).ok_or(ElfError::Einval)?).ok_or(ElfError::Einval)?;
    let off = vaddr_to_file(loads, address, 24).ok_or(ElfError::Einval)?;
    let name_off = u32_at(file, off)? as u64;
    let shndx = u16_at(file, off + 6)?;
    let value = u64_at(file, off + 8)?;
    let size = u64_at(file, off + 16)?;
    let strtab = dynamic.strtab_addr.ok_or(ElfError::Einval)?;
    let strsz = dynamic.strtab_size.ok_or(ElfError::Einval)?;
    let str_off = vaddr_to_file(loads, strtab, strsz).ok_or(ElfError::Einval)?;
    let name = file.get(str_off..str_off.checked_add(strsz as usize).ok_or(ElfError::Einval)?).ok_or(ElfError::Einval)?;
    let start = name_off as usize;
    let end = name.get(start..).ok_or(ElfError::Einval)?.iter().position(|b| *b == 0).map(|n| start + n).ok_or(ElfError::Einval)?;
    Ok(DynamicSymbol { name: &name[start..end], value, size, defined: shndx != 0 })
}

/// Collect the defined dynamic symbols advertised by the object's hash table.
/// GNU hash is preferred; the legacy SysV table is accepted as well.
/// # C: O(N_symbols)
pub fn collect_dynamic_symbols<'a>(file: &'a [u8], object: &SharedObject<'_>) -> Result<alloc::vec::Vec<DynamicSymbol<'a>>, ElfError> {
    let count = if let Some(hash) = object.dynamic.hash_addr { sysv_symbol_count(file, object, hash)? }
        else if let Some(hash) = object.dynamic.gnu_hash_addr { gnu_symbol_count(file, object, hash)? }
        else { return Err(ElfError::Einval); };
    if count > MAX_DYNAMIC_SYMBOLS { return Err(ElfError::Einval); }
    let mut symbols = alloc::vec::Vec::new();
    for index in 0..count {
        let symbol = read_dynamic_symbol(file, object, index)?;
        if symbol.defined && !symbol.name.is_empty() { symbols.push(symbol); }
    }
    Ok(symbols)
}

/// Collect the undefined (imported) dynamic symbols: the names the dynamic
/// loader binds against other objects. # C: O(N_symbols)
pub fn collect_undefined_symbols<'a>(file: &'a [u8], object: &SharedObject<'_>) -> Result<alloc::vec::Vec<DynamicSymbol<'a>>, ElfError> {
    let count = if let Some(hash) = object.dynamic.hash_addr { sysv_symbol_count(file, object, hash)? }
        else if let Some(hash) = object.dynamic.gnu_hash_addr { gnu_symbol_count(file, object, hash)? }
        else { return Err(ElfError::Einval); };
    if count > MAX_DYNAMIC_SYMBOLS { return Err(ElfError::Einval); }
    let mut symbols = alloc::vec::Vec::new();
    for index in 1..count {
        let symbol = read_dynamic_symbol(file, object, index)?;
        if !symbol.defined && !symbol.name.is_empty() { symbols.push(symbol); }
    }
    Ok(symbols)
}

/// The object's `DT_NEEDED` names, in order. # C: O(needed)
pub fn needed_names<'a>(file: &'a [u8], object: &SharedObject<'_>) -> Result<alloc::vec::Vec<&'a [u8]>, ElfError> {
    let dynamic = &object.dynamic;
    let strtab = dynamic.strtab_addr.ok_or(ElfError::Einval)?;
    let strsz = dynamic.strtab_size.ok_or(ElfError::Einval)?;
    let str_off = vaddr_to_file(object.parsed.loads.as_slice(), strtab, strsz).ok_or(ElfError::Einval)?;
    let table = file.get(str_off..str_off.checked_add(strsz as usize).ok_or(ElfError::Einval)?).ok_or(ElfError::Einval)?;
    dynamic.needed.iter().map(|off| {
        let rest = table.get(*off as usize..).ok_or(ElfError::Einval)?;
        let end = rest.iter().position(|b| *b == 0).ok_or(ElfError::Einval)?;
        Ok(&rest[..end])
    }).collect()
}

fn sysv_symbol_count(file: &[u8], object: &SharedObject<'_>, address: u64) -> Result<u64, ElfError> {
    let off = vaddr_to_file(object.parsed.loads.as_slice(), address, 8).ok_or(ElfError::Einval)?;
    Ok(u64::from(u32_at(file, off + 4)?))
}

fn gnu_symbol_count(file: &[u8], object: &SharedObject<'_>, address: u64) -> Result<u64, ElfError> {
    let off = vaddr_to_file(object.parsed.loads.as_slice(), address, 16).ok_or(ElfError::Einval)?;
    let buckets = u32_at(file, off)? as u64;
    let symoffset = u32_at(file, off + 4)? as u64;
    let bloom = u32_at(file, off + 8)? as u64;
    if buckets == 0 || bloom == 0 { return Err(ElfError::Einval); }
    let bloom_bytes: usize = bloom.checked_mul(8).ok_or(ElfError::Einval)?.try_into().map_err(|_| ElfError::Einval)?;
    let bucket_off = off.checked_add(16).ok_or(ElfError::Einval)?.checked_add(bloom_bytes).ok_or(ElfError::Einval)?;
    let mut max = 0;
    for bucket in 0..buckets {
        let bucket_bytes: usize = bucket.checked_mul(4).ok_or(ElfError::Einval)?.try_into().map_err(|_| ElfError::Einval)?;
        let value = u32_at(file, bucket_off.checked_add(bucket_bytes).ok_or(ElfError::Einval)?)? as u64;
        if value >= symoffset && value > max { max = value; }
    }
    if max == 0 { return Ok(symoffset); }
    loop {
        let chain = max.checked_sub(symoffset).ok_or(ElfError::Einval)?;
        let chain_base: usize = buckets.checked_mul(4).ok_or(ElfError::Einval)?.try_into().map_err(|_| ElfError::Einval)?;
        let chain_bytes: usize = chain.checked_mul(4).ok_or(ElfError::Einval)?.try_into().map_err(|_| ElfError::Einval)?;
        let chain_off = bucket_off.checked_add(chain_base).ok_or(ElfError::Einval)?
            .checked_add(chain_bytes).ok_or(ElfError::Einval)?;
        if u32_at(file, chain_off)? & 1 != 0 { return max.checked_add(1).ok_or(ElfError::Einval); }
        max = max.checked_add(1).ok_or(ElfError::Einval)?;
    }
}

fn vaddr_to_file(loads: &[LoadSegment], address: u64, size: u64) -> Option<usize> {
    loads.iter().find_map(|seg| {
        let end = address.checked_add(size)?;
        let seg_end = seg.vaddr.checked_add(seg.file_sz)?;
        if address >= seg.vaddr && end <= seg_end { seg.file_off.checked_add(address - seg.vaddr)?.try_into().ok() } else { None }
    })
}

fn u16_at(file: &[u8], off: usize) -> Result<u16, ElfError> { Ok(u16::from_le_bytes(file.get(off..off + 2).ok_or(ElfError::Einval)?.try_into().unwrap())) }
fn u32_at(file: &[u8], off: usize) -> Result<u32, ElfError> { Ok(u32::from_le_bytes(file.get(off..off + 4).ok_or(ElfError::Einval)?.try_into().unwrap())) }
fn u64_at(file: &[u8], off: usize) -> Result<u64, ElfError> { Ok(u64::from_le_bytes(file.get(off..off + 8).ok_or(ElfError::Einval)?.try_into().unwrap())) }

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn virtual_dynamic_table_address_maps_only_inside_file_bytes() {
        let loads = [LoadSegment { flags: crate::parser::PFlags::R, file_off: 0x200, file_sz: 0x80, vaddr: 0x1000, mem_sz: 0x1000, align: 0x1000 }];
        assert_eq!(vaddr_to_file(&loads, 0x1010, 16), Some(0x210));
        assert_eq!(vaddr_to_file(&loads, 0x1078, 16), None);
    }

    /// The host math library imports from the C library and needs it; its
    /// imports never include its own exports.
    #[test]
    fn host_libm_imports_and_needed_names_are_collectible() {
        let path = ["/lib64/libm.so.6", "/usr/lib64/libm.so.6", "/lib/x86_64-linux-gnu/libm.so.6"].into_iter()
            .find(|path| std::path::Path::new(path).is_file()).expect("host math library");
        let bytes = std::fs::read(path).unwrap();
        let object = crate::parse_shared_object(&bytes, crate::EM_X86_64).unwrap();
        let imports = collect_undefined_symbols(&bytes, &object).unwrap();
        let exports = collect_dynamic_symbols(&bytes, &object).unwrap();
        assert!(imports.iter().any(|symbol| symbol.name == b"qsort"));
        assert!(imports.iter().all(|symbol| !symbol.defined));
        assert!(!imports.iter().any(|symbol| symbol.name == b"sin"));
        assert!(exports.iter().any(|symbol| symbol.name == b"sin"));
        assert!(needed_names(&bytes, &object).unwrap().contains(&&b"libc.so.6"[..]));
    }

    #[test]
    fn installed_wine_vulkan_unixlib_exports_are_collectible() {
        let paths = [
            "/usr/lib64/wine/x86_64-unix/winevulkan.so",
            "/usr/lib/wine/x86_64-unix/winevulkan.so",
        ];
        let Some(path) = paths.iter().find(|path| std::path::Path::new(path).is_file()) else { return };
        let bytes = std::fs::read(path).unwrap();
        let object = crate::parse_shared_object(&bytes, crate::EM_X86_64).unwrap();
        let symbols = collect_dynamic_symbols(&bytes, &object).unwrap();
        assert!(symbols.iter().any(|symbol| symbol.name == b"__wine_unix_call_funcs"));
    }
}
