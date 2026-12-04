//! Find one export of the process's NTDLL through the loader list the PEB
//! publishes, reading the mapped image (RVA layout) through `read`.

/// x86-64 PEB / loader-list / module-entry / image-header offsets.
const PEB_LDR: u64 = 0x18;
const LDR_IN_LOAD_ORDER: u64 = 0x10;
const ENTRY_DLL_BASE: u64 = 0x30;
const ENTRY_BASE_NAME: u64 = 0x58;
const DOS_LFANEW: u64 = 0x3c;
const NT_OPTIONAL: u64 = 0x18;
const OPTIONAL64_EXPORT_DIR: u64 = 0x70;
const EXPORT_FUNCTIONS: u64 = 0x14;
const EXPORT_NAMES: u64 = 0x18;
const EXPORT_FUNCTION_TABLE: u64 = 0x1c;
const EXPORT_NAME_TABLE: u64 = 0x20;
const EXPORT_ORDINAL_TABLE: u64 = 0x24;
/// Bound on modules walked and names compared, so a corrupt list ends.
const MAX_MODULES: usize = 4096;
const MAX_NAME: usize = 64;
/// The module whose service stubs the forwarders enter.
pub const NTDLL: &str = "ntdll.dll";

/// Little-endian reads of the current address space; `None` when unreadable.
pub trait Memory {
    fn u16(&self, at: u64) -> Option<u16>;
    fn u32(&self, at: u64) -> Option<u32>;
    fn u64(&self, at: u64) -> Option<u64>;
    fn u8(&self, at: u64) -> Option<u8>;
}

/// Base of the loaded module named `name` (case-insensitive), walking the
/// PEB's in-load-order list. # C: O(modules × name)
pub fn module_base(mem: &impl Memory, peb: u64, name: &str) -> Option<u64> {
    let ldr = mem.u64(peb.checked_add(PEB_LDR)?)?;
    if ldr == 0 { return None; }
    let head = ldr.checked_add(LDR_IN_LOAD_ORDER)?;
    let mut link = mem.u64(head)?;
    for _ in 0..MAX_MODULES {
        if link == head || link == 0 { return None; }
        let length = mem.u16(link + ENTRY_BASE_NAME)? as usize / 2;
        let buffer = mem.u64(link + ENTRY_BASE_NAME + 8)?;
        if length == name.len() && name.bytes().enumerate().all(|(i, c)| {
            mem.u16(buffer + 2 * i as u64).is_some_and(|unit| unit < 0x80 && (unit as u8).eq_ignore_ascii_case(&c))
        }) {
            return mem.u64(link + ENTRY_DLL_BASE).filter(|base| *base != 0);
        }
        link = mem.u64(link)?;
    }
    None
}

/// Address of the export `name` of the image mapped at `base`. A forwarded
/// export (its address inside the export directory) is not a callable stub.
/// # C: O(exports × name)
pub fn export_address(mem: &impl Memory, base: u64, name: &str) -> Option<u64> {
    let nt = base + mem.u32(base + DOS_LFANEW)? as u64;
    let dir_rva = mem.u32(nt + NT_OPTIONAL + OPTIONAL64_EXPORT_DIR)? as u64;
    let dir_size = mem.u32(nt + NT_OPTIONAL + OPTIONAL64_EXPORT_DIR + 4)? as u64;
    if dir_rva == 0 { return None; }
    let dir = base + dir_rva;
    let functions = mem.u32(dir + EXPORT_FUNCTIONS)?;
    let names = mem.u32(dir + EXPORT_NAMES)?;
    let function_table = base + mem.u32(dir + EXPORT_FUNCTION_TABLE)? as u64;
    let name_table = base + mem.u32(dir + EXPORT_NAME_TABLE)? as u64;
    let ordinal_table = base + mem.u32(dir + EXPORT_ORDINAL_TABLE)? as u64;
    for i in 0..names as u64 {
        let text = base + mem.u32(name_table + 4 * i)? as u64;
        if !c_name_is(mem, text, name) { continue; }
        let ordinal = mem.u16(ordinal_table + 2 * i)? as u32;
        if ordinal >= functions { return None; }
        let rva = mem.u32(function_table + 4 * ordinal as u64)? as u64;
        if rva == 0 || (rva >= dir_rva && rva < dir_rva + dir_size) { return None; }
        return Some(base + rva);
    }
    None
}

fn c_name_is(mem: &impl Memory, at: u64, name: &str) -> bool {
    if name.len() >= MAX_NAME { return false; }
    name.bytes().chain([0]).enumerate().all(|(i, c)| mem.u8(at + i as u64) == Some(c))
}
