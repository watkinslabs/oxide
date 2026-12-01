//! Versioned native Unix-library loader callback ABI (`31y§2`).
//!
//! The kernel resolves a builtin module's Unix library path and enters the
//! process's own dynamic loader through a registered helper; the helper
//! answers with an NTSTATUS and fills the reply fields of the request record.

pub const INFO_CLASS: u64 = 1008;
pub const VERSION: u32 = 1;
pub const REGISTER: u64 = 0;
/// Registration token in the process callback registry.
pub const TOKEN: u64 = 0x4e54_4c44_554c;
/// `op`: open the library and publish its Unix-call table.
pub const OP_LOAD: u32 = 1;
/// `op`: drop one reference on a by-name module handle.
pub const OP_UNLOAD: u32 = 2;
/// `flags`: select the WoW64 Unix-call table.
pub const FLAG_WOW64: u32 = 1;
/// `flags`: by-name query; a failed load releases its handle.
pub const FLAG_BY_NAME: u32 = 2;
pub const MAX_PATH: u32 = 4096;
pub const MAX_NAME: u32 = 255;
pub const SUCCESS: u64 = 0;
pub const INVALID: u64 = 0xc000_000d;
pub const NOT_READY: u64 = 0xc000_00a3;
pub const STATUS_NO_MEMORY: u64 = 0xc000_0017;
pub const STATUS_INVALID_HANDLE: u64 = 0xc000_0008;
pub const STATUS_DLL_NOT_FOUND: u64 = 0xc000_0135;
pub const STATUS_ENTRYPOINT_NOT_FOUND: u64 = 0xc000_0139;
/// Exported Unix-call table symbols and the initialization entry.
pub const FUNCS_SYMBOL: &[u8] = b"__wine_unix_call_funcs\0";
pub const WOW64_FUNCS_SYMBOL: &[u8] = b"__wine_unix_call_wow64_funcs\0";
pub const INIT_SYMBOL: &[u8] = b"__wine_unix_lib_init\0";

/// Callback payload header; `path`/`name` name NUL-terminated copies that
/// follow it in the payload. Reply fields: LOAD writes `module` (dynamic
/// loader handle) and `funcs` (selected table, 0 for an init-only library);
/// UNLOAD reads `module` and writes `funcs`/`wow64_funcs` with each table the
/// close retired (0 while the object stays loaded).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Request {
    pub version: u32, pub op: u32, pub flags: u32, pub path_len: u32,
    pub path: u64, pub name_len: u32, pub reserved: u32, pub name: u64,
    pub module: u64, pub funcs: u64, pub wow64_funcs: u64,
}

pub const REQUEST_BYTES: usize = core::mem::size_of::<Request>();
pub const MODULE_OFFSET: usize = 40;
pub const FUNCS_OFFSET: usize = 48;
pub const WOW64_FUNCS_OFFSET: usize = 56;

impl Request {
    /// Bounds both sides check before any string is touched. # C: O(1)
    pub fn valid(&self) -> bool {
        self.version == VERSION && self.reserved == 0
            && match self.op {
                OP_LOAD => self.flags & !(FLAG_WOW64 | FLAG_BY_NAME) == 0
                    && (1..=MAX_PATH).contains(&self.path_len) && (1..=MAX_NAME).contains(&self.name_len),
                OP_UNLOAD => self.flags == 0 && self.path_len == 0 && self.name_len == 0 && self.module != 0,
                _ => false,
            }
    }

    fn bytes(&self) -> [u8; REQUEST_BYTES] {
        let words = [
            self.version as u64 | (self.op as u64) << 32, self.flags as u64 | (self.path_len as u64) << 32,
            self.path, self.name_len as u64 | (self.reserved as u64) << 32, self.name,
            self.module, self.funcs, self.wow64_funcs,
        ];
        let mut out = [0u8; REQUEST_BYTES];
        for (slot, word) in out.chunks_exact_mut(8).zip(words) { slot.copy_from_slice(&word.to_le_bytes()); }
        out
    }
}

/// Build a LOAD payload: header, then `path\0`, then `name\0`. `None` when a
/// string is empty, oversized or carries NUL. # C: O(path + name)
pub fn load_payload(path: &[u8], name: &[u8], flags: u32) -> Option<alloc::vec::Vec<u8>> {
    if path.first() != Some(&b'/') || path.contains(&0) || name.contains(&0) { return None; }
    let request = Request { version: VERSION, op: OP_LOAD, flags,
        path_len: u32::try_from(path.len()).ok()?, name_len: u32::try_from(name.len()).ok()?, ..Request::default() };
    if !request.valid() { return None; }
    let mut out = alloc::vec::Vec::new();
    out.try_reserve_exact(REQUEST_BYTES + path.len() + name.len() + 2).ok()?;
    out.extend_from_slice(&request.bytes());
    out.extend_from_slice(path); out.push(0);
    out.extend_from_slice(name); out.push(0);
    Some(out)
}

/// Point a LOAD payload's string fields at its user copy at `at`. # C: O(1)
pub fn place_load_payload(at: u64, payload: &mut [u8]) {
    if payload.len() < REQUEST_BYTES { return; }
    let path_len = u32::from_le_bytes(payload[12..16].try_into().unwrap()) as u64;
    let path = at + REQUEST_BYTES as u64;
    payload[16..24].copy_from_slice(&path.to_le_bytes());
    payload[32..40].copy_from_slice(&(path + path_len + 1).to_le_bytes());
}

/// Build an UNLOAD payload for one by-name module handle. # C: O(1)
pub fn unload_payload(module: u64) -> Option<[u8; REQUEST_BYTES]> {
    let request = Request { version: VERSION, op: OP_UNLOAD, module, ..Request::default() };
    request.valid().then(|| request.bytes())
}

/// Read the reply words out of a payload copied back from user memory.
/// # C: O(1)
pub fn reply_words(payload: &[u8]) -> Option<(u64, u64, u64)> {
    let word = |at: usize| payload.get(at..at + 8).map(|b| u64::from_le_bytes(b.try_into().unwrap()));
    Some((word(MODULE_OFFSET)?, word(FUNCS_OFFSET)?, word(WOW64_FUNCS_OFFSET)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_layout_is_fixed() {
        assert_eq!(REQUEST_BYTES, 64);
        let request = Request { module: 0x11, funcs: 0x22, wow64_funcs: 0x33, ..Request::default() };
        assert_eq!(reply_words(&request.bytes()), Some((0x11, 0x22, 0x33)));
    }

    #[test]
    fn load_payload_places_both_strings_after_the_header() {
        let mut payload = load_payload(b"/wine/ws2_32.so", b"ws2_32.so", FLAG_BY_NAME).unwrap();
        place_load_payload(0x7000, &mut payload);
        let path = u64::from_le_bytes(payload[16..24].try_into().unwrap());
        let name = u64::from_le_bytes(payload[32..40].try_into().unwrap());
        assert_eq!(path, 0x7000 + 64);
        assert_eq!(&payload[(path - 0x7000) as usize..][..16], b"/wine/ws2_32.so\0");
        assert_eq!(&payload[(name - 0x7000) as usize..][..10], b"ws2_32.so\0");
    }

    #[test]
    fn load_payload_refuses_relative_empty_or_nul_strings() {
        assert!(load_payload(b"ws2_32.so", b"ws2_32.so", 0).is_none());
        assert!(load_payload(b"/a\0b", b"x.so", 0).is_none());
        assert!(load_payload(b"/a", b"", 0).is_none());
        assert!(load_payload(b"/a", b"x.so", 4).is_none());
    }

    #[test]
    fn unload_requires_a_module_handle() {
        assert!(unload_payload(0).is_none());
        assert!(unload_payload(0x1234).is_some());
    }
}
