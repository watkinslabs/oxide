//! Where a message's lParam record lives: the client's memory, or a record
//! the kernel built. Both are reached through one `Memory`, so sizing,
//! packing and the reply copy see one address space.
use alloc::vec::Vec;

/// Byte access to one address space. `false` is a fault.
pub(crate) trait Memory {
    fn read(&mut self, address: u64, out: &mut [u8]) -> bool;
    fn write(&mut self, address: u64, bytes: &[u8]) -> bool;
}

/// Address a kernel-built lParam record is seen at. Never a user address on
/// either arch; a pointer field inside the record that names
/// `KERNEL_LPARAM + offset` resolves into the same record.
pub(crate) const KERNEL_LPARAM: u64 = 0xffff_c000_0000_0000;
/// String reads stop at a page boundary so a terminator just before an
/// unmapped page is never read past.
const PAGE: u64 = 4096;
const CHUNK: u64 = 64;
/// Longest string one lParam may carry; longer is treated as a fault.
pub(crate) const MAX_STRING_BYTES: usize = 1 << 20;

/// One procedure call's lParam.
pub(crate) enum LParam<'a> {
    /// A plain value, or a pointer into the client's own memory.
    Value(u64),
    /// A record the kernel built; packed from and the reply copied back into it.
    /// Its producers are the create and position owners (`31fd`), not yet migrated.
    #[allow(dead_code)]
    Kernel(&'a mut [u8]),
}

/// `user` plus the kernel record, if any, mapped at `KERNEL_LPARAM`.
pub(crate) struct View<'a, U: Memory> { pub user: U, kernel: Option<&'a mut [u8]> }

impl<'a, U: Memory> View<'a, U> {
    /// The view and the lParam value the call carries. # C: O(1)
    pub(crate) fn new(user: U, lparam: LParam<'a>) -> (Self, u64) {
        match lparam {
            LParam::Value(value) => (Self { user, kernel: None }, value),
            LParam::Kernel(record) => (Self { user, kernel: Some(record) }, KERNEL_LPARAM),
        }
    }

    /// Where one access lands. # C: O(1)
    fn target(&self, address: u64, len: usize) -> Target {
        if address < KERNEL_LPARAM { return Target::User; }
        let Some(record) = self.kernel.as_deref() else { return Target::Fault };
        let Ok(start) = usize::try_from(address - KERNEL_LPARAM) else { return Target::Fault };
        match start.checked_add(len) {
            Some(end) if end <= record.len() => Target::Kernel(start..end),
            _ => Target::Fault,
        }
    }
}

enum Target { Kernel(core::ops::Range<usize>), User, Fault }

impl<U: Memory> Memory for View<'_, U> {
    fn read(&mut self, address: u64, out: &mut [u8]) -> bool {
        match self.target(address, out.len()) {
            Target::Kernel(range) => { out.copy_from_slice(&self.kernel.as_deref().expect("kernel target")[range]); true }
            Target::User => self.user.read(address, out),
            Target::Fault => false,
        }
    }
    fn write(&mut self, address: u64, bytes: &[u8]) -> bool {
        match self.target(address, bytes.len()) {
            Target::Kernel(range) => { self.kernel.as_deref_mut().expect("kernel target")[range].copy_from_slice(bytes); true }
            Target::User => self.user.write(address, bytes),
            Target::Fault => false,
        }
    }
}

/// Bytes per character. # C: O(1)
pub(crate) const fn char_size(ansi: bool) -> usize { if ansi { 1 } else { 2 } }

/// A NUL-terminated string's bytes, terminator included. `None` on a fault
/// or a string past `MAX_STRING_BYTES`. # C: O(len)
pub(crate) fn read_string(mem: &mut impl Memory, address: u64, ansi: bool) -> Option<Vec<u8>> {
    let unit = char_size(ansi);
    let mut bytes = Vec::new();
    let mut scanned = 0;
    loop {
        let at = address.checked_add(bytes.len() as u64)?;
        let old = bytes.len();
        // A chunk may run past the end of a short record; such a chunk is
        // retried one character at a time.
        let mut len = CHUNK.min(PAGE - at % PAGE) as usize;
        bytes.try_reserve(len).ok()?;
        bytes.resize(old + len, 0);
        if !mem.read(at, &mut bytes[old..]) {
            len = unit;
            bytes.truncate(old + len);
            if !mem.read(at, &mut bytes[old..]) { return None; }
        }
        while scanned + unit <= bytes.len() {
            if bytes[scanned..scanned + unit].iter().all(|byte| *byte == 0) {
                bytes.truncate(scanned + unit);
                return Some(bytes);
            }
            scanned += unit;
        }
        if bytes.len() > MAX_STRING_BYTES { return None; }
    }
}

/// `string_size` of a string inside `buffer`, bounded by the buffer: a
/// string with no terminator measures the whole buffer. # C: O(len)
pub(crate) fn string_size_in(buffer: &[u8], ansi: bool) -> usize {
    let unit = char_size(ansi);
    buffer.chunks_exact(unit).position(|chunk| chunk.iter().all(|byte| *byte == 0))
        .map_or(buffer.len(), |index| (index + 1) * unit)
}

/// Whether a string-pointer field holds a resource ordinal instead. # C: O(1)
pub(crate) const fn is_int_resource(value: u64) -> bool { value <= super::uapi::MAX_INT_RESOURCE }

/// Little-endian scalar reads from a record. # C: O(1)
pub(crate) fn u64_at(bytes: &[u8], at: usize) -> u64 {
    bytes.get(at..at + 8).map_or(0, |b| u64::from_le_bytes(b.try_into().expect("eight bytes")))
}
/// # C: O(1)
pub(crate) fn u32_at(bytes: &[u8], at: usize) -> u32 {
    bytes.get(at..at + 4).map_or(0, |b| u32::from_le_bytes(b.try_into().expect("four bytes")))
}
/// # C: O(1)
pub(crate) fn put(bytes: &mut [u8], at: usize, value: &[u8]) { bytes[at..at + value.len()].copy_from_slice(value); }

/// Read one scalar from memory. # C: O(1)
pub(crate) fn read_u64(mem: &mut impl Memory, address: u64) -> Option<u64> {
    let mut raw = [0u8; 8];
    mem.read(address, &mut raw).then(|| u64::from_le_bytes(raw))
}
/// # C: O(1)
pub(crate) fn read_u32(mem: &mut impl Memory, address: u64) -> Option<u32> {
    let mut raw = [0u8; 4];
    mem.read(address, &mut raw).then(|| u32::from_le_bytes(raw))
}
/// # C: O(1)
pub(crate) fn read_u16(mem: &mut impl Memory, address: u64) -> Option<u16> {
    let mut raw = [0u8; 2];
    mem.read(address, &mut raw).then(|| u16::from_le_bytes(raw))
}
