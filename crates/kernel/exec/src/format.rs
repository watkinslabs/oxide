//! Built-in executable formats (`31e§1`). ELF is the native loader's own
//! format; an x86-64 PE32+ image is the other built-in format, claimed before
//! any registrable handler (binfmt_misc, `#!`) so no registration can route it.

/// `e_lfanew`: file offset of the PE signature in the DOS header.
const DOS_LFANEW_OFFSET: usize = 0x3c;
const PE_SIGNATURE: &[u8; 4] = b"PE\0\0";
/// COFF header bytes before the optional header.
const COFF_HEADER_BYTES: usize = 20;

/// Executable format the exec path dispatches on.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum BinaryFormat { Elf, Pe, Unknown }

/// Classify a whole image. `Pe` only for a DOS header whose `e_lfanew` names a
/// `PE\0\0` signature with machine AMD64 and a PE32+ optional header: a 32-bit
/// or foreign-machine PE is not a built-in format. # C: O(1)
pub fn identify(blob: &[u8]) -> BinaryFormat {
    if blob.starts_with(b"\x7fELF") { return BinaryFormat::Elf; }
    if pe_x86_64(blob) { BinaryFormat::Pe } else { BinaryFormat::Unknown }
}

/// Whether `blob` is a built-in PE image (`identify`). # C: O(1)
pub fn pe_x86_64(blob: &[u8]) -> bool {
    let read16 = |at: usize| blob.get(at..at + 2).map(|b| u16::from_le_bytes([b[0], b[1]]));
    if !blob.starts_with(b"MZ") { return false; }
    let Some(lfanew) = blob.get(DOS_LFANEW_OFFSET..DOS_LFANEW_OFFSET + 4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize) else { return false; };
    let Some(coff) = lfanew.checked_add(PE_SIGNATURE.len()) else { return false; };
    if blob.get(lfanew..coff) != Some(PE_SIGNATURE.as_slice()) { return false; }
    let Some(optional) = coff.checked_add(COFF_HEADER_BYTES) else { return false; };
    read16(coff) == Some(pe::IMAGE_FILE_MACHINE_AMD64) && read16(optional) == Some(pe::IMAGE_NT_OPTIONAL_HDR64_MAGIC)
}

#[cfg(test)]
#[path = "tests/format.rs"]
mod tests;
