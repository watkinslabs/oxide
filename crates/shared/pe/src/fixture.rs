//! Hosted-test fixtures shared by every PE consumer's tests: a minimal PE32+
//! image, one importing a named module, a PE32 IL-only assembly, and an independent API-set schema v6
//! namespace encoder. Not part of any kernel build.

use alloc::{vec, vec::Vec};

use crate::{IMAGE_DIRECTORY_ENTRY_IMPORT, IMAGE_FILE_MACHINE_AMD64, IMAGE_NT_OPTIONAL_HDR64_MAGIC, SectionFlags};

pub const OPT: usize = 0x98;
pub const SEC: usize = 0x188;

/// One-section PE32+ image with an `int3` at its entry. # C: O(1)
pub fn image() -> Vec<u8> {
    let mut b = vec![0u8; 0x800]; b[..2].copy_from_slice(b"MZ"); b[0x3c..0x40].copy_from_slice(&(0x80u32).to_le_bytes());
    b[0x80..0x84].copy_from_slice(b"PE\0\0"); b[0x84..0x86].copy_from_slice(&IMAGE_FILE_MACHINE_AMD64.to_le_bytes()); b[0x86..0x88].copy_from_slice(&1u16.to_le_bytes()); b[0x94..0x96].copy_from_slice(&240u16.to_le_bytes());
    b[OPT..OPT + 2].copy_from_slice(&IMAGE_NT_OPTIONAL_HDR64_MAGIC.to_le_bytes()); b[OPT + 16..OPT + 20].copy_from_slice(&0x1010u32.to_le_bytes()); b[OPT + 24..OPT + 32].copy_from_slice(&0x1000_0000u64.to_le_bytes()); b[OPT + 32..OPT + 36].copy_from_slice(&0x1000u32.to_le_bytes()); b[OPT + 36..OPT + 40].copy_from_slice(&0x200u32.to_le_bytes()); b[OPT + 56..OPT + 60].copy_from_slice(&0x3000u32.to_le_bytes()); b[OPT + 60..OPT + 64].copy_from_slice(&0x400u32.to_le_bytes()); b[OPT + 108..OPT + 112].copy_from_slice(&16u32.to_le_bytes());
    b[SEC..SEC + 8].copy_from_slice(b".text\0\0\0"); b[SEC + 8..SEC + 12].copy_from_slice(&0x200u32.to_le_bytes()); b[SEC + 12..SEC + 16].copy_from_slice(&0x1000u32.to_le_bytes()); b[SEC + 16..SEC + 20].copy_from_slice(&0x200u32.to_le_bytes()); b[SEC + 20..SEC + 24].copy_from_slice(&0x400u32.to_le_bytes()); b[SEC + 36..SEC + 40].copy_from_slice(&(SectionFlags::MEM_READ | SectionFlags::MEM_EXECUTE).to_le_bytes()); b[0x410] = 0xcc; b
}

/// Relative address of the one absolute pointer `paged_image` relocates.
pub const PAGED_POINTER_RVA: u32 = 0x1010;
/// `paged_image`'s `.data` relative address: a whole writable file page.
pub const PAGED_DATA_RVA: u32 = 0x3000;
/// `paged_image`'s `.data` page that is part file, part zero.
pub const PAGED_BOUNDARY_RVA: u32 = 0x4000;

/// Three-section PE32+ image laid out page by page when `aligned`
/// (FileAlignment 0x1000), else packed at FileAlignment 0x200: `.text` (R+X,
/// two full pages, a pointer at `PAGED_POINTER_RVA` its one relocation),
/// `.data` (R+W, 0x1800 file bytes in a 0x2800-byte section, the rest of its
/// last file page foreign bytes), `.reloc` (R). SizeOfImage 0x7000.
/// # C: O(file)
pub fn paged_image(preferred: u64, aligned: bool) -> Vec<u8> {
    let (align, text, data, reloc, len) = if aligned { (0x1000u32, 0x1000u32, 0x3000u32, 0x5000u32, 0x6000usize) }
        else { (0x200, 0x400, 0x2400, 0x3c00, 0x3e00) };
    let mut b = vec![0u8; len];
    let put32 = |b: &mut Vec<u8>, at: usize, v: u32| b[at..at + 4].copy_from_slice(&v.to_le_bytes());
    b[..2].copy_from_slice(b"MZ"); put32(&mut b, 0x3c, 0x80);
    b[0x80..0x84].copy_from_slice(b"PE\0\0"); b[0x84..0x86].copy_from_slice(&IMAGE_FILE_MACHINE_AMD64.to_le_bytes());
    b[0x86..0x88].copy_from_slice(&3u16.to_le_bytes()); b[0x94..0x96].copy_from_slice(&240u16.to_le_bytes());
    b[OPT..OPT + 2].copy_from_slice(&IMAGE_NT_OPTIONAL_HDR64_MAGIC.to_le_bytes());
    put32(&mut b, OPT + 16, 0x1000); b[OPT + 24..OPT + 32].copy_from_slice(&preferred.to_le_bytes());
    put32(&mut b, OPT + 32, 0x1000); put32(&mut b, OPT + 36, align); put32(&mut b, OPT + 56, 0x7000); put32(&mut b, OPT + 60, 0x400);
    b[OPT + 70..OPT + 72].copy_from_slice(&0x0040u16.to_le_bytes()); put32(&mut b, OPT + 108, 16);
    let dir = OPT + 112 + crate::IMAGE_DIRECTORY_ENTRY_BASERELOC * 8;
    put32(&mut b, dir, 0x6000); put32(&mut b, dir + 4, 12);
    let read = SectionFlags::MEM_READ;
    for (index, (name, vsize, rva, raw_size, raw, flags)) in [
        (b".text\0\0\0", 0x2000u32, 0x1000u32, 0x2000u32, text, read | SectionFlags::MEM_EXECUTE),
        (b".data\0\0\0", 0x2800, PAGED_DATA_RVA, 0x1800, data, read | SectionFlags::MEM_WRITE),
        (b".reloc\0\0", 0xc, 0x6000, align, reloc, read),
    ].into_iter().enumerate() {
        let at = SEC + index * 40;
        b[at..at + 8].copy_from_slice(name);
        put32(&mut b, at + 8, vsize); put32(&mut b, at + 12, rva); put32(&mut b, at + 16, raw_size);
        put32(&mut b, at + 20, raw); put32(&mut b, at + 36, flags);
    }
    for at in 0..0x2000usize { b[text as usize + at] = (at % 251) as u8 | 1; }
    let pointer = text as usize + (PAGED_POINTER_RVA - 0x1000) as usize;
    b[pointer..pointer + 8].copy_from_slice(&(preferred + PAGED_DATA_RVA as u64).to_le_bytes());
    for at in 0..0x1800usize { b[data as usize + at] = 0x5a; }
    // The rest of .data's last file page belongs to no section and must not leak.
    for at in data as usize + 0x1800..(data as usize + 0x2000).min(reloc as usize) { b[at] = 0xa5; }
    let r = reloc as usize;
    put32(&mut b, r, 0x1000); put32(&mut b, r + 4, 12);
    b[r + 8..r + 10].copy_from_slice(&((10u16 << 12) | 0x10).to_le_bytes());
    b
}

/// `image()` importing `dependency` (≤32 bytes) with no thunks. # C: O(1)
pub fn imports_image(dependency: &[u8]) -> Vec<u8> {
    let mut b = image();
    let dir = OPT + 112 + IMAGE_DIRECTORY_ENTRY_IMPORT * 8;
    b[dir..dir + 4].copy_from_slice(&0x1100u32.to_le_bytes()); b[dir + 4..dir + 8].copy_from_slice(&40u32.to_le_bytes());
    b[0x50c..0x510].copy_from_slice(&0x1160u32.to_le_bytes()); b[0x510..0x514].copy_from_slice(&0x1180u32.to_le_bytes());
    let end = 0x560 + dependency.len(); b[0x560..end].copy_from_slice(dependency); b[end] = 0;
    b[0x580..0x588].copy_from_slice(&0u64.to_le_bytes());
    b
}

/// `IMAGE_COR20_HEADER.Flags` an IL-only AnyCPU assembly carries.
pub const COMIMAGE_FLAGS_ILONLY: u32 = 0x0000_0001;
/// The flag a 32-bit-only (x86-targeted) assembly adds.
pub const COMIMAGE_FLAGS_32BITREQUIRED: u32 = 0x0000_0002;
/// `il_only_image`'s preferred base, entry and runtime-header address.
pub const IL_ONLY_BASE: u64 = 0x40_0000;
pub const IL_ONLY_ENTRY_RVA: u32 = 0x2040;
pub const IL_ONLY_COR20_RVA: u32 = 0x2008;

/// A PE32 i386 executable shaped like a .NET assembly: one `.text` section
/// (R+X, SectionAlignment 0x2000) holding a version-2.5 runtime header with
/// `cor_flags` and a `jmp [import]` entry stub. # C: O(1)
pub fn il_only_image(cor_flags: u32) -> Vec<u8> {
    const OPT32: usize = 0x98;
    const SEC32: usize = OPT32 + 224;
    const COM_DESCRIPTOR: usize = 14;
    let mut b = vec![0u8; 0x400];
    let put16 = |b: &mut Vec<u8>, at: usize, v: u16| b[at..at + 2].copy_from_slice(&v.to_le_bytes());
    let put32 = |b: &mut Vec<u8>, at: usize, v: u32| b[at..at + 4].copy_from_slice(&v.to_le_bytes());
    b[..2].copy_from_slice(b"MZ"); put32(&mut b, 0x3c, 0x80);
    b[0x80..0x84].copy_from_slice(b"PE\0\0"); put16(&mut b, 0x84, crate::IMAGE_FILE_MACHINE_I386);
    put16(&mut b, 0x86, 1); put16(&mut b, 0x94, 224); put16(&mut b, 0x96, 0x0102);
    put16(&mut b, OPT32, crate::IMAGE_NT_OPTIONAL_HDR32_MAGIC);
    put32(&mut b, OPT32 + 4, 0x200); put32(&mut b, OPT32 + 16, IL_ONLY_ENTRY_RVA);
    put32(&mut b, OPT32 + 28, IL_ONLY_BASE as u32); put32(&mut b, OPT32 + 32, 0x2000); put32(&mut b, OPT32 + 36, 0x200);
    put16(&mut b, OPT32 + 40, 4); put16(&mut b, OPT32 + 48, 4);
    put32(&mut b, OPT32 + 56, 0x4000); put32(&mut b, OPT32 + 60, 0x200);
    put16(&mut b, OPT32 + 68, 3); put16(&mut b, OPT32 + 70, 0x8540);
    put32(&mut b, OPT32 + 72, 0x10_0000); put32(&mut b, OPT32 + 76, 0x1000);
    put32(&mut b, OPT32 + 92, 16);
    put32(&mut b, OPT32 + 96 + COM_DESCRIPTOR * 8, IL_ONLY_COR20_RVA); put32(&mut b, OPT32 + 100 + COM_DESCRIPTOR * 8, 72);
    b[SEC32..SEC32 + 8].copy_from_slice(b".text\0\0\0");
    put32(&mut b, SEC32 + 8, 0x100); put32(&mut b, SEC32 + 12, 0x2000); put32(&mut b, SEC32 + 16, 0x200);
    put32(&mut b, SEC32 + 20, 0x200); put32(&mut b, SEC32 + 36, 0x6000_0020);
    let cor = 0x200 + (IL_ONLY_COR20_RVA - 0x2000) as usize;
    put32(&mut b, cor, 72); put16(&mut b, cor + 4, 2); put16(&mut b, cor + 6, 5); put32(&mut b, cor + 16, cor_flags);
    let entry = 0x200 + (IL_ONLY_ENTRY_RVA - 0x2000) as usize;
    b[entry..entry + 2].copy_from_slice(&[0xff, 0x25]);
    put32(&mut b, entry + 2, IL_ONLY_BASE as u32 + 0x2000);
    b
}

const FACTOR: u32 = 31;

fn wide(text: &str) -> Vec<u8> { text.encode_utf16().flat_map(u16::to_le_bytes).collect() }

/// Encode a v6 namespace independently of the decoder: header, entry table,
/// value table, string pool, hash table sorted by hash. Each contract lists
/// `(host, target)` values; an empty host is the default value.
/// # C: O(N_contracts log N_contracts + string bytes)
pub fn namespace(contracts: &[(&str, &[(&str, &str)])]) -> Vec<u8> {
    let count = contracts.len();
    let entry_off = 28;
    let value_off = entry_off + count * 24;
    let values: usize = contracts.iter().map(|(_, values)| values.len().max(1)).sum();
    let string_off = value_off + values * 20;
    let mut strings = Vec::new();
    let mut add = |text: &str| -> (u32, u32) {
        if text.is_empty() { return (0, 0); }
        let at = string_off + strings.len();
        strings.extend(wide(text));
        (at as u32, (text.len() * 2) as u32)
    };
    let mut entries = Vec::new();
    let mut value_bytes = Vec::new();
    let mut hashes = Vec::new();
    let mut next_value = value_off;
    for (index, (name, values)) in contracts.iter().enumerate() {
        let hash_len = name.rfind('-').unwrap();
        let hash = name[..hash_len].bytes().fold(0u32, |hash, byte| hash.wrapping_mul(FACTOR).wrapping_add(byte.to_ascii_lowercase() as u32));
        hashes.push((hash, index as u32));
        let (name_at, name_len) = add(name);
        for field in [1, name_at, name_len, (hash_len * 2) as u32, next_value as u32, values.len().max(1) as u32] {
            entries.extend(field.to_le_bytes());
        }
        if values.is_empty() { value_bytes.extend([0u8; 20]); }
        for (host, target) in values.iter() {
            let (host_at, host_len) = add(host);
            let (target_at, target_len) = add(target);
            for field in [0, host_at, host_len, target_at, target_len] { value_bytes.extend(field.to_le_bytes()); }
        }
        next_value += values.len().max(1) * 20;
    }
    hashes.sort();
    let hash_off = (string_off + strings.len() + 3) & !3;
    let size = hash_off + count * 8;
    let mut out = Vec::new();
    for field in [6u32, size as u32, 0, count as u32, entry_off as u32, hash_off as u32, FACTOR] { out.extend(field.to_le_bytes()); }
    out.extend(entries); out.extend(value_bytes); out.extend(strings);
    out.resize(hash_off, 0);
    for (hash, index) in hashes { out.extend(hash.to_le_bytes()); out.extend(index.to_le_bytes()); }
    out
}

