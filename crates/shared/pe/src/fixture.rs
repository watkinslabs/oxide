//! Hosted-test fixtures shared by every PE consumer's tests: a minimal PE32+
//! image, one importing a named module, and an independent API-set schema v6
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

