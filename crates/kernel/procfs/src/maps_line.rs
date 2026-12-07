// One `/proc/<pid>/maps` line, shared by `/proc/self/maps`, `/proc/<pid>/maps`
// and every `smaps` header so the three cannot disagree.
//
// Layout: `%08lx-%08lx %c%c%c%c %08llx %02x:%02x %lu ` then, when the VMA has
// a name, pad with spaces to column 72, one more space, and the name. A file
// VMA reports the file offset of its start, the device and inode of the mapped
// object and the path it was mapped through (pseudo files such as SysV
// segments and shared-anonymous memory render `/<name> (deleted)`); `\n` in a
// path is octal-escaped. A VMA with no name ends at the space after the inode.
//
// Ungated: the renderers that call it are kernel-target-only.

use alloc::vec::Vec;
use crate::maps_name::{is_initial_heap, is_initial_stack, tag_for, VmaFacts, VmaTag};

/// Column the name is padded to: `25 + 6 * sizeof(void *) - 1`.
const NAME_COLUMN: usize = 25 + 6 * 8 - 1;
/// Minimum hex digits for the address and offset fields.
const ADDR_DIGITS: usize = 8;
/// Minimum hex digits for each half of the device number.
const DEV_DIGITS: usize = 2;
/// Characters escaped in a path (`seq_path(m, path, "\n")`).
const PATH_ESCAPES: &[u8] = b"\n";

/// Address-space facts `[heap]` and `[stack]` are decided from.
#[derive(Debug, Clone, Copy, Default)]
pub struct MmFacts { pub start_brk: u64, pub brk: u64, pub start_stack: u64 }

/// Append one maps line for `vma`, newline included.
/// # C: O(path.len())
pub fn render_vma(out: &mut Vec<u8>, vma: &vmm::Vma, mm: MmFacts) {
    let (start, end) = (vma.start.as_u64(), vma.end.as_u64());
    let (pgoff, dev, ino, path) = match &vma.backing {
        vmm::VmaBacking::File { backing, off } =>
            (*off, vfs::Devt::from_raw(backing.dev() as u32), backing.ino(), Some(backing.map_path().unwrap_or(&[]))),
        _ => (0, vfs::Devt::from_raw(0), 0, None),
    };
    let line_start = out.len();
    push_hex_min(out, start, ADDR_DIGITS);
    out.push(b'-');
    push_hex_min(out, end, ADDR_DIGITS);
    out.push(b' ');
    let p = vma.prot;
    out.push(if p.contains(vmm::VmaProt::READ) { b'r' } else { b'-' });
    out.push(if p.contains(vmm::VmaProt::WRITE) { b'w' } else { b'-' });
    out.push(if p.contains(vmm::VmaProt::EXEC) { b'x' } else { b'-' });
    out.push(if vma.flags.contains(vmm::VmaFlags::SHARED) { b's' } else { b'p' });
    out.push(b' ');
    push_hex_min(out, pgoff, ADDR_DIGITS);
    out.push(b' ');
    push_hex_min(out, dev.major() as u64, DEV_DIGITS);
    out.push(b':');
    push_hex_min(out, dev.minor() as u64, DEV_DIGITS);
    out.push(b' ');
    push_dec(out, ino);
    out.push(b' ');
    let tag = tag_for(VmaFacts {
        has_file: path.is_some(),
        initial_heap: matches!(vma.backing, vmm::VmaBacking::Anonymous)
            && is_initial_heap(start, end, mm.start_brk, mm.brk),
        initial_stack: is_initial_stack(start, end, mm.start_stack),
        has_anon_name: vma.anon_name.is_some(),
    });
    let anon = vma.anon_name.as_deref().unwrap_or("").as_bytes();
    let name: (&[u8], &[u8], &[u8]) = match tag {
        VmaTag::FilePath => (b"", path.unwrap_or(&[]), b""),
        VmaTag::AnonShmem => (b"[anon_shmem:", anon, b"]"),
        VmaTag::AnonName => (b"[anon:", anon, b"]"),
        VmaTag::Heap => (b"[heap]", b"", b""),
        VmaTag::Stack => (b"[stack]", b"", b""),
        VmaTag::None => (b"", b"", b""),
    };
    if !(name.0.is_empty() && name.1.is_empty()) {
        while out.len() - line_start < NAME_COLUMN { out.push(b' '); }
        out.push(b' ');
        out.extend_from_slice(name.0);
        if tag == VmaTag::FilePath { push_escaped(out, name.1); } else { out.extend_from_slice(name.1); }
        out.extend_from_slice(name.2);
    }
    out.push(b'\n');
}

/// Lowercase hex, zero-padded to at least `min` digits. # C: O(digits)
fn push_hex_min(out: &mut Vec<u8>, n: u64, min: usize) {
    let digits = if n == 0 { 1 } else { (64 - n.leading_zeros() as usize).div_ceil(4) };
    for _ in digits..min { out.push(b'0'); }
    for i in (0..digits).rev() {
        let nib = ((n >> (i * 4)) & 0xf) as u8;
        out.push(if nib < 10 { b'0' + nib } else { b'a' + nib - 10 });
    }
}

/// Decimal. # C: O(digits)
fn push_dec(out: &mut Vec<u8>, mut n: u64) {
    let mut buf = [0u8; 20];
    let mut i = buf.len();
    loop { i -= 1; buf[i] = b'0' + (n % 10) as u8; n /= 10; if n == 0 { break; } }
    out.extend_from_slice(&buf[i..]);
}

/// `mangle_path`: each escaped byte becomes `\` plus three octal digits.
/// # C: O(path.len())
fn push_escaped(out: &mut Vec<u8>, path: &[u8]) {
    for &c in path {
        if PATH_ESCAPES.contains(&c) {
            out.extend_from_slice(&[b'\\', b'0' + (c >> 6), b'0' + ((c >> 3) & 7), b'0' + (c & 7)]);
        } else { out.push(c); }
    }
}

#[cfg(test)]
#[path = "tests/maps_line.rs"]
mod tests;
