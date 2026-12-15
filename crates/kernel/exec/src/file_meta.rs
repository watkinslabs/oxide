//! ELF metadata reads for file-backed images whose payload is demand-paged.
use alloc::sync::Arc;
use alloc::vec::Vec;

use elf::ParsedElf;
use vmm::FileBacking;

const ELF_HEADER_BYTES: usize = 64;
const SECTION_HEADER_BYTES: usize = 64;
const SHT_PROGBITS: u32 = 1;
const SHF_ALLOC: u64 = 0x2;

pub(crate) fn runtime_eh_frame(
    backing: &Arc<dyn FileBacking>, parsed: &ParsedElf<'_>, load_base: u64,
) -> Option<crate::elf_modules::ElfRuntimeModule> {
    let header = read_range(backing, 0, ELF_HEADER_BYTES)?;
    let shoff = u64_at(&header, 0x28)?;
    let shentsize = usize::from(u16_at(&header, 0x3a)?);
    let shnum = usize::from(u16_at(&header, 0x3c)?);
    let shstrndx = usize::from(u16_at(&header, 0x3e)?);
    if shentsize != SECTION_HEADER_BYTES || shnum == 0 || shstrndx >= shnum { return None; }
    let table_len = shentsize.checked_mul(shnum)?;
    let table = read_range(backing, shoff, table_len)?;
    let names = section_range(&table, shstrndx)?;
    let names = read_range(backing, names.0, usize::try_from(names.1).ok()?)?;
    let mut frame = None;
    for index in 0..shnum {
        let entry = &table[index * shentsize..(index + 1) * shentsize];
        let name = usize::try_from(u32_at(entry, 0)?).ok()?;
        let tail = names.get(name..)?;
        let end = tail.iter().position(|byte| *byte == 0)?;
        if tail.get(..end)? != b".eh_frame" { continue; }
        let ty = u32_at(entry, 4)?;
        let flags = u64_at(entry, 8)?;
        let addr = u64_at(entry, 16)?;
        let offset = u64_at(entry, 24)?;
        let size = u64_at(entry, 32)?;
        if ty != SHT_PROGBITS || flags & SHF_ALLOC == 0 { return None; }
        frame = Some((addr, offset, size, read_range(backing, offset, usize::try_from(size).ok()?)?));
        break;
    }
    let (addr, offset, size, bytes) = frame?;
    let section_end = addr.checked_add(size)?;
    let mut image_start = u64::MAX;
    let mut image_end = 0;
    for load in &parsed.loads {
        let load_end = load.vaddr.checked_add(load.mem_sz)?;
        let file_end = load.file_off.checked_add(load.file_sz)?;
        image_start = image_start.min(load.vaddr);
        image_end = image_end.max(load_end);
        if addr < load.vaddr || section_end > load_end || offset < load.file_off || offset.checked_add(size)? > file_end {
            continue;
        }
        let base = load_base.checked_add(image_start)?;
        return Some(crate::elf_modules::ElfRuntimeModule {
            base, size: image_end.checked_sub(image_start)?,
            eh_frame_address: load_base.checked_add(addr)?, eh_frame: bytes,
        });
    }
    None
}

fn section_range(table: &[u8], index: usize) -> Option<(u64, u64)> {
    let entry = table.get(index.checked_mul(SECTION_HEADER_BYTES)?..)?;
    Some((u64_at(entry, 24)?, u64_at(entry, 32)?))
}

fn read_range(backing: &Arc<dyn FileBacking>, offset: u64, len: usize) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(len).ok()?;
    bytes.resize(len, 0);
    let mut done = 0usize;
    while done < len {
        let read = backing.read_at(offset.checked_add(done as u64)?, &mut bytes[done..]).ok()?;
        if read == 0 { return None; }
        done += read;
    }
    Some(bytes)
}

fn u16_at(buf: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes([*buf.get(off)?, *buf.get(off + 1)?]))
}

fn u32_at(buf: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes([*buf.get(off)?, *buf.get(off + 1)?, *buf.get(off + 2)?, *buf.get(off + 3)?]))
}

fn u64_at(buf: &[u8], off: usize) -> Option<u64> {
    Some(u64::from_le_bytes([
        *buf.get(off)?, *buf.get(off + 1)?, *buf.get(off + 2)?, *buf.get(off + 3)?,
        *buf.get(off + 4)?, *buf.get(off + 5)?, *buf.get(off + 6)?, *buf.get(off + 7)?,
    ]))
}
