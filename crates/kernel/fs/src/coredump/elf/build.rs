// Two-pass layout of the image: size everything, then emit it.
//
// Pass one settles the note segment's length and where the memory half starts,
// because a program header has to name a file offset that pass two must land
// its bytes on exactly. Every offset the header table publishes is therefore
// computed before a single byte of memory is read.

use alloc::vec::Vec;

use super::input::{
    CoreImageError, CoreImageInput, CoreMem, SEG_EXEC, SEG_READ, SEG_WRITE,
};
use super::layout::{SH_INFO_OFF, SH_LINK_OFF, SH_SIZE_OFF, SH_TYPE_OFF};
use super::notes;
use super::output::Output;
use crate::coredump::stream::{Chunk, Delivery, Sink};
use super::uapi::{
    EHDR64_BYTES, EI_CLASS, EI_DATA, EI_NIDENT, EI_OSABI, EI_VERSION, ELFCLASS64, ELFDATA2LSB,
    ELFOSABI_SYSV, ELF_MAGIC, ET_CORE, EV_CURRENT, NOTE_PHDR_ALIGN,
    PF_R, PF_W, PF_X, PHDR64_BYTES, PN_XNUM, PT_LOAD, PT_NOTE, SHDR64_BYTES, SHN_UNDEF,
    SHT_NULL, SIGINFO_NOTE_BYTES,
};

/// Page granularity the memory half of a dump is aligned and read in, and the
/// unit `NT_FILE` expresses mapping offsets in.
pub const CORE_PAGE_SIZE: u64 = hal::PAGE_SIZE_BYTES;

/// Version word of the ELF header, distinct from the `e_ident` byte.
const E_VERSION: u32 = 1;

/// Sections a core file carries when it needs the extended-numbering escape:
/// the one at index 0 whose `sh_info` holds the real program-header count.
const EXTNUM_SHNUM: u16 = 1;

fn seg_flags(prot: u32) -> u32 {
    let mut f = 0;
    if prot & SEG_READ  != 0 { f |= PF_R }
    if prot & SEG_WRITE != 0 { f |= PF_W }
    if prot & SEG_EXEC  != 0 { f |= PF_X }
    f
}

fn check(input: &CoreImageInput<'_>) -> Result<(), CoreImageError> {
    if input.threads.is_empty() { return Err(CoreImageError::NoThreads) }
    let greg = input.arch.gregset_bytes();
    let fpreg = input.arch.fpregset_bytes();
    for t in input.threads.iter() {
        if t.regs.len() != greg { return Err(CoreImageError::RegsLen) }
        if let Some(fp) = t.fpregs { if fp.len() != fpreg { return Err(CoreImageError::FpregsLen) } }
    }
    if let Some(si) = input.siginfo {
        if si.len() != SIGINFO_NOTE_BYTES { return Err(CoreImageError::SiginfoLen) }
    }
    for s in input.segments.iter() {
        if s.end < s.start { return Err(CoreImageError::SegmentRange) }
        if s.start % CORE_PAGE_SIZE != 0 || s.end % CORE_PAGE_SIZE != 0 {
            return Err(CoreImageError::SegmentAlign)
        }
        if s.dump_size > s.memsz() { return Err(CoreImageError::SegmentDumpSize) }
    }
    Ok(())
}

fn push_ehdr(buf: &mut Vec<u8>, machine: u16, phnum: u16, shoff: u64) {
    let mut ident = [0u8; EI_NIDENT];
    ident[..ELF_MAGIC.len()].copy_from_slice(&ELF_MAGIC);
    ident[EI_CLASS]   = ELFCLASS64;
    ident[EI_DATA]    = ELFDATA2LSB;
    ident[EI_VERSION] = EV_CURRENT;
    ident[EI_OSABI]   = ELFOSABI_SYSV;
    buf.extend_from_slice(&ident);
    buf.extend_from_slice(&ET_CORE.to_le_bytes());
    buf.extend_from_slice(&machine.to_le_bytes());
    buf.extend_from_slice(&E_VERSION.to_le_bytes());
    buf.extend_from_slice(&0u64.to_le_bytes());                    // e_entry
    buf.extend_from_slice(&(EHDR64_BYTES as u64).to_le_bytes());   // e_phoff
    buf.extend_from_slice(&shoff.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());                    // e_flags
    buf.extend_from_slice(&(EHDR64_BYTES as u16).to_le_bytes());
    buf.extend_from_slice(&(PHDR64_BYTES as u16).to_le_bytes());
    buf.extend_from_slice(&phnum.to_le_bytes());
    let extnum = shoff != 0;
    let shentsize = if extnum { SHDR64_BYTES as u16 } else { 0 };
    let shnum = if extnum { EXTNUM_SHNUM } else { 0 };
    buf.extend_from_slice(&shentsize.to_le_bytes());
    buf.extend_from_slice(&shnum.to_le_bytes());
    buf.extend_from_slice(&SHN_UNDEF.to_le_bytes());
}

#[allow(clippy::too_many_arguments)]
fn push_phdr(
    buf: &mut Vec<u8>, ty: u32, flags: u32, offset: u64, vaddr: u64, filesz: u64, memsz: u64,
    align: u64,
) {
    buf.extend_from_slice(&ty.to_le_bytes());
    buf.extend_from_slice(&flags.to_le_bytes());
    buf.extend_from_slice(&offset.to_le_bytes());
    buf.extend_from_slice(&vaddr.to_le_bytes());
    buf.extend_from_slice(&0u64.to_le_bytes());                    // p_paddr
    buf.extend_from_slice(&filesz.to_le_bytes());
    buf.extend_from_slice(&memsz.to_le_bytes());
    buf.extend_from_slice(&align.to_le_bytes());
}

/// The section header the extended-numbering escape publishes the real program
/// header count in.
fn push_extnum_shdr(buf: &mut Vec<u8>, phdr_count: u64) {
    let mut shdr = [0u8; SHDR64_BYTES];
    shdr[SH_TYPE_OFF..SH_TYPE_OFF + 4].copy_from_slice(&SHT_NULL.to_le_bytes());
    shdr[SH_SIZE_OFF..SH_SIZE_OFF + 8].copy_from_slice(&(EXTNUM_SHNUM as u64).to_le_bytes());
    shdr[SH_LINK_OFF..SH_LINK_OFF + 4].copy_from_slice(&(SHN_UNDEF as u32).to_le_bytes());
    shdr[SH_INFO_OFF..SH_INFO_OFF + 4].copy_from_slice(&(phdr_count as u32).to_le_bytes());
    buf.extend_from_slice(&shdr);
}

/// Emit the ELF image through one staging page, accounting each ELF record and present page.
/// # C: O(threads + mappings + emitted bytes)
pub fn emit_core_image(
    input: &CoreImageInput<'_>, mem: &mut impl CoreMem, limit: u64, sink: &mut dyn Sink,
    interrupted: &mut dyn FnMut() -> bool,
) -> Result<Delivery, CoreImageError> {
    check(input)?;
    let mut notes_len = 0u64;
    notes::visit(input, CORE_PAGE_SIZE, |name, _, desc| {
        let n = notes::note_bytes(&name[..name.len() - 1], desc.len());
        notes_len = notes_len.checked_add(n as u64).ok_or(())?;
        Ok(())
    }).map_err(|_| CoreImageError::ImageSize)?;

    let phdr_count = input.segments.len() as u64 + 1;
    let extnum = phdr_count >= PN_XNUM as u64;
    let e_phnum = if extnum { PN_XNUM } else { phdr_count as u16 };
    let note_off = EHDR64_BYTES as u64 + phdr_count * PHDR64_BYTES as u64;
    let notes_end = note_off.checked_add(notes_len).ok_or(CoreImageError::ImageSize)?;
    let dataoff = notes_end.checked_next_multiple_of(CORE_PAGE_SIZE).ok_or(CoreImageError::ImageSize)?;
    let data_end = input.segments.iter().try_fold(dataoff, |off, s| off.checked_add(s.dump_size))
        .ok_or(CoreImageError::ImageSize)?;
    let e_shoff = if extnum { data_end } else { 0 };
    let mut out = Output::new(sink, limit, interrupted)?;
    let emitted = (|| {
        let mut hdr = Vec::with_capacity(EHDR64_BYTES);
        push_ehdr(&mut hdr, input.arch.machine(), e_phnum, e_shoff);
        out.bytes(&hdr)?;
        hdr.clear();
        push_phdr(&mut hdr, PT_NOTE, 0, note_off, 0, notes_len, 0, NOTE_PHDR_ALIGN);
        out.bytes(&hdr)?;
        let mut off = dataoff;
        for s in input.segments {
            hdr.clear();
            push_phdr(&mut hdr, PT_LOAD, seg_flags(s.prot), off, s.start, s.dump_size,
                s.memsz(), CORE_PAGE_SIZE);
            out.bytes(&hdr)?;
            off += s.dump_size;
        }
        notes::visit(input, CORE_PAGE_SIZE, |name, ty, d| notes::emit_note(&mut out, name, ty, d))?;
        out.skip((dataoff - notes_end) as usize);
        for s in input.segments { out.mapping(s, mem)?; }
        if extnum {
            hdr.clear();
            push_extnum_shdr(&mut hdr, phdr_count);
            out.bytes(&hdr)?;
        }
        Ok(())
    })();
    Ok(out.finish(emitted))
}

/// Collect an image for a caller that needs random access to the encoded bytes.
/// # C: O(image bytes)
pub fn build_core_image(
    input: &CoreImageInput<'_>, mem: &mut impl CoreMem,
) -> Result<Vec<u8>, CoreImageError> {
    let mut bytes = Vec::new();
    emit_core_image(input, mem, sched::rlimit::INFINITY, &mut |chunk: &[u8]| {
        bytes.extend_from_slice(chunk);
        Chunk::Took(chunk.len())
    }, &mut || false)?;
    Ok(bytes)
}
