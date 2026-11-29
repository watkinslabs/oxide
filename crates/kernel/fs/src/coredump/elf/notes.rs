// The note segment: the whole non-memory half of a core file.
//
// Order is load-bearing. A debugger takes the first `NT_PRSTATUS` as the
// crashing thread, so the dumping thread's registers lead, the process-wide
// notes follow it, and every further thread's notes come after those.

use alloc::vec::Vec;

use super::input::{CoreIdentity, CoreImageInput, CoreSegment, CoreThread};
use super::output::Output;
use super::layout::{
    self, CoreArch, PR_CSTIME_OFF, PR_CURSIG_OFF, PR_CUTIME_OFF, PR_INFO_SIGNO_OFF, PR_PGRP_OFF,
    PR_PID_OFF, PR_PPID_OFF, PR_REG_OFF, PR_SID_OFF, PR_SIGHOLD_OFF, PR_SIGPEND_OFF,
    PR_STIME_OFF, PR_UTIME_OFF, PRPSINFO_BYTES, PSINFO_FLAG_OFF, PSINFO_FNAME_BYTES,
    PSINFO_FNAME_OFF, PSINFO_GID_OFF, PSINFO_NICE_OFF, PSINFO_PGRP_OFF, PSINFO_PID_OFF,
    PSINFO_PPID_OFF, PSINFO_PSARGS_BYTES, PSINFO_PSARGS_OFF, PSINFO_SID_OFF, PSINFO_SNAME_OFF,
    PSINFO_STATE_OFF, PSINFO_UID_OFF, PSINFO_ZOMB_OFF, TIMEVAL_BYTES,
};
use super::uapi::{
    NOTE_ALIGN, NOTE_HDR_BYTES, NOTE_NAME_CORE_Z, NOTE_NAME_LINUX_Z, NT_AUXV, NT_FILE, NT_PRFPREG,
    NT_PRPSINFO, NT_PRSTATUS, NT_SIGINFO, NT_X86_XSTATE,
};

/// Bytes of one LP64 word in the `NT_FILE` table.
const FILE_WORD_BYTES: usize = 8;

/// Words the `NT_FILE` descriptor leads with: the entry count and the page size
/// its file offsets are expressed in.
const FILE_HDR_WORDS: usize = 2;

/// Words each `NT_FILE` entry occupies: start, end, file offset in pages.
const FILE_ENTRY_WORDS: usize = 3;

/// Set when a thread carries floating-point state.
const PR_FPVALID_TRUE: i32 = 1;

/// Bytes a note occupies once its name and descriptor are padded.
/// # C: O(1)
pub fn note_bytes(name: &[u8], desc_len: usize) -> usize {
    NOTE_HDR_BYTES + round_up(name.len() + 1, NOTE_ALIGN) + round_up(desc_len, NOTE_ALIGN)
}

/// `v` advanced to the next multiple of `align`.
/// # C: O(1)
pub fn round_up(v: usize, align: usize) -> usize { (v + align - 1) / align * align }

pub(super) enum Descriptor<'a> {
    Bytes(&'a [u8]),
    Files { segments: &'a [CoreSegment<'a>], page_size: u64, count: usize, len: usize },
}

impl Descriptor<'_> {
    pub(super) fn len(&self) -> usize {
        match self { Self::Bytes(d) => d.len(), Self::Files { len, .. } => *len }
    }

    fn emit(&self, out: &mut Output<'_>) -> Result<(), ()> {
        match self {
            Self::Bytes(bytes) => out.bytes(bytes),
            Self::Files { segments, page_size, count, len } => out.record(*len, |put| {
                put(&(*count as u64).to_le_bytes())?;
                put(&page_size.to_le_bytes())?;
                for s in *segments {
                    let Some(f) = s.file else { continue };
                    put(&s.start.to_le_bytes())?;
                    put(&s.end.to_le_bytes())?;
                    put(&f.pgoff_pages.to_le_bytes())?;
                }
                for f in segments.iter().filter_map(|s| s.file) { put(f.path)?; put(&[0])?; }
                Ok(())
            }),
        }
    }
}

pub(super) fn emit_note(out: &mut Output<'_>, name: &[u8], ty: u32, desc: Descriptor<'_>) -> Result<(), ()> {
    let namesz = name.len(); // Includes NUL.
    let len = desc.len();
    let mut header = [0u8; NOTE_HDR_BYTES];
    header[..4].copy_from_slice(&(namesz as u32).to_le_bytes());
    header[4..8].copy_from_slice(&(len as u32).to_le_bytes());
    header[8..].copy_from_slice(&ty.to_le_bytes());
    out.bytes(&header)?;
    out.bytes(name)?;
    out.skip(round_up(namesz, NOTE_ALIGN) - namesz);
    desc.emit(out)?;
    out.skip(round_up(len, NOTE_ALIGN) - len);
    Ok(())
}

fn put_i32(d: &mut [u8], off: usize, v: i32) { d[off..off + 4].copy_from_slice(&v.to_le_bytes()); }
fn put_u32(d: &mut [u8], off: usize, v: u32) { d[off..off + 4].copy_from_slice(&v.to_le_bytes()); }
fn put_u64(d: &mut [u8], off: usize, v: u64) { d[off..off + 8].copy_from_slice(&v.to_le_bytes()); }

fn put_timeval(d: &mut [u8], off: usize, tv: super::input::CoreTimeval) {
    d[off..off + 8].copy_from_slice(&tv.sec.to_le_bytes());
    d[off + 8..off + TIMEVAL_BYTES].copy_from_slice(&tv.usec.to_le_bytes());
}

/// Copy `src` into a fixed field, truncating so the terminator survives.
fn put_cstr(d: &mut [u8], off: usize, cap: usize, src: &[u8]) {
    let n = src.len().min(cap - 1);
    d[off..off + n].copy_from_slice(&src[..n]);
    d[off + n] = 0;
}

/// `elf_prstatus` for one thread: the killing signal, the thread's identity and
/// its register block.
/// # C: O(regs)
pub fn prstatus(arch: CoreArch, id: &CoreIdentity<'_>, t: &CoreThread<'_>) -> Vec<u8> {
    let mut d = alloc::vec![0u8; arch.prstatus_bytes()];
    put_i32(&mut d, PR_INFO_SIGNO_OFF, id.signo);
    d[PR_CURSIG_OFF..PR_CURSIG_OFF + 2].copy_from_slice(&(id.signo as i16).to_le_bytes());
    put_u64(&mut d, PR_SIGPEND_OFF, id.sigpend);
    put_u64(&mut d, PR_SIGHOLD_OFF, id.sighold);
    put_i32(&mut d, PR_PID_OFF,  t.tid);
    put_i32(&mut d, PR_PPID_OFF, id.ppid);
    put_i32(&mut d, PR_PGRP_OFF, id.pgrp);
    put_i32(&mut d, PR_SID_OFF,  id.sid);
    put_timeval(&mut d, PR_UTIME_OFF,  t.times.utime);
    put_timeval(&mut d, PR_STIME_OFF,  t.times.stime);
    put_timeval(&mut d, PR_CUTIME_OFF, id.times.cutime);
    put_timeval(&mut d, PR_CSTIME_OFF, id.times.cstime);
    d[PR_REG_OFF..PR_REG_OFF + t.regs.len()].copy_from_slice(t.regs);
    let fpvalid = if t.fpregs.is_some() { PR_FPVALID_TRUE } else { 0 };
    put_i32(&mut d, arch.pr_fpvalid_off(), fpvalid);
    d
}

/// `elf_prpsinfo`: the process identity a debugger prints before anything else.
/// # C: O(psargs)
pub fn prpsinfo(id: &CoreIdentity<'_>) -> Vec<u8> {
    let mut d = alloc::vec![0u8; PRPSINFO_BYTES];
    let state = id.state.index();
    d[PSINFO_STATE_OFF] = state;
    d[PSINFO_SNAME_OFF] = layout::sname_of(state);
    d[PSINFO_ZOMB_OFF]  = u8::from(layout::zombie_of(state));
    d[PSINFO_NICE_OFF]  = id.nice as u8;
    put_u64(&mut d, PSINFO_FLAG_OFF, id.flag);
    put_u32(&mut d, PSINFO_UID_OFF, id.uid);
    put_u32(&mut d, PSINFO_GID_OFF, id.gid);
    put_i32(&mut d, PSINFO_PID_OFF,  id.pid);
    put_i32(&mut d, PSINFO_PPID_OFF, id.ppid);
    put_i32(&mut d, PSINFO_PGRP_OFF, id.pgrp);
    put_i32(&mut d, PSINFO_SID_OFF,  id.sid);
    put_cstr(&mut d, PSINFO_FNAME_OFF, PSINFO_FNAME_BYTES, id.comm);
    // The argument block is NUL-separated in memory; the note renders it as one
    // readable line.
    let n = id.psargs.len().min(PSINFO_PSARGS_BYTES - 1);
    for i in 0..n {
        let c = id.psargs[i];
        d[PSINFO_PSARGS_OFF + i] = if c == 0 { b' ' } else { c };
    }
    d[PSINFO_PSARGS_OFF + n] = 0;
    d
}

fn files<'a>(segs: &'a [CoreSegment<'a>], page_size: u64) -> Option<Descriptor<'a>> {
    let (mut count, mut names) = (0usize, 0usize);
    for f in segs.iter().filter_map(|s| s.file) { count += 1; names += f.path.len() + 1; }
    if count == 0 { return None }
    let len = (FILE_HDR_WORDS + FILE_ENTRY_WORDS * count) * FILE_WORD_BYTES + names;
    Some(Descriptor::Files { segments: segs, page_size, count, len })
}

pub(super) fn visit(input: &CoreImageInput<'_>, page_size: u64,
    mut note: impl FnMut(&[u8], u32, Descriptor<'_>) -> Result<(), ()>) -> Result<(), ()> {
    use Descriptor::Bytes;
    for (i, t) in input.threads.iter().enumerate() {
        note(NOTE_NAME_CORE_Z, NT_PRSTATUS, Bytes(&prstatus(input.arch, &input.identity, t)))?;
        if i == 0 {
            note(NOTE_NAME_CORE_Z, NT_PRPSINFO, Bytes(&prpsinfo(&input.identity)))?;
            if let Some(si) = input.siginfo { note(NOTE_NAME_CORE_Z, NT_SIGINFO, Bytes(si))? }
            note(NOTE_NAME_CORE_Z, NT_AUXV, Bytes(input.auxv))?;
            if let Some(d) = files(input.segments, page_size) { note(NOTE_NAME_CORE_Z, NT_FILE, d)? }
        }
        if let Some(fp) = t.fpregs { note(NOTE_NAME_CORE_Z, NT_PRFPREG, Bytes(fp))? }
        if let Some(xs) = t.xstate { note(NOTE_NAME_LINUX_Z, NT_X86_XSTATE, Bytes(xs))? }
    }
    Ok(())
}
