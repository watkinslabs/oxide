use alloc::sync::Arc;

use elf::{self, ElfType, PFlags};
use hal::UserVirtAddr;
use vmm::{AddressSpace, FileBacking, VmaBacking, VmaFlags, VmaProt};

use crate::place::{self, Placement};
use crate::{ARCH_MACHINE, ImageMapping, LoadError, LoadStaging, LoadedImage, PAGE};

struct ZeroTailBacking { inner: Arc<dyn FileBacking>, zero_from: u64 }
impl FileBacking for ZeroTailBacking {
    fn read_at(&self, off: u64, dst: &mut [u8]) -> Result<usize, vmm::FileBackingError> {
        if off >= self.zero_from { dst.fill(0); return Ok(dst.len()); }
        let n = (self.zero_from - off).min(dst.len() as u64) as usize;
        let got = self.inner.read_at(off, &mut dst[..n])?;
        if got < n { return Ok(got); }
        dst[n..].fill(0);
        Ok(dst.len())
    }
    fn size_hint(&self) -> u64 { self.inner.size_hint() }
    fn ino(&self) -> u64 { self.inner.ino() }
    fn i_nlink(&self) -> u32 { self.inner.i_nlink() }
    fn i_mode(&self) -> u16 { self.inner.i_mode() }
    fn map_path(&self) -> Option<&[u8]> { self.inner.map_path() }
    fn object_id(&self) -> u64 { self.inner.object_id() }
}

#[cfg(feature = "debug-faultdiag")]
fn trace_file_mismatch(backing: &Arc<dyn FileBacking>, off: u64, bytes: &[u8]) {
    let mut at = 0usize;
    let mut page = alloc::vec![0u8; PAGE as usize];
    while at < bytes.len() {
        let want = (bytes.len() - at).min(page.len());
        let got = backing.read_at(off + at as u64, &mut page[..want]);
        if !matches!(got, Ok(n) if n == want) || page[..want] != bytes[at..at + want] {
            klog::write_raw(b"[exec-file-mismatch] ino=");
            klog::write_hex_u64(backing.ino());
            klog::write_raw(b" off=");
            klog::write_hex_u64(off + at as u64);
            klog::write_raw(b" want=");
            klog::write_hex_u64(want as u64);
            klog::write_raw(b"\n");
            return;
        }
        at += want;
    }
}

pub(crate) fn place_image(
    blob: &[u8],
    as_: &AddressSpace,
    placement: Placement,
    file: Option<&Arc<dyn FileBacking>>,
    dev: u64,
    mappings: &mut alloc::vec::Vec<ImageMapping>,
) -> Result<LoadedImage, LoadError> {
    let parsed = match file {
        Some(backing) => elf::parse_prefix(blob, backing.size_hint(), ARCH_MACHINE)?,
        None => elf::parse(blob, ARCH_MACHINE)?,
    };
    if !matches!(parsed.elf_type, ElfType::Dyn | ElfType::Exec) {
        return Err(LoadError::Enoexec);
    }
    let bias = place::resolve(placement, parsed.elf_type, &parsed.loads, as_)?;
    let mut max_end: u64 = 0;
    // Linux `mm->start_code`..`end_data`: first executable PT_LOAD is
    // code, first writable PT_LOAD is data. Recorded page-aligned.
    let (mut start_code, mut end_code): (u64, u64) = (0, 0);
    let (mut start_data, mut end_data): (u64, u64) = (0, 0);
    let mut staging: alloc::vec::Vec<LoadStaging> = alloc::vec::Vec::with_capacity(parsed.loads.len());
    for seg in &parsed.loads {
        let vaddr = seg.vaddr.checked_add(bias).ok_or(LoadError::Einval)?;
        let vstart = align_down(vaddr, PAGE);
        let vend = align_up(vaddr.checked_add(seg.mem_sz).ok_or(LoadError::Einval)?, PAGE);
        if vend <= vstart {
            return Err(LoadError::Einval);
        }

        let file_off = seg.file_off as usize;
        let file_sz = seg.file_sz as usize;
        let raw_data = blob.get(file_off..file_off.checked_add(file_sz).ok_or(LoadError::Einval)?);
        if raw_data.is_none() && file.is_none() { return Err(LoadError::Einval); }
        #[cfg(feature = "debug-faultdiag")]
        if let (Some(backing), Some(raw_data)) = (file, raw_data) { trace_file_mismatch(backing, seg.file_off, raw_data); }
        let head_pad = (vaddr - vstart) as usize;
        let buf_len = (vend - vstart) as usize;
        let sp = crate::layout::split(
            vstart, vend, vaddr, seg.file_off, seg.file_sz, seg.mem_sz, PAGE, file.is_some());
        // Only the part of the segment that is not a mapping of the file needs
        // a kernel-owned copy: an image mapped from its file to the last page
        // costs no bytes here at all.
        let tail_from = (sp.file_end - vstart) as usize;
        // Sized by the segment (a large `.bss` is all tail), so reserved
        // fallibly: an image larger than free memory fails with `Enomem`.
        let mut padded = alloc::vec::Vec::new();
        padded.try_reserve_exact(buf_len - tail_from).map_err(|_| LoadError::Enomem)?;
        padded.resize(buf_len - tail_from, 0u8);
        let copy_lo = tail_from.max(head_pad);
        let copy_hi = buf_len.min(head_pad.checked_add(file_sz).ok_or(LoadError::Einval)?);
        if copy_hi > copy_lo {
            let dst = &mut padded[copy_lo - tail_from..copy_hi - tail_from];
            if let Some(raw_data) = raw_data {
                dst.copy_from_slice(&raw_data[copy_lo - head_pad..copy_hi - head_pad]);
            } else if let Some(backing) = file {
                let off = seg.file_off.checked_add((copy_lo - head_pad) as u64).ok_or(LoadError::Einval)?;
                let mut done = 0usize;
                while done < dst.len() {
                    let n = backing.read_at(off + done as u64, &mut dst[done..])
                        .map_err(|_| LoadError::Enoexec)?;
                    if n == 0 { return Err(LoadError::Enoexec); }
                    done += n;
                }
            }
        }

        let mut prot = VmaProt::empty();
        if seg.flags.contains(PFlags::R) {
            prot |= VmaProt::READ;
        }
        if seg.flags.contains(PFlags::W) {
            prot |= VmaProt::WRITE;
        }
        if seg.flags.contains(PFlags::X) {
            prot |= VmaProt::EXEC;
        }

        if vend > max_end {
            max_end = vend;
        }
        if prot.contains(VmaProt::EXEC) && start_code == 0 {
            start_code = vstart; end_code = vend;
        }
        if prot.contains(VmaProt::WRITE) && start_data == 0 {
            start_data = vstart; end_data = vend;
        }
        staging.push(LoadStaging {
            vstart, vend, prot, padded, head_pad,
            file_end: sp.file_end, file_pgoff: sp.file_pgoff, file_zero_from: sp.file_zero_from,
        });
    }

    for s in staging {
        // Linux `vm_file` on a PT_LOAD: the mapping names the file it came
        // from, so the segment classifies as file-backed everywhere a mapping
        // is classified by what stands behind it.
        if let (Some(b), true) = (file, s.file_end > s.vstart) {
            let backing: Arc<dyn FileBacking> = match s.file_zero_from {
                Some(zero_from) => Arc::new(ZeroTailBacking { inner: Arc::clone(b), zero_from }),
                None => Arc::clone(b),
            };
            let hint = UserVirtAddr::new(s.vstart).ok_or(LoadError::Einval)?;
            let _ = as_
                .mmap(
                    Some(hint),
                    (s.file_end - s.vstart) as usize,
                    s.prot,
                    VmaFlags::PRIVATE,
                    VmaBacking::File { backing: Arc::clone(&backing), off: s.file_pgoff },
                    true,
                )
                .map_err(|_| LoadError::Enomem)?;
            // `perf_event_mmap(vma)` on the PT_LOAD the reference has just
            // installed: this is the mapping that lets a consumer turn a
            // sampled IP in the executable into an object and an offset.
            mappings.push(ImageMapping {
                addr: s.vstart, len: s.file_end - s.vstart, pgoff: s.file_pgoff,
                prot: s.prot, file: Some(backing), dev,
            });
        }
        if s.vend > s.file_end {
            // The mapping keeps the tail as `Arc<[u8]>`; that block is a
            // second tail-sized allocation, so it is fallible too.
            let data = Arc::<[u8]>::try_clone_from_ref(&s.padded[..]).map_err(|_| LoadError::Enomem)?;
            drop(s.padded);
            let hint = UserVirtAddr::new(s.file_end).ok_or(LoadError::Einval)?;
            let _ = as_
                .mmap(
                    Some(hint),
                    (s.vend - s.file_end) as usize,
                    s.prot,
                    VmaFlags::PRIVATE,
                    VmaBacking::KernelBytes { data, off: 0 },
                    true,
                )
                .map_err(|_| LoadError::Enomem)?;
            // The zero tail is anonymous — the reference reports it too, with
            // no name, because it is still a VMA a sample can land in.
            mappings.push(ImageMapping {
                addr: s.file_end, len: s.vend - s.file_end, pgoff: 0,
                prot: s.prot, file: None, dev: 0,
            });
        }
        let _ = s.head_pad;
    }

    let entry = UserVirtAddr::new(parsed.entry.checked_add(bias).ok_or(LoadError::Einval)?)
        .ok_or(LoadError::Einval)?;
    let brk = UserVirtAddr::new(max_end).ok_or(LoadError::Einval)?;

    let phoff = parsed.phoff;
    let mut phdr_va: u64 = 0;
    for seg in &parsed.loads {
        if phoff >= seg.file_off && phoff < seg.file_off + seg.file_sz {
            phdr_va = seg.vaddr + (phoff - seg.file_off) + bias;
            break;
        }
    }

    Ok(LoadedImage {
        entry,
        brk,
        load_base: bias,
        phdr_va,
        phentsize: parsed.phentsize,
        phnum: parsed.phnum,
        interp_base: 0,
        interp_entry: 0,
        start_code,
        end_code,
        start_data,
        end_data,
    })
}

#[inline]
fn align_down(v: u64, a: u64) -> u64 { v & !(a - 1) }

#[inline]
fn align_up(v: u64, a: u64) -> u64 { (v + (a - 1)) & !(a - 1) }
