// The fill loop behind UFFDIO_COPY, UFFDIO_ZEROPAGE and UFFDIO_CONTINUE.
//
// One loop, three sources of the page: fresh bytes copied from the monitor,
// zeroes, or the page the backing already holds. Everything after "which frame
// carries the contents" — the hole check, the mapping, the write-protect
// marker, the rmap edge and the accounting — is identical, so a new fill mode
// cannot acquire a second, subtly different install.

use core::sync::atomic::Ordering;
use hal::pt_walker::PtWalker;
use syscall::errno::Errno;
use vmm::address_space::uffd::{UffdPage, UffdVma};

use super::arch::{flush, hhdm, leaf, Walker};
use super::leaf::{fill_dst_ok, fill_page_flags, fill_source, FillSource};
use super::{FillReq, Progress};
use crate::userfaultfd::policy::FillKind;

const PAGE: u64 = hal::PAGE_SIZE_BYTES;

/// One prospective PTE reference. Every losing or interrupted preparation
/// returns it, including a monitor source fault before the mmap guard is held.
struct Frame(u64);
impl Drop for Frame {
    fn drop(&mut self) {
        // SAFETY: only an unpublished prospective mapping reference reaches Drop.
        unsafe { pmm::setup::rmap_aware_dec_and_maybe_free(self.0); }
    }
}

fn backing_error(e: vmm::FileBackingError) -> Errno {
    match e {
        vmm::FileBackingError::NoMem => Errno::Enomem,
        vmm::FileBackingError::Again => Errno::Eagain,
        vmm::FileBackingError::OpNotSupp => Errno::Einval,
        _ => Errno::Eio,
    }
}

/// Write one page's contents through the HHDM mirror.
///
/// The COPY source is monitor memory, and it is fetched ONE PAGE AT A TIME,
/// not once for the whole request: `mfill_atomic_pte_copy` copies a single
/// page per iteration through the exception table, so a source page that
/// disappears part-way leaves the pages already installed installed. The
/// caller turns that into the partial byte count `uffdio_copy.copy` reports
/// alongside -EAGAIN. A single up-front range check over the whole source —
/// which is all `validate_user_buf_readable` is — cannot give that, because
/// the monitor can unmap the tail after it passes.
/// # C: O(page)
fn fill_frame(pa: u64, req: &FillReq, done: u64) -> Result<(), Errno> {
    // The HHDM mirror of a frame this fill owns for the duration of the write,
    // kernel-writable for PAGE bytes.
    let dst = (hhdm() + pa) as *mut u8;
    match req.src {
        // SAFETY: `dst` addresses PAGE writable kernel bytes; the source is a user VA and the copy recovers its faults through the exception table.
        Some(s) => match unsafe { uaccess::raw_copy_from_user(dst, s + done, PAGE as usize) } {
            0 => Ok(()),
            _ => Err(Errno::Efault),
        },
        // SAFETY: same kernel-owned PAGE span, no user memory involved.
        None => { unsafe { core::ptr::write_bytes(dst, 0, PAGE as usize); } Ok(()) }
    }
}

/// # C: O(page copy + backing selection + page-table walk)
fn install_one(mm: &vmm::AddressSpace, req: &FillReq, expected: &UffdVma, va: u64,
               page: UffdPage<'_>, prepared: Option<Frame>) -> Result<(), Errno> {
    super::arch::ensure_slot(mm, va)?;
    page.commit(|| fill_dst_ok::<Walker>(leaf(mm, va))).ok_or(Errno::Eagain)??;
    let file = expected.file.as_ref();
    let off = expected.file_off(va);
    if let (Some((backing, _)), Some(off)) = (file, off) {
        if off >= backing.size_hint() { return Err(Errno::Efault); }
    }
    let private = !expected.shared && req.kind != FillKind::Continue;
    if expected.anonymous || private {
        let frame = prepared.ok_or(Errno::Efault)?;
        publish(mm, req, &page, va, frame.0, true)?;
        core::mem::forget(frame);
        return Ok(());
    }
    let (backing, _) = file.ok_or(Errno::Efault)?;
    let off = off.ok_or(Errno::Efault)?;
    match fill_source(req.kind, true, backing.backing_holds_page(off))? {
        FillSource::Existing => {
            let selected = backing.fault_around_frame(off).map_err(backing_error)?.ok_or(Errno::Eagain)?;
            if !selected.map_ref_held {
                // SAFETY: the backing returned a live frame for installation.
                unsafe { pmm::setup::inc_ref(selected.pa); }
            }
            let frame = Frame(selected.pa);
            publish(mm, req, &page, va, frame.0, false)?;
            core::mem::forget(frame);
            Ok(())
        }
        FillSource::IntoObject => {
            let buffer = prepared.ok_or(Errno::Efault)?;
            // SAFETY: the staged frame is private and covers one initialized page.
            let bytes = unsafe { core::slice::from_raw_parts((hhdm() + buffer.0) as *const u8, PAGE as usize) };
            let mut result = Err(Errno::Eexist);
            backing.fill_hole(off, bytes, &mut |pa| {
                result = publish(mm, req, &page, va, pa, false);
                result.is_ok()
            }).map_err(backing_error)?;
            result
        }
        FillSource::Fresh => unreachable!(),
    }
}

fn publish(mm: &vmm::AddressSpace, req: &FillReq, page: &UffdPage<'_>, va: u64,
           pa: u64, anonymous: bool) -> Result<(), Errno> {
    let mut flags = fill_page_flags(page.dst.page_flags(), req.wp);
    if !anonymous && !page.dst.flags.contains(vmm::VmaFlags::SHARED) { flags.remove(hal::PageFlags::WRITE); }
    let raw = Walker::pack_4k_leaf(pa, flags);
    page.commit(|| {
        fill_dst_ok::<Walker>(leaf(mm, va))?;
        // SAFETY: live mapping and PTE lock cover the checked hole and explicit root.
        unsafe { hal::pt_walker::map_at_level_with_root::<Walker, _>(
            mm.root_pa(), va, 3, raw, hhdm(), &mut || None)
        }.map_err(|_| Errno::Enomem)?;
        if anonymous {
            let owner = page.dst.anon_vma.as_ref().expect("prepared anonymous owner");
            let idx = page.dst.anon_page_index(hal::UserVirtAddr::new(va).unwrap()).unwrap();
            // SAFETY: the just-installed PTE retains this frame and the mapping guard pins the owner.
            unsafe { pmm::setup::set_anon_rmap_for_pa(pa, owner, idx); }
            let _ = pmm::setup::admit_anon_lru(pa);
            page.dst.anon_pages.store(true, Ordering::Release);
        }
        page.account_install();
        flush(mm, va);
        Ok(())
    }).ok_or(Errno::Eagain)?
}

/// # C: O(len/PAGE) walks and frame preparation
pub fn fill_pages(mm: &vmm::AddressSpace, req: &FillReq, vma: &UffdVma) -> Progress {
    let mut done = 0;
    while done < req.len {
        let va = req.dst + done;
        let result = (|| {
            let prepared = if req.kind == FillKind::Continue { None }
            else {
                let frame = Frame(pmm::setup::alloc_one_frame().ok_or(Errno::Enomem)?);
                fill_frame(frame.0, req, done)?;
                Some(frame)
            };
            mm.with_uffd_page(va, vma, None, vma.anonymous || (!vma.shared && req.kind != FillKind::Continue),
                |page| install_one(mm, req, vma, va, page, prepared)).ok_or(Errno::Enoent)?
        })();
        if let Err(e) = result { return (done, Some(e)); }
        done += PAGE;
    }
    (done, None)
}
