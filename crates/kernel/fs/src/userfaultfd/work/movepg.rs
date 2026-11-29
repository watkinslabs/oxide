// UFFDIO_MOVE: relocate pages between two anonymous mappings of one address
// space without copying them.
//
// The page keeps its contents and its frame and changes address, so the move
// is a leaf exchange plus a reverse-mapping update — the rmap edge must follow
// the page to its new mapping, or an rmap walk would still find it at the
// address it no longer occupies.

use hal::pt_walker::PtWalker;
use syscall::errno::Errno;

use vmm::address_space::uffd::UffdVma;

use super::arch::{flush, hhdm, leaf, Walker};
use super::leaf::{move_step, MoveStep};
use super::Progress;

const PAGE: u64 = hal::PAGE_SIZE_BYTES;

/// Move `[src, src+len)` to `[dst, dst+len)`, stopping at the first page that
/// cannot move and reporting how far it got.
///
/// Per page, in order: the destination must be empty (EEXIST otherwise — a
/// move must never destroy a page the process already has there), the source
/// must hold something movable, and a resident source page must be
/// exclusively owned (EBUSY otherwise — moving a page another mapping shares
/// would silently take it away from that mapping).
/// # C: O(len/PAGE) walks
pub fn move_pages(mm: &vmm::AddressSpace, dst: u64, src: u64, len: u64, allow_holes: bool,
                  dst_vma: &UffdVma, src_vma: &UffdVma) -> Progress {
    let mut done = 0u64;
    while done < len {
        let (s, d) = (src + done, dst + done);
        let moved = mm.with_uffd_page(d, dst_vma, Some((s, src_vma)), true, |page| {
            if page.dst.pkey != page.src.expect("validated move source").pkey { return Err(Errno::Einval); }
            super::arch::ensure_slot(mm, d)?;
            page.commit(|| {
                let raw = match move_step::<Walker>(leaf(mm, d), leaf(mm, s), allow_holes) {
                    MoveStep::Fail(e) => return Err(e),
                    MoveStep::Skip => return Ok(()),
                    MoveStep::Relocate { raw, resident } => resident.then_some(raw),
                };
                let pa = raw.map(|raw| raw & Walker::PHYS_MASK);
                if pa.is_some_and(|pa| !pmm::setup::can_reuse_anon_exclusive(pa)) {
                    return Err(Errno::Ebusy);
                }
                // SAFETY: both current VMA identities and both leaves are stable under M then P.
                let moved = unsafe { hal::pt_walker::move_leaf_4k_at_root::<Walker, _>(
                    mm.root_pa(), s, d, hhdm(), || None)
                }.map_err(|_| Errno::Enomem)?;
                if !moved { return Err(Errno::Eagain); }
                flush(mm, s);
                flush(mm, d);
                if let Some(pa) = pa {
                    let index = page.dst.anon_page_index(hal::UserVirtAddr::new(d).unwrap()).unwrap();
                    let owner = page.dst.anon_vma.as_ref().expect("prepared move destination");
                    // SAFETY: the transferred exclusive resident page now belongs to dst.
                    unsafe { pmm::setup::set_anon_rmap_for_pa(pa, owner, index); }
                    page.dst.anon_pages.store(true, core::sync::atomic::Ordering::Release);
                    mm.account_pte_remove(page.src.expect("validated move source"));
                    page.account_install();
                }
                Ok(())
            }).ok_or(Errno::Eagain)?
        }).unwrap_or(Err(Errno::Enoent));
        if let Err(e) = moved { return (done, Some(e)); }
        done += PAGE;
    }
    (done, None)
}
