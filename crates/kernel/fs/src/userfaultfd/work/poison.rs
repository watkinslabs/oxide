// UFFDIO_POISON: mark pages whose contents are unrecoverable.
//
// The marker is a non-present leaf, so the next access faults and the fault
// path reports a memory error instead of materialising a page. That is the
// whole point: a poisoned address must never quietly become fresh zeroes, and
// the marker must survive in the one place every access consults.

use hal::pt_walker::PtWalker;
use syscall::errno::Errno;

use super::arch::{hhdm, leaf, Walker};
use super::Progress;

/// Install the marker across `[start, end)`, stopping at the first page that
/// already holds something. Refusing to overwrite ANY existing entry — a
/// present page, a swap entry, or another marker — is what keeps poisoning
/// from destroying state the process still owns.
/// # C: O((end - start) / 4096 * walk depth)
pub fn poison_range(mm: &vmm::AddressSpace, start: u64, end: u64, expected: &vmm::address_space::uffd::UffdVma) -> Progress {
    let mut done = 0u64;
    while start + done < end {
        let va = start + done;
        let result = mm.with_uffd_page(va, expected, None, false, |page| {
            super::arch::ensure_slot(mm, va)?;
            page.commit(|| {
                super::leaf::dst_must_be_empty(leaf(mm, va))?;
                let marker = Walker::pack_poison_marker();
                // SAFETY: the live registered VMA and the empty PTE are held through installation.
                unsafe { hal::pt_walker::map_at_level_with_root::<Walker, _>(
                    mm.root_pa(), va, 3, marker, hhdm(), &mut || None)
                }.map_err(|_| Errno::Enomem)
            }).ok_or(Errno::Eagain)?
        }).unwrap_or(Err(Errno::Enoent));
        if let Err(e) = result { return (done, Some(e)); }
        done += hal::PAGE_SIZE_BYTES;
    }
    (done, None)
}
