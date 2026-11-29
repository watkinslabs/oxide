//! Follow normal user RAM while the mapping and its page-table lock stabilize the reference.

use super::*;
use hal::pt_walker::{self, PtWalker};
#[cfg(target_arch = "x86_64")]
use hal_x86_64::vmm::PtWalkerX86 as Walker;
#[cfg(target_arch = "aarch64")]
use hal_aarch64::vmm::PtWalkerArm as Walker;

const PAGE: u64 = hal::PAGE_SIZE_BYTES;

struct PageRef {
    pa: u64,
    huge: Option<(crate::hugetlb::HugePageSize, u64)>,
}

/// A single base page retained through its owning RAM frame or huge folio.
pub struct DumpPage(PageRef);

impl DumpPage {
    /// Copy up to the end of the pinned base page. # C: O(bytes copied)
    pub fn copy_into(&self, offset: usize, dst: &mut [u8]) -> usize {
        let n = dst.len().min((PAGE as usize).saturating_sub(offset));
        if n == 0 { return 0; }
        let Some(src) = crate::setup::frame_ptr(self.0.pa) else { return 0 };
        // SAFETY: the handle keeps this base page allocated, and the checked range fits inside it.
        unsafe { core::ptr::copy_nonoverlapping(src.add(offset), dst.as_mut_ptr(), n); }
        n
    }
}

impl Drop for DumpPage {
    fn drop(&mut self) {
        if let Some((size, head)) = self.0.huge { crate::hugetlb::put_huge_object(size, head); }
        else {
            // SAFETY: follow_page acquired exactly one non-mapping reference on this base frame.
            unsafe { crate::setup::dec_object_ref_and_maybe_free_frame(self.0.pa); }
        }
    }
}

#[cfg(target_arch = "x86_64")]
fn caller_can_read(key: u8, _: bool, _: bool) -> bool {
    hal_x86_64::pkru::pkru_allows_read(sched::pkey_rights::read_live() as u32, key.into())
}

#[cfg(target_arch = "aarch64")]
fn caller_can_read(key: u8, _: bool, _: bool) -> bool {
    hal_aarch64::por::por_allows_read(sched::pkey_rights::read_live(), key.into())
}

/// Follow resident pages and materialize eligible file or swapped contents for a core dump.
/// Anonymous holes, unallocated hugetlb pages and inaccessible mappings remain holes.
/// # C: O(page fault and backing I/O)
pub fn get_dump_page(mm: &AddressSpace, va: UserVirtAddr) -> Option<DumpPage> {
    follow_page(mm, va, FaultAccess::Dump).ok().map(DumpPage)
}

pub(super) fn pin_writable(mm: &AddressSpace, va: UserVirtAddr) -> Result<u64, vmm::Error> {
    follow_page(mm, va, FaultAccess::Write).map(|page| page.pa)
}

fn follow_page(mm: &AddressSpace, va: UserVirtAddr, access: FaultAccess) -> Result<PageRef, vmm::Error> {
    let hhdm = hhdm_offset();
    let addr = va.as_u64() & !(PAGE - 1);
    let pkeys = (access == FaultAccess::Dump).then(|| mm.pkeys().arch());
    loop {
        let next = mm.with_mapping_pte(va, |vma| {
            if !vma.permits(access) { return Err(vmm::Error::Fault); }
            if pkeys.as_ref().is_some_and(|arch| !vmm::pkeys::vma_access_permitted(
                arch, vma.pkey, false, false, false, caller_can_read,
            )) { return Err(vmm::Error::Fault); }
            // SAFETY: the live VMA and its page tables stay locked until the PMM reference is acquired.
            let (raw, level) = unsafe { pt_walker::read_leaf_at_root::<Walker>(mm.root_pa(), addr, hhdm) }
                .unwrap_or((0, 3));
            if !Walker::is_valid(raw) {
                if access == FaultAccess::Dump && matches!(vma.backing, VmaBacking::Anonymous)
                    && Walker::unpack_swap_entry(raw).is_none() && Walker::unpack_migration_entry(raw).is_none()
                { return Err(vmm::Error::Fault); }
                return Ok(Err(FaultKind::NotPresent { access }));
            }
            let size = hal::PageSize::from_walk_level(level).ok_or(vmm::Error::Fault)?;
            if size != hal::PageSize::P4K && access == FaultAccess::Write { return Err(vmm::Error::Fault); }
            if access == FaultAccess::Write && Walker::leaf_wrprotect(raw) == raw {
                return Ok(Err(FaultKind::Protection { access }));
            }
            let mask = size.bytes() - 1;
            let head = raw & Walker::PHYS_MASK & !mask;
            let pa = head | (addr & mask);
            let huge = crate::hugetlb::HugePageSize::from_leaf(size).map(|size| (size, head));
            if huge.is_some() && !matches!(&vma.backing, VmaBacking::File { backing, .. } if backing.huge_page_size() == size.bytes()) {
                return Err(vmm::Error::Fault);
            }
            let meta = crate::setup::page_meta().ok_or(vmm::Error::Fault)?;
            if !meta.try_get_live_ref(hal::Pfn(head / PAGE)) { return Err(vmm::Error::Fault); }
            Ok(Ok(PageRef { pa, huge }))
        }).ok_or(vmm::Error::Fault)??;
        match next {
            Ok(page) => return Ok(page),
            Err(kind) => super::fault::do_handle(mm, va, kind, hhdm, false)?,
        }
    }
}
