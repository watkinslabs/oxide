// Hosted direct map and hardware counters for the actual pageout transaction.
use super::*;
use alloc::boxed::Box;
use core::cell::Cell;

std::thread_local! {
    static COUNTS: Cell<(u32, u32)> = const { Cell::new((1, 2)) };
    static FLUSHES: Cell<usize> = const { Cell::new(0) };
}

pub(super) fn frame_mapcount(_: u64) -> u32 { COUNTS.with(|v| v.get().0) }
pub(super) fn frame_refcount(_: u64) -> u32 { COUNTS.with(|v| v.get().1) }
pub(super) fn flush_reclaim_mapping(_: &AddressSpace, _: u64) { FLUSHES.with(|n| n.set(n.get() + 1)); }
pub(super) fn hhdm_offset() -> u64 { 0 }

#[repr(align(4096))]
struct Page([u64; 512]);

#[test]
fn changed_page_cancels_swap_and_restores_write_while_stable_image_commits() {
    let mut tables: [Box<Page>; 4] = core::array::from_fn(|_| Box::new(Page([0; 512])));
    let mut data = Box::new(Page([0; 512]));
    let pa = data.0.as_ptr() as u64;
    let root = tables[0].0.as_ptr() as u64;
    let va = UserVirtAddr::new(0x20000).unwrap();
    let mm = AddressSpace::new(root).unwrap();
    mm.mmap(Some(va), 4096, vmm::VmaProt::READ | vmm::VmaProt::WRITE, VmaFlags::empty(),
        VmaBacking::Anonymous, true).unwrap();
    mm.account_pte_install_at(va);
    let family = mm.find_vma(va).unwrap().anon_vma.unwrap();
    let ptes = [ReclaimPte { mm: Arc::clone(&mm), va }];
    for i in 0..3 { tables[i].0[0] = Walker::pack_table(tables[i + 1].0.as_ptr() as u64); }
    let slot = (va.as_u64() as usize >> 12) & 511;
    let raw = Walker::pack_4k_leaf(pa, hal::PageFlags::READ | hal::PageFlags::USER | hal::PageFlags::WRITE);
    tables[3].0[slot] = raw;
    let mut image = alloc::vec![0; 4096];
    let entry = hal::pt_walker::SwapEntry::new(0, 31).unwrap();

    COUNTS.with(|c| c.set((1, 2)));
    assert!(with_frozen_page(&family, va.as_u64() / PAGE_BYTES, pa, &ptes, &mut image, None));
    assert_eq!(tables[3].0[slot], raw);
    data.0[0] = 123;
    assert!(!with_frozen_page(&family, va.as_u64() / PAGE_BYTES, pa, &ptes, &mut image, Some(entry)));
    assert_eq!(tables[3].0[slot], raw, "failed commit must restore the original leaf");
    assert_eq!(mm.accounting_snapshot().swap_pte_mappings, 0);

    data.0[0] = 0;
    COUNTS.with(|c| c.set((1, 3)));
    assert!(!with_frozen_page(&family, va.as_u64() / PAGE_BYTES, pa, &ptes, &mut image, Some(entry)), "extra object pin");
    assert_eq!(tables[3].0[slot], raw);
    COUNTS.with(|c| c.set((1, 2)));
    tables[3].0[slot] = Walker::leaf_wrprotect(raw);
    assert!(with_frozen_page(&family, va.as_u64() / PAGE_BYTES, pa, &ptes, &mut image, None));
    assert_eq!(tables[3].0[slot], Walker::leaf_wrprotect(raw), "preserve a COW read-only leaf");
    assert!(with_frozen_page(&family, va.as_u64() / PAGE_BYTES, pa, &ptes, &mut image, Some(entry)));
    assert_eq!(Walker::unpack_swap_entry(tables[3].0[slot]), Some(entry));
    assert_eq!(mm.accounting_snapshot().anon_pte_mappings, 0);
    assert_eq!(mm.accounting_snapshot().swap_pte_mappings, 1);
    assert!(FLUSHES.with(Cell::get) >= 5);
}

#[test]
fn stale_or_busy_second_mm_leaves_every_alias_intact() {
    let mut roots: [[Box<Page>; 4]; 2] =
        core::array::from_fn(|_| core::array::from_fn(|_| Box::new(Page([0; 512]))));
    for tables in &mut roots {
        for i in 0..3 { tables[i].0[0] = Walker::pack_table(tables[i + 1].0.as_ptr() as u64); }
    }
    let data = Box::new(Page([0; 512]));
    let pa = data.0.as_ptr() as u64;
    let va = UserVirtAddr::new(0x20000).unwrap();
    let mm = AddressSpace::new(roots[0][0].0.as_ptr() as u64).unwrap();
    mm.mmap(Some(va), 4096, vmm::VmaProt::READ | vmm::VmaProt::WRITE, VmaFlags::empty(),
        VmaBacking::Anonymous, true).unwrap();
    let child = mm.fork(roots[1][0].0.as_ptr() as u64).unwrap();
    let family = mm.find_vma(va).unwrap().anon_vma.unwrap();
    let mut ptes = [ReclaimPte { mm: Arc::clone(&mm), va }, ReclaimPte { mm: Arc::clone(&child), va }];
    ptes.sort_by_key(|pte| pte.mm.root_pa());
    let flags = hal::PageFlags::READ | hal::PageFlags::USER | hal::PageFlags::WRITE;
    let raw = Walker::pack_4k_leaf(pa, flags);
    let wp = Walker::leaf_set_uffd_wp(Walker::leaf_wrprotect(raw));
    let slot = (va.as_u64() as usize >> 12) & 511;
    roots[0][3].0[slot] = raw;
    roots[1][3].0[slot] = Walker::pack_4k_leaf(pa + 4096, flags);
    COUNTS.with(|v| v.set((2, 3)));
    let mut image = alloc::vec![0; 4096];
    assert!(!with_frozen_page(&family, va.as_u64() / PAGE_BYTES, pa, &ptes, &mut image, None));
    assert_eq!(roots[0][3].0[slot], raw);
    roots[1][3].0[slot] = wp;
    let guard = child.try_write_reclaim_vmas().unwrap();
    assert!(!with_frozen_page(&family, va.as_u64() / PAGE_BYTES, pa, &ptes, &mut image, None));
    drop(guard);
    assert!(with_frozen_page(&family, va.as_u64() / PAGE_BYTES, pa, &ptes, &mut image, None));
    assert_eq!(roots[1][3].0[slot], wp);
    mm.account_pte_install_at(va);
    child.account_pte_install_at(va);
    let entry = hal::pt_walker::SwapEntry::new(0, 42).unwrap();
    assert!(with_frozen_page(&family, va.as_u64() / PAGE_BYTES, pa, &ptes, &mut image, Some(entry)));
    assert_eq!(Walker::unpack_swap_entry(roots[0][3].0[slot]), Some(entry));
    assert_eq!(Walker::unpack_swap_entry(roots[1][3].0[slot]), Some(entry));
    assert!(Walker::nonpresent_is_uffd_wp(roots[1][3].0[slot]));
    assert_eq!(mm.accounting_snapshot().swap_pte_mappings, 1);
    assert_eq!(child.accounting_snapshot().swap_pte_mappings, 1);
}
