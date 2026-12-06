use hal::UserVirtAddr;

use crate::{Vma, VmaBacking, VmaFlags, VmaProt};

use super::{RetiredVmas, VmaTree};

fn va(raw: u64) -> UserVirtAddr {
    UserVirtAddr::new(raw).expect("test user address")
}

fn vma(start: u64, end: u64, prot: VmaProt) -> Vma {
    Vma::new(va(start), va(end), prot, VmaFlags::PRIVATE, VmaBacking::Anonymous)
}

#[test]
fn whole_vma_retirement_stays_inline() {
    let mut tree = VmaTree::new();
    tree.insert(vma(0x10_000, 0x11_000, VmaProt::READ)).unwrap();
    let mut retired = RetiredVmas::new();

    tree.remove_range_into(va(0x10_000), 0x11_000, &mut retired);

    assert_eq!(retired.len(), 1);
    assert!(!retired.spilled(), "one-VMA munmap must not allocate overflow storage");
}

#[test]
fn multi_vma_retirement_preserves_every_entry() {
    let mut tree = VmaTree::new();
    tree.insert(vma(0x20_000, 0x21_000, VmaProt::READ)).unwrap();
    tree.insert(vma(0x21_000, 0x22_000, VmaProt::WRITE)).unwrap();
    let mut retired = RetiredVmas::new();

    tree.remove_range_into(va(0x20_000), 0x22_000, &mut retired);

    let mut starts = alloc::vec::Vec::new();
    retired.for_each_from(0, |entry| starts.push(entry.start.as_u64()));
    assert_eq!(starts, alloc::vec![0x20_000, 0x21_000]);
    assert!(retired.spilled());
}
