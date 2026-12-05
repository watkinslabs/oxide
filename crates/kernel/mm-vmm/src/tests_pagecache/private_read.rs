// MAP_PRIVATE read faults over a resident page-cache page map that page
// itself, read-only, in every mapper; the first write copies it (Linux
// `do_read_fault` / `do_cow_fault`). Driven through the production fault arms.

use super::*;

fn mmap_private(root: u64, va: u64, backing: Arc<dyn FileBacking>, pages: u64) -> Arc<AddressSpace> {
    let as_ = AddressSpace::new(root).expect("AS::new");
    as_.mmap(Some(hal::UserVirtAddr::new(va).unwrap()), (pages * PG) as usize, VmaProt::READ | VmaProt::WRITE,
        VmaFlags::PRIVATE, VmaBacking::File { backing, off: 0 }, true).expect("mmap");
    as_
}

/// Two private mappers of one resident file page share its cache frame
/// read-only; a write in one takes a copy and leaves the cache frame and the
/// other mapper untouched.
#[test]
fn private_readers_share_the_resident_cache_page_until_one_writes() {
    reset();
    let (r1, r2) = (0x1000, 0x2000);
    let va = 0x90_0000u64;
    let inode = AroundMapping::new(PG);
    let cached = inode.seed(0);
    write_tag(cached, b"FILE");
    let as1 = mmap_private(r1, va, inode.clone(), 1);
    let as2 = mmap_private(r2, va, inode.clone(), 1);
    fault(&as1, r1, va, RD);
    fault(&as2, r2, va, RD);
    assert_eq!(cur_pa(r1, va), cached, "a private read maps the resident cache page");
    assert_eq!(cur_pa(r2, va), cached, "every private reader maps the same frame");
    assert_eq!(rc_get(cached), 2, "one mapping reference per reader");
    for root in [r1, r2] {
        activate_root(root);
        assert!(!MultiMmu::translate(Va(va)).unwrap().1.contains(PageFlags::WRITE), "a private cache leaf is read-only");
    }
    fault(&as1, r1, va, WR);
    let copy = cur_pa(r1, va);
    assert_ne!(copy, cached, "the writer gets its own copy");
    assert_eq!(&read_tag(copy), b"FILE", "the copy carries the file bytes");
    write_tag(copy, b"MINE");
    assert_eq!(&read_tag(cached), b"FILE", "the cache page is untouched");
    assert_eq!(cur_pa(r2, va), cached, "the other reader still maps the cache page");
    assert_eq!(rc_get(cached), 1, "the writer released its cache reference");
}

/// A page not resident at fault time keeps the copy path: the lookup never
/// reads, and a cold page is not installed from a backing that just filled it.
#[test]
fn a_cold_private_read_copies() {
    reset();
    let root = 0x3000;
    let va = 0xa0_0000u64;
    let inode = AroundMapping::new(PG);
    let as_ = mmap_private(root, va, inode.clone(), 1);
    fault(&as_, root, va, RD);
    assert_ne!(cur_pa(root, va), inode.lookup(0).unwrap());
}
