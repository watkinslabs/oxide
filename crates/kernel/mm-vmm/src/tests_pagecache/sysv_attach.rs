// SysV shm / memfd attachment shapes the X MIT-SHM path relies on, driven
// through the production fault arms against one mock shmem object: several
// pages, attaches at different addresses, a partial attach at a non-zero
// object offset (pool sub-allocation), fork of an attacher, an mprotect split,
// and a re-created object mapped where the previous one lived.
use super::*;

const PAGES: u64 = 4;
const RW: VmaProt = VmaProt::READ.union(VmaProt::WRITE);
const SHM: VmaFlags = VmaFlags::SHARED.union(VmaFlags::ANONYMOUS).union(VmaFlags::SYSVSHM);

fn attach(root: u64, va: u64, pages: u64, backing: Arc<dyn FileBacking>, off: u64) -> Arc<AddressSpace> {
    let as_ = AddressSpace::new(root).expect("AS::new");
    as_.mmap(Some(UserVirtAddr::new(va).unwrap()), (pages * PG) as usize, RW, SHM,
        VmaBacking::File { backing, off }, true).expect("attach");
    as_
}

fn page_tag(i: u64) -> [u8; 4] { [b'P', b'G', b'0' + i as u8, b'!'] }

/// Every page of a multi-page attachment resolves to the object page at the
/// same distance from the attach base, in each attacher, whatever address the
/// attach landed on; a write through one attacher is the other's read.
#[test]
fn two_attachers_resolve_every_page_to_the_same_object_page() {
    reset();
    let (r1, r2) = (0x1000, 0x2000);
    let (va1, va2) = (0x90_0000u64, 0xa4_3000u64);
    let shm = MockMapping::new();
    let a1 = attach(r1, va1, PAGES, shm.clone(), 0);
    let a2 = attach(r2, va2, PAGES, shm.clone(), 0);
    for i in 0..PAGES {
        fault(&a1, r1, va1 + i * PG, RD);
        fault(&a1, r1, va1 + i * PG, WR);
        write_tag(cur_pa(r1, va1 + i * PG), &page_tag(i));
    }
    for i in (0..PAGES).rev() {
        fault(&a2, r2, va2 + i * PG, RD);
        assert_eq!(cur_pa(r2, va2 + i * PG), shm.frame(i * PG), "page {i} must be object page {i}");
        assert_eq!(read_tag(cur_pa(r2, va2 + i * PG)), page_tag(i));
    }
}

/// A mapping that starts part-way into the object (sub-allocated pool slot)
/// sees the object's bytes at that offset, not the object's first page.
#[test]
fn offset_attach_sees_the_suballocated_slot() {
    reset();
    let (r1, r2) = (0x1000, 0x2000);
    let (va1, va2) = (0xb0_0000u64, 0xc0_0000u64);
    let shm = MockMapping::new();
    let whole = attach(r1, va1, PAGES, shm.clone(), 0);
    let slot = attach(r2, va2, 2, shm.clone(), 2 * PG);
    for i in 0..PAGES {
        fault(&whole, r1, va1 + i * PG, WR);
        write_tag(cur_pa(r1, va1 + i * PG), &page_tag(i));
    }
    for i in 0..2 {
        fault(&slot, r2, va2 + i * PG, RD);
        assert_eq!(read_tag(cur_pa(r2, va2 + i * PG)), page_tag(i + 2), "slot page {i} is object page {}", i + 2);
    }
}

/// fork of an attacher keeps every page of the attachment one object: the
/// child's later write (including to a page neither side had touched) is the
/// parent's read.
#[test]
fn forked_attacher_and_parent_stay_one_object() {
    reset();
    let (pr, cr) = (0x1000, 0x2000);
    let va = 0xd0_0000u64;
    let shm = MockMapping::new();
    let parent = attach(pr, va, PAGES, shm.clone(), 0);
    fault(&parent, pr, va, WR);
    let child = parent.fork_cow_pages::<MultiMmu, _>(cr, 0, rc_inc).expect("fork");
    for i in 0..PAGES {
        fault(&child, cr, va + i * PG, WR);
        write_tag(cur_pa(cr, va + i * PG), &page_tag(i));
    }
    for i in 0..PAGES {
        fault(&parent, pr, va + i * PG, RD);
        assert_eq!(read_tag(cur_pa(pr, va + i * PG)), page_tag(i), "parent page {i}");
        assert_eq!(cur_pa(pr, va + i * PG), cur_pa(cr, va + i * PG));
    }
}

/// An mprotect that splits the attachment does not split the object: after a
/// read-only window is made writable again, the write fault reinstates the
/// object's own page, which the peer attacher reads.
#[test]
fn mprotect_split_attachment_writes_reach_the_peer() {
    reset();
    let (r1, r2) = (0x1000, 0x2000);
    let (va1, va2) = (0xe0_0000u64, 0xf0_0000u64);
    let shm = MockMapping::new();
    let a1 = attach(r1, va1, PAGES, shm.clone(), 0);
    let a2 = attach(r2, va2, PAGES, shm.clone(), 0);
    let mid = UserVirtAddr::new(va1 + PG).unwrap();
    a1.mprotect(mid, (2 * PG) as usize, VmaProt::READ).expect("split ro");
    fault(&a1, r1, va1 + PG, RD);
    a1.mprotect(mid, (2 * PG) as usize, RW).expect("rw again");
    fault(&a1, r1, va1 + PG, WR);
    write_tag(cur_pa(r1, va1 + PG), b"SPLT");
    fault(&a2, r2, va2 + PG, RD);
    assert_eq!(cur_pa(r1, va1 + PG), shm.frame(PG));
    assert_eq!(&read_tag(cur_pa(r2, va2 + PG)), b"SPLT");
}

/// A segment removed while attached and replaced by a differently-sized one
/// (the image-resize cycle) never hands the new attacher the old object's
/// pages: the new mapping at the SAME address resolves into the new object,
/// whose first touch is its own fill, while the old attacher keeps the old one.
#[test]
fn recreated_object_at_the_old_address_never_aliases_the_old_one() {
    reset();
    let (old_r, new_r) = (0x1000, 0x2000);
    let va = 0x100_0000u64;
    let old = MockMapping::new();
    let keeper = attach(old_r, va, PAGES, old.clone(), 0);
    let reader = attach(new_r, va, PAGES, old.clone(), 0);
    for i in 0..PAGES {
        fault(&keeper, old_r, va + i * PG, WR);
        write_tag(cur_pa(old_r, va + i * PG), b"OLD!");
        fault(&reader, new_r, va + i * PG, RD);
    }
    // shmdt in the reader: the VMA and every leaf it held go away.
    reader.munmap(UserVirtAddr::new(va).unwrap(), (PAGES * PG) as usize).expect("detach");
    activate_root(new_r);
    for i in 0..PAGES {
        // SAFETY: hosted mock MMU; drop the reader's leaves as the PTE zap does.
        unsafe { MultiMmu::unmap(Va(va + i * PG), PageSize::P4K); }
    }
    let new = MockMapping::new();
    reader.mmap(Some(UserVirtAddr::new(va).unwrap()), (2 * PAGES * PG) as usize, RW, SHM,
        VmaBacking::File { backing: new.clone(), off: 0 }, true).expect("re-attach");
    for i in 0..2 * PAGES {
        fault(&reader, new_r, va + i * PG, RD);
        assert_eq!(cur_pa(new_r, va + i * PG), new.frame(i * PG), "page {i} is the new object's");
        assert_eq!(&read_tag(cur_pa(new_r, va + i * PG)), &[0xCC; 4], "fresh fill, not the old image");
    }
    for i in 0..PAGES { assert_eq!(&read_tag(cur_pa(old_r, va + i * PG)), b"OLD!"); }
}
