use super::*;
use crate::address_space::AddressSpace;
use alloc::vec;
use alloc::vec::Vec;

fn fresh_as() -> Arc<AddressSpace> {
    AddressSpace::new(0xdead_0000).expect("AS::new for hosted test")
}

#[test]
fn attach_walk_yields_target() {
    let av = AnonVma::new();
    let mm = fresh_as();
    av.attach(Arc::downgrade(&mm), 0x1000, 0x2000);
    let mut hits: Vec<(u64, u64)> = Vec::new();
    av.walk(|_, s, e| hits.push((s, e)));
    assert_eq!(hits, vec![(0x1000, 0x2000)]);
}

#[test]
fn family_page_follows_split_remap_and_fork() {
    use crate::{VmaBacking, VmaFlags, VmaProt};
    let uva = |va| hal::UserVirtAddr::new(va).unwrap();
    let mm = fresh_as();
    let high = 0x2000_0000_0000;
    mm.mmap(Some(uva(high)), 0x3000, VmaProt::READ, VmaFlags::PRIVATE,
        VmaBacking::Anonymous, true).unwrap();
    let index = high / hal::PAGE_SIZE_BYTES + 1;
    {
        let mut tree = mm.vmas.write();
        let live = tree.find_containing_mut(uva(high)).unwrap();
        mm.ensure_anon_owner(live);
    }
    let family = mm.vmas.read().find_containing(uva(high)).unwrap().anon_vma.clone().unwrap();
    mm.mprotect(uva(high + 0x1000), 0x1000, VmaProt::WRITE).unwrap();
    let destination = uva(0x5000);
    mm.mremap_full_with_move(uva(high + 0x1000), 0x1000, 0x1000, true, true, false,
        Some(destination), &mut |_, _, _| Ok(()), &mut |_, _| {}).unwrap();
    let child = mm.fork(0x23_000).unwrap();
    let mut visits = Vec::new();
    family.walk_page(index, |target, va| {
        let tree = target.vmas.read();
        let v = tree.find_containing(uva(va)).unwrap();
        assert!(Arc::ptr_eq(v.anon_vma.as_ref().unwrap(), &family));
        assert_eq!(v.anon_page_index(uva(va)), Some(index));
        visits.push((target.root_pa(), va));
    });
    visits.sort_unstable();
    assert_eq!(visits, vec![(child.root_pa(), destination.as_u64()), (mm.root_pa(), destination.as_u64())]);
    drop(child);
    mm.munmap(destination, 0x1000).unwrap();
    family.walk_page(index, |_, _| panic!("removed page still has a reverse edge"));
}

#[test]
fn dangling_weak_skipped_by_walk() {
    let av = AnonVma::new();
    {
        let mm = fresh_as();
        av.attach(Arc::downgrade(&mm), 0x4000, 0x5000);
    } // mm Arc dropped here; weak now dangling.
    let mut hits = 0;
    av.walk(|_, _, _| hits += 1);
    assert_eq!(hits, 0);
    assert_eq!(av.live_target_count(), 0);
}

#[test]
fn detach_removes_one_matching_edge() {
    let av = AnonVma::new();
    let mm = fresh_as();
    av.attach(Arc::downgrade(&mm), 0x1000, 0x2000);
    av.attach(Arc::downgrade(&mm), 0x2000, 0x3000);
    av.detach(&Arc::downgrade(&mm), 0x1000, 0x2000);
    assert_eq!(av.live_target_count(), 1);
    let mut starts: Vec<u64> = Vec::new();
    av.walk(|_, s, _| starts.push(s));
    assert_eq!(starts, vec![0x2000]);
}

#[test]
fn fork_chain_two_mms_walked() {
    let av = AnonVma::new();
    let parent = fresh_as();
    let child  = fresh_as();
    av.attach(Arc::downgrade(&parent), 0x10_0000, 0x11_0000);
    av.attach(Arc::downgrade(&child),  0x10_0000, 0x11_0000);
    let mut count = 0;
    av.walk(|_, _, _| count += 1);
    assert_eq!(count, 2);
    assert_eq!(av.live_target_count(), 2);
}

#[test]
fn walk_can_detach_current_edge_and_skips_new_edges() {
    let av = AnonVma::new();
    let mm = fresh_as();
    for start in [0x1000, 0x3000] { av.attach(Arc::downgrade(&mm), start, start + 4096); }
    let mut seen = Vec::new();
    av.walk(|mm, start, end| {
        seen.push(start);
        av.detach(&Arc::downgrade(mm), start, end);
        av.attach(Arc::downgrade(mm), start + 0x10000, end + 0x10000);
    });
    assert_eq!(seen, [0x1000, 0x3000]);
    assert_eq!(av.live_target_count(), 2);
}

#[test]
fn gc_dangling_compacts() {
    let av = AnonVma::new();
    {
        let dead = fresh_as();
        av.attach(Arc::downgrade(&dead), 0, 0x1000);
    }
    let live = fresh_as();
    av.attach(Arc::downgrade(&live), 0x1000, 0x2000);
    assert_eq!(av.raw_chain_len(), 2);
    av.gc_dangling();
    assert_eq!(av.raw_chain_len(), 1);
}

#[test]
fn unique_id_per_anon_vma() {
    let a = AnonVma::new();
    let b = AnonVma::new();
    assert_ne!(a.id, b.id);
}
