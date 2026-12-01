//! An allocation context retains its exact PA through reclaim and close.
use alloc::vec;
use block::{BlockDevice, BlockRequest};

fn mount() -> crate::Mount {
    let image = include_bytes!("../../../../tests/mini.img");
    let disk = block::MemDisk::<sync::TaskList>::new(512, image.len() as u64 / 512);
    disk.submit_sync(&mut BlockRequest::new_write(0, image.len() as u32 / 512, image.to_vec())).unwrap();
    crate::Mount::open(disk).unwrap()
}

#[test]
fn pressure_cannot_reclaim_selected_inode_pa_before_lease_release() {
    let m = mount();
    let physical = m.alloc_block(0).unwrap();
    m.free_block(physical).unwrap();
    m.add_inode_prealloc(12, 100, vec![physical]);
    let lease = m.peek_inode_prealloc(12, 100, 1).unwrap();
    assert_eq!(lease.blocks(), &[physical]);
    assert_eq!(m.discard_inode_preallocations(1).unwrap(), 0);
    let other = m.alloc_block(0).unwrap();
    assert_ne!(other, physical);
    drop(lease);
    assert_eq!(m.discard_inode_preallocations(1).unwrap(), 1);
    assert_eq!(m.alloc_block(0).unwrap(), physical);
}

#[test]
fn closing_inode_pa_keeps_selected_mask_and_rejects_new_lease() {
    let m = mount();
    let physical = m.alloc_block(0).unwrap();
    m.free_block(physical).unwrap();
    m.add_inode_prealloc(12, 100, vec![physical]);
    let lease = m.peek_inode_prealloc(12, 100, 1).unwrap();
    m.release_inode_prealloc(12).unwrap();
    assert!(m.peek_inode_prealloc(12, 100, 1).is_none());
    assert_ne!(m.alloc_block(0).unwrap(), physical);
    drop(lease);
    m.release_inode_prealloc(12).unwrap();
    assert_eq!(m.alloc_block(0).unwrap(), physical);
}

#[test]
fn lease_retains_original_pa_identity_when_inode_index_gains_another_entry() {
    let m = mount();
    let first = m.alloc_block(0).unwrap();
    let second = m.alloc_block(0).unwrap();
    m.free_block(first).unwrap();
    m.free_block(second).unwrap();
    m.add_inode_prealloc(12, 100, vec![first]);
    let old = m.peek_inode_prealloc(12, 100, 1).unwrap();
    m.release_inode_prealloc(12).unwrap();
    m.add_inode_prealloc(12, 100, vec![second]);
    let fresh = m.peek_inode_prealloc(12, 100, 1).unwrap();
    assert_eq!(fresh.blocks(), &[second]);
    assert!(old.consume(first));
    assert!(!old.consume(second));
    assert!(fresh.consume(second));
}

#[test]
fn normalization_stops_at_live_inode_pa_neighbors() {
    let m = mount();
    m.add_inode_prealloc(12, 80, vec![40, 41, 42, 43]);
    m.add_inode_prealloc(12, 120, vec![60, 61, 62, 63]);
    assert_eq!(m.adjust_inode_prealloc_range(12, 100, 64, 128), (84, 120));
}

#[test]
fn closed_inode_pa_does_not_bound_new_normalization() {
    let m = mount();
    m.add_inode_prealloc(12, 80, vec![40, 41, 42, 43]);
    let _lease = m.peek_inode_prealloc(12, 80, 1).unwrap();
    m.release_inode_prealloc(12).unwrap();
    assert_eq!(m.adjust_inode_prealloc_range(12, 100, 64, 128), (64, 128));
}

#[test]
fn append_stale_locality_claim_retires_exact_busy_entry() {
    let m = mount();
    let ino = m.create_file(2, b"stale-append", 0o644, 0, 0).unwrap();
    let data = vec![0x71; m.sb.block_size as usize];
    m.write_at(ino, 0, &data).unwrap();
    let goal = m.extent_map(ino).unwrap()[0].1;
    let reserved = m.alloc_block(0).unwrap();
    m.free_block(reserved).unwrap();
    let cpu = super::locality_cpu();
    let group = m.group_of_block(reserved);
    m.add_group_prealloc_on_cpu(cpu, group, 1, vec![reserved]);
    let (cpu, group, blocks, reservation) = m.peek_group_prealloc_owner(1, goal)
        .expect("in-core locality PA is selectable");
    let stale = blocks[0];
    m.restore_group_prealloc_on_cpu(cpu, group, reservation);
    assert!(m.claim_prealloc_block_with_flags(stale, crate::balloc::reserve::ReserveFlags::DATA).unwrap(),
        "simulate a bitmap owner invalidating the advisory slot");
    m.append_block(ino, &data).unwrap();
    let state = m.state.lock();
    assert!(state.group_prealloc.values().flatten().all(|pa| !pa.blocks.contains(&stale)),
        "stale selection cannot leave a busy claim without a producer");
    assert!(state.group_prealloc.values().flatten().all(|pa| pa.reserved == 0));
}
