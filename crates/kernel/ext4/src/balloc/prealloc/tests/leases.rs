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
