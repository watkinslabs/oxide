//! Prefetched allocation bitmaps share the current metadata publication owner.
use std::sync::Arc;
use block::{BlockDevice, BlockRequest, MemDisk};
use sync::TaskList;

fn disk(image: &[u8]) -> Arc<dyn BlockDevice> {
    let disk = MemDisk::<TaskList>::new(512, image.len() as u64 / 512);
    disk.submit_sync(&mut BlockRequest::new_write(0, image.len() as u32 / 512, image.to_vec())).unwrap();
    disk
}

#[test]
fn prefetched_bitmap_observes_every_allocation_in_a_running_batch() {
    for image in [include_bytes!("mini.img").as_slice(), include_bytes!("mini-j.img").as_slice()] {
        for options in ["prefetch_block_bitmaps", "prefetch_block_bitmaps,mb_optimize_scan=1"] {
        let disk = disk(image);
        let fs = ext4::rootfs::Ext4Mount::open_with_data(disk.clone(), None, options).unwrap();
        let mount = &fs.state().mount;
        let before = mount.state_free_blocks();
        mount.begin_batch();
        let first = mount.alloc_block(0).unwrap();
        let second = mount.alloc_block(0).unwrap();
        assert_ne!(first, second, "prefetch must never overwrite a prior running allocation");
        assert_eq!(mount.state_free_blocks(), before - 2);
        mount.commit_batch().unwrap();
        let reopened = ext4::Mount::open(disk.clone()).unwrap();
        assert_eq!(reopened.state_free_blocks(), before - 2);
        let third = reopened.alloc_block(0).unwrap();
        assert!(third != first && third != second, "independent reopen retains both claims");
        }
    }
}

#[test]
fn failed_operation_keeps_published_bitmap_claim_visible_to_the_next_handle() {
    let disk = disk(include_bytes!("mini-j.img"));
    let fs = ext4::rootfs::Ext4Mount::open_with_data(disk.clone(), None,
        "prefetch_block_bitmaps,mb_optimize_scan=1").unwrap();
    let mount = &fs.state().mount;
    mount.begin_batch();
    let initial = mount.state_free_blocks();
    let first = std::cell::Cell::new(0);
    let error: Result<(), _> = mount.run_journaled(ext4::JournalCredits::new(3, 0), |mount| {
        first.set(mount.alloc_block(0)?);
        Err(ext4::MountError::NoSpace)
    });
    assert_eq!(error, Err(ext4::MountError::NoSpace));
    let second = mount.alloc_block(0).unwrap();
    assert_ne!(first.get(), second);
    mount.commit_batch().unwrap();
    let reopened = ext4::Mount::open(disk).unwrap();
    assert_eq!(reopened.state_free_blocks(), initial - 2);
    let third = reopened.alloc_block(0).unwrap();
    assert!(third != first.get() && third != second);
}

#[test]
fn concurrent_prefetched_allocations_keep_distinct_physical_claims() {
    let disk = disk(include_bytes!("mini-j.img"));
    let fs = ext4::rootfs::Ext4Mount::open_with_data(disk.clone(), None,
        "prefetch_block_bitmaps,mb_optimize_scan=1").unwrap();
    let mount = fs.state().mount.clone();
    mount.begin_batch();
    let initial = mount.state_free_blocks();
    let barrier = Arc::new(std::sync::Barrier::new(4));
    let jobs: Vec<_> = (0..4).map(|_| {
        let mount = mount.clone(); let barrier = barrier.clone();
        std::thread::spawn(move || {
            barrier.wait();
            (0..16).map(|_| mount.alloc_block(0).unwrap()).collect::<Vec<_>>()
        })
    }).collect();
    let mut blocks: Vec<_> = jobs.into_iter().flat_map(|job| job.join().unwrap()).collect();
    blocks.sort_unstable(); blocks.dedup();
    assert_eq!(blocks.len(), 64);
    assert_eq!(mount.state_free_blocks(), initial - 64);
    mount.commit_batch().unwrap();
    assert_eq!(ext4::Mount::open(disk).unwrap().state_free_blocks(), initial - 64);
}
