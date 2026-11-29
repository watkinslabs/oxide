use super::{MetadataPrefetchJob, Mount};
use alloc::sync::Arc;
use block::{BlockDevice, BlockOp, BlockRequest, MemDisk};

fn mount() -> Arc<Mount> {
    let image = include_bytes!("../../../tests/mini.img");
    let sectors = image.len() as u64 / 512;
    let disk = MemDisk::<sync::TaskList>::new(512, sectors);
    disk.submit_sync(&mut BlockRequest {
        op: BlockOp::Write, start_block: 0, len_blocks: sectors as u32,
        buffer: image.to_vec(), ..Default::default()
    }).unwrap();
    let mount = Arc::new(Mount::open(disk).unwrap());
    mount.install_self(&mount);
    mount
}

#[test]
fn queued_inode_readahead_does_not_hold_mount_alive() {
    let mount = mount();
    let job = MetadataPrefetchJob::new(&mount, 0, 1).unwrap();
    let owner = Arc::downgrade(&mount);
    drop(mount);
    assert!(owner.upgrade().is_none());
    job.run();
}

#[test]
fn completed_or_failed_worker_releases_window() {
    let mount = mount();
    let invalid = mount.sb.blocks_count() + 1;
    for lba in [0, invalid] {
        mount.state.lock().metadata_prefetches.insert(lba);
        MetadataPrefetchJob::new(&mount, lba, 1).unwrap().run();
        let state = mount.state.lock();
        assert!(!state.metadata_prefetches.contains(&lba));
        assert_eq!(state.metadata_cache.contains_key(&lba), lba == 0);
    }
}
