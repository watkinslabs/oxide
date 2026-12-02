use block::{BlockDevice, BlockOp, BlockRequest, MemDisk};

#[test]
fn mount_defaults_rejects_declared_blocks_past_device() {
    let image = include_bytes!("../../../tests/mini.img");
    let disk = MemDisk::<sync::TaskList>::new(512, 8);
    disk.submit_sync(&mut BlockRequest {
        op: BlockOp::Write,
        start_block: 0,
        len_blocks: 4,
        buffer: image[..2048].to_vec(),
        ..Default::default()
    }).unwrap();
    assert!(crate::Mount::mount_defaults(&*disk, None, 1024).is_err());
}
