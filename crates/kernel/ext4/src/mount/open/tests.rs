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

#[test]
fn mount_rejects_descriptor_metadata_past_the_filesystem() {
    let mut image = include_bytes!("../../../tests/mini.img").to_vec();
    let sb = crate::Superblock::parse(&image[1024..2048]).unwrap();
    let gdt_offset = 2 * 1024;
    let gdt_len = crate::gdt::desc_size_for(&sb) as usize;
    let gdt = &mut image[gdt_offset..gdt_offset + gdt_len];
    gdt[0..4].copy_from_slice(&(sb.blocks_count() as u32).to_le_bytes());
    crate::csum::stamp_group_desc_csum(&sb, gdt, 0);

    let sectors = image.len() / 512;
    let disk = MemDisk::<sync::TaskList>::new(512, sectors as u64);
    disk.submit_sync(&mut BlockRequest {
        op: BlockOp::Write,
        start_block: 0,
        len_blocks: sectors as u32,
        buffer: image,
        ..Default::default()
    }).unwrap();
    let mut behaviour = crate::mount_opts::Ext4Behaviour::default();
    behaviour.prefetch_block_bitmaps = false;
    assert!(crate::Mount::open_with_behaviour(disk, false, behaviour, true).is_err());
}
