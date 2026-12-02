use block::{BlockDevice, BlockOp, BlockRequest, MemDisk};
use alloc::vec::Vec;

fn open_image(image: Vec<u8>) -> Result<crate::Mount, crate::MountError> {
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
    crate::Mount::open_with_behaviour(disk, false, behaviour, true)
}

#[test]
fn mount_rejects_unsupported_feature_format_selectors() {
    let baseline = include_bytes!("../../../tests/mini.img");
    let mutations: [fn(&mut [u8]); 3] = [
        |sb: &mut [u8]| sb[crate::superblock::SB_OFF_CHECKSUM_TYPE] = 2,
        |sb: &mut [u8]| sb[crate::superblock::SB_OFF_CREATOR_OS..crate::superblock::SB_OFF_CREATOR_OS + 4]
            .copy_from_slice(&1u32.to_le_bytes()),
        |sb: &mut [u8]| {
            let off = crate::superblock::SB_OFF_FEATURE_INCOMPAT;
            let features = u32::from_le_bytes(sb[off..off + 4].try_into().unwrap())
                | crate::superblock::INCOMPAT_ENCRYPT;
            sb[off..off + 4].copy_from_slice(&features.to_le_bytes());
            sb[crate::superblock::SB_OFF_ENCRYPTION_LEVEL] = 1;
        },
    ];
    for mutate in mutations {
        let mut image = baseline.to_vec();
        mutate(&mut image[1024..2048]);
        let parsed = crate::Superblock::parse(&image[1024..2048]).unwrap();
        crate::csum::stamp_superblock_csum(&parsed, &mut image[1024..2048]);
        assert!(matches!(open_image(image), Err(crate::MountError::UnsupportedFeature)));
    }
}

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
