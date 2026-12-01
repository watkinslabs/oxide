use super::*;
use block::{BlockDevice, BlockRequest, MemDisk};

#[test]
fn orphan_final_publication_clears_both_count_words_and_huge_units() {
    for image in [include_bytes!("../../../../tests/mini.img").as_slice(),
        include_bytes!("../../../../tests/mini-j.img").as_slice()] {
        for huge in [false, true] {
            let disk = MemDisk::<sync::TaskList>::new(512, image.len() as u64 / 512);
            disk.submit_sync(&mut BlockRequest::new_write(0, image.len() as u32 / 512, image.to_vec())).unwrap();
            let mount = Mount::open(disk.clone()).unwrap();
            assert!(mount.sb.has_huge_file());
            let ino = mount.create_file(2, b"terminal-count", 0o600, 0, 0).unwrap();
            mount.unlink(2, b"terminal-count").unwrap();
            // Exercise terminal publication with synthetic encoded count state;
            // this does not claim a valid multi-terabyte allocation fixture.
            let (mut raw, _) = mount.read_inode_bytes(ino).unwrap();
            raw[0x1c..0x20].copy_from_slice(&17u32.to_le_bytes());
            raw[0x74..0x76].copy_from_slice(&3u16.to_le_bytes());
            let mut flags = u32::from_le_bytes(raw[0x20..0x24].try_into().unwrap());
            if huge { flags |= crate::inode::EXT4_HUGE_FILE_FL; }
            raw[0x20..0x24].copy_from_slice(&flags.to_le_bytes());
            mount.write_inode_bytes(ino, &raw).unwrap();
            mount.run_journaled(crate::JournalCredits::new(5, 0), |mount| mount.finish_orphan_deletion(ino, false, false)).unwrap();
            assert!(!mount.inode_allocated(ino).unwrap());
            drop(mount);
            let reopened = Mount::open(disk).unwrap();
            let (raw, _) = reopened.read_inode_bytes(ino).unwrap();
            assert_eq!(crate::inode::i_blocks(&raw, &reopened.sb), Ok(0));
            assert_eq!(&raw[0x74..0x76], &[0, 0]);
            let after = u32::from_le_bytes(raw[0x20..0x24].try_into().unwrap());
            assert_eq!(after, flags & !crate::inode::EXT4_HUGE_FILE_FL);
        }
    }
}
