extern crate alloc;
mod common;
use std::sync::Arc;
use ext4::{jbd2::JournalSuperblock, rootfs::Ext4Mount};
use common::crash::CrashDisk;
use vfs::{fs::FileSystem, superblock::SB_RDONLY};

fn header(disk: &CrashDisk) -> JournalSuperblock {
    let bytes = disk.snapshot();
    // The fixture's internal journal begins at filesystem block32, with1KiB blocks.
    JournalSuperblock::parse(&bytes[32 * 1024..33 * 1024]).unwrap()
}

fn format(header: JournalSuperblock) -> (u32, u32, u32, u32, u32, u32, u8) {
    (header.block_size, header.first, header.maxlen, header.fc_blocks,
        header.feature_compat, header.feature_incompat, header.checksum_type)
}

#[test]
fn checksum_remount_requests_preserve_loaded_format_through_commit_and_readonly_cycle() {
    common::boot_hosted_pmm();
    for (initial, requested) in [
        ("data=writeback,nojournal_checksum", "journal_checksum"),
        ("data=writeback,journal_checksum", "nojournal_checksum"),
        ("data=writeback,journal_async_commit", "nojournal_checksum"),
        ("data=writeback,nojournal_checksum", "journal_async_commit"),
    ] {
        let disk = CrashDisk::new(include_bytes!("mini-j.img"), 512);
        let fs = Ext4Mount::open_with_data(disk.clone(), None, initial).unwrap();
        let filesystem: Arc<dyn FileSystem> = fs.clone();
        let sb = common::realize_sb_result(filesystem.clone(), filesystem.root(), 0xE471_F1B1, "ext4".into()).unwrap();
        let original_format = format(header(&disk));
        let original_option = fs.state().opts().behaviour.journal_checksum;
        let inode = fs.state().create_at(b"/format", 0o644).unwrap();
        let ino = inode.ino() as u32;
        sb.sync_fs(true).unwrap();
        sb.reconfigure_super(0, 0, requested).unwrap();
        assert_eq!(fs.state().opts().behaviour.journal_checksum, original_option,
            "checksum changes on remount are ignored");
        for flags in [0, SB_RDONLY, 0] {
            if flags == SB_RDONLY { sb.reconfigure_super(SB_RDONLY, 0, requested).unwrap(); }
            else { sb.reconfigure_super(0, SB_RDONLY, requested).unwrap(); }
            assert_eq!(format(header(&disk)), original_format);
            if flags == 0 {
                fs.state().mount.write_at(ino, 0, &[0xA7]).unwrap();
                sb.sync_fs(true).unwrap();
                assert_eq!(format(header(&disk)), original_format);
            }
        }
        drop(inode); drop(sb); drop(filesystem); drop(fs);
        let reopened = Ext4Mount::open_with_data(disk, None, initial).unwrap();
        let inode = reopened.state().mount.read_inode(ino).unwrap();
        assert_eq!(reopened.state().mount.read_file_block(&inode, 0).unwrap()[0], 0xA7);
    }
}
