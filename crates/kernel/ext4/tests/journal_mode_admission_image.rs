//! Capability-dependent mount requests retain their resolved runtime mode.
extern crate alloc;
mod common;
use ext4::{mount_opts::DataMode, rootfs::Ext4Mount};
use common::crash::CrashDisk;

fn image(v1: bool) -> Vec<u8> {
    let mut bytes = include_bytes!("mini-j.img").to_vec();
    // This fixture's journal begins at filesystem block 32 (1 KiB blocks).
    let journal = &mut bytes[32 * 1024..33 * 1024];
    if v1 {
        journal[4..8].copy_from_slice(&3u32.to_be_bytes());
        journal[0x24..0x30].fill(0);
    } else {
        let mut flags = u32::from_be_bytes(journal[0x28..0x2c].try_into().unwrap());
        flags &= !1; // REVOKE need not already be enabled to be available.
        journal[0x28..0x2c].copy_from_slice(&flags.to_be_bytes());
    }
    if v1 {
        let offset = 1024 + 0x60;
        let flags = u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap());
        bytes[offset..offset + 4].copy_from_slice(&(flags & !ext4::superblock::INCOMPAT_64BIT).to_le_bytes());
    }
    bytes
}

#[test]
fn journal_format_selects_effective_mode_through_final_option_application() {
    common::boot_hosted_pmm();
    for (v1, expected) in [(true, DataMode::Journal), (false, DataMode::Ordered)] {
        let disk = CrashDisk::new(&image(v1), 512);
        let fs = Ext4Mount::open_with_data(disk, None, "").unwrap();
        assert_eq!(fs.state().mount.behaviour().data, expected);
    }
}

#[test]
fn legacy_explicit_nonjournal_modes_fail_before_media_mutation() {
    common::boot_hosted_pmm();
    for option in ["data=ordered", "data=writeback"] {
        let original = image(true);
        let disk = CrashDisk::new(&original, 512);
        assert!(Ext4Mount::open_with_data(disk.clone(), None, option).is_err());
        assert_eq!(disk.snapshot(), original);
    }
}

#[test]
fn readonly_and_noload_do_not_enable_journal_features() {
    common::boot_hosted_pmm();
    for (options, readonly) in [("", true), ("noload", false)] {
        let mut original = image(false);
        if readonly {
            let offset = 1024 + 0x64;
            let flags = u32::from_le_bytes(original[offset..offset + 4].try_into().unwrap()) | 0x1000;
            original[offset..offset + 4].copy_from_slice(&flags.to_le_bytes());
        }
        let disk = CrashDisk::new(&original, 512);
        let fs = Ext4Mount::open_with_data(disk.clone(), None, options).unwrap();
        assert_eq!(&disk.snapshot()[32 * 1024..33 * 1024], &original[32 * 1024..33 * 1024]);
        if !readonly { assert_eq!(fs.state().mount.behaviour().data, DataMode::Writeback); }
    }
}

#[test]
fn wide_filesystem_refuses_legacy_journal_without_mutating_media() {
    common::boot_hosted_pmm();
    let mut original = image(true);
    let offset = 1024 + 0x60;
    let flags = u32::from_le_bytes(original[offset..offset + 4].try_into().unwrap());
    original[offset..offset + 4].copy_from_slice(&(flags | ext4::superblock::INCOMPAT_64BIT).to_le_bytes());
    let disk = CrashDisk::new(&original, 512);
    assert!(Ext4Mount::open_with_data(disk.clone(), None, "").is_err());
    assert_eq!(disk.snapshot(), original);
}
