//! Cross-option mount/remount qualification against a real ext4 superblock.

extern crate alloc;
mod common;

use alloc::sync::Arc;
use std::sync::Barrier;

use common::crash::CrashDisk;
use ext4::rootfs::Ext4Mount;
use vfs::fs::FileSystem;
use vfs::superblock::SB_RDONLY;

#[test]
fn show_options_tracks_the_canonical_live_state_across_remount() {
    common::boot_hosted_pmm();
    let disk = CrashDisk::new(include_bytes!("mini-j.img"), 512);
    let mounted = Ext4Mount::open_with_data(
        disk,
        None,
        "errors=panic,commit=17,discard,nodelalloc,max_dir_size_kb=99,\
         inode_readahead_blks=64,dax=never",
    ).expect("mount option matrix");
    let fs: Arc<dyn FileSystem> = mounted.clone();
    let sb = common::realize_sb(fs, mounted.root(), 0xE471_0202, "option-matrix".into());

    assert_eq!(sb.show_options(),
        ",discard,nodelalloc,errors=panic,commit=17,inode_readahead_blks=64,\
         max_dir_size_kb=99,dax=never");

    sb.reconfigure_super(0, 0, "nodiscard,delalloc,commit=23")
        .expect("accepted remount combination");
    assert_eq!(sb.show_options(),
        ",errors=panic,commit=23,inode_readahead_blks=64,max_dir_size_kb=99,dax=never");

    let accepted = sb.show_options();
    assert_eq!(sb.reconfigure_super(0, 0, "commit=41,dax=inode"),
        Err(vfs::VfsError::Einval));
    assert_eq!(sb.show_options(), accepted,
        "a conflicting remount publishes none of its otherwise valid options");
}

#[test]
fn remount_rejects_live_allocation_policy_changes_atomically() {
    common::boot_hosted_pmm();
    let disk = CrashDisk::new(include_bytes!("mini-j.img"), 512);
    let mounted = Ext4Mount::open_with_data(disk, None, "commit=11")
        .expect("default allocation policy mount");
    let fs: Arc<dyn FileSystem> = mounted.clone();
    let sb = common::realize_sb(fs, mounted.root(), 0xE471_0203, "option-conflict".into());
    let before = mounted.state().opts();

    for data in ["commit=29,nodelalloc", "commit=31,nombcache"] {
        assert_eq!(sb.reconfigure_super(0, 0, data), Err(vfs::VfsError::Einval));
        assert_eq!(mounted.state().opts(), before,
            "a rejected combination retains the complete live snapshot");
    }
}

#[test]
fn compatible_matrix_survives_rw_ro_cycles_reopen_and_independent_check() {
    common::boot_hosted_pmm();
    let disk = CrashDisk::new(include_bytes!("mini-j.img"), 512);
    let mounted = Ext4Mount::open_with_data(
        disk.clone(), None,
        "data=writeback,nobarrier,commit=1,nodelalloc,errors=continue,\
         init_itable=20,max_dir_size_kb=64,dax=never",
    ).expect("compatible option matrix");
    let fs: Arc<dyn FileSystem> = mounted.clone();
    let sb = common::realize_sb(fs, mounted.root(), 0xE471_0204, "option-media".into());
    let inode = mounted.state().create_at(b"/matrix-data", 0o644).expect("create matrix file");
    let ino = inode.ino() as u32;
    let payload = [0xA7; 1024];
    mounted.state().mount.write_at(ino, 0, &payload).expect("write matrix file");
    sb.sync_fs(true).expect("checkpoint initial combination");

    sb.reconfigure_super(SB_RDONLY, 0, "barrier,commit=2,errors=panic")
        .expect("combined RW to RO transition");
    sb.reconfigure_super(0, SB_RDONLY, "delalloc,commit=4")
        .expect("combined RO to RW transition");
    sb.sync_fs(true).expect("checkpoint remounted combination");
    drop(inode);
    common::unmount(&sb);
    drop(sb);
    drop(mounted);

    let reopened = Ext4Mount::open(disk.clone()).expect("reopen combination media");
    let raw = reopened.state().mount.read_inode(ino).expect("reopen matrix inode");
    assert_eq!(reopened.state().mount.read_file_block(&raw, 0).expect("read retained data"),
        payload);
    let reopened_fs: Arc<dyn FileSystem> = reopened.clone();
    let reopened_sb = common::realize_sb(
        reopened_fs, reopened.root(), 0xE471_0205, "option-media-reopen".into());
    common::unmount(&reopened_sb);
    drop(reopened_sb);
    drop(reopened);
    assert_eq!(common::fsck::e2fsck_clean(&disk.snapshot()), Some(true));
}

#[test]
fn concurrent_remounts_publish_one_complete_snapshot() {
    common::boot_hosted_pmm();
    let disk = CrashDisk::new(include_bytes!("mini-j.img"), 512);
    let mounted = Ext4Mount::open_with_data(disk, None, "").expect("concurrent remount mount");
    let fs: Arc<dyn FileSystem> = mounted.clone();
    let sb = common::realize_sb(fs, mounted.root(), 0xE471_0206, "option-race".into());

    for _ in 0..32 {
        let barrier = Barrier::new(2);
        std::thread::scope(|scope| {
            let other = scope.spawn(|| {
                barrier.wait();
                sb.reconfigure_super(0, 0, "commit=21,errors=panic,discard")
            });
            barrier.wait();
            sb.reconfigure_super(0, 0, "commit=22,errors=continue,nodiscard").unwrap();
            other.join().unwrap().unwrap();
        });
        let b = mounted.state().opts().behaviour;
        assert!(
            (b.commit_secs == 21 && b.errors == ext4::ErrorsPolicy::Panic && b.discard)
                || (b.commit_secs == 22
                    && b.errors == ext4::ErrorsPolicy::Continue && !b.discard),
            "the live state must be one whole remount, never a fieldwise mixture",
        );
    }
}

#[test]
fn nojournal_media_rejects_journal_only_combinations_before_mutation() {
    common::boot_hosted_pmm();
    let disk = CrashDisk::new(include_bytes!("mini.img"), 512);
    let before = disk.snapshot();
    for options in ["data=ordered", "commit=9", "journal_checksum",
                    "journal_async_commit", "data_err=abort"] {
        assert!(Ext4Mount::open_with_data(disk.clone(), None, options).is_err(),
            "nojournal media must reject {options}");
        assert_eq!(disk.snapshot(), before,
            "rejection must precede every media mutation for {options}");
    }
    let mounted = Ext4Mount::open_with_data(disk, None, "barrier").expect("nojournal mount");
    let fs: Arc<dyn FileSystem> = mounted.clone();
    let sb = common::realize_sb(fs, mounted.root(), 0xE471_0207, "nojournal-remount".into());
    sb.reconfigure_super(0, 0, "data=ordered,data_err=abort,commit=9")
        .expect("Linux ignores journal-only data policy during nojournal remount");
    let b = mounted.state().opts().behaviour;
    assert_eq!(b.data, ext4::DataMode::Writeback);
    assert_eq!(b.data_error, ext4::DataErrorPolicy::Ignore);
    assert_eq!(b.commit_secs, 9);
}
