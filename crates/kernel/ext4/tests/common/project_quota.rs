//! Independently formatted, checker-validated hidden project-quota fixture.
use std::sync::{OnceLock, atomic::{AtomicUsize, Ordering}};

use std::sync::Arc;
use block::{BlockDevice, BlockOp, BlockRequest, MemDisk};
use sync::TaskList;

const SECTOR: u32 = 512;

pub fn image() -> Vec<u8> {
    static IMAGE: OnceLock<Vec<u8>> = OnceLock::new();
    IMAGE.get_or_init(|| image_with(1024, false)).clone()
}

/// Fresh writable block-device view of the independently formatted image.
/// Each test gets its own bytes; only the immutable formatter result is cached.
pub fn disk() -> Arc<dyn BlockDevice> {
    disk_from(image())
}

/// Independently formatted project-ID filesystem for legacy named quota files.
pub fn named_disk() -> Arc<dyn BlockDevice> {
    static IMAGE: OnceLock<Vec<u8>> = OnceLock::new();
    disk_from(IMAGE.get_or_init(|| format_image(1024, false, None)).clone())
}

/// Independently formatted hidden user, group, and project quota filesystem.
pub fn all_hidden_disk() -> Arc<dyn BlockDevice> {
    static IMAGE: OnceLock<Vec<u8>> = OnceLock::new();
    disk_from(IMAGE.get_or_init(|| format_image(1024, false,
        Some("usrquota:grpquota:prjquota"))).clone())
}

/// Fresh writable view of caller-supplied physical media.
pub fn disk_from(image: Vec<u8>) -> Arc<dyn BlockDevice> {
    let blocks = image.len() as u64 / u64::from(SECTOR);
    let disk: Arc<MemDisk<TaskList>> = MemDisk::new(SECTOR, blocks);
    disk.submit_sync(&mut BlockRequest {
        op: BlockOp::Write, start_block: 0, len_blocks: blocks as u32,
        buffer: image, ..Default::default()
    }).expect("seed independently formatted quota disk");
    disk
}

/// Byte-for-byte snapshot of a hosted block device.
pub fn snapshot(disk: &Arc<dyn BlockDevice>) -> Vec<u8> {
    let blocks = disk.capacity_blocks();
    let mut request = BlockRequest {
        op: BlockOp::Read, start_block: 0, len_blocks: u32::try_from(blocks).unwrap(),
        buffer: vec![0; blocks as usize * SECTOR as usize], ..Default::default()
    };
    disk.submit_sync(&mut request).expect("snapshot physical quota media");
    request.buffer
}

/// Require an independent checker to accept a physical-image snapshot.
pub fn check_image(bytes: &[u8], label: &str) {
    static NEXT_CHECK: AtomicUsize = AtomicUsize::new(0);
    let id = NEXT_CHECK.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "oxide-project-quota-check-{}-{label}-{id}.img", std::process::id()));
    std::fs::write(&path, bytes).expect("write owned quota check image");
    let output = std::process::Command::new("e2fsck").args(["-f", "-n"])
        .arg(&path).output().expect("check quota image");
    std::fs::remove_file(&path).expect("remove owned quota check image");
    assert!(output.status.success(), "{}{}", String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr));
}

/// Bounded fresh fixture; ordinary quota cases retain their shared cached input.
pub fn image_with(block_size: u32, metadata_csum: bool) -> Vec<u8> {
    format_image(block_size, metadata_csum, Some("prjquota"))
}

fn format_image(block_size: u32, metadata_csum: bool, quota_types: Option<&str>) -> Vec<u8> {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!("oxide-project-quota-{}-{block_size}-{id}.img", std::process::id()));
    // Successful exclusive creation establishes ownership before panic cleanup.
    let file = std::fs::File::create_new(&path).expect("create owned quota fixture");
    let result = || {
        file.set_len(8 * 1024 * 1024).expect("size quota fixture");
        let features = match (quota_types.is_some(), metadata_csum) {
            (true, true) => "none,has_journal,extent,filetype,extra_isize,quota,project,metadata_csum",
            (true, false) => "none,has_journal,extent,filetype,extra_isize,quota,project",
            (false, true) => "none,has_journal,extent,filetype,extra_isize,project,metadata_csum",
            (false, false) => "none,has_journal,extent,filetype,extra_isize,project",
        };
        let mut command = std::process::Command::new("mke2fs");
        command.args([
            "-q", "-F", "-t", "ext4", "-b",
        ]).arg(block_size.to_string()).args([
            "-I", "256", "-m", "0", "-O", features,
        ]);
        let extended = quota_types.map_or_else(
            || String::from("lazy_itable_init=0,lazy_journal_init=0"),
            |types| format!("quotatype={types},lazy_itable_init=0,lazy_journal_init=0"));
        let output = command.args(["-E", &extended]).arg(&path).output().expect("run mke2fs");
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        let check = std::process::Command::new("e2fsck").args(["-f", "-n"])
            .arg(&path).output().expect("check formatted quota fixture");
        assert!(check.status.success(), "{}{}", String::from_utf8_lossy(&check.stdout), String::from_utf8_lossy(&check.stderr));
        std::fs::read(&path).expect("read quota fixture")
    };
    let result = std::panic::catch_unwind(result);
    std::fs::remove_file(&path).expect("remove owned quota fixture");
    result.unwrap_or_else(|error| std::panic::resume_unwind(error))
}
