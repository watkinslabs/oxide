//! Independently formatted, checker-validated hidden project-quota fixture.
use std::sync::{OnceLock, atomic::{AtomicUsize, Ordering}};

pub fn image() -> Vec<u8> {
    static IMAGE: OnceLock<Vec<u8>> = OnceLock::new();
    IMAGE.get_or_init(|| image_with(1024, false)).clone()
}

/// Bounded fresh fixture; ordinary quota cases retain their shared cached input.
pub fn image_with(block_size: u32, metadata_csum: bool) -> Vec<u8> {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!("oxide-project-quota-{}-{block_size}-{id}.img", std::process::id()));
    // Successful exclusive creation establishes ownership before panic cleanup.
    let file = std::fs::File::create_new(&path).expect("create owned quota fixture");
    let result = || {
        file.set_len(8 * 1024 * 1024).expect("size quota fixture");
        let features = if metadata_csum {
            "none,has_journal,extent,filetype,extra_isize,quota,project,metadata_csum"
        } else { "none,has_journal,extent,filetype,extra_isize,quota,project" };
        let output = std::process::Command::new("mke2fs").args([
            "-q", "-F", "-t", "ext4", "-b",
        ]).arg(block_size.to_string()).args([
            "-I", "256", "-m", "0", "-O", features,
            "-E", "quotatype=prjquota,lazy_itable_init=0,lazy_journal_init=0",
        ]).arg(&path).output().expect("run mke2fs");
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
