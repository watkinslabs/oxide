//! Independently formatted, checker-validated hidden project-quota fixture.
use std::sync::OnceLock;

pub fn image() -> Vec<u8> {
    static IMAGE: OnceLock<Vec<u8>> = OnceLock::new();
    IMAGE.get_or_init(|| {
        let path = std::env::temp_dir().join(format!("oxide-project-quota-{}.img", std::process::id()));
        let result = || {
            let file = std::fs::File::create(&path).expect("create quota fixture");
            file.set_len(8 * 1024 * 1024).expect("size quota fixture");
            let output = std::process::Command::new("mke2fs").args([
                "-q", "-F", "-t", "ext4", "-b", "1024", "-I", "256", "-m", "0",
                "-O", "none,has_journal,extent,filetype,extra_isize,quota,project",
                "-E", "quotatype=prjquota,lazy_itable_init=0,lazy_journal_init=0",
            ]).arg(&path).output().expect("run mke2fs");
            assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
            let check = std::process::Command::new("e2fsck").args(["-f", "-n"])
                .arg(&path).output().expect("check formatted quota fixture");
            assert!(check.status.success(), "{}{}", String::from_utf8_lossy(&check.stdout), String::from_utf8_lossy(&check.stderr));
            std::fs::read(&path).expect("read quota fixture")
        };
        // Remove even if format/check panics, without retaining a disk artifact.
        let result = std::panic::catch_unwind(result);
        std::fs::remove_file(&path).expect("remove quota fixture");
        result.unwrap_or_else(|error| std::panic::resume_unwind(error))
    }).clone()
}
