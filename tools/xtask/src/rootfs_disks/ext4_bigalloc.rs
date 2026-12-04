use std::path::{Path, PathBuf};

const PROBE_DESTINATION: &str = "/usr/local/bin/ext4-bigalloc-smoke";
const SERVICE_NAME: &str = "ext4-bigalloc-smoke.service";
const SERVICE_DESTINATION: &str = "/etc/systemd/system/ext4-bigalloc-smoke.service";
const WANTS_DIRECTORY: &str = "/etc/systemd/system/multi-user.target.wants";
const WANTS_DESTINATION: &str = "/etc/systemd/system/multi-user.target.wants/ext4-bigalloc-smoke.service";

/// Inject the same stock-tool BIGALLOC probe into either production guest. # C: O(debugfs write)
pub(super) fn inject(root_img: &Path, arch: &str) -> Result<(), u8> {
    let probe = write_probe()?;
    let service = write_service(arch)?;
    super::dbg(root_img, "mkdir /etc/systemd/system")?;
    super::dbg(root_img, &format!("mkdir {WANTS_DIRECTORY}"))?;
    super::dbg_ignore(root_img, &format!("rm {PROBE_DESTINATION}"));
    super::dbg(root_img, &format!("write {} {PROBE_DESTINATION}", probe.display()))?;
    super::dbg(root_img, &format!("sif {PROBE_DESTINATION} mode 0100755"))?;
    super::dbg_ignore(root_img, &format!("rm {SERVICE_DESTINATION}"));
    super::dbg(root_img, &format!("write {} {SERVICE_DESTINATION}", service.display()))?;
    super::dbg_ignore(root_img, &format!("rm {WANTS_DESTINATION}"));
    super::dbg(root_img, &format!("symlink {WANTS_DESTINATION} ../{SERVICE_NAME}"))?;
    eprintln!("xtask rootfs: injected ext4 BIGALLOC smoke into {}", root_img.display());
    Ok(())
}

fn write_probe() -> Result<PathBuf, u8> {
    let dir = PathBuf::from("target").join("smoke");
    std::fs::create_dir_all(&dir).map_err(|e| {
        eprintln!("xtask rootfs: mkdir BIGALLOC smoke directory failed: {e}");
        1u8
    })?;
    let path = dir.join("ext4-bigalloc-smoke");
    std::fs::write(&path, include_str!("../assets/ext4-bigalloc-smoke.sh")).map_err(|e| {
        eprintln!("xtask rootfs: write BIGALLOC smoke failed: {e}");
        1u8
    })?;
    Ok(path)
}

fn write_service(arch: &str) -> Result<PathBuf, u8> {
    let dir = PathBuf::from("target").join("smoke");
    std::fs::create_dir_all(&dir).map_err(|e| {
        eprintln!("xtask rootfs: mkdir BIGALLOC service directory failed: {e}");
        1u8
    })?;
    let path = dir.join(SERVICE_NAME);
    let serial = crate::image_qemu::serial_device_name(arch);
    let body = format!("[Unit]\n\
Description=Oxide ext4 BIGALLOC production-guest smoke\n\
After=local-fs.target\n\
Before=multi-user.target\n\
\n\
[Service]\n\
Type=oneshot\n\
User=root\n\
StandardOutput=tty\n\
StandardError=tty\n\
TTYPath=/dev/{serial}\n\
ExecStart={PROBE_DESTINATION}\n\
\n\
[Install]\n\
WantedBy=multi-user.target\n");
    std::fs::write(&path, body).map_err(|e| {
        eprintln!("xtask rootfs: write BIGALLOC service failed: {e}");
        1u8
    })?;
    Ok(path)
}

#[cfg(test)]
mod tests {
    #[test]
    fn embedded_probe_requires_cluster_alignment_and_independent_fsck() {
        let body = include_str!("../assets/ext4-bigalloc-smoke.sh");
        assert!(body.contains("-C 16384"));
        assert!(body.contains("--collapse-range --offset 4096 --length 4096"));
        assert!(body.contains("--collapse-range --offset 16384 --length 16384"));
        assert!(body.contains("e2fsck -f -n"));
        assert!(body.contains("EXT4_BIGALLOC_GUEST_PASS"));
    }
}
