use std::path::{Path, PathBuf};

const PROBE_DESTINATION: &str = "/usr/local/bin/filesystem_publication";
const SERVICE_NAME: &str = "filesystem-publication-smoke.service";
const SERVICE_DESTINATION: &str = "/etc/systemd/system/filesystem-publication-smoke.service";
const WANTS_DESTINATION: &str = "/etc/systemd/system/basic.target.wants/filesystem-publication-smoke.service";

/// Inject the shared Linux/Oxide ext4 publication probe into one final guest. # C: O(cargo)
pub(super) fn inject(root_img: &Path, arch: &str, after_bigalloc: bool) -> Result<(), u8> {
    let probe = super::probe_cargo(arch, "filesystem_publication")?;
    let service = write_service(arch, after_bigalloc)?;
    super::dbg(root_img, "mkdir /etc/systemd/system")?;
    super::dbg(root_img, "mkdir /etc/systemd/system/basic.target.wants")?;
    super::dbg_ignore(root_img, &format!("rm {PROBE_DESTINATION}"));
    super::dbg(root_img, &format!("write {} {PROBE_DESTINATION}", probe.display()))?;
    super::dbg(root_img, &format!("sif {PROBE_DESTINATION} mode 0100755"))?;
    super::dbg_ignore(root_img, &format!("rm {SERVICE_DESTINATION}"));
    super::dbg(root_img, &format!("write {} {SERVICE_DESTINATION}", service.display()))?;
    super::dbg_ignore(root_img, &format!("rm {WANTS_DESTINATION}"));
    super::dbg(root_img, &format!("symlink {WANTS_DESTINATION} ../{SERVICE_NAME}"))?;
    eprintln!("xtask rootfs: injected filesystem publication smoke into {}", root_img.display());
    Ok(())
}

fn write_service(arch: &str, after_bigalloc: bool) -> Result<PathBuf, u8> {
    let dir = PathBuf::from("target").join("smoke");
    std::fs::create_dir_all(&dir).map_err(|e| { eprintln!("xtask rootfs: mkdir publication service directory failed: {e}"); 1u8 })?;
    let path = dir.join(SERVICE_NAME);
    let serial = crate::image_qemu::serial_device_name(arch);
    let dependency = if after_bigalloc {
        "Requires=ext4-bigalloc-smoke.service\nAfter=local-fs.target ext4-bigalloc-smoke.service\n"
    } else { "After=local-fs.target\n" };
    let body = format!("[Unit]\n\
Description=Oxide ext4 shared-publication syscall smoke\n\
{dependency}\
\n\
[Service]\n\
Type=oneshot\n\
User=root\n\
StandardOutput=tty\n\
StandardError=tty\n\
TTYPath=/dev/{serial}\n\
ExecStart={PROBE_DESTINATION} --directory /var/tmp\n\
\n\
[Install]\n\
WantedBy=basic.target\n");
    std::fs::write(&path, body).map_err(|e| { eprintln!("xtask rootfs: write publication service failed: {e}"); 1u8 })?;
    Ok(path)
}

#[cfg(test)]
mod tests {
    #[test]
    fn final_combination_orders_publication_after_bigalloc() {
        let path = super::write_service("x86_64", true).unwrap();
        let body = std::fs::read_to_string(path).unwrap();
        assert!(body.contains("Requires=ext4-bigalloc-smoke.service"));
        assert!(body.contains("ExecStart=/usr/local/bin/filesystem_publication --directory /var/tmp"));
    }
}
