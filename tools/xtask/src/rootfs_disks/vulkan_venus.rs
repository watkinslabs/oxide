//! Rootfs injection for the Venus guest-Vulkan smoke: `vulkaninfo --summary`
//! over every ICD, then a GPU buffer fill read back through the virtio ICD.

use std::fs;
use std::path::{Path, PathBuf};

use super::{dbg, probe_cargo_bin};

const PROBE: &str = "/usr/local/bin/vulkan_fill";
const SCRIPT: &str = "/usr/local/bin/vulkan-venus-smoke";
const SERVICE: &str = "/etc/systemd/system/vulkan-venus-smoke.service";
const LINK: &str = "/etc/systemd/system/multi-user.target.wants/vulkan-venus-smoke.service";

/// # C: O(cargo + debugfs writes)
pub(super) fn inject(root_img: &Path, arch: &str) -> Result<(), u8> {
    let probe = probe_cargo_bin(arch, "vulkan_probe", "vulkan_fill")?;
    let dir = PathBuf::from("target/smoke");
    fs::create_dir_all(&dir).map_err(|_| 1u8)?;
    let script = dir.join(format!("vulkan-venus-smoke-{arch}.sh"));
    fs::write(&script, script_body(arch)).map_err(|_| 1u8)?;
    let service = dir.join(format!("vulkan-venus-smoke-{arch}.service"));
    fs::write(&service, service_body(arch)).map_err(|_| 1u8)?;
    for command in ["mkdir /etc/systemd/system", "mkdir /etc/systemd/system/multi-user.target.wants"] {
        let _ = dbg(root_img, command);
    }
    for (src, dst, mode) in [(probe.as_path(), PROBE, "0100755"), (script.as_path(), SCRIPT, "0100755"),
        (service.as_path(), SERVICE, "0100644")] {
        let _ = dbg(root_img, &format!("rm {dst}"));
        dbg(root_img, &format!("write {} {dst}", src.display()))?;
        dbg(root_img, &format!("sif {dst} mode {mode}"))?;
    }
    let _ = dbg(root_img, &format!("rm {LINK}"));
    dbg(root_img, &format!("symlink {LINK} {SERVICE}"))?;
    eprintln!("xtask rootfs: injected Venus Vulkan smoke into {}", root_img.display());
    Ok(())
}

/// The fill runs on the virtio ICD alone so it cannot fall back to llvmpipe.
fn script_body(arch: &str) -> String {
    format!("#!/bin/sh\n\
echo 'venus-smoke: BEGIN'\n\
ls -l /dev/dri\n\
VN_DEBUG=init vulkaninfo --summary 2>&1\n\
echo \"venus-smoke: vulkaninfo rc=$?\"\n\
VN_DEBUG=init VK_DRIVER_FILES=/usr/share/vulkan/icd.d/virtio_icd.{arch}.json {PROBE} 2>&1\n\
echo \"venus-smoke: fill rc=$?\"\n\
echo 'venus-smoke: END'\n")
}

fn service_body(arch: &str) -> String {
    let serial = crate::image_qemu::serial_device_name(arch);
    format!("[Unit]\nDescription=Oxide Venus guest Vulkan smoke\nAfter=basic.target systemd-udev-settle.service\n\n\
[Service]\nType=oneshot\nStandardOutput=tty\nStandardError=tty\nTTYPath=/dev/{serial}\nExecStart={SCRIPT}\n\n\
[Install]\nWantedBy=multi-user.target\n")
}

#[cfg(test)]
mod tests {
    #[test]
    fn fill_is_pinned_to_the_virtio_icd_of_its_arch() {
        let body = super::script_body("aarch64");
        assert!(body.contains("VK_DRIVER_FILES=/usr/share/vulkan/icd.d/virtio_icd.aarch64.json /usr/local/bin/vulkan_fill"));
        assert!(body.contains("vulkaninfo --summary"));
        assert!(super::service_body("x86_64").contains("ExecStart=/usr/local/bin/vulkan-venus-smoke"));
    }
}
