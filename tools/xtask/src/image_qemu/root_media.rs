// Root-disk attachment and launch defaults shared by both QEMU launchers.
//
// The built root image is the boot artifact. A boot attaches it with QEMU's
// `snapshot=on`, so guest writes go to a temporary overlay and the image stays
// exactly as `xtask image` produced it. A later `--run-existing` or
// `OXIDE_SKIP_ROOTFS=1` launch can therefore reuse it without a rebuild, and
// the staged-payload gate keeps passing. Flows that need root writes to
// survive between boots (two-boot hibernation) set
// `OXIDE_QEMU_ROOT_PERSIST=1`.

use std::path::Path;

/// Env var that keeps guest root writes on the image itself.
pub(super) const ROOT_PERSIST_ENV: &str = "OXIDE_QEMU_ROOT_PERSIST";

/// x86_64 desktop default: the GNOME session saturates one vCPU.
const X86_64_DEFAULT_SMP: u32 = 4;
/// aarch64 stays uniprocessor until an SMP desktop boot is verified there.
const AARCH64_DEFAULT_SMP: u32 = 1;

/// Whether guest root writes persist, from the env value. # C: O(1)
pub(super) fn root_persists_for(value: Option<&str>) -> bool {
    matches!(value, Some("1") | Some("yes") | Some("true"))
}

/// `-drive` spec for the root image; snapshot unless persistence is asked. # C: O(1)
pub(super) fn root_drive_spec_for(root_img: &Path, persist: bool) -> String {
    let snapshot = if persist { "" } else { ",snapshot=on" };
    format!("if=none,id=root,format=raw,file={}{snapshot}", root_img.display())
}

/// `-drive` spec for the root image under the current environment. # C: O(1)
pub(super) fn root_drive_spec(root_img: &Path) -> String {
    let persist = root_persists_for(std::env::var(ROOT_PERSIST_ENV).ok().as_deref());
    root_drive_spec_for(root_img, persist)
}

/// vCPU count when `--smp` is absent or unparsable. # C: O(1)
pub(super) fn default_smp(arch: &str) -> u32 {
    if arch == "aarch64" { AARCH64_DEFAULT_SMP } else { X86_64_DEFAULT_SMP }
}

/// QEMU `-smp` topology properties `--smp` may carry after the CPU count.
const SMP_TOPOLOGY_KEYS: &[&str] = &["sockets", "dies", "clusters", "cores", "threads", "maxcpus"];

/// `N` or `N,<key>=<M>,…` with N, M > 0 and known topology keys. # C: O(len)
fn smp_valid(s: &str) -> bool {
    let pos = |v: &str| v.parse::<u32>().is_ok_and(|n| n > 0);
    let mut parts = s.split(',');
    parts.next().is_some_and(pos)
        && parts.all(|kv| kv.split_once('=').is_some_and(|(k, v)| SMP_TOPOLOGY_KEYS.contains(&k) && pos(v)))
}

/// QEMU `-smp` value from `--smp` (a vCPU count, optionally with a socket/
/// die/core/thread topology), else the arch default count. # C: O(len)
pub(super) fn smp_for(arg: Option<String>, arch: &str) -> String {
    arg.filter(|s| smp_valid(s)).unwrap_or_else(|| default_smp(arch).to_string())
}

#[cfg(test)]
#[path = "tests/root_media.rs"]
mod tests;
