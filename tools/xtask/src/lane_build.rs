// Lane-local build roots shared by every linked worktree of one clone.
//
// Cargo target directories are writable compiler state and may never be
// shared by two lanes (KI-0180).  They live below the clone's common git dir,
// outside each worktree, split again by architecture so x86 and ARM builds do
// not serialize on Cargo's global target-directory lock.  lane-cargo.sh maps
// these physical paths to stable in-namespace paths for compiler-cache reuse.

use std::path::{Path, PathBuf};
use std::process::Command;

fn git(repo: &Path, args: &[&str]) -> Result<String, u8> {
    let out = Command::new("git").arg("-C").arg(repo).args(args).output()
        .map_err(|e| { eprintln!("xtask lane-build: git spawn failed: {e}"); 1u8 })?;
    if !out.status.success() { return Err(out.status.code().unwrap_or(1) as u8); }
    String::from_utf8(out.stdout).map(|s| s.trim().to_string())
        .map_err(|e| { eprintln!("xtask lane-build: git output is not UTF-8: {e}"); 1u8 })
}

fn lane_name(repo: &Path) -> Result<String, u8> {
    if let Ok(name) = std::env::var("OXIDE_LANE_ID") {
        crate::buildns::validate(&name)?;
        return Ok(name);
    }
    let name = git(repo, &["symbolic-ref", "--quiet", "--short", "HEAD"])
        .or_else(|_| git(repo, &["rev-parse", "--short=12", "HEAD"]).map(|s| format!("detached-{s}")))?;
    crate::buildns::validate(&name)?;
    Ok(name)
}

fn cache_root(repo: &Path) -> Result<PathBuf, u8> {
    if let Some(path) = std::env::var_os("OXIDE_BUILD_CACHE_DIR") {
        let path = PathBuf::from(path);
        return Ok(if path.is_absolute() { path } else { repo.join(path) });
    }
    Ok(PathBuf::from(git(repo, &["rev-parse", "--path-format=absolute", "--git-common-dir"])?).join("oxide-build-cache"))
}

/// Writable Cargo state for exactly one lane and architecture. # C: O(1)
pub(crate) fn kernel_target_dir(repo: &Path, arch: &str) -> Result<PathBuf, u8> {
    if arch != "x86_64" && arch != "aarch64" {
        eprintln!("xtask lane-build: unsupported architecture `{arch}`");
        return Err(2);
    }
    Ok(kernel_target_dir_at(&cache_root(repo)?, &lane_name(repo)?, arch))
}

fn kernel_target_dir_at(cache: &Path, lane: &str, arch: &str) -> PathBuf {
    cache.join("lanes").join(lane).join(format!("kernel-{arch}"))
}

/// Cargo command using the stable-path wrapper and this lane's arch target.
pub(crate) fn cargo(repo: &Path, arch: &str) -> Result<Command, u8> {
    let target = kernel_target_dir(repo, arch)?;
    std::fs::create_dir_all(&target)
        .map_err(|e| { eprintln!("xtask lane-build: mkdir {} failed: {e}", target.display()); 1u8 })?;
    let mut command = Command::new(repo.join("tools/lane-cargo.sh"));
    command.env("OXIDE_LANE_SOURCE", repo);
    command.env("CARGO_TARGET_DIR", target);
    Ok(command)
}

/// Host-visible ELF emitted by Cargo in the lane target. # C: O(1)
pub(crate) fn kernel_elf(repo: &Path, arch: &str, profile: &str) -> Result<PathBuf, u8> {
    Ok(kernel_target_dir(repo, arch)?
        .join(format!("{arch}-unknown-oxide-kernel/{profile}/oxide-{arch}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn architectures_have_distinct_writable_roots() {
        let root = Path::new("/cache");
        let x86 = kernel_target_dir_at(root, "lane", "x86_64");
        let arm = kernel_target_dir_at(root, "lane", "aarch64");
        assert_ne!(x86, arm);
        assert_eq!(x86.parent(), arm.parent());
    }

    #[test]
    fn lanes_never_share_writable_cargo_state() {
        let root = Path::new("/cache");
        assert_ne!(
            kernel_target_dir_at(root, "lane-a", "x86_64"),
            kernel_target_dir_at(root, "lane-b", "x86_64"),
        );
    }
}
