// Immutable finalized rootfs artifact cache and namespace publication.
use std::path::{Path, PathBuf};
use std::process::Command;

fn common_cache(repo: &Path) -> Result<PathBuf, u8> {
    if let Some(path) = std::env::var_os("OXIDE_BUILD_CACHE_DIR") { return Ok(PathBuf::from(path)); }
    let output = Command::new("git").arg("-C").arg(repo)
        .args(["rev-parse", "--path-format=absolute", "--git-common-dir"]).output()
        .map_err(|_| 1u8)?;
    if !output.status.success() { return Err(1); }
    let path = String::from_utf8(output.stdout).map_err(|_| 1u8)?;
    Ok(PathBuf::from(path.trim()).join("oxide-build-cache"))
}

fn key(repo: &Path, source: &Path, arch: &str, cache: &Path) -> Result<String, u8> {
    let output = Command::new("python3").arg(repo.join("tools/rootfs-cache-key.py"))
        .arg("--repo").arg(repo).arg("--source").arg(source).arg("--arch").arg(arch)
        .arg("--memo").arg(cache.join("digests")).output().map_err(|_| 1u8)?;
    if !output.status.success() {
        eprint!("{}", String::from_utf8_lossy(&output.stderr));
        return Err(output.status.code().unwrap_or(1) as u8);
    }
    let key = String::from_utf8(output.stdout).map_err(|_| 1u8)?.trim().to_string();
    if key.len() != 64 || !key.bytes().all(|b| b.is_ascii_hexdigit()) {
        eprintln!("xtask rootfs: invalid cache key");
        return Err(1);
    }
    Ok(key)
}

fn clone_file(source: &Path, destination: &Path) -> Result<(), u8> {
    let temporary = destination.with_extension(format!("img.{}.tmp", std::process::id()));
    let status = Command::new("cp").args(["-a", "--reflink=always"])
        .arg(source).arg(&temporary).status().map_err(|_| 1u8)?;
    if !status.success() { let _ = std::fs::remove_file(&temporary); return Err(1); }
    std::fs::rename(&temporary, destination).map_err(|error| {
        let _ = std::fs::remove_file(&temporary);
        eprintln!("xtask rootfs: publish {} failed: {error}", destination.display());
        1u8
    })
}

fn clone_media(cached: &Path, blobs: &Path, arch: &str) -> Result<(), u8> {
    std::fs::create_dir_all(blobs).map_err(|_| 1u8)?;
    for stem in ["root", "home"] {
        clone_file(&cached.join(format!("{stem}-{arch}.img")), &blobs.join(format!("{stem}-{arch}.img")))?;
    }
    Ok(())
}

/// Finalize one root/home pair once, then reflink it into the build namespace. # C: O(image inputs)
pub(crate) fn stage(repo: &Path, blobs: &Path, arch: &str) -> Result<(), u8> {
    let source = crate::rootfs_glibc::packed_image(repo, arch)?;
    let cache = common_cache(repo)?;
    let key = key(repo, &source, arch, &cache)?;
    let root = cache.join("rootfs");
    let cached = root.join(&key);
    let cached_root = cached.join(format!("root-{arch}.img"));
    if !cached_root.is_file() || crate::rootfs_disks::verify_cached_rootfs(&cached_root).is_err() {
        std::fs::create_dir_all(&root).map_err(|_| 1u8)?;
        if cached.exists() {
            let rejected = root.join(format!(".rejected-{key}-{}", std::process::id()));
            if std::fs::rename(&cached, &rejected).is_ok() {
                eprintln!("xtask rootfs: replacing rejected finalized cache {}", cached.display());
                let _ = std::fs::remove_dir_all(rejected);
            }
        }
        let temporary = root.join(format!(".{key}-{}", std::process::id()));
        std::fs::create_dir(&temporary).map_err(|_| 1u8)?;
        let result = crate::rootfs_glibc::build_glibc_root_img(repo, arch, &temporary.join(format!("root-{arch}.img")))
            .and_then(|_| crate::rootfs_disks::build_disks(&temporary, arch))
            .and_then(|_| crate::rootfs_disks::verify_cached_rootfs(&temporary.join(format!("root-{arch}.img"))));
        if let Err(error) = result { let _ = std::fs::remove_dir_all(&temporary); return Err(error); }
        match std::fs::rename(&temporary, &cached) {
            Ok(()) => eprintln!("xtask rootfs: published finalized cache {}", cached.display()),
            Err(_) if cached.is_dir() => { let _ = std::fs::remove_dir_all(&temporary); }
            Err(error) => { let _ = std::fs::remove_dir_all(&temporary); eprintln!("xtask rootfs: cache publish failed: {error}"); return Err(1); }
        }
    } else {
        eprintln!("xtask rootfs: reusing finalized cache {}", cached.display());
    }
    crate::rootfs_disks::verify_cached_rootfs(&cached.join(format!("root-{arch}.img")))?;
    clone_media(&cached, blobs, arch)?;
    // Later build steps that derive from this entry find it from the namespace.
    std::fs::write(entry_pointer(blobs, arch), cached.as_os_str().as_encoded_bytes()).map_err(|_| 1u8)
}

fn entry_pointer(blobs: &Path, arch: &str) -> PathBuf { blobs.join(format!("rootfs-{arch}.cache-entry")) }

/// The finalized cache entry the namespace's media were cloned from. # C: O(1)
pub(crate) fn entry_of(blobs: &Path, arch: &str) -> Option<PathBuf> {
    let entry = PathBuf::from(std::fs::read_to_string(entry_pointer(blobs, arch)).ok()?.trim());
    entry.is_dir().then_some(entry)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn namespace_clone_requires_both_finalized_media() {
        let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target")
            .join(format!("rootfs-cache-clone-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let cache = base.join("cache"); let out = base.join("out");
        std::fs::create_dir_all(&cache).unwrap();
        std::fs::write(cache.join("root-x86_64.img"), b"root").unwrap();
        assert!(clone_media(&cache, &out, "x86_64").is_err());
        std::fs::write(cache.join("home-x86_64.img"), b"home").unwrap();
        clone_media(&cache, &out, "x86_64").unwrap();
        assert_eq!(std::fs::read(out.join("root-x86_64.img")).unwrap(), b"root");
        let _ = std::fs::remove_dir_all(base);
    }
}
