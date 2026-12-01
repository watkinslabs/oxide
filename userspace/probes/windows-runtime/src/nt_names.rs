//! Unix path to NT name, as the loader publishes its own directories.
//!
//! A Unix directory is named through the DOS drive whose root contains it:
//! the deepest ancestor (the path itself included) whose device and inode
//! equal a drive root wins, drives tried `a`..`z` at each level. The drive is
//! a directory or link named by its letter under the DOS root (`31x`), so the
//! mapping follows the same entries the kernel resolves `X:` through.

use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path};

/// Kernel DOS device root (`31x`): `X:` resolves to `<root>/<x>`.
pub const DOS_ROOT: &str = "/windows";
const NT_DOS_PREFIX: &str = r"\??\";
const DRIVES: core::ops::RangeInclusive<u8> = b'a'..=b'z';

/// NT name of `unix` through the first drive whose root contains it, or
/// `None` when no drive does. Only absolute, existing directories map.
/// # C: O(depth × drives)
pub fn unix_to_nt_name(dos_root: &Path, unix: &Path) -> Option<String> {
    if !unix.is_absolute() { return None; }
    let roots: Vec<(u8, u64, u64)> = DRIVES.filter_map(|letter| {
        let metadata = fs::metadata(dos_root.join((letter as char).to_string())).ok()?;
        metadata.is_dir().then(|| (letter, metadata.dev(), metadata.ino()))
    }).collect();
    let parts: Vec<&str> = unix.components().filter_map(|part| match part {
        Component::Normal(name) => name.to_str(),
        _ => None,
    }).collect();
    if parts.len() != unix.components().filter(|part| matches!(part, Component::Normal(_))).count() { return None; }
    for depth in (0..=parts.len()).rev() {
        let ancestor = parts[..depth].iter().fold(Path::new("/").to_path_buf(), |path, part| path.join(part));
        let Ok(metadata) = fs::metadata(&ancestor) else { return None; };
        if !metadata.is_dir() { continue; }
        if let Some((letter, _, _)) = roots.iter().find(|(_, dev, ino)| *dev == metadata.dev() && *ino == metadata.ino()) {
            let mut name = format!("{NT_DOS_PREFIX}{}:", (letter.to_ascii_uppercase()) as char);
            for part in &parts[depth..] { name.push('\\'); name.push_str(part); }
            if depth == parts.len() { name.push('\\'); }
            return Some(name);
        }
    }
    None
}

#[cfg(test)]
#[path = "tests/nt_names.rs"]
mod tests;
