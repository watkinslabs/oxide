//! Cached boot-media admission.
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

const SUPERBLOCK_OFFSET: u64 = 1024;
const SUPERBLOCK_BYTES: usize = 1024;
const MAGIC_OFFSET: usize = 56;
const STATE_OFFSET: usize = 58;
const FEATURE_COMPAT_OFFSET: usize = 92;
const EXT4_MAGIC: u16 = 0xef53;
const EXT4_ERROR_FS: u16 = 0x0002;
const COMPAT_HAS_JOURNAL: u32 = 0x0004;

/// Validate the cached root and its same-architecture home disk. # C: O(1)
pub(super) fn verify(root: &Path) -> Result<(), u8> {
    let home = home_path(root).ok_or_else(|| {
        eprintln!("xtask rootfs: cached root path has no root-<arch>.img name: {}", root.display());
        2u8
    })?;
    for image in [root, home.as_path()] { verify_image(image)?; }
    Ok(())
}

fn home_path(root: &Path) -> Option<PathBuf> {
    let name = root.file_name()?.to_str()?.strip_prefix("root-")?;
    Some(root.with_file_name(format!("home-{name}")))
}

fn verify_image(image: &Path) -> Result<(), u8> {
    let mut file = File::open(image).map_err(|err| {
        eprintln!("xtask rootfs: cannot open cached ext4 image {}: {err}", image.display());
        2u8
    })?;
    let mut sb = [0u8; SUPERBLOCK_BYTES];
    file.seek(SeekFrom::Start(SUPERBLOCK_OFFSET)).and_then(|_| file.read_exact(&mut sb)).map_err(|err| {
        eprintln!("xtask rootfs: cannot read cached ext4 superblock {}: {err}", image.display());
        2u8
    })?;
    validate_superblock(&sb).map_err(|reason| {
        eprintln!("xtask rootfs: rejected cached ext4 image {}: {reason}", image.display());
        2u8
    })
}

fn validate_superblock(sb: &[u8; SUPERBLOCK_BYTES]) -> Result<(), &'static str> {
    let field16 = |offset| u16::from_le_bytes(sb[offset..offset + 2].try_into().unwrap());
    let field32 = |offset| u32::from_le_bytes(sb[offset..offset + 4].try_into().unwrap());
    if field16(MAGIC_OFFSET) != EXT4_MAGIC { return Err("bad ext4 magic"); }
    if field32(FEATURE_COMPAT_OFFSET) & COMPAT_HAS_JOURNAL == 0 { return Err("journal feature is absent"); }
    if field16(STATE_OFFSET) & EXT4_ERROR_FS != 0 { return Err("filesystem error flag is set"); }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn superblock() -> [u8; SUPERBLOCK_BYTES] {
        let mut sb = [0u8; SUPERBLOCK_BYTES];
        sb[MAGIC_OFFSET..MAGIC_OFFSET + 2].copy_from_slice(&EXT4_MAGIC.to_le_bytes());
        sb[FEATURE_COMPAT_OFFSET..FEATURE_COMPAT_OFFSET + 4].copy_from_slice(&COMPAT_HAS_JOURNAL.to_le_bytes());
        sb
    }

    #[test]
    fn admits_journalled_media_without_recorded_errors() {
        assert_eq!(validate_superblock(&superblock()), Ok(()));
    }

    #[test]
    fn rejects_the_legacy_journalless_media() {
        let mut sb = superblock();
        sb[FEATURE_COMPAT_OFFSET..FEATURE_COMPAT_OFFSET + 4].fill(0);
        assert_eq!(validate_superblock(&sb), Err("journal feature is absent"));
    }

    #[test]
    fn rejects_media_that_recorded_an_ext4_error() {
        let mut sb = superblock();
        sb[STATE_OFFSET..STATE_OFFSET + 2].copy_from_slice(&EXT4_ERROR_FS.to_le_bytes());
        assert_eq!(validate_superblock(&sb), Err("filesystem error flag is set"));
    }

    #[test]
    fn derives_the_matching_home_disk() {
        assert_eq!(home_path(Path::new("build/root-aarch64.img")), Some(PathBuf::from("build/home-aarch64.img")));
        assert_eq!(home_path(Path::new("build/disk.img")), None);
    }
}
