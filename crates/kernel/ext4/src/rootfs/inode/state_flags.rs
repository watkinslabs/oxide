//! One owner for Linux `ext4_set_inode_flags()` translation.

use crate::inode::flags::{EXT4_APPEND_FL, EXT4_DIRSYNC_FL, EXT4_ENCRYPT_FL,
    EXT4_IMMUTABLE_FL, EXT4_NOATIME_FL, EXT4_SYNC_FL, EXT4_VERITY_FL};

const MANAGED: u32 = vfs::S_SYNC | vfs::S_NOATIME | vfs::S_APPEND | vfs::S_IMMUTABLE
    | vfs::inode::S_DIRSYNC | vfs::inode::S_DAX | vfs::inode::S_ENCRYPTED | vfs::inode::S_VERITY;

/// Translate ext4's persistent flag word into the generic inode state consumed
/// by VFS. `dax` is already the mounted filesystem's policy decision.
/// # C: O(1)
pub(crate) fn from_raw(raw: u32, dax: bool) -> u32 {
    let mut state = 0;
    if raw & EXT4_SYNC_FL != 0 { state |= vfs::S_SYNC; }
    if raw & EXT4_NOATIME_FL != 0 { state |= vfs::S_NOATIME; }
    if raw & EXT4_APPEND_FL != 0 { state |= vfs::S_APPEND; }
    if raw & EXT4_IMMUTABLE_FL != 0 { state |= vfs::S_IMMUTABLE; }
    if raw & EXT4_DIRSYNC_FL != 0 { state |= vfs::inode::S_DIRSYNC; }
    if raw & EXT4_ENCRYPT_FL != 0 { state |= vfs::inode::S_ENCRYPTED; }
    if raw & EXT4_VERITY_FL != 0 { state |= vfs::inode::S_VERITY; }
    if dax { state |= vfs::inode::S_DAX; }
    state
}

/// Replace only the state bits owned by ext4's on-disk flag word.
/// # C: O(1)
pub(crate) fn merge(current: u32, raw: u32, dax: bool) -> u32 {
    current & !MANAGED | from_raw(raw, dax)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn persistent_bits_have_one_exact_vfs_translation() {
        let raw = EXT4_SYNC_FL | EXT4_NOATIME_FL | EXT4_APPEND_FL | EXT4_IMMUTABLE_FL
            | EXT4_DIRSYNC_FL | EXT4_ENCRYPT_FL | EXT4_VERITY_FL;
        assert_eq!(from_raw(raw, true), MANAGED);
    }

    #[test]
    fn merge_preserves_unowned_lifetime_state() {
        let held = vfs::inode::S_DEAD | vfs::inode::S_SWAPFILE;
        assert_eq!(merge(held | MANAGED, EXT4_ENCRYPT_FL, false),
            held | vfs::inode::S_ENCRYPTED);
    }
}
