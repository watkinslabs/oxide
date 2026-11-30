/// `file_type` field values per ext4 spec.
pub const DT_UNKNOWN: u8 = 0;
pub const DT_REG:     u8 = 1;
pub const DT_DIR:     u8 = 2;
pub const DT_CHR:     u8 = 3;
pub const DT_BLK:     u8 = 4;
pub const DT_FIFO:    u8 = 5;
pub const DT_SOCK:    u8 = 6;
pub const DT_LNK:     u8 = 7;

/// ext4 dirent `file_type` byte for an inode's `S_IFMT`. Used by the atomic
/// exchange/whiteout dirent rewrites so a swapped char/block/fifo/sock
/// entry keeps its correct `d_type`, not a blanket `DT_REG`. # C: O(1)
pub(crate) fn dirent_dt(i: &crate::Inode) -> u8 {
    match i.mode & crate::inode::S_IFMT {
        crate::inode::S_IFDIR  => crate::dir::DT_DIR,
        crate::inode::S_IFLNK  => crate::dir::DT_LNK,
        crate::inode::S_IFCHR  => crate::dir::DT_CHR,
        crate::inode::S_IFBLK  => crate::dir::DT_BLK,
        crate::inode::S_IFIFO  => crate::dir::DT_FIFO,
        crate::inode::S_IFSOCK => crate::dir::DT_SOCK,
        _                      => crate::dir::DT_REG,
    }
}

/// Map an on-disk directory-record `file_type` byte to the VFS `DT_*` tag
/// `getdents` packs. `has_filetype` is
/// `EXT4_FEATURE_INCOMPAT_FILETYPE`: without it byte 7 is the high half of
/// `name_len`, not a type, so the honest answer for EVERY entry is
/// `DT_UNKNOWN` — which `readdir(3)` handles by falling back to `stat`,
/// unlike a fabricated `DT_REG` that makes `find` skip subdirectories.
/// # C: O(1)
pub fn dirent_dtype(has_filetype: bool, byte: u8) -> vfs::DType {
    if !has_filetype { return vfs::DType::UNKNOWN; }
    match byte {
        DT_REG  => vfs::DType::from_file_type(vfs::FileType::Regular),
        DT_DIR  => vfs::DType::from_file_type(vfs::FileType::Directory),
        DT_CHR  => vfs::DType::from_file_type(vfs::FileType::CharDev),
        DT_BLK  => vfs::DType::from_file_type(vfs::FileType::BlockDev),
        DT_FIFO => vfs::DType::from_file_type(vfs::FileType::Fifo),
        DT_SOCK => vfs::DType::from_file_type(vfs::FileType::Socket),
        DT_LNK  => vfs::DType::from_file_type(vfs::FileType::Symlink),
        _       => vfs::DType::UNKNOWN,
    }
}
