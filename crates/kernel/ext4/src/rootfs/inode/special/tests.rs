use super::file_ops::ext4_dirent_name;

#[test]
fn ext4_dirent_name_preserves_non_utf8_bytes() {
    let raw = b"dir-\xff-entry";
    let name = ext4_dirent_name(raw);
    assert_eq!(vfs::path_into_bytes(&name), raw);
}
