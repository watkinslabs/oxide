use super::*;

fn check_directory_lifetime(replace: bool) {
    let (disk, cap) = build_disk();
    let (m, sb) = mount(disk.clone());
    let mut moved = None;
    {
        let root = sb.s_root_inode().unwrap();
        let ctx = CreateCtx::root();
        let parent = root.mkdir("parent", 0o755, &ctx).unwrap();
        if replace { moved = Some(root.mkdir("source", 0o755, &ctx).unwrap().ino() as u32); }
        let dir = parent.mkdir("removed", 0o755, &ctx).unwrap();
        let ino = dir.ino() as u32;
        let fd = File::new(Arc::clone(&dir), Dentry::new_root(Arc::clone(&dir)), OpenFlags::O_RDONLY);
        drop(dir);
        let mount = &m.state().mount;
        let before = mount.read_inode(ino).unwrap();
        let free = (mount.state_free_inodes(), mount.state_free_blocks());
        let parent_nlink = parent.nlink();
        let old_map = mount.extent_map(ino).unwrap();
        if replace {
            root.rename_child("source", &parent, "removed", 0, &ctx).unwrap();
            let src = mount.read_inode(moved.unwrap()).unwrap();
            assert_eq!(mount.lookup_in_dir(&src, b"..").unwrap(), parent.ino() as u32);
            assert_eq!(parent.nlink(), parent_nlink);
        } else {
            m.state().rmdir_at(b"/parent/removed").unwrap();
            assert_eq!(parent.nlink(), parent_nlink - 1);
            assert!(mount.lookup_path(b"/parent/removed").is_err());
        }
        assert_eq!(fd.inode().nlink(), 0);
        assert_eq!(fd.inode().size(), if replace { before.size } else { 0 });
        let raw = mount.read_inode(ino).unwrap();
        assert_eq!(raw.links_count, 0);
        assert_eq!(raw.size, before.size, "the orphan keeps its persisted directory size until eviction");
        assert_eq!(mount.read_sb_last_orphan().unwrap(), ino);
        assert_eq!((mount.state_free_inodes(), mount.state_free_blocks()), free);
        assert_eq!(mount.extent_map(ino).unwrap(), old_map);
        let other = root.mkdir("other", 0o755, &ctx).unwrap();
        assert_ne!(other.ino(), fd.inode().ino());
        assert_ne!(mount.extent_map(other.ino() as u32).unwrap()[0].1, old_map[0].1);

        let before_close = (mount.state_free_inodes(), mount.state_free_blocks());
        vfs::file::fput_close_sync(fd);
        assert_eq!(mount.state_free_inodes(), before_close.0 + 1);
        assert_eq!(mount.state_free_blocks(), before_close.1 + 1);
        assert_eq!(mount.read_sb_last_orphan().unwrap(), 0);
        sync(&sb);
    }
    drop(sb);
    drop(m);
    let cold = ext4::Mount::open(disk.clone()).unwrap();
    assert_eq!(cold.lookup_path(b"/parent/removed").ok(), moved);
    assert_eq!(cold.read_sb_last_orphan().unwrap(), 0);
    drop(cold);
    assert_eq!(e2fsck_clean(&dump_disk(&disk, cap)), Some(true));
}

#[test]
fn open_directory_survives_rmdir_until_last_close() { check_directory_lifetime(false); }

#[test]
fn open_directory_survives_overwrite_until_last_close() { check_directory_lifetime(true); }
