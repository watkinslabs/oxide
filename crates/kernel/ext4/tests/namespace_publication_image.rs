//! Namespace entry publication is independent of journal handle teardown.
extern crate alloc;
mod common;

use std::sync::Arc;
use vfs::fs::FileSystem;

fn mounted() -> (Arc<ext4::rootfs::Ext4Mount>, Arc<vfs::SuperBlock>) {
    common::boot_hosted_pmm();
    let disk = common::crash::CrashDisk::new(include_bytes!("mini-j.img"), 512);
    let fs = ext4::rootfs::Ext4Mount::open(disk).unwrap();
    let mount: Arc<dyn FileSystem> = fs.clone();
    let sb = common::realize_sb(mount.clone(), mount.root(), 0xe471, "ext4".into());
    (fs, sb)
}

#[test]
fn replacement_preparation_failure_preserves_source_and_victim() {
    let (fs, _sb) = mounted();
    let first = fs.state().create_at(b"/source", 0o600).unwrap();
    let second = fs.state().create_at(b"/victim", 0o600).unwrap();
    let m = &fs.state().mount;
    let before = (m.state_free_inodes(), m.state_free_blocks());
    m.begin_batch();
    m.fail_metadata_write_after_for_tests(0);
    assert_eq!(fs.state().rename_at(b"/source", b"/victim"), Err(vfs::VfsError::Eio));
    assert_eq!(m.lookup_path(b"/source"), Ok(first.ino() as u32));
    assert_eq!(m.lookup_path(b"/victim"), Ok(second.ino() as u32));
    assert_eq!((m.state_free_inodes(), m.state_free_blocks()), before);
}

#[test]
fn exchange_preparation_failure_after_first_edit_preserves_both_names() {
    let (fs, _sb) = mounted();
    let first = fs.state().create_at(b"/first", 0o600).unwrap();
    let second = fs.state().create_at(b"/second", 0o600).unwrap();
    let m = &fs.state().mount;
    m.begin_batch();
    m.fail_metadata_write_after_for_tests(1);
    assert_eq!(fs.state().exchange_at(b"/first", b"/second"), Err(vfs::VfsError::Eio));
    assert_eq!(m.lookup_path(b"/first"), Ok(first.ino() as u32));
    assert_eq!(m.lookup_path(b"/second"), Ok(second.ino() as u32));
}

#[test]
fn same_leaf_exchange_composes_both_edits_and_preserves_neighbor() {
    let (fs, _sb) = mounted();
    let first = fs.state().create_at(b"/first", 0o600).unwrap();
    let second = fs.state().create_at(b"/second", 0o640).unwrap();
    let neighbor = fs.state().create_at(b"/neighbor", 0o644).unwrap();
    let m = &fs.state().mount;
    m.begin_batch();
    fs.state().exchange_at(b"/first", b"/second").unwrap();
    assert_eq!(m.lookup_path(b"/first"), Ok(second.ino() as u32));
    assert_eq!(m.lookup_path(b"/second"), Ok(first.ino() as u32));
    assert_eq!(m.lookup_path(b"/neighbor"), Ok(neighbor.ino() as u32));
    for ino in [first.ino(), second.ino(), neighbor.ino()] {
        assert_eq!(m.read_inode(ino as u32).unwrap().links_count, 1);
    }
    m.commit_batch().unwrap();
}

#[test]
fn replacement_preparation_after_first_edit_preserves_both_names() {
    let (fs, _sb) = mounted();
    let first = fs.state().create_at(b"/source", 0o600).unwrap();
    let second = fs.state().create_at(b"/victim", 0o600).unwrap();
    let m = &fs.state().mount;
    m.begin_batch();
    m.fail_metadata_write_after_for_tests(1);
    assert_eq!(fs.state().rename_at(b"/source", b"/victim"), Err(vfs::VfsError::Eio));
    assert_eq!(m.lookup_path(b"/victim"), Ok(second.ino() as u32));
    assert_eq!(m.lookup_path(b"/source"), Ok(first.ino() as u32));
}

#[test]
fn victim_inode_preparation_failure_preserves_names_counts_times_and_orphans() {
    let (fs, _sb) = mounted();
    let first = fs.state().create_at(b"/source", 0o600).unwrap();
    let second = fs.state().create_at(b"/victim", 0o600).unwrap();
    let m = &fs.state().mount;
    let source = first.ino() as u32;
    let victim = second.ino() as u32;
    let before = [m.read_inode(source).unwrap(), m.read_inode(victim).unwrap(), m.read_inode(2).unwrap()];
    let orphan = m.read_sb_last_orphan().unwrap();
    m.begin_batch();
    m.fail_inode_write_for_tests(victim, 0);
    assert_eq!(fs.state().rename_at(b"/source", b"/victim"), Err(vfs::VfsError::Eio));
    assert_eq!(m.lookup_path(b"/source"), Ok(source));
    assert_eq!(m.lookup_path(b"/victim"), Ok(victim));
    for (ino, old) in [source, victim, 2].into_iter().zip(before) { assert_eq!(m.read_inode(ino).unwrap(), old); }
    assert_eq!(m.read_sb_last_orphan().unwrap(), orphan);
}

#[test]
fn mixed_exchange_parent_preparation_failure_preserves_dotdot_and_counts() {
    let (fs, _sb) = mounted();
    let m = &fs.state().mount;
    let left = m.create_dir(2, b"left", 0o755, 0, 0).unwrap();
    let right = m.create_dir(2, b"right", 0o755, 0, 0).unwrap();
    let directory = m.create_dir(left, b"directory", 0o755, 0, 0).unwrap();
    let file = m.create_file(right, b"file", 0o600, 0, 0).unwrap();
    let before = [left, right, directory, file].map(|ino| m.read_inode(ino).unwrap());
    m.begin_batch();
    m.fail_inode_write_for_tests(right, 0);
    assert_eq!(fs.state().exchange_at(b"/left/directory", b"/right/file"), Err(vfs::VfsError::Eio));
    assert_eq!(m.lookup_path(b"/left/directory"), Ok(directory));
    assert_eq!(m.lookup_path(b"/right/file"), Ok(file));
    for (ino, old) in [left, right, directory, file].into_iter().zip(before) { assert_eq!(m.read_inode(ino).unwrap(), old); }
    assert_eq!(m.lookup_in_dir(&m.read_inode(directory).unwrap(), b".."), Ok(left));
}

#[test]
fn absent_destination_failure_after_capacity_growth_preserves_source_and_live_geometry() {
    let (fs, sb) = mounted();
    let source = fs.state().create_at(b"/source", 0o600).unwrap();
    let source_ino = source.ino() as u32;
    let m = &fs.state().mount;
    let pending = format!("destination-{}", "y".repeat(176));
    let mut fillers = Vec::new();
    for i in 0..32 {
        let parent = m.read_inode(2).unwrap();
        assert_eq!(parent.i_flags & ext4::EXT4_INDEX_FL, 0);
        let mut leaf = m.read_file_block_meta(&parent, 0).unwrap();
        let usable = ext4::csum::dir_usable_len(&m.sb, leaf.len());
        if ext4::dir::insert(&mut leaf[..usable], source_ino, ext4::dir::DT_REG, pending.as_bytes()) == Err(ext4::DirError::Full) { break; }
        let name = format!("fill-{i:03}-{}", "x".repeat(176));
        let ino = m.create_file(2, name.as_bytes(), 0o600, 0, 0).unwrap();
        fillers.push((name, ino));
    }
    let old_size = m.read_inode(2).unwrap().size;
    m.begin_batch();
    m.fail_inode_write_for_tests(source_ino, 0);
    let destination = format!("/{pending}");
    assert_eq!(fs.state().rename_at(b"/source", destination.as_bytes()), Err(vfs::VfsError::Eio));
    assert_eq!(m.lookup_path(b"/source"), Ok(source_ino));
    assert_eq!(m.lookup_path(destination.as_bytes()), Err(ext4::MountError::NotFound));
    let parent = m.read_inode(2).unwrap();
    assert!(parent.size > old_size, "test must exercise completed independent capacity growth");
    let root = sb.s_root_inode().unwrap();
    assert_eq!(root.size(), parent.size);
    assert_eq!(root.getattr(&vfs::Idmap::identity()).blocks, parent.i_blocks);
    for (name, ino) in fillers { assert_eq!(m.lookup_in_dir(&parent, name.as_bytes()), Ok(ino)); }
}

#[test]
fn whiteout_final_preparation_failure_releases_unpublished_inode_and_preserves_source() {
    let (fs, _sb) = mounted();
    let source = fs.state().create_at(b"/source", 0o600).unwrap();
    let m = &fs.state().mount;
    let free = m.state_free_inodes();
    let orphan = m.read_sb_last_orphan().unwrap();
    m.begin_batch();
    m.fail_inode_write_for_tests(source.ino() as u32, 0);
    assert_eq!(fs.state().whiteout_at(b"/source", b"/destination"), Err(vfs::VfsError::Eio));
    assert_eq!(m.lookup_path(b"/source"), Ok(source.ino() as u32));
    assert_eq!(m.lookup_path(b"/destination"), Err(ext4::MountError::NotFound));
    m.commit_batch().unwrap();
    assert_eq!(m.state_free_inodes(), free);
    assert_eq!(m.read_sb_last_orphan().unwrap(), orphan);
}

#[test]
fn whiteout_uses_caller_creation_ownership() {
    let (fs, sb) = mounted();
    let root = sb.s_root_inode().unwrap();
    let _source = root.create_child("source", 0o600, &vfs::CreateCtx::root()).unwrap();
    let mut cred = vfs::Cred::root();
    cred.uid = 1201; cred.gid = 1302;
    let idmap = vfs::Idmap::identity();
    let ctx = vfs::CreateCtx { idmap: &idmap, cred: &cred, umask: 0 };
    let _guard = root.inode_lock();
    root.rename_child("source", &root, "destination", vfs::namei::RENAME_WHITEOUT, &ctx).unwrap();
    let m = &fs.state().mount;
    let marker = m.read_inode(m.lookup_path(b"/source").unwrap()).unwrap();
    assert_eq!(marker.mode, ext4::inode::S_IFCHR);
    assert_eq!((marker.uid, marker.gid), (1201, 1302));
}

#[test]
fn whiteout_between_names_of_same_inode_is_noop() {
    let (fs, _sb) = mounted();
    let source = fs.state().create_at(b"/source", 0o600).unwrap();
    fs.state().link_at(b"/source", b"/same").unwrap();
    let m = &fs.state().mount;
    let free = m.state_free_inodes();
    fs.state().whiteout_at(b"/source", b"/same").unwrap();
    assert_eq!(m.lookup_path(b"/source"), Ok(source.ino() as u32));
    assert_eq!(m.lookup_path(b"/same"), Ok(source.ino() as u32));
    assert_eq!(m.state_free_inodes(), free);
    assert_eq!(m.read_inode(source.ino() as u32).unwrap().links_count, 2);
}
