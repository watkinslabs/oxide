use super::*;
use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use vfs::{ActiveSuper, FileType, InodeBuilder, InodeHold, SimpleSuperOps, SuperBlock};
use vfs::fs::{FsFlags, FsType};
use vfs::mount::{create_anon_mount, dissolve_anon, drain_delayed_mounts, Mount};

fn mounted_root(mount: &Mount) -> VfsPath {
    let dentry = mount.mnt_root().unwrap();
    let inode = dentry.inode().unwrap();
    VfsPath::new(mount.mnt_id, dentry, inode, None).unwrap()
}

fn active_super() -> ActiveSuper {
    let inode = InodeBuilder::new(1, vfs::mk_mode(FileType::Directory, 0o755),
        vfs::default_inode_ops(), vfs::default_file_ops()).build();
    let fs_type = FsType::new("path-remap", 1, FsFlags::empty(),
        Box::new(|_, _, _, _, _, _| Err(vfs::VfsError::Einval)));
    ActiveSuper::from_legacy_mount(|| Ok(SuperBlock::from_ops(
        fs_type, Arc::new(SimpleSuperOps { magic: 1, block_size: 4096, options: String::new() }),
        Some(InodeHold::adopt(inode)), 1, vfs::superblock::next_anon_dev(), 4096,
        "path-remap".into(), Arc::new(())))).unwrap()
}

/// Run every retirement queued so far. A grace period alone does not: a
/// concurrent test's drainer may hold the queue and run the callback later.
fn finish_rcu() { sync::rcu_barrier(); }

/// Finish `mount`'s deferred teardown. The hosted fallback queue is
/// process-wide: a concurrent test's drain may already have detached the
/// batch holding it, so wait until that drainer drops the queue's reference.
fn drain_mount(mount: &Arc<Mount>) {
    drain_delayed_mounts();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while Arc::strong_count(mount) > 1 {
        assert!(std::time::Instant::now() < deadline, "mount teardown never completed");
        std::thread::yield_now();
    }
}

#[test]
fn fs_context_namespace_remap_transfers_pins_or_keeps_both_old_paths() {
    let active = active_super();
    let second = create_anon_mount(ActiveSuper::acquire(active.sb()).unwrap(), 0, 0, None).unwrap();
    let stale = create_anon_mount(ActiveSuper::acquire(active.sb()).unwrap(), 0, 0, None).unwrap();
    let first = create_anon_mount(active, 0, 0, None).unwrap();

    let owner = FsContext::new();
    owner.set_root(mounted_root(&first));
    owner.set_cwd(mounted_root(&second));
    finish_rcu();
    dissolve_anon(&stale);
    drain_delayed_mounts();
    let result = owner.remap_mount_ids(&[(first.mnt_id, second.mnt_id), (second.mnt_id, stale.mnt_id)]);
    assert_eq!(result, Err(vfs::VfsError::Estale));
    assert_eq!(owner.root_vfs().unwrap().mnt_id(), first.mnt_id);
    assert_eq!(owner.cwd_vfs().unwrap().mnt_id(), second.mnt_id);
    assert_eq!((first.mnt_count(), second.mnt_count()), (1, 1));

    dissolve_anon(&first);
    assert!(first.mnt_root().is_some());
    owner.remap_mount_ids(&[(first.mnt_id, second.mnt_id)]).unwrap();
    finish_rcu();
    assert_eq!(owner.root_vfs().unwrap().mnt_id(), second.mnt_id);
    assert_eq!((first.mnt_count(), second.mnt_count()), (0, 2));
    drain_mount(&first);
    assert!(first.mnt_root().is_none());
    drop(owner);
    dissolve_anon(&second);
    drain_mount(&second);
    assert_eq!(second.sb().s_active(), 0);
}

#[test]
fn zombie_task_observers_do_not_retain_shared_root_and_pwd() {
    use crate::{Task, SchedClass, TaskState};

    let mount = create_anon_mount(active_super(), 0, 0, None).unwrap();
    let task = Arc::new(Task::new(24885, "fs-exit", SchedClass::Normal { weight: 1024 }));
    let peer = Arc::new(Task::new(24886, "fs-sharer", SchedClass::Normal { weight: 1024 }));
    task.set_fs_root(mounted_root(&mount));
    task.set_fs_cwd(mounted_root(&mount));
    peer.inherit_fs_context_from(&task, true);
    finish_rcu();
    dissolve_anon(&mount);
    assert_eq!(mount.mnt_count(), 2);

    crate::live::mark_done(&task);
    finish_rcu();
    assert_eq!(task.state(), TaskState::Zombie);
    assert!(task.fs_cwd_vfs().is_none() && task.fs_root_vfs().is_none());
    assert_eq!(peer.fs_context_users(), 1);
    assert_eq!(peer.fs_cwd_vfs().unwrap().mnt_id(), mount.mnt_id);
    assert_eq!(mount.mnt_count(), 2);

    peer.mark_done();
    finish_rcu();
    assert_eq!(peer.state(), TaskState::Zombie);
    assert!(peer.fs_context().is_none());
    assert_eq!(mount.mnt_count(), 0);
    drain_mount(&mount);
    assert_eq!(mount.sb().s_active(), 0);
}

#[test]
fn fs_context_replacement_keeps_an_overlapping_path_read_alive() {
    let active = active_super();
    let first = create_anon_mount(ActiveSuper::acquire(active.sb()).unwrap(), 0, 0, None).unwrap();
    let second = create_anon_mount(active, 0, 0, None).unwrap();
    let owner = FsContext::new();
    owner.set_cwd(mounted_root(&first));
    finish_rcu();

    let guard = sync::rcu_read_lock();
    owner.with_paths(&guard, |_root, pwd| {
        let old = pwd.expect("published pwd");
        owner.set_cwd(mounted_root(&second));
        assert_eq!(old.mnt_id(), first.mnt_id, "overlapping reader retains the old publication");
    });
    drop(guard);
    finish_rcu();
    assert_eq!(owner.cwd_vfs().unwrap().mnt_id(), second.mnt_id,
        "a later reader observes the replacement");
}
