//! A final file reference can be dropped inside another subsystem's lock.
use std::sync::{Arc, Mutex};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use vfs::{Dentry, File, FileOps, FileType, InodeBuilder, InodeHold, OpenFlags,
    default_inode_ops, mk_mode};

#[derive(Default)]
struct ReleaseProbe {
    caller_lock: Mutex<()>,
    socket: Option<Arc<sync::Spinlock<(), sync::Socket>>>,
    calls: AtomicUsize,
    saw_lock_held: AtomicBool,
    description: AtomicUsize,
}

impl FileOps for ReleaseProbe {
    fn on_release_file(&self, file: &File) {
        self.calls.fetch_add(1, SeqCst);
        self.description.store(file as *const File as usize, SeqCst);
        let socket_held = self.socket.as_ref().is_some_and(|socket| socket.try_lock().is_none());
        self.saw_lock_held.store(socket_held || self.caller_lock.try_lock().is_err(), SeqCst);
    }
}

// These cases observe the same process-wide delayed-fput executor.
static EXECUTOR: Mutex<()> = Mutex::new(());

fn observed_file() -> (vfs::FileRef, Arc<ReleaseProbe>) {
    file_with_probe(ReleaseProbe::default())
}

fn file_with_probe(probe: ReleaseProbe) -> (vfs::FileRef, Arc<ReleaseProbe>) {
    let probe = Arc::new(probe);
    let birth = InodeHold::adopt(InodeBuilder::new(71, mk_mode(FileType::Regular, 0o600),
        default_inode_ops(), probe.clone()).build());
    let file = File::new(birth.inode().clone(), Dentry::new_root(birth.inode().clone()), OpenFlags::O_RDONLY);
    (file, probe)
}

#[test]
fn last_file_put_defers_original_description_until_unlocked_drain() {
    let _executor = EXECUTOR.lock().unwrap();
    let (file, probe) = observed_file();
    let description: &File = &file;
    let identity = description as *const File as usize;
    let weak = vfs::FileRef::downgrade(&file);
    let guard = probe.caller_lock.lock().unwrap();
    drop(file);
    assert_eq!(probe.calls.load(SeqCst), 0, "final fput called backend release under caller lock");
    assert!(weak.upgrade().is_none(), "physical retirement reopened logical admission");
    drop(guard);
    vfs::file::drain_delayed_files();
    assert_eq!(probe.calls.load(SeqCst), 1);
    assert!(!probe.saw_lock_held.load(SeqCst));
    assert_eq!(probe.description.load(SeqCst), identity);
    vfs::file::drain_delayed_files();
    assert_eq!(probe.calls.load(SeqCst), 1);
}

#[test]
fn close_sync_completes_release_only_on_last_duplicate() {
    let _executor = EXECUTOR.lock().unwrap();
    let (file, probe) = observed_file();
    let weak = vfs::FileRef::downgrade(&file);
    let table = vfs::FdTable::new();
    let first = table.alloc(file).unwrap();
    let second = table.dup(first).unwrap();

    table.close_sync(first).unwrap();
    assert_eq!(probe.calls.load(SeqCst), 0);
    assert!(weak.upgrade().is_some());
    table.close_sync(second).unwrap();
    assert_eq!(probe.calls.load(SeqCst), 1);
    assert!(weak.upgrade().is_none());
    vfs::file::drain_delayed_files();
    assert_eq!(probe.calls.load(SeqCst), 1);
}

#[test]
fn vma_owner_is_the_same_file_allocation_and_releases_on_last_fragment() {
    let _executor = EXECUTOR.lock().unwrap();
    let (file, probe) = observed_file();
    let weak = vfs::FileRef::downgrade(&file);
    let owner = file.into_vma_file();
    let fragment = owner.clone();

    assert!(vmm::VmaFileRef::ptr_eq(&owner, &fragment));
    assert!(weak.upgrade().is_some(), "VMA owner lost its file reference");
    drop(owner);
    assert!(weak.upgrade().is_some(), "one VMA fragment must retain vm_file");
    drop(fragment);
    assert!(weak.upgrade().is_none(), "last VMA fragment must perform final put");
    assert_eq!(probe.calls.load(SeqCst), 0, "VMA drop ran release inline");
    vfs::file::drain_delayed_files();
    assert_eq!(probe.calls.load(SeqCst), 1);
}

#[test]
fn socket_bh_final_file_put_reaches_original_backend_only_in_worker() {
    use sched::live::workqueue::{completed_on, drain_hosted, pending_on};
    let _executor = EXECUTOR.lock().unwrap();
    sched::task_work::install_vfs_cleanup();
    // SAFETY: serialized process context owns the hosted worker and holds no kernel locks.
    unsafe { drain_hosted(0); }
    let completed = completed_on(0);
    assert_eq!(pending_on(0), 0);

    let socket = Arc::new(sync::Spinlock::<(), sync::Socket>::new(()));
    let (file, probe) = file_with_probe(ReleaseProbe { socket: Some(socket.clone()), ..Default::default() });
    let identity = file.identity();
    let weak = vfs::FileRef::downgrade(&file);
    {
        let _socket = socket.lock_bh::<sched::bh::SchedBh>();
        assert!(sched::preempt::in_interrupt());
        drop(file);
        assert!(weak.upgrade().is_none());
        assert_eq!(probe.calls.load(SeqCst), 0);
        assert_eq!(completed_on(0), completed);
    }

    // Sampling the pool takes its lock. Do this only after releasing Socket,
    // before the sole hosted process drainer can admit the incoming work.
    assert_eq!(pending_on(0), 0);
    // SAFETY: the socket guard is released and the test owns the process drainer.
    unsafe { sched::bh::do_softirq_process(); }
    assert_eq!(pending_on(0), 1);
    assert_eq!(probe.calls.load(SeqCst), 0);
    // SAFETY: the test owns this worker and the backend can take the socket lock.
    unsafe { drain_hosted(0); }
    assert_eq!(probe.calls.load(SeqCst), 1);
    assert!(!probe.saw_lock_held.load(SeqCst));
    assert_eq!(probe.description.load(SeqCst), identity);
    // SAFETY: same serialized, unlocked worker context.
    unsafe { drain_hosted(0); }
    assert_eq!(completed_on(0), completed + 1);
    assert_eq!(probe.calls.load(SeqCst), 1);
}
