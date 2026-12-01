use super::*;
use std::sync::mpsc::{self, Receiver, Sender};

struct PausedAcquire { ready: Sender<()>, resume: Mutex<Receiver<()>>, during_alloc: bool, fail: bool }
impl PausedAcquire {
    fn pause(&self) {
        self.ready.send(()).unwrap();
        self.resume.lock().unwrap().recv_timeout(Duration::from_secs(5)).unwrap();
    }
}
impl DquotOperations for PausedAcquire {
    fn as_any(&self) -> &dyn core::any::Any { self }
    fn alloc_dquot(&self, id: Kqid) -> Arc<Dquot> {
        if self.during_alloc { self.pause(); }
        Dquot::new(id)
    }
    fn acquire_dquot(&self, _dq: &Dquot) -> KResult<()> {
        if !self.during_alloc { self.pause(); }
        if self.fail { Err(VfsError::Eio) } else { Ok(()) }
    }
}

#[test]
fn acquiring_record_is_pinned_before_backend_io_and_unpinned_after_failure() {
    for fail in [false, true] {
        let sb = sb();
        let id = Kqid::user(712);
        let (ready, entered) = mpsc::channel();
        let (resume, blocked) = mpsc::channel();
        quota_on(&sb, QuotaType::User, vfs::QFMT_VFS_V1,
            Arc::new(PausedAcquire { ready, resume: Mutex::new(blocked), during_alloc: false, fail })).unwrap();
        let other = sb.clone();
        let work = thread::spawn(move || other.s_dquot.dqget(id));
        entered.recv_timeout(Duration::from_secs(5)).unwrap();
        let cached = sb.s_dquot.dquots().lookup(id).unwrap();
        let refs = sb.s_dquot.active_refs_for_tests(id);
        assert!(sb.s_dquot.begin_disable(QuotaType::User));
        sb.s_dquot.drop_inactive_dquot(cached.clone()).unwrap();
        let retained = sb.s_dquot.dquots().contains_exact(&cached);
        resume.send(()).unwrap();
        let result = work.join().unwrap();
        assert_eq!(refs, 1, "backend acquisition owns a logical user before IO");
        assert!(retained, "quota-off cannot remove an acquiring canonical record");
        if fail { assert_eq!(result.unwrap_err(), VfsError::Eio); }
        else {
            let acquired = result.unwrap();
            assert!(Arc::ptr_eq(&acquired, &cached));
            sb.s_dquot.dqput(acquired);
        }
        assert_eq!(sb.s_dquot.active_refs_for_tests(id), 0);
        assert!(sb.s_dquot.dquots().lookup(id).is_none(), "last failed/successful user permits final release");
    }
}

#[test]
fn quota_off_during_allocation_rejects_publication_without_holding_cache_lock() {
    let sb = sb();
    let id = Kqid::user(713);
    let (ready, entered) = mpsc::channel();
    let (resume, blocked) = mpsc::channel();
    quota_on(&sb, QuotaType::User, vfs::QFMT_VFS_V1,
        Arc::new(PausedAcquire { ready, resume: Mutex::new(blocked), during_alloc: true, fail: false })).unwrap();
    let other = sb.clone();
    let work = thread::spawn(move || other.s_dquot.dqget(id));
    entered.recv_timeout(Duration::from_secs(5)).unwrap();
    assert!(sb.s_dquot.begin_disable(QuotaType::User));
    let absent = sb.s_dquot.dquots().lookup(id).is_none();
    resume.send(()).unwrap();
    assert_eq!(work.join().unwrap().unwrap_err(), VfsError::Esrch);
    assert!(absent);
    assert!(sb.s_dquot.dquots().lookup(id).is_none());
}
