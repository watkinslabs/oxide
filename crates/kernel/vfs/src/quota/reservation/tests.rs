use super::*;
use core::sync::atomic::{AtomicUsize, Ordering};
use crate::superblock::{FileSystemType, SbStatFs, SuperOps};
use crate::quota::{Dquot, DquotOperations};

struct Type;
impl FileSystemType for Type {
    fn name(&self) -> &str { "prepared-reservation" }
    fn mount(&self, _: Option<&str>, _: &str) -> KResult<Arc<SuperBlock>> { Err(VfsError::Einval) }
}
struct Ops;
impl SuperOps for Ops {
    fn statfs(&self) -> KResult<SbStatFs> { Ok(SbStatFs::default()) }
}
#[derive(Default)]
struct QuotaOps { acquire: AtomicUsize, fail_at: AtomicUsize, storage: AtomicUsize }
impl DquotOperations for QuotaOps {
    fn as_any(&self) -> &dyn core::any::Any { self }
    fn acquire_dquot(&self, _: &Dquot) -> KResult<()> {
        let call = self.acquire.fetch_add(1, Ordering::SeqCst) + 1;
        if call == self.fail_at.load(Ordering::SeqCst) { Err(VfsError::Eio) } else { Ok(()) }
    }
    fn mark_dirty(&self, _: &Dquot) -> KResult<()> { self.storage.fetch_add(1, Ordering::SeqCst); Ok(()) }
    fn write_dquot(&self, _: &Dquot) -> KResult<()> { self.storage.fetch_add(1, Ordering::SeqCst); Ok(()) }
    fn release_dquot(&self, _: &Dquot) -> KResult<()> { self.storage.fetch_add(1, Ordering::SeqCst); Ok(()) }
}
fn fixture() -> (Arc<SuperBlock>, Arc<QuotaOps>, [Kqid; MAXQUOTAS], [DquotRef; MAXQUOTAS]) {
    let sb = SuperBlock::new(Arc::new(Type), Arc::new(Ops), 0x5155, 0x8123, 4096,
        "prepared-reservation".into(), Arc::new(()));
    let ops = Arc::new(QuotaOps::default());
    let ids = [Kqid::user(7), Kqid::group(8), Kqid::project(9)];
    let refs = core::array::from_fn(|slot| {
        let id = ids[slot];
        sb.s_dquot.set_operations(id.kind, ops.clone());
        sb.s_dquot.enable(id.kind, 1);
        let dq = sb.s_dquot.dqget(id).unwrap();
        dq.charge(DquotUsage { space: 512, reserved_space: 4096, inodes: 1 }).unwrap();
        sb.s_dquot.dqput(dq.clone());
        dq
    });
    ops.acquire.store(0, Ordering::SeqCst);
    (sb, ops, ids, refs)
}
#[test]
fn abandoned_preparation_keeps_usage_and_drops_actual_active_refs() {
    let (sb, _, ids, refs) = fixture();
    let plan = prepare_reserved_space_release(sb, ids, 2048).unwrap();
    for dq in &refs { assert_eq!(dq.active_refs(), 1); assert_eq!(dq.usage().reserved_space, 4096); }
    drop(plan);
    for dq in &refs { assert_eq!(dq.active_refs(), 0); assert_eq!(dq.usage().reserved_space, 4096); }
}
#[test]
fn later_acquisition_failure_releases_earlier_refs_without_accounting() {
    let (sb, ops, ids, refs) = fixture();
    ops.fail_at.store(2, Ordering::SeqCst);
    assert!(matches!(prepare_reserved_space_release(sb, ids, 2048), Err(VfsError::Eio)));
    for dq in &refs { assert_eq!(dq.active_refs(), 0); assert_eq!(dq.usage().reserved_space, 4096); }
}
#[test]
fn completion_releases_reservation_only_without_acquisition_or_storage_callbacks() {
    let (sb, ops, ids, refs) = fixture();
    let plan = prepare_reserved_space_release(sb, ids, 2048).unwrap();
    ops.acquire.store(0, Ordering::SeqCst);
    ops.fail_at.store(1, Ordering::SeqCst);
    let _deferred_warnings = plan.complete();
    assert_eq!(ops.acquire.load(Ordering::SeqCst), 0);
    assert_eq!(ops.storage.load(Ordering::SeqCst), 0);
    for dq in &refs {
        assert_eq!(dq.active_refs(), 0);
        assert_eq!(dq.usage(), DquotUsage { space: 512, reserved_space: 2048, inodes: 1 });
        assert!(!dq.is_dirty());
    }
}
#[test]
fn insufficient_reserved_usage_fails_before_any_class_changes() {
    let (sb, _, ids, refs) = fixture();
    assert!(matches!(prepare_reserved_space_release(sb, ids, 8192), Err(VfsError::Einval)));
    for dq in &refs { assert_eq!(dq.active_refs(), 0); assert_eq!(dq.usage().reserved_space, 4096); }
}
