use super::*;
use crate::superblock::{FileSystemType, SbStatFs, SuperOps};
use core::sync::atomic::{AtomicUsize, Ordering};

struct Type;
impl FileSystemType for Type {
    fn name(&self) -> &str { "quota-activation" }
    fn mount(&self, _: Option<&str>, _: &str) -> KResult<Arc<SuperBlock>> { Err(VfsError::Einval) }
}
struct Ops;
impl SuperOps for Ops {
    fn statfs(&self) -> KResult<SbStatFs> { Ok(SbStatFs::default()) }
}
#[derive(Default)]
struct QuotaOps { released: AtomicUsize, freed: AtomicUsize }
impl DquotOperations for QuotaOps {
    fn as_any(&self) -> &dyn core::any::Any { self }
    fn release_dquot(&self, _: &super::super::Dquot) -> KResult<()> {
        self.released.fetch_add(1, Ordering::SeqCst); Ok(())
    }
    fn free_file_info(&self, _: QuotaType) -> KResult<()> {
        self.freed.fetch_add(1, Ordering::SeqCst); Ok(())
    }
}
#[test]
fn failed_preparation_preserves_backend_until_retained_user_is_put() {
    let sb = SuperBlock::new(Arc::new(Type), Arc::new(Ops), 0x5156, 0x8124, 4096,
        "quota-activation".into(), Arc::new(()));
    let ops = Arc::new(QuotaOps::default());
    let kind = QuotaType::Project;
    let mut retained = None;
    let result = sb.with_s_umount_write(|| quota_on_prepared(&sb, kind, 4, ops.clone(),
        MemDqinfo::default(), |activation| {
            retained = Some(activation.acquire(17)?);
            Err(VfsError::Eio)
        }));
    assert_eq!(result, Err(VfsError::Eio));
    assert!(!sb.s_dquot.is_enabled(kind));
    assert!(sb.s_dquot.is_closing(kind));
    assert!(sb.s_dquot.operations(kind).is_some());
    assert_eq!(ops.freed.load(Ordering::SeqCst), 0);
    assert_eq!(sb.s_dquot.active_refs_for_tests(Kqid::project(17)), 1);
    sb.s_dquot.dqput(retained.take().unwrap());
    assert_eq!(ops.released.load(Ordering::SeqCst), 1);
    sb.with_s_umount_write(|| super::super::quota_off(&sb, kind)).unwrap();
    assert_eq!(ops.freed.load(Ordering::SeqCst), 1);
    assert!(sb.s_dquot.operations(kind).is_none());
}
