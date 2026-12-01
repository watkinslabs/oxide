//! Record IO exclusion uses the shared VFS sleeping-lock wait owner.
use crate::rwsem::{VfsRwsem, VfsRwsemWriteGuard};

struct DquotIoClass;
impl sync::LockClass for DquotIoClass {
    fn rank() -> u16 { 31 }
    fn name() -> &'static str { "DquotIoClass" }
}

pub(super) struct DquotIo(VfsRwsem<DquotIoClass>);
impl DquotIo {
    /// Empty exclusive IO owner. # C: O(1)
    pub(super) const fn new() -> Self { Self(VfsRwsem::new()) }
    /// Enter record IO after filesystem admission. # C: O(1) uncontended, sleeps under contention
    pub(super) fn lock(&self) -> DquotIoGuard<'_> { DquotIoGuard { _guard: self.0.write() } }
}

/// Exclusive record IO ownership; the VFS wait owner supplies sleeping and wakeup.
pub struct DquotIoGuard<'a> { _guard: VfsRwsemWriteGuard<'a, DquotIoClass> }
