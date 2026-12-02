use super::File;
use crate::file_ops::{FsmapRecord, FsmapRequest, FsmapSummary};
use crate::KResult;

impl File {
    /// Dispatch a filesystem reverse-map query through this description's
    /// open-time operation table. # C: filesystem dependent
    pub fn getfsmap(&self, request: &FsmapRequest,
        emit: &mut dyn FnMut(FsmapRecord) -> KResult<bool>) -> KResult<FsmapSummary>
    {
        self.f_op.getfsmap(self, request, emit)
    }
}
