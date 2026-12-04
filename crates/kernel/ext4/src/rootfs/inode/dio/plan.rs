//! Pure extent and device-request planning for polled direct I/O.

use alloc::vec::Vec;
use crate::extent_rw::PhysRun;

pub(super) struct WritePlan {
    pub(super) requests: Vec<(usize, u64, usize)>,
    pub(super) unwritten: Vec<(u32, u32)>,
}

/// Map an in-place write and retain unwritten runs for end-I/O conversion. # C: O(extents)
pub(super) fn dio_write_plan(extents: &[PhysRun], off: u64, end: u64, bs: u64)
    -> Option<WritePlan>
{
    let mut covered = off;
    let mut plans = Vec::new();
    let mut unwritten = Vec::new();
    for run in extents {
        let run_start = u64::from(run.logical) * bs;
        let run_end = run_start.saturating_add(u64::from(run.len) * bs);
        let start = core::cmp::max(off, run_start);
        let finish = core::cmp::min(end, run_end);
        if start >= finish { continue; }
        if start != covered { return None; }
        covered = finish;
        let logical_blocks = (start - run_start) / bs;
        plans.push(((start - off) as usize, run.phys.saturating_add(logical_blocks),
                    (finish - start) as usize));
        if run.unwritten {
            unwritten.push(((start / bs) as u32, ((finish - start) / bs) as u32));
        }
    }
    (covered == end).then_some(WritePlan { requests: plans, unwritten })
}

/// Translate an extent-relative byte range to device blocks. # C: O(1)
pub(super) fn dio_device_range(phys_fs_block: u64, within_fs_block: u64, bytes: u64,
    fs_bs: u64, dev_bs: u64) -> Option<(u64, u64)>
{
    if fs_bs == 0 || dev_bs == 0 || fs_bs % dev_bs != 0
        || within_fs_block % dev_bs != 0 || bytes % dev_bs != 0 { return None; }
    let start = phys_fs_block.checked_mul(fs_bs / dev_bs)?
        .checked_add(within_fs_block / dev_bs)?;
    Some((start, bytes / dev_bs))
}

/// Split mapped requests before a narrow fscrypt DUN can wrap. # C: O(requests + splits)
pub(super) fn limit_crypto_plans(plans: Vec<(usize, u64, usize)>, off: u64, bs: u64,
    crypt: Option<&fscrypt::Info>) -> Vec<(usize, u64, usize)>
{
    let Some(info) = crypt else { return plans };
    let mut limited = Vec::new();
    for (at, phys, bytes) in plans {
        let mut done = 0u64;
        let total = bytes as u64 / bs;
        while done < total {
            let logical = (off + at as u64) / bs + done;
            let count = info.limit_io_blocks(logical, total - done).max(1);
            limited.push((at + (done * bs) as usize, phys + done, (count * bs) as usize));
            done += count;
        }
    }
    limited
}
