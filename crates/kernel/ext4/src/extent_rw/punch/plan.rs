use alloc::vec::Vec;
use crate::{inode::{self, Extent}, MountError};
use crate::extent_rw::{collect::PhysRun, records::extent_run};

#[derive(Clone, Copy)]
pub(in crate::extent_rw) enum Change {
    Punch { first: u64, end: u64 },
    Collapse { first: u32, shift: u32 },
    Insert { first: u32, shift: u32 },
}

impl Change {
    pub(super) fn overlaps(self, first: u64, end: u64) -> bool {
        match self {
            Self::Punch { first: lo, end: hi } => first < hi && lo < end,
            Self::Collapse { first: lo, .. } | Self::Insert { first: lo, .. } => u64::from(lo) < end,
        }
    }

    pub(super) fn leaf(self, old: &[Extent], freed: &mut Vec<u64>) -> Result<Vec<Extent>, MountError> {
        let runs: Vec<_> = old.iter().map(PhysRun::of).collect();
        match self {
            Self::Collapse { first, shift } => {
                let (out, released) = crate::extent_rw::shift::plan::plan_collapse(&runs, first, shift);
                freed.extend(released);
                Ok(out)
            }
            Self::Insert { first, shift } => crate::extent_rw::shift::plan::plan_insert(&runs, first, shift),
            Self::Punch { first, end } => {
                let mut out = Vec::with_capacity(old.len() + 1);
                for run in runs {
                    let lo = u64::from(run.logical);
                    let hi = lo + u64::from(run.len);
                    let a = lo.max(first);
                    let b = hi.min(end);
                    if a >= b { out.push(extent_run(run.logical, run.phys, run.len, run.unwritten)); continue; }
                    freed.extend((a..b).map(|block| run.phys + block - lo));
                    if lo < a { out.push(extent_run(run.logical, run.phys, (a - lo) as u32, run.unwritten)); }
                    if b < hi { out.push(extent_run(b as u32, run.phys + b - lo, (hi - b) as u32, run.unwritten)); }
                }
                Ok(out)
            }
        }
    }
}

pub(super) fn header(depth: u16, max: u16) -> inode::ExtentHeader {
    inode::ExtentHeader { magic: inode::EXT4_EXT_MAGIC, entries: 0, max, depth, generation: 0 }
}
