use alloc::vec::Vec;
use crate::{inode::{self, Extent}, MountError};
use crate::extent_rw::{collect::PhysRun, records::extent_run};

#[derive(Clone, Copy)]
pub(in crate::extent_rw) enum Change<'a> {
    State { ranges: &'a [(u32, u32)], unwritten: bool },
    Punch { first: u64, end: u64 },
    Shift { first: u64, end: u64, delta: i64 },
    Remap { first: u64, end: u64, phys: u64, unwritten: bool },
}

impl Change<'_> {
    pub(super) fn overlaps(self, first: u64, end: u64) -> bool {
        match self {
            Self::State { ranges, .. } => ranges.iter().any(|&(lo, len)|
                len != 0 && first < u64::from(lo) + u64::from(len) && u64::from(lo) < end),
            Self::Punch { first: lo, end: hi } | Self::Shift { first: lo, end: hi, .. }
            | Self::Remap { first: lo, end: hi, .. } => first < hi && lo < end,
        }
    }

    pub(in crate::extent_rw) fn leaf(self, old: &[Extent], freed: &mut Vec<u64>) -> Result<Vec<Extent>, MountError> {
        let runs: Vec<_> = old.iter().map(PhysRun::of).collect();
        match self {
            Self::State { ranges, unwritten } => state_records(&runs, ranges, unwritten),
            Self::Shift { first, end, delta } => crate::extent_rw::shift::plan::shift_window(&runs, first..end, delta),
            Self::Remap { first, end, phys, unwritten } => remap_records(&runs, first, end, phys, unwritten),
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

fn remap_records(runs: &[PhysRun], first: u64, end: u64, phys: u64, unwritten: bool)
    -> Result<Vec<Extent>, MountError> {
    let len = end.checked_sub(first).and_then(|n| u32::try_from(n).ok()).filter(|n| *n != 0)
        .ok_or(MountError::BadBlock)?;
    let mut out = Vec::with_capacity(runs.len() + 2);
    let mut replaced = false;
    for run in runs {
        let lo = u64::from(run.logical);
        let hi = lo + u64::from(run.len);
        if hi <= first || lo >= end {
            out.push(extent_run(run.logical, run.phys, run.len, run.unwritten));
            continue;
        }
        if replaced || first < lo || end > hi { return Err(MountError::CorruptExtentTree); }
        if lo < first { out.push(extent_run(run.logical, run.phys, (first - lo) as u32, run.unwritten)); }
        out.push(extent_run(first as u32, phys, len, unwritten));
        if end < hi { out.push(extent_run(end as u32, run.phys + end - lo, (hi - end) as u32, run.unwritten)); }
        replaced = true;
    }
    if !replaced { return Err(MountError::NotFound); }
    crate::Mount::merge_extent_records(&mut out);
    Ok(out)
}

pub(super) fn header(depth: u16, max: u16) -> inode::ExtentHeader {
    inode::ExtentHeader { magic: inode::EXT4_EXT_MAGIC, entries: 0, max, depth, generation: 0 }
}

fn state_records(runs: &[PhysRun], ranges: &[(u32, u32)], unwritten: bool) -> Result<Vec<Extent>, MountError> {
    let mut out = Vec::with_capacity(runs.len() + ranges.len() * 2);
    for run in runs {
        if run.unwritten == unwritten {
            out.push(extent_run(run.logical, run.phys, run.len, run.unwritten));
            continue;
        }
        let start = u64::from(run.logical);
        let end = start + u64::from(run.len);
        let mut points = alloc::vec![start, end];
        for &(range_start, range_len) in ranges {
            let rs = u64::from(range_start);
            let re = rs + u64::from(range_len);
            if rs < end && re > start { points.push(rs.max(start)); points.push(re.min(end)); }
        }
        points.sort_unstable();
        points.dedup();
        for pair in points.windows(2) {
            let (part_start, part_end) = (pair[0], pair[1]);
            if part_start >= part_end { continue; }
            let convert = ranges.iter().any(|&(rs, len)| part_start >= u64::from(rs)
                && part_end <= u64::from(rs) + u64::from(len));
            let state = if convert { unwritten } else { run.unwritten };
            let limit = u64::from(crate::extent_rw::EXTENT_LEN_MAX) - u64::from(state);
            let mut pos = part_start;
            while pos < part_end {
                let count = (part_end - pos).min(limit);
                out.push(extent_run(pos as u32, run.phys + pos - start, count as u32, state));
                pos += count;
            }
        }
    }
    if !unwritten { crate::Mount::merge_extent_records(&mut out); }
    Ok(out)
}
