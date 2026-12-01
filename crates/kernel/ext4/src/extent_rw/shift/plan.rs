// Pure logical-block shift planning for the two fallocate range-shift modes.
// No I/O and no journal: takes the inode's physical extent runs and produces
// the post-shift run list — plus, for a left shift, the data blocks the removed
// range gives back. The tree write and the block frees are the caller's job.

use crate::inode::{self, Extent};
use crate::mount::MountError;
use alloc::vec::Vec;

use crate::extent_rw::collect::PhysRun;
use crate::extent_rw::records::extent_run;

/// Move just the original logical interval selected by the cursor. A changed
/// parent key or a join with a previously moved record cannot move it twice.
/// Caller processes higher keys first for insert and lower keys first for collapse.
/// # C: O(entries in one leaf)
pub(in crate::extent_rw) fn shift_window(runs: &[PhysRun], window: core::ops::Range<u64>, delta: i64)
    -> Result<Vec<Extent>, MountError>
{
    let bad = MountError::Inode(inode::InodeError::BadLen);
    let mut out = Vec::with_capacity(runs.len() + 1);
    for r in runs {
        let start = u64::from(r.logical);
        let end = start + u64::from(r.len);
        let a = start.max(window.start);
        let b = end.min(window.end);
        if a >= b {
            out.push(extent_run(r.logical, r.phys, r.len, r.unwritten));
            continue;
        }
        if start < a { out.push(extent_run(r.logical, r.phys, (a - start) as u32, r.unwritten)); }
        let shifted = a.checked_add_signed(delta).ok_or(bad)?;
        if shifted + (b - a) > u64::from(u32::MAX) { return Err(bad); }
        out.push(extent_run(shifted as u32, r.phys + a - start, (b - a) as u32, r.unwritten));
        if b < end { out.push(extent_run(b as u32, r.phys + b - start, (end - b) as u32, r.unwritten)); }
    }
    crate::Mount::merge_extent_records(&mut out);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const BLOCKS_PER_RUN: u32 = 4;

    fn run(logical: u32, phys: u64, len: u32) -> PhysRun {
        PhysRun { logical, phys, len, unwritten: false }
    }

    fn shape(extents: &[Extent]) -> Vec<(u32, u64, u32, bool)> {
        extents.iter().map(|e| (e.block, e.start_lba(), e.real_len(), e.is_unwritten())).collect()
    }

    fn plan_insert(runs: &[PhysRun], start: u32, shift: u32) -> Result<Vec<Extent>, MountError> {
        shift_window(runs, u64::from(start)..1u64 << 32, i64::from(shift))
    }

    fn plan_collapse(runs: &[PhysRun], start: u32, shift: u32) -> (Vec<Extent>, Vec<u64>) {
        let records: Vec<_> = runs.iter().map(|r| extent_run(r.logical, r.phys, r.len, r.unwritten)).collect();
        let mut freed = Vec::new();
        let end = u64::from(start) + u64::from(shift);
        let kept = crate::extent_rw::punch::Change::Punch { first: u64::from(start), end }
            .leaf(&records, &mut freed).unwrap();
        let kept: Vec<_> = kept.iter().map(PhysRun::of).collect();
        (shift_window(&kept, end..1u64 << 32, -i64::from(shift)).unwrap(), freed)
    }

    #[test]
    fn restart_does_not_move_neighbors_twice() {
        let runs = [run(0, 100, 2), run(4, 200, 2), run(12, 300, 2)];
        let right = shift_window(&runs, 4..6, 2).unwrap();
        assert_eq!(shape(&right), std::vec![(0, 100, 2, false), (6, 200, 2, false), (12, 300, 2, false)]);
        let left = shift_window(&runs, 4..6, -2).unwrap();
        assert_eq!(shape(&left), std::vec![(0, 100, 2, false), (2, 200, 2, false), (12, 300, 2, false)]);
    }

    #[test]
    fn collapse_pulls_the_tail_down_and_frees_the_middle() {
        let runs = [run(0, 100, BLOCKS_PER_RUN), run(8, 200, BLOCKS_PER_RUN)];
        let (out, freed) = plan_collapse(&runs, BLOCKS_PER_RUN, BLOCKS_PER_RUN);
        assert_eq!(shape(&out), std::vec![(0, 100, 4, false), (4, 200, 4, false)]);
        assert!(freed.is_empty(), "the removed range was a hole, so nothing is freed");
    }

    #[test]
    fn collapse_frees_exactly_the_blocks_inside_the_range() {
        let runs = [run(0, 100, 12)];
        let (out, freed) = plan_collapse(&runs, 4, 4);
        assert_eq!(freed, std::vec![104, 105, 106, 107]);
        // The two surviving halves are physically discontiguous (104..107 went
        // away) so they stay two extents even though they are logically joined.
        assert_eq!(shape(&out), std::vec![(0, 100, 4, false), (4, 108, 4, false)]);
    }

    #[test]
    fn collapse_rejoins_runs_that_meet_physically_after_the_shift() {
        // A hole at logical 4..8 with the two data runs already physically
        // contiguous: removing the hole makes them one extent.
        let runs = [run(0, 100, 4), run(8, 104, 4)];
        let (out, freed) = plan_collapse(&runs, 4, 4);
        assert!(freed.is_empty());
        assert_eq!(shape(&out), std::vec![(0, 100, 8, false)]);
    }

    #[test]
    fn collapse_splits_a_run_straddling_both_edges() {
        let runs = [run(0, 100, 16)];
        let (out, freed) = plan_collapse(&runs, 4, 8);
        assert_eq!(freed, std::vec![104, 105, 106, 107, 108, 109, 110, 111]);
        assert_eq!(shape(&out), std::vec![(0, 100, 4, false), (4, 112, 4, false)]);
    }

    #[test]
    fn collapse_keeps_writtenness_distinct_across_the_seam() {
        let mut tail = run(8, 104, 4);
        tail.unwritten = true;
        let runs = [run(0, 100, 4), tail];
        let (out, _) = plan_collapse(&runs, 4, 4);
        assert_eq!(shape(&out), std::vec![(0, 100, 4, false), (4, 104, 4, true)],
            "an unwritten run never fuses into a written one");
    }

    #[test]
    fn insert_pushes_the_tail_up_without_touching_physical_blocks() {
        let runs = [run(0, 100, 4), run(4, 104, 4)];
        let out = plan_insert(&runs, 4, 2).unwrap();
        assert_eq!(shape(&out), std::vec![(0, 100, 4, false), (6, 104, 4, false)]);
    }

    #[test]
    fn insert_splits_the_run_containing_the_offset() {
        let runs = [run(0, 100, 8)];
        let out = plan_insert(&runs, 4, 4).unwrap();
        assert_eq!(shape(&out), std::vec![(0, 100, 4, false), (8, 104, 4, false)]);
    }

    #[test]
    fn insert_at_a_run_boundary_moves_the_whole_run() {
        let runs = [run(0, 100, 4), run(4, 200, 4)];
        let out = plan_insert(&runs, 4, 4).unwrap();
        assert_eq!(shape(&out), std::vec![(0, 100, 4, false), (8, 200, 4, false)]);
    }

    #[test]
    fn insert_before_every_run_moves_them_all() {
        let runs = [run(2, 100, 4)];
        let out = plan_insert(&runs, 0, 8).unwrap();
        assert_eq!(shape(&out), std::vec![(10, 100, 4, false)]);
    }

    #[test]
    fn insert_past_the_logical_block_ceiling_is_rejected() {
        let runs = [run(u32::MAX - 8, 100, 4)];
        assert!(plan_insert(&runs, 0, 16).is_err(),
            "a shifted run must stay inside the 32-bit ee_block space");
    }

    #[test]
    fn a_shift_of_zero_blocks_is_the_identity() {
        let runs = [run(0, 100, 4), run(9, 200, 3)];
        let (collapsed, freed) = plan_collapse(&runs, 4, 0);
        assert_eq!(shape(&collapsed), std::vec![(0, 100, 4, false), (9, 200, 3, false)]);
        assert!(freed.is_empty());
        let inserted = plan_insert(&runs, 4, 0).unwrap();
        assert_eq!(shape(&inserted), std::vec![(0, 100, 4, false), (9, 200, 3, false)]);
    }
    #[test]
    fn unwritten_coalescing_preserves_the_extent_length_limit() {
        let runs = [PhysRun { logical: 0, phys: 100, len: 32760, unwritten: true },
            PhysRun { logical: 32760, phys: 32860, len: 8, unwritten: true }];
        let out = plan_insert(&runs, 40000, 1).unwrap();
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].real_len(), 32760);
        assert_eq!(out[1].real_len(), 8);
    }

}
