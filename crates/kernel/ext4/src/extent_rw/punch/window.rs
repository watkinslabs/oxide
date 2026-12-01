//! Price and publish one logical window of one extent leaf per handle.
use core::ops::Range;
use crate::{inode::{self, Inode}, mount::{budgets::CreditPlan, JournalCredits}, Mount, MountError};
use super::Change;
use crate::extent_rw::meta::InodeMetaUpdate;

pub(in crate::extent_rw) struct LeafEdit {
    pub keys: Range<u64>,
    pub credits: JournalCredits,
}

impl Mount {
    fn removal_window(&self, raw: &Inode, keys: Range<u64>) -> Result<Option<Range<u64>>, MountError> {
        if raw.i_flags & inode::EXT4_EXTENTS_FL != 0 { self.extent_leaf_window(raw, keys, true) }
        else { self.legacy_leaf_window(raw, &keys) }
    }

    /// Direction protects the original keys that have yet to move. Returning
    /// the source window lets the caller advance even if the leaf disappears.
    /// # C: O(path depth + leaf entries + blocks retired in the window)
    pub(in crate::extent_rw) fn next_leaf_edit(&self, raw: &Inode, remaining: Range<u64>, delta: i64)
        -> Result<Option<LeafEdit>, MountError>
    {
        if raw.i_flags & inode::EXT4_EXTENTS_FL == 0 {
            if remaining.is_empty() { return Ok(None); }
            // Price a small sparse inode by physical ownership. A handful of
            // pointers spread across all three levels fits one publication and
            // should not require a separate transaction per populated table.
            let units = raw.i_blocks.div_ceil(u64::from(self.sb.sectors_per_block()));
            if units <= u64::from(self.sb.block_size / 4) {
                let credits = if self.has_data_journal() { self.legacy_window_credits(raw.ino, remaining.clone())? }
                    else { JournalCredits::ZERO };
                if self.journal_request_fits(credits)? { return Ok(Some(LeafEdit { keys: remaining, credits })); }
            }
            let Some(mut keys) = self.legacy_leaf_window(raw, &remaining)? else { return Ok(None); };
            loop {
                let credits = self.legacy_window_credits(raw.ino, keys.clone())?;
                if self.journal_request_fits(credits)? { return Ok(Some(LeafEdit { keys, credits })); }
                if keys.end - keys.start <= 1 { return Err(MountError::NoSpace); }
                keys.start += (keys.end - keys.start) / 2;
            }
        }
        let Some(mut keys) = self.extent_leaf_window(raw, remaining, delta >= 0)? else { return Ok(None); };
        let header = inode::parse_extent_header(&raw.i_block)?;
        let leaf = self.leaf_extents_for_insert(&raw.i_block, &header, keys.start as u32)?;
        if delta == 0 {
            // Bound the temporary retirement vector to one bitmap's worth even
            // on unjournaled mounts. The high endpoint is an occupied block.
            keys.start = keys.start.max(keys.end.saturating_sub(u64::from(self.sb.blocks_per_group)));
        }
        loop {
            let change = if delta == 0 { Change::Punch { first: keys.start, end: keys.end } }
                else { Change::Shift { first: keys.start, end: keys.end, delta } };
            let mut retired = alloc::vec::Vec::new();
            let result = change.leaf(&leaf, &mut retired)?;
            let depth = usize::from(header.depth);
            // A split can propagate through each level and promote the root.
            // Root contraction can additionally retire the remaining singleton
            // path after the edited branch disappears.
            let split = if result.len() > leaf.len() { depth + 1 } else { 0 };
            let detached = depth * 2;
            let mut plan = CreditPlan::new(self);
            plan.add_inode(raw.ino)?;
            plan.add_unknown_metadata(depth + split)?;
            self.plan_free_blocks(&mut plan, &retired, &[])?;
            plan.add_unknown_allocation_groups((split + detached).min(self.sb.group_count() as usize))?;
            plan.add_revokes(split + detached)?;
            if !retired.is_empty() || split + detached != 0 { self.plan_inode_quota(&mut plan, raw.ino)?; }
            let credits = plan.finish()?;
            if self.journal_request_fits(credits)? { return Ok(Some(LeafEdit { keys, credits })); }
            if delta != 0 || keys.end - keys.start <= 1 { return Err(MountError::NoSpace); }
            keys.start += (keys.end - keys.start) / 2;
        }
    }

    /// Retire only the saved suffix; no closure is replayed across handles.
    /// A single-window shrink also publishes its EOF atomically with the free.
    /// # C: O(affected extent nodes and allocated blocks)
    pub(in crate::extent_rw) fn retire_extent_windows(&self, ino: u32, mut remaining: Range<u64>,
        size: Option<u64>, meta: Option<InodeMetaUpdate>, account_quota: bool, published: &mut Option<u64>, retired_from: &mut Option<u64>) -> Result<u64, MountError>
    {
        let mut raw = self.read_inode(ino)?;
        let mut step = self.next_leaf_edit(&raw, remaining.clone(), 0)?;
        let multi = if let Some(edit) = &step {
            size.is_some() && edit.keys.start > remaining.start && self.removal_window(&raw, remaining.start..edit.keys.start)?.is_some()
        } else { false };
        if multi {
            let offset = self.inode_byte_offset(ino)?;
            let size = size.ok_or(MountError::BadBlock)?;
            // Recovery truncates a linked orphan to its durable EOF; unlinked
            // files already have the lifetime record owned by unlink/eviction.
            self.orphan_add_with_metadata(ino, &[(offset, self.sb.inode_size as usize)], |_, bytes| {
                #[cfg(not(target_os = "oxide-kernel"))]
                self.check_inode_write_for_tests(ino)?;
                bytes[0x04..0x08].copy_from_slice(&(size as u32).to_le_bytes());
                bytes[0x6c..0x70].copy_from_slice(&((size >> 32) as u32).to_le_bytes());
                if let Some(meta) = meta { self.stamp_inode_meta_fields(bytes, meta); }
                crate::csum::stamp_inode_csum(&self.sb, ino, bytes);
                Ok(())
            })?;
            *published = Some(raw.i_blocks);
            self.mark_inode_dirty(ino, true);
        }
        if step.is_none() {
            let Some(size) = size else { return Ok(raw.i_blocks); };
            let sectors = self.set_inode_size_with_meta_count(ino, size, meta)?;
            *published = Some(sectors);
            self.orphan_del_if_linked(ino)?;
            return Ok(sectors);
        }
        let mut sectors = raw.i_blocks;
        while let Some(edit) = step {
            let scope = self.begin_journal(edit.credits)?;
            let first = edit.keys.start;
            let stamp = if multi { None } else { meta };
            let result = if raw.i_flags & inode::EXT4_EXTENTS_FL == 0 {
                self.remove_legacy_range(&raw, edit.keys, size.unwrap_or(raw.size), stamp, account_quota)
                    .map(|after| (raw.i_blocks, after))
            } else {
                self.mutate_extent_range(ino, Change::Punch { first, end: edit.keys.end },
                    size.filter(|_| !multi), stamp, account_quota)
            };
            if let Ok((_, after)) = result {
                *retired_from = Some(first);
                if size.is_some() { *published = Some(after); }
            }
            sectors = scope.finish(result)?.1;
            remaining.end = first;
            if remaining.is_empty() { break; }
            raw = self.read_inode(ino)?;
            step = self.next_leaf_edit(&raw, remaining.clone(), 0)?;
        }
        if size.is_some() { self.orphan_del_if_linked(ino)?; }
        Ok(sectors)
    }
}
