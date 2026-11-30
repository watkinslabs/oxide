use alloc::vec::Vec;
use core::cell::Cell;
use crate::{Mount, MountError};
use crate::mount::{PreparedDirEdits, PreparedDirInsert};
use crate::ialloc::UnlinkOutcome;

pub(super) struct InodeChange {
    ino: u32,
    delta: i32,
    clear: bool,
    mtime: bool,
}

/// The rename owner plans field changes; inode encoding and arithmetic remain
/// with the shared current-slot mutation owner. # C: O(touched inodes)
pub(super) fn change(changes: &mut Vec<InodeChange>, ino: u32, delta: i32, clear: bool, mtime: bool) {
    if let Some(existing) = changes.iter_mut().find(|entry| entry.ino == ino) {
        existing.delta += delta;
        existing.clear |= clear;
        existing.mtime |= mtime;
    } else { changes.push(InodeChange { ino, delta, clear, mtime }); }
}

/// One publication owns namespace names, inode fields and any recovery record.
/// No operation success is visible before every range has been prepared.
/// # C: O(touched metadata blocks + orphan lookup)
pub(super) fn publish(mount: &Mount, insertion: Option<&PreparedDirInsert<'_, '_>>,
    entries: &PreparedDirEdits<'_, '_>, changes: &[InodeChange], victim: Option<(u32, u32)>,
    now: vfs::Timespec64) -> Result<Option<UnlinkOutcome>, MountError>
{
    let mut ranges = Vec::new();
    if let Some(insert) = insertion { ranges.extend_from_slice(insert.ranges()); }
    let insert_count = ranges.len();
    ranges.extend_from_slice(entries.ranges());
    let directory_count = ranges.len();
    for change in changes { ranges.push((mount.inode_byte_offset(change.ino)?, mount.sb.inode_size as usize)); }
    let victim_links = Cell::new(0u16);
    let modify = |index: usize, bytes: &mut [u8]| {
        if index < insert_count { return insertion.unwrap().apply(index, bytes); }
        if index < directory_count { return entries.apply(index - insert_count, bytes); }
        let change = &changes[index - directory_count];
        let delta = if change.clear { -i32::from(u16::from_le_bytes(bytes[0x1a..0x1c].try_into().unwrap())) }
            else { change.delta };
        let links = mount.modify_inode_nlink_times(change.ino, bytes, delta, Some(now), change.mtime.then_some(now))?;
        if victim.is_some_and(|(ino, _)| ino == change.ino) { victim_links.set(links); }
        Ok(())
    };
    if let Some((ino, _)) = victim {
        mount.orphan_add_with_metadata_if(ino, &ranges, modify, || victim_links.get() == 0)?;
    } else { mount.metadata_modify_ranges(&ranges, modify)?; }
    for change in changes { mount.mark_inode_dirty(change.ino, false); }
    Ok(victim.map(|(ino, parent)| UnlinkOutcome { parent, ino, links: victim_links.get(), ctime: now }))
}
