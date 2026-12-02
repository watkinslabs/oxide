//! `FS_IOC_GETFSMAP` over the canonical ext4 geometry and allocation owners.

use alloc::vec::Vec;
use vfs::file_ops::{FsmapKey, FsmapRecord, FsmapRequest, FsmapSummary,
    FMH_OF_DEV_T, FMR_OF_SPECIAL_OWNER};
use vfs::{KResult, VfsError};

use crate::mount::{JournalBacking, Mount};

const OWN_FREE: u64 = 1;
const OWN_UNKNOWN: u64 = 2;
const OWN_FS: u64 = owner(b'X', 1);
const OWN_LOG: u64 = owner(b'X', 2);
const OWN_INODES: u64 = owner(b'X', 5);
const OWN_GDT: u64 = owner(b'f', 1);
const OWN_RESV_GDT: u64 = owner(b'f', 2);
const OWN_BLKBM: u64 = owner(b'f', 3);
const OWN_INOBM: u64 = owner(b'f', 4);

const fn owner(kind: u8, code: u32) -> u64 { ((kind as u64) << 32) | code as u64 }

#[derive(Clone, Copy)]
struct Raw { physical: u64, length: u64, owner: u64 }

impl Raw {
    fn end(self) -> u64 { self.physical.saturating_add(self.length) }
}
struct Output<'a> {
    block_size: u64,
    count: u32,
    entries: u32,
    next: u64,
    low: u64,
    device: u32,
    complete: bool,
    emit: &'a mut dyn FnMut(FsmapRecord) -> KResult<bool>,
}

impl Output<'_> {
    fn one(&mut self, raw: Raw) -> KResult<bool> {
        if raw.end() <= self.low {
            self.next = self.next.max(raw.end());
            return Ok(true);
        }
        if raw.physical > self.next {
            if !self.output(Raw { physical: self.next,
                length: raw.physical - self.next, owner: OWN_UNKNOWN })? { return Ok(false); }
        }
        self.output(raw)
    }

    fn finish(&mut self, end: u64) -> KResult<bool> {
        if end > self.next {
            return self.output(Raw { physical: self.next, length: end - self.next,
                owner: OWN_UNKNOWN });
        }
        Ok(true)
    }

    fn output(&mut self, raw: Raw) -> KResult<bool> {
        if self.count == 0 {
            if self.entries == u32::MAX { self.complete = false; return Ok(false); }
            self.entries += 1;
            self.next = self.next.max(raw.end());
            return Ok(true);
        }
        if self.entries >= self.count { self.complete = false; return Ok(false); }
        let physical = raw.physical.checked_mul(self.block_size).ok_or(VfsError::Eoverflow)?;
        let length = raw.length.checked_mul(self.block_size).ok_or(VfsError::Eoverflow)?;
        let keep = (self.emit)(FsmapRecord { device: self.device,
            flags: FMR_OF_SPECIAL_OWNER, physical, owner: raw.owner,
            offset: 0, length })?;
        self.entries += 1;
        self.next = self.next.max(raw.end());
        if !keep { self.complete = false; }
        Ok(keep)
    }
}

#[derive(Clone, Copy)]
enum Device { Data(u32), Log(u32, u64, u64) }
impl Device { fn number(&self) -> u32 { match *self { Self::Data(d) | Self::Log(d, ..) => d } } }

/// Run one ext4 reverse-map query through this open description. # C: O(groups + bitmap bits)
pub(crate) fn getfsmap(file: &vfs::File, request: &FsmapRequest,
    emit: &mut dyn FnMut(FsmapRecord) -> KResult<bool>) -> KResult<FsmapSummary>
{
    let (st, _) = super::ext4_state_of(file.inode()).ok_or(VfsError::Enotty)?;
    let sb = file.inode().i_sb().ok_or(VfsError::Eio)?;
    let data_dev = vfs::new_encode_dev(sb.s_dev as u32);
    getfsmap_mount(&st.mount, data_dev, request, emit)
}

/// Filesystem backend after the open-file boundary resolves the owning mount.
/// # C: O(groups + bitmap bits)
pub(crate) fn getfsmap_mount(mount: &Mount, data_dev: u32, request: &FsmapRequest,
    emit: &mut dyn FnMut(FsmapRecord) -> KResult<bool>) -> KResult<FsmapSummary>
{
    if request.iflags != 0 { return Err(VfsError::Einval); }
    let log = match &mount.journal_backing {
        JournalBacking::External { claim, start, len } => Some((claim.dev_t(), *start, *len)),
        _ => None,
    };
    if !valid_device(request.low.device, data_dev, log.map(|v| v.0))
        || !valid_device(request.high.device, data_dev, log.map(|v| v.0))
    { return Err(VfsError::Einval); }
    let bs = u64::from(mount.sb.block_size);
    let mut low = request.low;
    // Linux converts each byte field to filesystem blocks before advancing
    // the continuation key; do not combine the byte fields before rounding.
    low.physical = (low.physical / bs).checked_add(low.length / bs)
        .ok_or(VfsError::Einval)?;
    low.owner = 0;
    low.length = 0;
    let mut high = request.high;
    high.physical /= bs;
    high.length /= bs;
    if !key_before(low, high) { return Err(VfsError::Einval); }

    let mut devices = Vec::with_capacity(2);
    devices.push(Device::Data(data_dev));
    if let Some((dev, start, len)) = log { devices.push(Device::Log(dev, start, len)); }
    devices.sort_unstable_by_key(Device::number);
    let mut entries = 0u32;
    let mut complete = true;
    let mut next = low.physical;
    for device in devices {
        let number = device.number();
        if request.low.device > number { continue; }
        if request.high.device < number { break; }
        let dev_low = if number > request.low.device { 0 } else { low.physical };
        let dev_high = if number == request.high.device {
            high.physical
        } else { u64::MAX };
        let mut out = Output { block_size: bs, count: request.count, entries,
            next, low: dev_low, device: number, complete: true, emit };
        let keep = match device {
            Device::Data(_) => data_map(mount, dev_low, dev_high, &mut out)?,
            Device::Log(_, start, len) => {
                if dev_low == 0 { out.one(Raw { physical: start, length: len, owner: OWN_LOG })? }
                else { true }
            }
        };
        entries = out.entries;
        complete &= out.complete;
        if !keep { break; }
        next = 0;
    }
    Ok(FsmapSummary { entries, oflags: FMH_OF_DEV_T, complete })
}

fn valid_device(device: u32, data: u32, log: Option<u32>) -> bool {
    device == 0 || device == u32::MAX || device == data || log == Some(device)
}

fn key_before(low: FsmapKey, high: FsmapKey) -> bool {
    (low.device, low.physical, low.owner) < (high.device, high.physical, high.owner)
}

fn data_map(mount: &Mount, low: u64, high: u64, out: &mut Output<'_>) -> KResult<bool> {
    let first = u64::from(mount.sb.first_data_block);
    let blocks = mount.sb.blocks_count();
    if blocks == 0 || low >= blocks { return Ok(true); }
    let scan_low = low.max(first);
    let scan_high = high.min(blocks - 1);
    if scan_high < scan_low { return Ok(true); }
    let metadata = fixed_metadata(mount)?;
    let mut meta = 0usize;
    while meta < metadata.len() && metadata[meta].end() <= scan_low { meta += 1; }
    let mut pending: Option<Raw> = None;
    let first_group = group_for(mount, scan_low);
    let last_group = group_for(mount, scan_high);
    for group in first_group..=last_group {
        let bitmap = mount.allocation_bitmap_snapshot(group)
            .map_err(crate::mount::errors::vfs_errno)?;
        let group_first = crate::balloc::group_first_block(&mount.sb, group);
        let clusters = mount.sb.clusters_in_group(group);
        let ratio = u64::from(mount.sb.cluster_ratio);
        let group_last = (group_first + u64::from(mount.sb.blocks_per_group))
            .min(mount.sb.blocks_count()) - 1;
        // mballoc queries cluster keys: include the cluster containing each
        // byte-derived endpoint, but never scan unrelated earlier/later bits.
        let mut bit = ((scan_low.max(group_first) - group_first) / ratio) as u32;
        let stop = (((scan_high.min(group_last) - group_first) / ratio) as u32 + 1)
            .min(clusters);
        while bit < stop {
            if bitmap_bit(&bitmap, bit)? { bit += 1; continue; }
            let start = bit;
            while bit < stop && !bitmap_bit(&bitmap, bit)? { bit += 1; }
            let physical = group_first + u64::from(start) * ratio;
            let end = (group_first + u64::from(bit) * ratio)
                .min(mount.sb.blocks_count());
            let free = Raw { physical, length: end - physical, owner: OWN_FREE };
            while meta < metadata.len() && metadata[meta].physical <= free.physical {
                if let Some(raw) = pending.take() { if !out.one(raw)? { return Ok(false); } }
                if !out.one(metadata[meta])? { return Ok(false); }
                meta += 1;
            }
            match pending.as_mut() {
                Some(raw) if raw.end() == free.physical => raw.length += free.length,
                Some(_) => {
                    if !out.one(pending.take().unwrap())? { return Ok(false); }
                    pending = Some(free);
                }
                None => pending = Some(free),
            }
        }
    }
    if let Some(raw) = pending { if !out.one(raw)? { return Ok(false); } }
    while meta < metadata.len() && metadata[meta].physical <= scan_high {
        if !out.one(metadata[meta])? { return Ok(false); }
        meta += 1;
    }
    out.finish(scan_high.saturating_add(1))
}

fn bitmap_bit(bitmap: &[u8], bit: u32) -> KResult<bool> {
    let byte = bitmap.get(bit as usize >> 3).ok_or(VfsError::Eio)?;
    Ok(byte & (1 << (bit & 7)) != 0)
}

fn group_for(mount: &Mount, block: u64) -> u32 {
    block.saturating_sub(u64::from(mount.sb.first_data_block))
        .checked_div(u64::from(mount.sb.blocks_per_group)).unwrap_or(0) as u32
}

fn fixed_metadata(mount: &Mount) -> KResult<Vec<Raw>> {
    let mut records = Vec::new();
    let sb = &mount.sb;
    let table = (u64::from(sb.inodes_per_group) * u64::from(sb.inode_size))
        .div_ceil(u64::from(sb.block_size));
    for group in 0..sb.group_count() {
        let first = crate::balloc::group_first_block(sb, group);
        let metagroup = group / (sb.block_size / u32::from(sb.desc_size));
        if sb.group_has_super(group) {
            records.push(Raw { physical: first, length: 1, owner: OWN_FS });
        }
        let gdt = group_gdt_blocks(sb, group);
        if gdt != 0 {
            let start = first + u64::from(sb.group_has_super(group));
            records.push(Raw { physical: start, length: u64::from(gdt), owner: OWN_GDT });
            if sb.feature_incompat & crate::superblock::INCOMPAT_META_BG == 0
                || metagroup < sb.first_meta_bg
            {
                let reserved = u64::from(sb.reserved_gdt_blocks);
                if reserved != 0 {
                    records.push(Raw { physical: start + u64::from(gdt),
                        length: reserved, owner: OWN_RESV_GDT });
                }
            }
        }
        let gd = mount.group_desc(group).map_err(crate::mount::errors::vfs_errno)?;
        records.push(Raw { physical: gd.block_bitmap, length: 1, owner: OWN_BLKBM });
        records.push(Raw { physical: gd.inode_bitmap, length: 1, owner: OWN_INOBM });
        records.push(Raw { physical: gd.inode_table, length: table, owner: OWN_INODES });
    }
    records.sort_unstable_by_key(|record| record.physical);
    let mut merged: Vec<Raw> = Vec::with_capacity(records.len());
    for record in records {
        if let Some(last) = merged.last_mut() {
            if last.owner == record.owner && last.end() == record.physical {
                last.length = last.length.saturating_add(record.length);
                continue;
            }
        }
        merged.push(record);
    }
    Ok(merged)
}

fn group_gdt_blocks(sb: &crate::Superblock, group: u32) -> u32 {
    let per = sb.block_size / u32::from(sb.desc_size);
    if per == 0 { return 0; }
    let metagroup = group / per;
    if sb.feature_incompat & crate::superblock::INCOMPAT_META_BG == 0
        || metagroup < sb.first_meta_bg
    {
        if !sb.group_has_super(group) { return 0; }
        return if sb.feature_incompat & crate::superblock::INCOMPAT_META_BG != 0 {
            sb.first_meta_bg
        } else { sb.group_count().div_ceil(per) };
    }
    let first = metagroup * per;
    u32::from(group == first || group == first + 1 || group == first + per - 1)
}
