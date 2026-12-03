use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use crate::mount::{Mount, MountError};
#[cfg(target_os = "oxide-kernel")]
use crate::mount::WritebackState;
use crate::superblock::{SB_OFF_KBYTES_WRITTEN, SB_OFF_WTIME, SB_OFF_WTIME_HI, SUPERBLOCK_LEN};

const DEFAULT_UPDATE_SEC: u32 = 3_600;
const DEFAULT_UPDATE_KB: u32 = 16_384;
const SECTOR_SHIFT_TO_KB: u32 = 1;

pub(crate) struct SuperblockUpdate {
    sec: AtomicU32,
    kb: AtomicU32,
    write_start: AtomicU64,
    pending: AtomicBool,
}

impl SuperblockUpdate {
    pub(crate) fn new() -> Self {
        Self { sec: AtomicU32::new(DEFAULT_UPDATE_SEC), kb: AtomicU32::new(DEFAULT_UPDATE_KB),
            write_start: AtomicU64::new(0), pending: AtomicBool::new(false) }
    }
}

fn due(now: u64, last: u64, lifetime_kb: u64, persisted_kb: u64,
    update_sec: u32, update_kb: u32) -> bool
{
    now.saturating_sub(last) >= u64::from(update_sec)
        && lifetime_kb.saturating_sub(persisted_kb) > u64::from(update_kb)
}

pub(crate) fn session_kbytes(now_sectors: u64, start_sectors: u64) -> u64 {
    now_sectors.saturating_sub(start_sectors) >> SECTOR_SHIFT_TO_KB
}

pub(crate) fn lifetime_kbytes(persisted_kb: u64, session_kb: u64) -> u64 {
    persisted_kb.saturating_add(session_kb)
}

#[cfg(target_os = "oxide-kernel")]
struct UpdateJob { mount: alloc::sync::Weak<Mount> }

#[cfg(target_os = "oxide-kernel")]
impl UpdateJob {
    fn new(mount: &Mount) -> Option<Self> {
        let owner = mount.self_ref.lock();
        if owner.strong_count() == 0 { return None; }
        Some(Self { mount: owner.clone() })
    }

    fn run(self) {
        let Some(mount) = self.mount.upgrade() else { return };
        // SAFETY: filesystem work executes in sleepable workqueue context.
        let active = unsafe { mount.background_active.lock() };
        if *active == WritebackState::Writable { let _ = mount.flush_superblock_update_active(); }
    }
}

#[cfg(target_os = "oxide-kernel")]
fn run_update(raw: usize) {
    // SAFETY: an accepted work item owns the allocation until this callback.
    let job = unsafe { alloc::boxed::Box::from_raw(raw as *mut UpdateJob) };
    job.run();
}

impl Mount {
    /// Capture the disk write-counter baseline once the mounted device is registered. # C: O(1)
    pub(crate) fn install_write_start(&self, sectors: u64) {
        self.sb_update.write_start.store(sectors, Ordering::Release);
    }

    /// Kilobytes written through the registered disk since this mount began. # C: O(N disks)
    pub(crate) fn session_kbytes(&self) -> u64 {
        session_kbytes(crate::sysfs::disk::sectors_written(self),
            self.sb_update.write_start.load(Ordering::Acquire))
    }

    /// Whole-filesystem lifetime write count including this mount. # C: O(N disks)
    pub(crate) fn lifetime_kbytes(&self) -> u64 {
        lifetime_kbytes(self.sb.kbytes_written, self.session_kbytes())
    }

    /// Seconds between eligible periodic superblock accounting updates. # C: O(1)
    pub fn sb_update_sec(&self) -> u32 { self.sb_update.sec.load(Ordering::Relaxed) }

    /// Replace the live periodic superblock time threshold. # C: O(1)
    pub fn set_sb_update_sec(&self, value: u32) { self.sb_update.sec.store(value, Ordering::Relaxed); }

    /// Kilobytes required between periodic superblock accounting updates. # C: O(1)
    pub fn sb_update_kb(&self) -> u32 { self.sb_update.kb.load(Ordering::Relaxed) }

    /// Replace the live periodic superblock write threshold. # C: O(1)
    pub fn set_sb_update_kb(&self, value: u32) { self.sb_update.kb.store(value, Ordering::Relaxed); }

    pub(crate) fn maybe_queue_superblock_update(&self) {
        if !self.has_data_journal() || self.dev.is_read_only() { return; }
        let now = self.current_time().sec.max(0) as u64;
        let lifetime = self.lifetime_kbytes();
        self.maybe_queue_superblock_update_at(now, lifetime);
    }

    fn maybe_queue_superblock_update_at(&self, now: u64, lifetime_kb: u64) {
        let Ok(sb) = self.read_meta_byte_range(self.superblock_offset(), SUPERBLOCK_LEN) else { return };
        let last = u64::from(u32::from_le_bytes(sb[SB_OFF_WTIME..SB_OFF_WTIME + 4].try_into().unwrap()))
            | u64::from(sb[SB_OFF_WTIME_HI]) << 32;
        let persisted = u64::from_le_bytes(sb[SB_OFF_KBYTES_WRITTEN..SB_OFF_KBYTES_WRITTEN + 8].try_into().unwrap());
        if !due(now, last, lifetime_kb, persisted, self.sb_update_sec(), self.sb_update_kb())
            || self.sb_update.pending.swap(true, Ordering::AcqRel) { return; }
        #[cfg(target_os = "oxide-kernel")]
        if let Some(job) = UpdateJob::new(self) {
            let raw = alloc::boxed::Box::into_raw(alloc::boxed::Box::new(job));
            if sched::live::workqueue::queue_work(run_update, raw as usize) { return; }
            // SAFETY: queue_work refused this job, so the producer still owns it.
            drop(unsafe { alloc::boxed::Box::from_raw(raw) });
        }
    }

    #[cfg(test)]
    pub(crate) fn superblock_update_due_for_tests(&self, now: u64, last: u64,
        lifetime_kb: u64, persisted_kb: u64) -> bool
    {
        due(now, last, lifetime_kb, persisted_kb, self.sb_update_sec(), self.sb_update_kb())
    }

    #[cfg(test)]
    pub(crate) fn superblock_update_pending_for_tests(&self) -> bool {
        self.sb_update.pending.load(Ordering::Acquire)
    }

    /// Persist a queued accounting update while the background lifetime lock is held. # C: O(SB transaction)
    pub(crate) fn flush_superblock_update_active(&self) -> Result<(), MountError> {
        if !self.sb_update.pending.swap(false, Ordering::AcqRel) { return Ok(()); }
        if self.dev.is_read_only() { return Ok(()); }
        let now = (self.current_time().sec.max(0) as u64).min((1u64 << 40) - 1);
        let lifetime = self.lifetime_kbytes();
        self.run_journaled(crate::JournalCredits::new(1, 0), |mount| {
            let offset = mount.superblock_offset();
            let mut sb = mount.read_meta_byte_range(offset, SUPERBLOCK_LEN)?;
            sb[SB_OFF_WTIME..SB_OFF_WTIME + 4].copy_from_slice(&(now as u32).to_le_bytes());
            sb[SB_OFF_WTIME_HI] = (now >> 32) as u8;
            sb[SB_OFF_KBYTES_WRITTEN..SB_OFF_KBYTES_WRITTEN + 8].copy_from_slice(&lifetime.to_le_bytes());
            crate::csum::stamp_superblock_csum(&mount.sb, &mut sb);
            mount.metadata_write(offset, &sb)
        })
    }
}

#[cfg(test)]
mod tests {
    use alloc::sync::Arc;
    use alloc::vec::Vec;
    use block::{BlockDevice, BlockOp, BlockRequest, MemDisk};
    use sync::TaskList;

    use super::{due, SB_OFF_KBYTES_WRITTEN, SUPERBLOCK_LEN};

    const IMAGE: &[u8] = include_bytes!("../../tests/mini-j.img");
    const SECTOR: u32 = 512;

    #[test]
    fn both_thresholds_are_strict_at_the_write_boundary() {
        assert!(!due(4_599, 1_000, 30_000, 10_000, 3_600, 16_384));
        assert!(!due(4_600, 1_000, 26_384, 10_000, 3_600, 16_384));
        assert!(due(4_600, 1_000, 26_385, 10_000, 3_600, 16_384));
    }

    #[test]
    fn committed_metadata_queues_and_persists_lifetime_accounting() {
        let cap = IMAGE.len() as u64 / u64::from(SECTOR);
        let inner: Arc<MemDisk<TaskList>> = MemDisk::new(SECTOR, cap);
        let mut seed = BlockRequest { op: BlockOp::Write, start_block: 0, len_blocks: cap as u32,
            buffer: Vec::from(IMAGE), ..Default::default() };
        inner.submit_sync(&mut seed).unwrap();
        let idx = block::registry::register("ext4-sb-update-test", inner);
        assert_ne!(idx, 0);
        let disk = block::registry::by_name("ext4-sb-update-test").unwrap();
        let st = crate::rootfs::RootfsState::open(disk.dev.clone()).unwrap();
        st.mount.set_sb_update_sec(0);
        st.mount.set_sb_update_kb(0);

        let mut counted = BlockRequest { op: BlockOp::Write, start_block: 0, len_blocks: 2,
            buffer: Vec::from(&IMAGE[..2 * SECTOR as usize]), ..Default::default() };
        disk.dev.submit_sync(&mut counted).unwrap();
        let label = st.mount.sb.volume_name;
        st.mount.persist_fs_label(&label).unwrap();
        assert!(st.mount.superblock_update_pending_for_tests(),
                "journal completion must request the deferred superblock transaction");

        st.mount.flush_superblock_update_active().unwrap();
        let sb = st.mount.read_meta_byte_range(st.mount.superblock_offset(), SUPERBLOCK_LEN).unwrap();
        let persisted = u64::from_le_bytes(
            sb[SB_OFF_KBYTES_WRITTEN..SB_OFF_KBYTES_WRITTEN + 8].try_into().unwrap());
        assert!(persisted >= st.mount.sb.kbytes_written + 1);
    }
}
