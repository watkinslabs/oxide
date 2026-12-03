// Per-superblock multiple-mount protection. One owner retains the verified
// on-disk claim and its updater task from admission through final release.

use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use super::{Mount, MountError};
#[cfg(any(target_os = "oxide-kernel", test))]
use super::{ErrorDisposition, ErrorPhase};

const MAGIC: u32 = 0x004d_4d50;
const SEQ_CLEAN: u32 = 0xff4d_4d50;
const SEQ_FSCK: u32 = 0xe24d_4d50;
const SEQ_MAX: u32 = 0xe24d_4d4f;
const RECORD_LEN: usize = 1024;
const CHECKSUM_OFF: usize = 1020;
const SEQ_OFF: usize = 4;
const TIME_OFF: usize = 8;
const NODENAME_OFF: usize = 16;
const NODENAME_LEN: usize = 64;
#[cfg(any(target_os = "oxide-kernel", test))]
const BDEVNAME_OFF: usize = 80;
#[cfg(any(target_os = "oxide-kernel", test))]
const BDEVNAME_LEN: usize = 32;
const CHECK_INTERVAL_OFF: usize = 112;
const MIN_CHECK_SECS: u32 = 5;
#[cfg(any(target_os = "oxide-kernel", test))]
const MAX_CHECK_SECS: u32 = 300;
const CHECK_MULT: u32 = 2;
const NS_PER_SEC: u64 = 1_000_000_000;

#[derive(Clone, Copy)]
struct MmpConfig {
    enabled: bool,
    block: u64,
    first_data_block: u64,
    blocks_count: u64,
    block_size: u32,
    update_secs: u32,
    metadata_csum: bool,
    csum_seed: u32,
}

/// Verified on-disk claim. Fields advance only after durable publication.
struct MmpState {
    active: bool,
    seq: u32,
    #[cfg_attr(not(any(target_os = "oxide-kernel", test)), allow(dead_code))]
    last_write_ns: u64,
    #[cfg_attr(not(any(target_os = "oxide-kernel", test)), allow(dead_code))]
    next_update_ns: Option<u64>,
    failed: Option<MountError>,
    record: [u8; RECORD_LEN],
}

impl Default for MmpState {
    fn default() -> Self {
        Self { active: false, seq: 0, last_write_ns: 0,
               next_update_ns: None, failed: None, record: [0; RECORD_LEN] }
    }
}

/// Canonical MMP owner for one ext4 superblock.
pub(crate) struct MmpOwner {
    dev: Arc<dyn block::BlockDevice>,
    cfg: MmpConfig,
    state: sched::live::Mutex<MmpState>,
    mount: sync::Spinlock<Weak<Mount>, sync::Superblock>,
    #[cfg_attr(not(any(target_os = "oxide-kernel", test)), allow(dead_code))]
    journal_aborted: Arc<AtomicBool>,
    clean_stop: AtomicBool,
    #[cfg(target_os = "oxide-kernel")]
    task: sync::Spinlock<Option<Arc<sched::Task>>, sync::TaskList>,
}

fn read_u16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes(b[off..off + 2].try_into().unwrap())
}

fn read_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}

fn checksum(seed: u32, record: &[u8]) -> u32 {
    crc::crc32c_update(seed, &record[..CHECKSUM_OFF])
}

fn verify(cfg: MmpConfig, record: &[u8]) -> Result<(), MountError> {
    if record.len() < RECORD_LEN || read_u32(record, 0) != MAGIC {
        return Err(MountError::MmpBadMagic);
    }
    if cfg.metadata_csum && read_u32(record, CHECKSUM_OFF) != checksum(cfg.csum_seed, record) {
        return Err(MountError::MmpBadChecksum);
    }
    Ok(())
}

fn stamp(cfg: MmpConfig, record: &mut [u8]) {
    if cfg.metadata_csum {
        let sum = checksum(cfg.csum_seed, record);
        record[CHECKSUM_OFF..CHECKSUM_OFF + 4].copy_from_slice(&sum.to_le_bytes());
    }
}

fn wait_secs(seconds: u32) -> Result<(), MountError> {
    if seconds == 0 { return Ok(()); }
    #[cfg(not(target_os = "oxide-kernel"))]
    std::thread::sleep(std::time::Duration::from_secs(u64::from(seconds)));
    #[cfg(target_os = "oxide-kernel")]
    {
        let now = timekeeper::monotonic_ns();
        let deadline = now.saturating_add(u64::from(seconds).saturating_mul(NS_PER_SEC));
        let wait = sched::live::WaitList::new();
        // SAFETY: mount admission is sleepable process context under s_umount;
        // no spinlock or MMP mutex is held across this interruptible wait.
        let outcome = unsafe { sched::live::wait_event_interruptible_until(
            &wait, deadline, timekeeper::monotonic_ns, || false) };
        wait_outcome(outcome)?;
    }
    Ok(())
}

#[cfg(any(target_os = "oxide-kernel", test))]
fn wait_outcome(outcome: sched::WaitOutcome) -> Result<(), MountError> {
    if outcome == sched::WaitOutcome::Interrupted { Err(MountError::MountInterrupted) }
    else { Ok(()) }
}

fn new_seq() -> u32 {
    (crng::next_u64() as u32) % SEQ_MAX.saturating_add(1)
}

fn admission_wait(seq: u32, check: u32) -> Result<u32, MountError> {
    if seq == SEQ_FSCK { return Err(MountError::MultipleMount); }
    Ok(if seq == SEQ_CLEAN { 0 } else {
        check.saturating_mul(2).saturating_add(1).min(check.saturating_add(60))
    })
}

impl MmpOwner {
    /// Build the sole claim owner without touching the medium. # C: O(1)
    pub(crate) fn new(dev: Arc<dyn block::BlockDevice>, sb: &crate::Superblock,
        journal_aborted: Arc<AtomicBool>) -> Arc<Self>
    {
        Arc::new(Self {
            dev,
            cfg: MmpConfig {
                enabled: sb.feature_incompat & crate::superblock::INCOMPAT_MMP != 0,
                block: sb.mmp_block,
                first_data_block: u64::from(sb.first_data_block),
                blocks_count: sb.blocks_count(),
                block_size: sb.block_size,
                update_secs: u32::from(sb.mmp_update_interval),
                metadata_csum: sb.has_metadata_csum(),
                csum_seed: sb.metadata_csum_seed(),
            },
            state: sched::live::Mutex::new(MmpState::default()),
            mount: sync::Spinlock::new(Weak::new()),
            journal_aborted,
            clean_stop: AtomicBool::new(false),
            #[cfg(target_os = "oxide-kernel")]
            task: sync::Spinlock::new(None),
        })
    }

    /// Attach filesystem-error reporting after mount allocation. # C: O(1)
    pub(crate) fn install_mount(&self, mount: &Arc<Mount>) {
        *self.mount.lock() = Arc::downgrade(mount);
    }

    fn read_mmp_block(&self) -> Result<Vec<u8>, MountError> {
        if self.cfg.block < self.cfg.first_data_block || self.cfg.block >= self.cfg.blocks_count {
            return Err(MountError::MmpInvalidBlock);
        }
        let bytes = super::read_byte_range_pub(
            &*self.dev, self.cfg.block.saturating_mul(u64::from(self.cfg.block_size)),
            self.cfg.block_size as usize,
        )?;
        verify(self.cfg, &bytes)?;
        Ok(bytes)
    }

    fn write_mmp_block(&self, record: &mut [u8; RECORD_LEN]) -> Result<(), MountError> {
        stamp(self.cfg, record);
        let mut block = super::read_byte_range_pub(
            &*self.dev, self.cfg.block.saturating_mul(u64::from(self.cfg.block_size)),
            self.cfg.block_size as usize,
        )?;
        block[..RECORD_LEN].copy_from_slice(record);
        super::write_durable_block(
            &*self.dev, self.cfg.block.saturating_mul(u64::from(self.cfg.block_size)),
            &block, 0,
        )
    }

    #[cfg(any(target_os = "oxide-kernel", test))]
    fn report(&self, error: MountError, disposition: ErrorDisposition) {
        let mount = { self.mount.lock().upgrade() };
        if let Some(mount) = mount {
            mount.filesystem_error(error, ErrorPhase::Metadata, disposition);
        }
    }

    #[cfg(target_os = "oxide-kernel")]
    fn mark_failed(&self, error: MountError) {
        // SAFETY: process-context updater owns MMP state and holds no spinlock.
        let mut state = unsafe { self.state.lock() };
        state.active = false;
        state.failed = Some(error);
    }

    /// Return the updater's first terminal failure, if any. # C: O(1)
    pub(crate) fn status(&self) -> Result<(), MountError> {
        // SAFETY: mount construction checks from process context with no MMP lock held.
        unsafe { self.state.lock() }.failed.map_or(Ok(()), Err)
    }

    /// Establish this writable mount's MMP claim before journal loading.
    /// # Ctx: process
    /// # Sleeps: yes
    /// # C: two direct reads + one durable write + advertised wait
    pub(crate) fn start(self: &Arc<Self>) -> Result<(), MountError> {
        if !self.cfg.enabled { return Ok(()); }
        // SAFETY: remount admission is process context and holds no MMP lock.
        if unsafe { self.state.lock() }.active { return Ok(()); }
        #[cfg(target_os = "oxide-kernel")]
        let has_task = { self.task.lock().is_some() };
        #[cfg(target_os = "oxide-kernel")]
        if has_task { return self.status().and(Err(MountError::BlockIo)); }
        self.clean_stop.store(false, Ordering::Release);
        let first = self.read_mmp_block()?;
        let mut check = self.cfg.update_secs.max(MIN_CHECK_SECS);
        check = check.max(u32::from(read_u16(&first, CHECK_INTERVAL_OFF)));
        let old_seq = read_u32(&first, SEQ_OFF);
        let wait = admission_wait(old_seq, check)?;
        wait_secs(wait)?;
        let current = if wait == 0 { first } else {
            let current = self.read_mmp_block()?;
            if read_u32(&current, SEQ_OFF) != old_seq { return Err(MountError::MultipleMount); }
            current
        };
        let mut record = [0u8; RECORD_LEN];
        record.copy_from_slice(&current[..RECORD_LEN]);
        let seq = new_seq();
        record[SEQ_OFF..SEQ_OFF + 4].copy_from_slice(&seq.to_le_bytes());
        self.write_mmp_block(&mut record)?;
        wait_secs(wait)?;
        if read_u32(&self.read_mmp_block()?, SEQ_OFF) != seq { return Err(MountError::MultipleMount); }
        let check_secs = self.cfg.update_secs.saturating_mul(CHECK_MULT).max(MIN_CHECK_SECS);
        record[CHECK_INTERVAL_OFF..CHECK_INTERVAL_OFF + 2]
            .copy_from_slice(&(check_secs.min(u32::from(u16::MAX)) as u16).to_le_bytes());
        // SAFETY: mount admission serializes this owner before publication.
        let mut state = unsafe { self.state.lock() };
        *state = MmpState { active: true, seq,
            last_write_ns: timekeeper::monotonic_ns(), next_update_ns: None,
            failed: None, record };
        drop(state);
        self.spawn_worker()
    }

    /// Run one due MMP update from the per-superblock updater.
    /// # Ctx: process
    /// # Sleeps: yes
    /// # C: one durable block write; plus one direct read after delay
    #[cfg(any(target_os = "oxide-kernel", test))]
    pub(crate) fn update(&self, now_ns: u64) {
        if !self.cfg.enabled { return; }
        // SAFETY: per-superblock updater and lifecycle stop serialize here.
        let mut state = unsafe { self.state.lock() };
        if !state.active || state.next_update_ns.is_some_and(|due| now_ns < due) { return; }
        let elapsed_ns = now_ns.saturating_sub(state.last_write_ns);
        let current = match self.read_mmp_block() {
            Ok(record) => record,
            Err(error) => {
                state.active = false;
                state.failed = Some(error);
                self.journal_aborted.store(true, Ordering::Release);
                drop(state);
                let mount = { self.mount.lock().upgrade() };
                if let Some(mount) = mount { mount.warn_mmp_read_failure(); }
                self.report(error, ErrorDisposition::Policy);
                return;
            }
        };
        if read_u32(&current, SEQ_OFF) != state.seq
            || current[NODENAME_OFF..NODENAME_OFF + NODENAME_LEN]
                != state.record[NODENAME_OFF..NODENAME_OFF + NODENAME_LEN]
        {
            state.active = false;
            state.failed = Some(MountError::MultipleMount);
            self.journal_aborted.store(true, Ordering::Release);
            drop(state);
            self.report(MountError::MultipleMount, ErrorDisposition::Abort);
            return;
        }
        let mut seq = state.seq.saturating_add(1);
        if seq > SEQ_MAX { seq = 1; }
        let mut record = state.record;
        record[NODENAME_OFF..NODENAME_OFF + NODENAME_LEN].fill(0);
        record[NODENAME_OFF..NODENAME_OFF + 5].copy_from_slice(b"oxide");
        record[BDEVNAME_OFF..BDEVNAME_OFF + BDEVNAME_LEN].fill(0);
        record[BDEVNAME_OFF..BDEVNAME_OFF + 5].copy_from_slice(b"block");
        record[SEQ_OFF..SEQ_OFF + 4].copy_from_slice(&seq.to_le_bytes());
        record[TIME_OFF..TIME_OFF + 8]
            .copy_from_slice(&(vfs::inode_times::realtime_now_ns() / NS_PER_SEC).to_le_bytes());
        let elapsed_secs = elapsed_ns.div_ceil(NS_PER_SEC).min(u64::from(u32::MAX)) as u32;
        let check_secs = elapsed_secs.saturating_mul(CHECK_MULT)
            .clamp(MIN_CHECK_SECS, MAX_CHECK_SECS);
        record[CHECK_INTERVAL_OFF..CHECK_INTERVAL_OFF + 2]
            .copy_from_slice(&(check_secs as u16).to_le_bytes());
        if let Err(error) = self.write_mmp_block(&mut record) {
            state.next_update_ns = Some(now_ns.saturating_add(
                u64::from(self.cfg.update_secs).saturating_mul(NS_PER_SEC)));
            drop(state);
            self.report(error, ErrorDisposition::Policy);
            return;
        }
        state.seq = seq;
        state.record = record;
        state.last_write_ns = now_ns;
        state.next_update_ns = Some(now_ns.saturating_add(
            u64::from(self.cfg.update_secs).saturating_mul(NS_PER_SEC)));
    }

    fn clean_release(&self) -> Result<(), MountError> {
        // SAFETY: updater is stopped or this is the hosted direct lifecycle.
        let mut state = unsafe { self.state.lock() };
        if !state.active { return Ok(()); }
        let current = match self.read_mmp_block() {
            Ok(record) => record,
            Err(error) => {
                state.active = false;
                state.failed = Some(error);
                drop(state);
                let mount = { self.mount.lock().upgrade() };
                if let Some(mount) = mount { mount.warn_mmp_read_failure(); }
                return Err(error);
            }
        };
        if read_u32(&current, SEQ_OFF) != state.seq
            || current[NODENAME_OFF..NODENAME_OFF + NODENAME_LEN]
                != state.record[NODENAME_OFF..NODENAME_OFF + NODENAME_LEN]
        {
            state.active = false;
            state.failed = Some(MountError::MultipleMount);
            return Err(MountError::MultipleMount);
        }
        let mut record = state.record;
        record[SEQ_OFF..SEQ_OFF + 4].copy_from_slice(&SEQ_CLEAN.to_le_bytes());
        record[TIME_OFF..TIME_OFF + 8]
            .copy_from_slice(&(vfs::inode_times::realtime_now_ns() / NS_PER_SEC).to_le_bytes());
        if let Err(error) = self.write_mmp_block(&mut record) {
            state.active = false;
            state.failed = Some(error);
            return Err(error);
        }
        state.active = false;
        state.record = record;
        state.seq = SEQ_CLEAN;
        Ok(())
    }

    #[cfg(not(target_os = "oxide-kernel"))]
    fn spawn_worker(self: &Arc<Self>) -> Result<(), MountError> { Ok(()) }

    #[cfg(target_os = "oxide-kernel")]
    fn spawn_worker(self: &Arc<Self>) -> Result<(), MountError> {
        let raw = alloc::boxed::Box::into_raw(alloc::boxed::Box::new(Arc::downgrade(self))) as usize;
        let tid = sched::live::next_tid();
        // SAFETY: runqueue is live; the worker reclaims exactly this boxed Weak.
        let task = match unsafe { sched::live::spawn_kernel_thread(tid, "kmmpd", mmp_worker, raw) } {
            Ok(task) => task,
            Err(_) => {
                // SAFETY: spawn failed, so no worker can consume the boxed Weak.
                drop(unsafe { alloc::boxed::Box::from_raw(raw as *mut Weak<MmpOwner>) });
                self.mark_failed(MountError::NoMemory);
                return Err(MountError::NoMemory);
            }
        };
        *self.task.lock() = Some(task);
        Ok(())
    }

    /// Join the updater and optionally publish a verified clean record.
    /// # C: O(1) + updater join + one durable block write
    pub(crate) fn stop(&self, clean: bool) -> Result<(), MountError> {
        if !self.cfg.enabled { return Ok(()); }
        self.clean_stop.store(clean, Ordering::Release);
        #[cfg(target_os = "oxide-kernel")]
        let task = { self.task.lock().take() };
        #[cfg(target_os = "oxide-kernel")]
        if let Some(task) = task {
            // SAFETY: lifecycle caller is not the updater and holds no MMP lock.
            let result = unsafe { sched::live::kthread_stop(&task) };
            if !clean {
                // SAFETY: joined updater can no longer mutate this state.
                unsafe { self.state.lock() }.active = false;
            }
            if result != 0 { return self.status().and(Err(MountError::BlockIo)); }
            return self.status();
        }
        if clean { self.clean_release() } else {
            // SAFETY: no updater task remains in this hosted/direct lifecycle.
            unsafe { self.state.lock() }.active = false;
            Ok(())
        }
    }
}

#[cfg(target_os = "oxide-kernel")]
extern "C" fn mmp_worker(raw: usize) -> ! {
    // SAFETY: `spawn_worker` passed exactly one boxed Weak to this entry.
    let owner = unsafe { alloc::boxed::Box::from_raw(raw as *mut Weak<MmpOwner>) };
    let Some(me) = sched::live::current() else {
        // SAFETY: this is still a kernel-thread entry with no retained state.
        unsafe { sched::live::kthread_exit(-1) }
    };
    let mut result = 0;
    while !sched::live::kthread_should_stop(me) {
        let Some(live) = owner.upgrade() else { break };
        live.update(timekeeper::monotonic_ns());
        let update_secs = live.cfg.update_secs;
        drop(live);
        let wait = sched::live::WaitList::new();
        let deadline = timekeeper::monotonic_ns().saturating_add(
            u64::from(update_secs).saturating_mul(NS_PER_SEC));
        // SAFETY: updater holds no filesystem or MMP lock while parked.
        let _ = unsafe { sched::live::wait_event_uninterruptible_until(
            &wait, deadline, timekeeper::monotonic_ns,
            || sched::live::kthread_should_stop(me)) };
    }
    if let Some(live) = owner.upgrade() {
        if live.clean_stop.load(Ordering::Acquire) {
            result = live.clean_release().map_or(-1, |_| 0);
        }
    }
    drop(owner);
    // SAFETY: running updater owns no lock or in-flight I/O at exit.
    unsafe { sched::live::kthread_exit(result) }
}

impl Mount {
    /// Claim this writable superblock before journal admission. # C: MMP admission I/O + waits
    pub(crate) fn start_mmp(&self) -> Result<(), MountError> { self.mmp.start() }
    #[cfg(test)]
    /// Drive one updater iteration in hosted lifecycle tests. # C: O(1) block I/O
    pub(crate) fn update_mmp(&self, now_ns: u64) {
        self.mmp.update(now_ns);
        if let Err(error) = self.mmp.status() {
            self.filesystem_error(error, ErrorPhase::Metadata, ErrorDisposition::Abort);
        }
    }
    /// Retire the sole claim owner at remount or teardown. # C: updater join + one block write
    pub(crate) fn stop_mmp(&self, clean: bool) -> Result<(), MountError> { self.mmp.stop(clean) }
    /// Observe updater failure before publishing the mount. # C: O(1)
    pub(crate) fn mmp_status(&self) -> Result<(), MountError> { self.mmp.status() }
    #[cfg(test)]
    fn read_mmp_block(&self) -> Result<Vec<u8>, MountError> { self.mmp.read_mmp_block() }
}

#[cfg(test)]
#[path = "mmp/tests.rs"]
mod tests;
