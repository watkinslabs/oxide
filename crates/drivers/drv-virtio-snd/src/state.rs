use super::*;

pub(super) struct Ctx {
    pub device_key: DeviceKey,
    /// Card long name: the short name and where the device sits.
    pub longname: alloc::string::String,
    pub controlq: Option<virtio::VirtioSplitQueue>,
    pub hhdm: u64,
    pub cfg_va: u64,
    pub scratch_pa: u64,
    pub eventq: Option<virtio::VirtioSplitQueue>,
    pub event_buf_pa: u64,
    pub event_drained: u64,
    pub event_last_raw: u64,
    pub jacks: u32,
    pub streams: u32,
    pub chmaps: u32,
    pub controls: u32,
    pub out_stream: Option<u32>,
    pub out_formats: u64,
    pub out_rates: u64,
    pub out_ch_min: u8,
    pub out_ch_max: u8,
    pub txq: Option<virtio::VirtioSplitQueue>,
    pub tx_buf_pa: u64,
    pub tx_scratch_pa: u64,
    /// The negotiated playback ring and its message positions.
    pub tx_ring: Option<crate::pcm::Ring>,
    pub pcm_state: PcmState,
    pub cfg_rate: u8,
    pub cfg_format: u8,
    pub cfg_channels: u8,
    pub cfg_period_bytes: u32,
    pub in_stream: Option<u32>,
    pub in_formats: u64,
    pub in_rates: u64,
    pub in_ch_min: u8,
    pub in_ch_max: u8,
    pub rxq: Option<virtio::VirtioSplitQueue>,
    pub rx_buf_pa: u64,
    pub rx_scratch_pa: u64,
    pub cap_state: PcmState,
    pub cap_rate: u8,
    pub cap_format: u8,
    pub cap_channels: u8,
    pub cap_period_bytes: u32,
}

#[derive(PartialEq, Clone, Copy)]
pub enum PcmState { Idle, Configured, Prepared, Running }

pub(super) static CTX: Spinlock<Vec<Ctx>, DriverLockClass> = Spinlock::new(Vec::new());
/// Bottom-half gate for the completion/drain-softirq-shared lock: real
/// exclusion in the kernel, a no-op under hosted tests. Every acquisition of
/// the lock goes through `lock_bh`, softirq context included — the disable
/// counts and the enable drains only at the outermost level outside IRQ, i.e.
/// the reference `spin_lock_bh` nesting. A bare process-context hold is the
/// one-CPU deadlock B2007/B2008 fixed: the softirq spins on an owner it
/// interrupted.
#[cfg(target_os = "oxide-kernel")]
pub(crate) type SndBh = sched::bh::SchedBh;
#[cfg(not(target_os = "oxide-kernel"))]
pub(crate) type SndBh = sync::NoopBh;

pub static DRAINED_EVENTS: AtomicU64 = AtomicU64::new(0);
pub static LAST_EVENT: AtomicU64 = AtomicU64::new(0);

pub struct SndInstall {
    pub device_key: DeviceKey,
    pub resources: virtio::VirtioResources,
    /// The virtio device's transport parent: its bus (`Some("pci")`) and
    /// address (`"0000:00:04.0"`), and the virtio device's own name
    /// (`"virtio2"`), as the card long name reports them.
    pub parent_bus: Option<&'static str>,
    pub parent_addr: alloc::string::String,
    pub name: alloc::string::String,
}

#[derive(Clone, Copy)]
pub(super) struct SndDeviceConfig {
    pub jacks: u32,
    pub streams: u32,
    pub chmaps: u32,
    pub controls: u32,
}

pub struct SndProbe {
    pub streams: u32,
    pub out: u32,
    pub input: u32,
}

pub(super) struct SndProbeFrames {
    pub scratch_pa: u64,
    pub event_buf_pa: u64,
    pub tx_buf_pa: u64,
    pub tx_scratch_pa: u64,
    pub rx_buf_pa: u64,
    pub rx_scratch_pa: u64,
    owned: bool,
}

impl SndProbeFrames {
    pub fn alloc(need_tx: bool, need_rx: bool) -> Option<Self> {
        let mut frames = Self {
            scratch_pa: 0,
            event_buf_pa: 0,
            tx_buf_pa: 0,
            tx_scratch_pa: 0,
            rx_buf_pa: 0,
            rx_scratch_pa: 0,
            owned: true,
        };
        frames.scratch_pa = pmm::setup::alloc_raw_frame()?;
        frames.event_buf_pa = pmm::setup::alloc_raw_frame()?;
        if need_tx {
            frames.tx_buf_pa = alloc_ring()?;
            frames.tx_scratch_pa = pmm::setup::alloc_raw_frame()?;
        }
        if need_rx {
            frames.rx_buf_pa = alloc_ring()?;
            frames.rx_scratch_pa = pmm::setup::alloc_raw_frame()?;
        }
        Some(frames)
    }

    pub fn all(&self) -> [u64; 6] {
        [
            self.scratch_pa,
            self.event_buf_pa,
            self.tx_buf_pa,
            self.tx_scratch_pa,
            self.rx_buf_pa,
            self.rx_scratch_pa,
        ]
    }

    pub fn disarm(&mut self) {
        self.owned = false;
    }

    #[cfg(test)]
    pub fn for_tests(base: u64) -> Self {
        Self {
            scratch_pa: test_frame_pa(base),
            event_buf_pa: test_frame_pa(base + 1),
            tx_buf_pa: test_frame_pa(base + 2),
            tx_scratch_pa: test_frame_pa(base + 3),
            rx_buf_pa: test_frame_pa(base + 4),
            rx_scratch_pa: test_frame_pa(base + 5),
            owned: true,
        }
    }
}

impl Drop for SndProbeFrames {
    fn drop(&mut self) {
        if self.owned {
            free_frame(self.scratch_pa);
            free_frame(self.event_buf_pa);
            free_ring(self.tx_buf_pa);
            free_frame(self.tx_scratch_pa);
            free_ring(self.rx_buf_pa);
            free_frame(self.rx_scratch_pa);
        }
    }
}

pub(super) struct SoundCardReservation {
    owner: sound::SoundOwnerKey,
    active: bool,
}

impl SoundCardReservation {
    pub fn reserve(owner: sound::SoundOwnerKey) -> Option<Self> {
        if !sound::reserve_card(owner) {
            return None;
        }
        Some(Self { owner, active: true })
    }

    pub fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for SoundCardReservation {
    fn drop(&mut self) {
        if self.active {
            let _ = sound::cancel_card_reservation(self.owner);
        }
    }
}

pub(super) fn remove_ctx(device_key: DeviceKey) -> Option<(Ctx, bool)> {
    let mut guard = CTX.lock_bh::<crate::state::SndBh>();
    let idx = guard.iter().position(|ctx| ctx.device_key == device_key)?;
    let ctx = guard.remove(idx);
    let empty_after = guard.is_empty();
    Some((ctx, empty_after))
}

pub(super) fn active_ctx_mut(ctxs: &mut [Ctx]) -> Option<&mut Ctx> {
    let owner = sound::owner()?;
    active_ctx_mut_for(ctxs, owner)
}

pub(super) fn active_ctx(ctxs: &[Ctx]) -> Option<&Ctx> {
    let owner = sound::owner()?;
    active_ctx_for(ctxs, owner)
}

pub(super) fn active_ctx_mut_for(ctxs: &mut [Ctx], owner: sound::SoundOwnerKey) -> Option<&mut Ctx> {
    ctxs.iter_mut().find(|ctx| sound_owner(ctx.device_key) == Some(owner))
}

pub(super) fn active_ctx_for(ctxs: &[Ctx], owner: sound::SoundOwnerKey) -> Option<&Ctx> {
    ctxs.iter().find(|ctx| sound_owner(ctx.device_key) == Some(owner))
}

#[cfg(test)]
const TEST_FRAME_TAG: u64 = 0xf500_0000_0000_0000;
#[cfg(test)]
const TEST_FRAME_SHIFT: u64 = 12;

#[cfg(test)]
static TEST_FREED_FRAMES: Spinlock<Vec<u64>, DriverLockClass> = Spinlock::new(Vec::new());

#[cfg(test)]
pub(crate) fn test_frame_pa(slot: u64) -> u64 {
    TEST_FRAME_TAG | (slot << TEST_FRAME_SHIFT)
}

#[cfg(test)]
fn is_test_frame(pa: u64) -> bool {
    (pa & TEST_FRAME_TAG) == TEST_FRAME_TAG
}

#[cfg(test)]
pub(crate) fn clear_freed_frames_for_tests() {
    TEST_FREED_FRAMES.lock().clear();
}

#[cfg(test)]
pub(crate) fn freed_frames_for_tests() -> Vec<u64> {
    TEST_FREED_FRAMES.lock().clone()
}

pub(super) fn free_frame(pa: u64) {
    if pa != 0 {
        #[cfg(test)]
        if is_test_frame(pa) {
            TEST_FREED_FRAMES.lock().push(pa);
            return;
        }
        // SAFETY: every caller reaches here from `stop_reset_free`, which runs
        // only after the Ctx left CTX (so no queue path can name the frame) and
        // after the transport reset stopped the device, or from the probe's own
        // cleanup for frames no descriptor was ever built over.
        unsafe { pmm::setup::free_one_frame(pa); }
    }
}

/// One PCM ring: a contiguous DMA object of `PCM_RING_ORDER` pages.
/// # C: O(1)
fn alloc_ring() -> Option<u64> { pmm::setup::alloc_contig_object(pmm::Order(PCM_RING_ORDER)) }

/// # C: O(1)
pub(super) fn free_ring(pa: u64) {
    if pa == 0 { return; }
    #[cfg(test)]
    if is_test_frame(pa) {
        free_frame(pa);
        return;
    }
    pmm::setup::free_contig_object(pa, pmm::Order(PCM_RING_ORDER));
}

