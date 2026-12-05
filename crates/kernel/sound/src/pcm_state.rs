use alloc::vec::Vec;
use sync::{Spinlock, TaskList as L};

pub(crate) struct Pcm {
    pub owner: crate::SoundOwnerKey,
    pub device: crate::ops::PcmDevice,
    pub access: u32,
    pub format: u32,
    pub rate: u32,
    pub channels: u32,
    pub frame_bytes: u32,
    pub period_frames: u32,
    pub buffer_frames: u32,
    pub start_threshold: u64,
    /// `avail` at which a running stream overruns into XRUN.
    pub stop_threshold: u64,
    pub rt: crate::runtime::Runtime,
}

pub(crate) static PCM: Spinlock<Vec<Pcm>, L> = Spinlock::new(Vec::new());

/// # C: O(cards)
pub(crate) fn initial(owner: crate::SoundOwnerKey, device: crate::ops::PcmDevice) -> Pcm {
    Pcm {
        owner, device, access: crate::uapi::ACCESS_RW_INTERLEAVED, format: crate::uapi::FMT_S16_LE, rate: 44100, channels: 2,
        frame_bytes: 4, period_frames: 512, buffer_frames: 1024, start_threshold: 1, stop_threshold: 1024,
        rt: crate::runtime::Runtime::new(),
    }
}

/// Run `f` on `device`'s playback substream under the registry lock; `None`
/// when the card has no such substream. # C: O(cards)
pub(crate) fn with<R>(owner: crate::SoundOwnerKey, device: crate::ops::PcmDevice, f: impl FnOnce(&mut Pcm) -> R) -> Option<R> {
    let mut guard = PCM.lock();
    guard.iter_mut().find(|p| p.owner == owner && p.device == device).map(f)
}

impl Pcm {
    /// Frames the application may write now. # C: O(1)
    pub(crate) fn avail(&self) -> u64 { self.rt.avail(self.buffer_frames, false) }

    /// The geometry hw_params committed: ring sizes, and the defaults a new
    /// configuration resets the software parameters to (wake every period,
    /// start on the first frame, overrun once the whole ring is free).
    /// # C: O(1)
    pub(crate) fn configure(&mut self, format: u32, rate: u32, channels: u32, frame_bytes: u32, period: u32, buffer: u32) {
        self.format = format;
        self.rate = rate;
        self.channels = channels;
        self.frame_bytes = frame_bytes;
        self.period_frames = period;
        self.buffer_frames = buffer;
        self.start_threshold = 1;
        self.stop_threshold = buffer.into();
        self.rt.set_avail_min(period.into());
        self.rt.reset_ptrs();
        self.rt.set_state(crate::uapi::STATE_SETUP);
    }
}

/// # C: O(cards)
pub(crate) fn register_card(owner: crate::SoundOwnerKey) {
    let mut guard = PCM.lock();
    if !guard.iter().any(|p| p.owner == owner) {
        let count = crate::ops::pcm_devices(owner).max(1);
        for device in 0..count {
            if device == 0 || crate::ops::pcm_caps_for(owner, device).is_some() {
                guard.push(initial(owner, device));
            }
        }
    }
}

/// # C: O(cards)
pub(crate) fn unregister_card(owner: crate::SoundOwnerKey) {
    let mut guard = PCM.lock();
    for p in guard.iter_mut().filter(|p| p.owner == owner) { p.rt.release(); }
    guard.retain(|p| p.owner != owner);
}

/// # C: O(cards)
pub(crate) fn is_registered(owner: crate::SoundOwnerKey) -> bool {
    PCM.lock().iter().any(|p| p.owner == owner)
}

/// HW_PARAMS's state outcome on the default geometry, for tests that need a
/// configured stream without a refinement. # C: O(cards)
#[cfg(test)]
pub(crate) fn test_setup(owner: crate::SoundOwnerKey, device: crate::ops::PcmDevice) {
    with(owner, device, |p| p.rt.set_state(crate::uapi::STATE_SETUP));
}

#[cfg(test)]
/// # C: O(cards)
pub(crate) fn registered_count() -> usize {
    PCM.lock().len()
}

#[cfg(test)]
/// # C: O(cards)
pub(crate) fn has_card(owner: crate::SoundOwnerKey) -> bool {
    is_registered(owner)
}
