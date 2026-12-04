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
    pub rt: crate::runtime::Runtime,
}

pub(crate) static PCM: Spinlock<Vec<Pcm>, L> = Spinlock::new(Vec::new());

/// # C: O(cards)
pub(crate) fn initial(owner: crate::SoundOwnerKey, device: crate::ops::PcmDevice) -> Pcm {
    Pcm {
        owner, device, access: crate::uapi::ACCESS_RW_INTERLEAVED, format: crate::uapi::FMT_S16_LE, rate: 44100, channels: 2,
        frame_bytes: 4, period_frames: 512, buffer_frames: 1024, start_threshold: 1,
        rt: crate::runtime::Runtime::new(),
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
