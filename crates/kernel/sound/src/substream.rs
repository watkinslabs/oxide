//! One PCM substream addressed by direction: the open/release bookkeeping
//! the device node drives, and the read-only view `/proc/asound` renders.
//! Playback and capture keep their own registries; every caller that needs
//! "the substream" whatever its direction goes through here.
//!
//! Module manifest:
//! - `task`: the opening process and its pid as the reader sees it (live
//!   scheduler in the kernel, a settable value in hosted tests).

use crate::runtime::{Opener, Runtime, StatusSnap, SwParams};

#[cfg(target_os = "oxide-kernel")]
#[path = "substream_task_kernel.rs"] mod task;
#[cfg(not(target_os = "oxide-kernel"))]
#[path = "substream_task_hosted.rs"] pub(crate) mod task;

/// The geometry HW_PARAMS committed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct HwView {
    pub access: u32,
    pub format: u32,
    pub subformat: u32,
    pub channels: u32,
    pub rate: u32,
    pub rate_num: u32,
    pub rate_den: u32,
    pub period: u32,
    pub buffer: u32,
}

/// Everything the substream's proc files show apart from STATUS.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct View {
    pub state: u32,
    pub opener: Opener,
    pub hw: HwView,
    pub sw: SwParams,
    pub tstamp_mode: u32,
    pub avail_min: u64,
    pub xrun_debug: u32,
    pub xruns: u32,
}

fn with<R>(owner: crate::SoundOwnerKey, device: crate::ops::PcmDevice, capture: bool,
           f: impl FnOnce(&mut Runtime, HwView) -> R) -> Option<R> {
    if capture { return crate::capture::with(owner, device, f); }
    crate::pcm::with(owner, device, |p| { let hw = p.hw_view(); f(&mut p.rt, hw) })
}

/// An open of the substream's node: one more open description, opened by
/// the current process. # C: O(cards)
pub(crate) fn open(owner: crate::SoundOwnerKey, device: crate::ops::PcmDevice, capture: bool) {
    let tgid = task::current_tgid();
    let _ = with(owner, device, capture, |rt, _| rt.opener = Opener { opens: rt.opener.opens.saturating_add(1), tgid });
}

/// The final release of one open description. # C: O(cards)
pub(crate) fn release(owner: crate::SoundOwnerKey, device: crate::ops::PcmDevice, capture: bool) {
    let _ = with(owner, device, capture, |rt, _| rt.opener.opens = rt.opener.opens.saturating_sub(1));
}

/// # C: O(cards)
pub(crate) fn view(owner: crate::SoundOwnerKey, device: crate::ops::PcmDevice, capture: bool) -> Option<View> {
    with(owner, device, capture, |rt, hw| View {
        state: rt.state(), opener: rt.opener, hw, sw: rt.sw, tstamp_mode: rt.time.mode,
        avail_min: rt.avail_min(), xrun_debug: rt.xrun_debug(), xruns: rt.xruns(),
    })
}

/// The opener's pid in the reader's namespace. # C: O(log tasks)
pub(crate) fn pid_vnr(tgid: u32) -> i64 { task::pid_vnr(tgid) }

/// STATUS for either direction. # C: O(1) plus a driver stop
pub(crate) fn status(owner: crate::SoundOwnerKey, device: crate::ops::PcmDevice, capture: bool) -> Option<StatusSnap> {
    if capture { crate::capture::status_snap(owner, device) } else { crate::pcm::status(owner, device) }
}

/// Set the `xrun_debug` level of `device`'s stream. # C: O(cards)
pub(crate) fn set_xrun_debug(owner: crate::SoundOwnerKey, device: crate::ops::PcmDevice, capture: bool, level: u32) {
    let batch = crate::ops::info_flags_for(owner, device) & crate::uapi::PCM_INFO_BATCH != 0;
    let _ = with(owner, device, capture, |rt, _| rt.set_xrun_debug(level, batch));
}

/// Force a running playback stream into XRUN (the injection file); capture
/// has no XRUN state yet. # C: O(driver trigger)
pub(crate) fn inject_xrun(owner: crate::SoundOwnerKey, device: crate::ops::PcmDevice, capture: bool) {
    if !capture { crate::pcm::inject_xrun(owner, device); }
}
