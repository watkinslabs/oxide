//! One substream's runtime words: state, hardware and application pointers
//! and `avail_min`. Every change goes through here, so the mmapped status
//! page always shows the current state and hardware pointer, and once the
//! control page is mapped it is the application pointer's only home (userspace
//! advances it there without a system call). Every state change and every
//! hardware-pointer advance wakes the substream's sleepers.

use alloc::sync::Arc;

use crate::mmap::{Pages, Status};
use crate::pcm_sleep::Sleep;
use crate::pcm_hwptr::{Geometry, PtrError, Tracker};
use crate::pcm_time::PcmTime;
use crate::uapi::{STATE_OPEN, STATE_RUNNING, STATE_XRUN};

/// Pointer wrap point published through `sw_params.boundary`.
pub(crate) const BOUNDARY: u64 = 0x4000_0000_0000;

/// The software parameters SW_PARAMS (or a new HW_PARAMS geometry) last set,
/// apart from `avail_min` and timestamping, which the runtime keeps where
/// userspace can map them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SwParams {
    pub period_step: u32,
    pub start_threshold: u64,
    /// `avail` at which a running stream overruns into XRUN.
    pub stop_threshold: u64,
    pub silence_threshold: u64,
    pub silence_size: u64,
}

impl SwParams {
    /// The defaults a committed geometry resets to: wake every period,
    /// start on the first frame, overrun once the whole ring is free.
    /// # C: O(1)
    pub(crate) const fn for_buffer(buffer: u64) -> Self {
        Self { period_step: 1, start_threshold: 1, stop_threshold: buffer, silence_threshold: 0, silence_size: 0 }
    }

    /// The fields an accepted `snd_pcm_sw_params` carries. # C: O(1)
    pub(crate) fn load(b: &crate::uapi::UserBuf) -> Self {
        use crate::uapi::{SWP_PERIOD_STEP, SWP_SILENCE_SIZE, SWP_SILENCE_THRESHOLD, SWP_START_THRESHOLD, SWP_STOP_THRESHOLD};
        Self { period_step: b.r32(SWP_PERIOD_STEP), start_threshold: b.r64(SWP_START_THRESHOLD), stop_threshold: b.r64(SWP_STOP_THRESHOLD),
               silence_threshold: b.r64(SWP_SILENCE_THRESHOLD), silence_size: b.r64(SWP_SILENCE_SIZE) }
    }
}

/// Who holds the substream open: open descriptions and the process that
/// opened it last.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Opener { pub opens: u32, pub tgid: u32 }

/// `snd_pcm_status64` as STATUS (and `/proc/asound` status) report it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct StatusSnap {
    pub state: u32,
    pub trigger_ns: u64,
    pub tstamp_ns: u64,
    pub appl_ptr: u64,
    pub hw_ptr: u64,
    pub delay: u64,
    pub avail: u64,
    pub avail_max: u64,
}

impl StatusSnap {
    /// Encode into a zeroed `snd_pcm_status`. # C: O(struct size)
    pub(crate) fn write(&self, b: &crate::uapi::UserBuf) {
        use crate::uapi::*;
        const NS_PER_SEC: u64 = 1_000_000_000;
        b.zero(0, STATUS_SIZE);
        b.w32(ST_STATE, self.state);
        if self.state == STATE_OPEN { return; }
        b.w64(ST_TRIGGER_SEC, self.trigger_ns / NS_PER_SEC);
        b.w64(ST_TRIGGER_NSEC, self.trigger_ns % NS_PER_SEC);
        b.w64(ST_TSTAMP_SEC, self.tstamp_ns / NS_PER_SEC);
        b.w64(ST_TSTAMP_NSEC, self.tstamp_ns % NS_PER_SEC);
        b.w64(ST_APPL_PTR, self.appl_ptr);
        b.w64(ST_HW_PTR, self.hw_ptr);
        b.w64(ST_DELAY, self.delay);
        b.w64(ST_AVAIL, self.avail);
        b.w64(ST_AVAIL_MAX, self.avail_max);
    }
}

pub(crate) struct Runtime {
    state: u32,
    hw_ptr: u64,
    appl_ptr: u64,
    avail_min: u64,
    /// Largest `avail` an update saw since the last STATUS.
    avail_max: u64,
    /// Entries into XRUN since the card registered.
    xruns: u32,
    pub sw: SwParams,
    pub opener: Opener,
    /// `xrun_debug` level of the stream this substream belongs to.
    xrun_debug: u32,
    /// Card number, cached at registration for diagnostics taken under the
    /// substream lock.
    pub card: u32,
    hw: Tracker,
    pub time: PcmTime,
    pages: Pages,
    sleep: Arc<Sleep>,
}

impl Runtime {
    /// # C: O(1)
    pub(crate) fn new() -> Self {
        Self { state: STATE_OPEN, hw_ptr: 0, appl_ptr: 0, avail_min: 1, avail_max: 0, xruns: 0, sw: SwParams::for_buffer(0),
               opener: Opener::default(), xrun_debug: 0, card: 0, hw: Tracker::default(), time: PcmTime::new(), pages: Pages::default(), sleep: Arc::new(Sleep::new()) }
    }

    /// Record `avail` seen by a pointer update. # C: O(1)
    pub(crate) fn note_avail(&mut self, avail: u64) { self.avail_max = self.avail_max.max(avail); }
    /// STATUS reports the largest `avail` since the previous STATUS and
    /// starts a new window. # C: O(1)
    pub(crate) fn take_avail_max(&mut self) -> u64 { core::mem::take(&mut self.avail_max) }
    /// # C: O(1)
    pub(crate) fn xruns(&self) -> u32 { self.xruns }
    /// # C: O(1)
    pub(crate) fn xrun_debug(&self) -> u32 { self.xrun_debug }
    /// Set the stream's `xrun_debug` level; `batch` cards (position only per
    /// completed block) never take the elapsed-time check. # C: O(1)
    pub(crate) fn set_xrun_debug(&mut self, level: u32, batch: bool) {
        self.xrun_debug = level;
        self.hw.set_jiffies_check(!batch && level & crate::pcm_debug::JIFFIESCHECK != 0);
    }
    /// The diagnostic the last pointer update raised. # C: O(1)
    pub(crate) fn take_ptr_error(&mut self) -> Option<PtrError> { self.hw.take_error() }

    /// # C: O(1)
    pub(crate) fn state(&self) -> u32 { self.state }
    /// # C: O(1)
    pub(crate) fn hw_ptr(&self) -> u64 { self.hw_ptr }
    /// # C: O(1)
    pub(crate) fn appl_ptr(&self) -> u64 { self.pages.appl_ptr().unwrap_or(self.appl_ptr) % BOUNDARY }
    /// The substream's sleep, held by a transfer across its wait. # C: O(1)
    pub(crate) fn sleep(&self) -> Arc<Sleep> { self.sleep.clone() }
    /// # C: O(1)
    pub(crate) fn avail_min(&self) -> u64 { self.pages.avail_min().unwrap_or(self.avail_min) }

    /// Entering RUNNING (start, auto-start, pause release) restarts the
    /// elapsed-time clock the lap check measures from. # C: O(1)
    pub(crate) fn set_state(&mut self, state: u32) {
        if state == STATE_RUNNING && self.state != STATE_RUNNING { self.start_clock(); }
        if state == STATE_XRUN && self.state != STATE_XRUN { self.xruns = self.xruns.wrapping_add(1); }
        self.state = state;
        self.publish();
        self.sleep.wake();
    }

    /// # C: O(1)
    pub(crate) fn set_hw_ptr(&mut self, frames: u64) { self.hw_ptr = frames % BOUNDARY; self.publish(); }

    /// # C: O(1)
    pub(crate) fn set_appl_ptr(&mut self, frames: u64) {
        let frames = frames % BOUNDARY;
        if !self.pages.set_appl_ptr(frames) { self.appl_ptr = frames; }
    }

    /// # C: O(1)
    pub(crate) fn set_avail_min(&mut self, frames: u64) {
        if !self.pages.set_avail_min(frames) { self.avail_min = frames; }
    }

    /// Advance the application pointer by `frames`. # C: O(1)
    pub(crate) fn advance_appl(&mut self, frames: u64) { self.set_appl_ptr(self.appl_ptr().wrapping_add(frames)); }

    /// Both pointers back to zero (PREPARE, RESET, HW_PARAMS, DROP); the
    /// driver's ring position restarts with them. # C: O(1)
    pub(crate) fn reset_ptrs(&mut self) { self.set_appl_ptr(0); self.set_hw_ptr(0); self.hw.reset(0, 0); }

    /// The stream started or resumed now: elapsed-time lap detection
    /// measures from here. # C: O(1)
    fn start_clock(&mut self) { self.hw.start(crate::pcm_time::monotonic_ns()); }

    /// Fold the driver's in-ring position `pos` into `hw_ptr`. `elapsed`
    /// marks a period-elapsed update. True when `hw_ptr` moved. # C: O(1)
    pub(crate) fn update_hw_ptr(&mut self, pos: u64, g: Geometry, elapsed: bool) -> bool {
        let now = crate::pcm_time::monotonic_ns();
        match self.hw.advance(self.hw_ptr, pos, g, elapsed, now) {
            Some(hw) => { self.set_hw_ptr(hw); self.sleep.wake(); true }
            None => false,
        }
    }

    /// Frames the application may transfer now: free space for playback,
    /// captured frames for capture. # C: O(1)
    pub(crate) fn avail(&self, buffer_frames: u32, capture: bool) -> u64 {
        let (hw, appl) = (self.hw_ptr, self.appl_ptr());
        if capture { hw.wrapping_add(BOUNDARY).wrapping_sub(appl) % BOUNDARY }
        else { hw.wrapping_add(u64::from(buffer_frames)).wrapping_add(BOUNDARY).wrapping_sub(appl) % BOUNDARY }
    }

    /// Frames queued ahead of the hardware (playback) or held for the
    /// application (capture). # C: O(1)
    pub(crate) fn delay(&self, buffer_frames: u32, capture: bool) -> u64 {
        if capture { self.avail(buffer_frames, true) }
        else { u64::from(buffer_frames).saturating_sub(self.avail(buffer_frames, false)) }
    }

    /// STATUS: an unconfigured substream reports only its state; otherwise
    /// the pointers, `avail`, the delay of a running stream (zero when not
    /// running) and the `avail` high-water mark, which this read resets.
    /// The caller refreshed `hw_ptr` first. # C: O(1)
    pub(crate) fn status(&mut self, buffer_frames: u32, capture: bool) -> StatusSnap {
        use crate::uapi::STATE_DRAINING;
        let state = self.state;
        if state == STATE_OPEN { return StatusSnap { state, ..StatusSnap::default() }; }
        let running = state == STATE_RUNNING || (state == STATE_DRAINING && !capture);
        StatusSnap {
            state, trigger_ns: self.time.trigger_ns, tstamp_ns: self.time.now_if_enabled().unwrap_or(0),
            appl_ptr: self.appl_ptr(), hw_ptr: self.hw_ptr, avail: self.avail(buffer_frames, capture),
            delay: if running { self.delay(buffer_frames, capture) } else { 0 }, avail_max: self.take_avail_max(),
        }
    }

    /// Resolve the status or control mmap offset to its page. # C: O(page)
    pub(crate) fn frame(&mut self, off: u64) -> Option<u64> {
        if crate::mmap::is_status(off) {
            let pa = self.pages.status_frame()?;
            self.publish();
            return Some(pa);
        }
        if crate::mmap::is_control(off) { return self.pages.control_frame(self.appl_ptr, self.avail_min); }
        None
    }

    /// Release the mmap pages after the substream is gone. # C: O(1)
    pub(crate) fn release(&mut self) { self.pages.release(); }

    fn publish(&self) {
        let tstamp_ns = if self.state != STATE_OPEN { self.time.now_if_enabled() } else { None };
        self.pages.publish(Status { state: self.state, hw_ptr: self.hw_ptr, tstamp_ns });
    }
}

#[cfg(test)]
#[path = "tests/runtime.rs"]
mod tests;
