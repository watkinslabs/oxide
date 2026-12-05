//! One substream's runtime words: state, hardware and application pointers
//! and `avail_min`. Every change goes through here, so the mmapped status
//! page always shows the current state and hardware pointer, and once the
//! control page is mapped it is the application pointer's only home (userspace
//! advances it there without a system call). Every state change and every
//! hardware-pointer advance wakes the substream's sleepers.

use alloc::sync::Arc;

use crate::mmap::{Pages, Status};
use crate::pcm_sleep::Sleep;
use crate::pcm_hwptr::{Geometry, Tracker};
use crate::pcm_time::PcmTime;
use crate::uapi::{STATE_OPEN, STATE_RUNNING};

/// Pointer wrap point published through `sw_params.boundary`.
pub(crate) const BOUNDARY: u64 = 0x4000_0000_0000;

pub(crate) struct Runtime {
    state: u32,
    hw_ptr: u64,
    appl_ptr: u64,
    avail_min: u64,
    hw: Tracker,
    pub time: PcmTime,
    pages: Pages,
    sleep: Arc<Sleep>,
}

impl Runtime {
    /// # C: O(1)
    pub(crate) fn new() -> Self {
        Self { state: STATE_OPEN, hw_ptr: 0, appl_ptr: 0, avail_min: 1, hw: Tracker::default(), time: PcmTime::new(), pages: Pages::default(), sleep: Arc::new(Sleep::new()) }
    }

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
