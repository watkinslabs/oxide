//! PCM mmap ownership: one status page (`snd_pcm_mmap_status`) and one
//! control page (`snd_pcm_mmap_control`) per substream.
//!
//! Module manifest:
//! - `page`: the frame behind each page (PMM in the kernel, heap in hosted tests).

use crate::uapi::{MC_APPL_PTR, MC_AVAIL_MIN, MS_HW_PTR, MS_STATE, MS_SUSPENDED_STATE, MS_TSTAMP_NSEC,
    MS_TSTAMP_SEC, PCM_MMAP_OFFSET_CONTROL, PCM_MMAP_OFFSET_CONTROL_OLD, PCM_MMAP_OFFSET_STATUS,
    PCM_MMAP_OFFSET_STATUS_OLD};

#[cfg(target_os = "oxide-kernel")]
#[path = "mmap_page_kernel.rs"] mod page;
#[cfg(not(target_os = "oxide-kernel"))]
#[path = "mmap_page_hosted.rs"] mod page;

const NS_PER_SEC: u64 = 1_000_000_000;

#[derive(Default)]
pub(crate) struct Pages {
    status: Option<page::Frame>,
    control: Option<page::Frame>,
}

/// The runtime words the status page shows.
#[derive(Clone, Copy)]
pub(crate) struct Status { pub state: u32, pub hw_ptr: u64, pub tstamp_ns: Option<u64> }

pub(crate) fn is_status(off: u64) -> bool { off == PCM_MMAP_OFFSET_STATUS || off == PCM_MMAP_OFFSET_STATUS_OLD }
pub(crate) fn is_control(off: u64) -> bool { off == PCM_MMAP_OFFSET_CONTROL || off == PCM_MMAP_OFFSET_CONTROL_OLD }

/// Whether an mmap of `off` is admitted at mmap(2) time for a substream
/// whose card reports `info_flags`: the control page is refused when the
/// card needs every application-pointer move, so alsa-lib falls back to
/// SYNC_PTR; everything else is decided when the page faults. # C: O(1)
pub(crate) fn admits(off: u64, info_flags: u32) -> bool {
    !(is_control(off) && info_flags & crate::uapi::PCM_INFO_SYNC_APPLPTR != 0)
}

impl Pages {
    /// Allocate the status page on its first mmap. # C: O(page)
    pub(crate) fn status_frame(&mut self) -> Option<u64> {
        if self.status.is_none() { self.status = Some(page::Frame::alloc()?); }
        self.status.as_ref().map(page::Frame::pa)
    }

    /// Allocate the control page on its first mmap, seeded with the words
    /// the kernel held until then. # C: O(page)
    pub(crate) fn control_frame(&mut self, appl_ptr: u64, avail_min: u64) -> Option<u64> {
        if self.control.is_none() {
            let frame = page::Frame::alloc()?;
            frame.w64(MC_APPL_PTR, appl_ptr);
            frame.w64(MC_AVAIL_MIN, avail_min);
            self.control = Some(frame);
        }
        self.control.as_ref().map(page::Frame::pa)
    }

    /// Write the status page; nothing when it was never mapped. # C: O(1)
    pub(crate) fn publish(&self, s: Status) {
        let Some(frame) = self.status.as_ref() else { return; };
        frame.w32(MS_STATE, s.state);
        frame.w64(MS_HW_PTR, s.hw_ptr);
        if let Some(ns) = s.tstamp_ns {
            frame.w64(MS_TSTAMP_SEC, ns / NS_PER_SEC);
            frame.w64(MS_TSTAMP_NSEC, ns % NS_PER_SEC);
        }
        frame.w32(MS_SUSPENDED_STATE, 0);
    }

    /// Userspace's application pointer, when the control page is mapped:
    /// then the page is the pointer's only home. # C: O(1)
    pub(crate) fn appl_ptr(&self) -> Option<u64> { self.control.as_ref().map(|f| f.r64(MC_APPL_PTR)) }

    /// # C: O(1)
    pub(crate) fn avail_min(&self) -> Option<u64> { self.control.as_ref().map(|f| f.r64(MC_AVAIL_MIN)) }

    /// Store the application pointer in the mapped control page. Returns
    /// false when the page is not mapped. # C: O(1)
    pub(crate) fn set_appl_ptr(&self, value: u64) -> bool {
        self.control.as_ref().map(|f| f.w64(MC_APPL_PTR, value)).is_some()
    }

    /// # C: O(1)
    pub(crate) fn set_avail_min(&self, value: u64) -> bool {
        self.control.as_ref().map(|f| f.w64(MC_AVAIL_MIN, value)).is_some()
    }

    /// Release both pages after the substream is gone. # C: O(1)
    pub(crate) fn release(&mut self) {
        if let Some(frame) = self.status.take() { frame.release(); }
        if let Some(frame) = self.control.take() { frame.release(); }
    }
}
