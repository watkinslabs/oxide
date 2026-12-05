//! Playback data path and the waits built on it: the blocking/nonblocking
//! transfer (WRITEI, write(2), OSS), the pointer update that ends a stream
//! in XRUN or a completed drain, and DRAIN's sleep. The core owns the
//! position: it picks the ring offset from `appl_ptr`, bounds each copy by
//! `avail`, hands the bytes to the driver's copy, acknowledges the new
//! `appl_ptr`, and sleeps on the substream until a period wakeup frees room.
//! Drivers never wait.

use syscall::errno::Errno;

use crate::pcm::pcm_state::{with, Pcm};
use crate::pcm_hwptr::Geometry;
use crate::pcm_sleep::Slept;
use crate::pcm_wait::{self, DrainInit, Wake};
use crate::uapi::*;

/// A failed transfer or wait: an errno, or a signal that interrupted the sleep.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum XferErr { Errno(Errno), Interrupted }

impl XferErr {
    /// Syscall return value (`-ERESTARTSYS` for an interrupted sleep). # C: O(1)
    pub(crate) fn rv(self) -> i64 {
        match self { XferErr::Errno(e) => -(e.as_i32() as i64), XferErr::Interrupted => syscall::restart::restart_sys() }
    }
}

impl From<Errno> for XferErr { fn from(e: Errno) -> Self { XferErr::Errno(e) } }

/// Bytes a transfer reads from: a user buffer (validated lazily, so a bad
/// pointer faults where the copy happens) or a kernel slice.
pub(crate) trait Src { fn fill(&self, off: usize, dst: &mut [u8]) -> bool; }

impl Src for Option<UserBuf> {
    fn fill(&self, off: usize, dst: &mut [u8]) -> bool {
        let Some(b) = self else { return false };
        for (i, byte) in dst.iter_mut().enumerate() { *byte = b.r8(off + i); }
        true
    }
}

impl Src for [u8] {
    fn fill(&self, off: usize, dst: &mut [u8]) -> bool {
        match self.get(off..off + dst.len()) { Some(s) => { dst.copy_from_slice(s); true } None => false }
    }
}

/// What a pointer update asks of the caller once the lock is dropped.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Update { pub moved: bool, pub stop: bool }

/// Fold the card's ring position into `hw_ptr` while the stream runs or
/// drains, then apply the state the new `avail` implies: an overrun past
/// `stop_threshold` is XRUN, a drained ring is SETUP. Either asks the
/// caller to stop the hardware. `None` when the card reports no position
/// (its transfers complete synchronously, so it has no underrun).
/// # C: O(1)
/// # Lk: playback registry lock held by the caller
pub(crate) fn update_locked(owner: crate::SoundOwnerKey, p: &mut Pcm, elapsed: bool) -> Option<Update> {
    let pos = crate::ops::pcm_pointer_for(owner, p.device)?;
    let state = p.rt.state();
    if state != STATE_RUNNING && state != STATE_DRAINING { return Some(Update::default()); }
    let g = Geometry { buffer: p.buffer_frames.into(), period: p.period_frames.into(), rate: p.rate };
    let moved = p.rt.update_hw_ptr(pos, g, elapsed);
    let err = p.rt.take_ptr_error();
    crate::pcm_debug::report(p.rt.xrun_debug(), p.rt.card, p.device, false, elapsed, err, false);
    Some(Update { moved, stop: settle(p) })
}

/// Apply the state `avail` implies to a running or draining stream (noting
/// it for STATUS's high-water mark); true when the hardware must now be
/// stopped. # C: O(1)
pub(crate) fn settle(p: &mut Pcm) -> bool {
    let avail = p.avail();
    p.rt.note_avail(avail);
    match pcm_wait::update_state(p.rt.state(), avail, p.buffer_frames.into(), p.rt.sw.stop_threshold) {
        Some(next) => { enter(p, next); true }
        None => false,
    }
}

/// Stamp the trigger time and enter `next`; an XRUN is reported at the
/// stream's `xrun_debug` level. # C: O(1)
fn enter(p: &mut Pcm, next: u32) {
    p.rt.time.stamp_trigger();
    p.rt.set_state(next);
    if next == STATE_XRUN { crate::pcm_debug::report(p.rt.xrun_debug(), p.rt.card, p.device, false, false, None, true); }
}

/// Stop the hardware after an update ended the stream. # C: O(driver trigger)
/// # Ctx: process; no sound lock held
pub(crate) fn stop_if(owner: crate::SoundOwnerKey, device: crate::ops::PcmDevice, u: Option<Update>) {
    if u.is_some_and(|u| u.stop) { let _ = crate::ops::pcm_trigger_for(owner, device, false); }
}

/// Refresh `hw_ptr` from the ring position (period elapsed, HWSYNC, STATUS,
/// DELAY), stopping the hardware if that ended the stream. True when
/// `hw_ptr` moved. # C: O(1) plus a driver stop
pub(crate) fn update_hw_ptr(owner: crate::SoundOwnerKey, device: crate::ops::PcmDevice, elapsed: bool) -> bool {
    let u = with(owner, device, |p| update_locked(owner, p, elapsed)).flatten();
    stop_if(owner, device, u);
    u.is_some_and(|u| u.moved)
}

/// STATUS on the playback substream: refresh a running pointer, then the
/// snapshot (which resets the `avail` high-water mark). # C: O(1) plus a driver stop
pub(crate) fn status(owner: crate::SoundOwnerKey, device: crate::ops::PcmDevice) -> Option<crate::runtime::StatusSnap> {
    let _ = update_hw_ptr(owner, device, false);
    with(owner, device, |p| p.rt.status(p.buffer_frames, false))
}

/// Start the hardware from PREPARED into `state` (RUNNING, or DRAINING for
/// a drain that starts the stream). # C: O(driver trigger)
fn start_into(owner: crate::SoundOwnerKey, device: crate::ops::PcmDevice, state: u32) -> Result<(), Errno> {
    if !crate::ops::pcm_trigger_for(owner, device, true) { return Err(Errno::Eio); }
    with(owner, device, |p| { p.rt.time.stamp_trigger(); p.rt.set_state(state); }).ok_or(Errno::Enodev)
}

/// Sleep until `twake` frames are free, the state ends the transfer, or no
/// wakeup arrives within the wait bound. Returns the frames now free.
/// # C: O(wakeups)
/// # Sleeps: yes
fn wait_for_avail(owner: crate::SoundOwnerKey, device: crate::ops::PcmDevice, twake: u64) -> Result<u64, XferErr> {
    loop {
        let (sleep, seen, state, avail, wait) = with(owner, device, |p| {
            let sleep = p.rt.sleep();
            let seen = sleep.generation();
            (sleep, seen, p.rt.state(), p.avail(), pcm_wait::wait_ns(p.buffer_frames.into(), p.rate))
        }).ok_or(Errno::Enodev)?;
        if avail >= twake { return Ok(avail); }
        let deadline = if state == STATE_PAUSED { 0 } else { crate::pcm_time::monotonic_ns().saturating_add(wait) };
        let slept = sleep.wait(seen, deadline);
        if slept == Slept::Interrupted { return Err(XferErr::Interrupted); }
        let (state, avail) = with(owner, device, |p| (p.rt.state(), p.avail())).ok_or(Errno::Enodev)?;
        match pcm_wait::after_wake(state, avail, twake, false, slept == Slept::TimedOut) {
            Wake::Ready(avail) => return Ok(avail),
            Wake::Sleep => {}
            Wake::Fail(e) => return Err(e.into()),
        }
    }
}

/// Where the next copy lands and how many frames it may move. # C: O(1)
struct Step { off_bytes: u64, frames: u64, frame_bytes: u64 }

/// Write `frames` frames from `src` to `device`'s playback ring. A full ring
/// sleeps (or is EAGAIN when `nonblock`) until period wakeups free room; a
/// prepared stream starts once `start_threshold` frames are queued. Returns
/// the frames written, or the error when none were. # C: O(frames) plus waits
/// # Ctx: process, no sound or driver lock held
/// # Sleeps: yes, unless `nonblock`
pub(crate) fn write(owner: crate::SoundOwnerKey, device: crate::ops::PcmDevice, src: &(impl Src + ?Sized),
                    frames: u64, nonblock: bool) -> Result<u64, XferErr> {
    let (access, channels, state) = with(owner, device, |p| (p.access, p.channels, p.rt.state())).ok_or(Errno::Enodev)?;
    if state == STATE_OPEN { return Err(Errno::Ebadfd.into()); }
    if access != ACCESS_RW_INTERLEAVED && channels > 1 { return Err(Errno::Einval.into()); }
    if frames == 0 { return Ok(0); }
    let u = with(owner, device, |p| {
        pcm_wait::accessible(p.rt.state())?;
        Ok::<_, Errno>(if p.rt.state() == STATE_RUNNING { update_locked(owner, p, false) } else { None })
    }).ok_or(Errno::Enodev)??;
    stop_if(owner, device, u);
    let mut done = 0u64;
    let result = transfer(owner, device, src, frames, nonblock, &mut done);
    if done > 0 && result.is_ok() {
        let stop = with(owner, device, |p| crate::ops::pcm_pointer_for(owner, p.device).is_some() && settle(p)).unwrap_or(false);
        stop_if(owner, device, Some(Update { moved: false, stop }));
    }
    if done > 0 { Ok(done) } else { result.map(|_| 0) }
}

fn transfer(owner: crate::SoundOwnerKey, device: crate::ops::PcmDevice, src: &(impl Src + ?Sized),
            frames: u64, nonblock: bool, done: &mut u64) -> Result<(), XferErr> {
    let mut avail = with(owner, device, |p| { pcm_wait::accessible(p.rt.state()).map(|_| p.avail()) }).ok_or(Errno::Enodev)??;
    while *done < frames {
        if avail == 0 {
            if nonblock { return Err(Errno::Eagain.into()); }
            let avail_min = with(owner, device, |p| p.rt.avail_min()).ok_or(Errno::Enodev)?;
            avail = wait_for_avail(owner, device, pcm_wait::twake(frames - *done, avail_min))?;
            continue;
        }
        let step = with(owner, device, |p| {
            let buffer = u64::from(p.buffer_frames).max(1);
            let ofs = p.rt.appl_ptr() % buffer;
            let n = (frames - *done).min(avail).min(buffer - ofs);
            Step { off_bytes: ofs * u64::from(p.frame_bytes), frames: n, frame_bytes: p.frame_bytes.into() }
        }).ok_or(Errno::Enodev)?;
        if step.frames == 0 || step.frame_bytes == 0 { return Err(Errno::Einval.into()); }
        copy_step(owner, device, src, *done * step.frame_bytes, &step)?;
        let started = commit(owner, device, step.frames)?;
        if let Some(state) = started { start_into(owner, device, state)?; }
        *done += step.frames;
        avail -= step.frames.min(avail);
    }
    Ok(())
}

/// Copy one contiguous span through a staging page into the driver's ring.
/// # C: O(bytes)
fn copy_step(owner: crate::SoundOwnerKey, device: crate::ops::PcmDevice, src: &(impl Src + ?Sized),
             src_off: u64, step: &Step) -> Result<(), XferErr> {
    let mut staged = [0u8; hal::PAGE_SIZE_BYTES as usize];
    let total = step.frames * step.frame_bytes;
    let mut copied = 0u64;
    while copied < total {
        let n = ((total - copied) as usize).min(staged.len());
        if !src.fill((src_off + copied) as usize, &mut staged[..n]) { return Err(Errno::Efault.into()); }
        if !crate::ops::pcm_copy_for(owner, device, step.off_bytes + copied, &staged[..n]) { return Err(Errno::Eio.into()); }
        copied += n as u64;
    }
    Ok(())
}

/// Advance `appl_ptr` past a copy and acknowledge it to the driver. A card
/// that reports no position consumed the frames synchronously, so `hw_ptr`
/// follows. Returns the state to start into when a prepared stream now
/// holds `start_threshold` frames. # C: O(1) plus the driver ack
fn commit(owner: crate::SoundOwnerKey, device: crate::ops::PcmDevice, frames: u64) -> Result<Option<u32>, Errno> {
    with(owner, device, |p| {
        pcm_wait::accessible(p.rt.state())?;
        p.rt.advance_appl(frames);
        let _ = crate::ops::pcm_ack_for(owner, device, false, p.rt.appl_ptr(), p.rt.hw_ptr(), p.frame_bytes, p.buffer_frames);
        if crate::ops::pcm_pointer_for(owner, device).is_none() { let appl = p.rt.appl_ptr(); p.rt.set_hw_ptr(appl); }
        let queued = u64::from(p.buffer_frames).saturating_sub(p.avail());
        Ok((p.rt.state() == STATE_PREPARED && queued >= p.rt.sw.start_threshold).then_some(STATE_RUNNING))
    }).ok_or(Errno::Enodev)?
}

/// DRAIN on a playback substream: release a pause, move the stream into
/// DRAINING (starting a prepared ring that holds frames), let the driver
/// queue its trailing partial period, then sleep until the pointer update
/// finds the ring drained. A nonblocking caller is EAGAIN once draining
/// begins; a drain no wakeup advances within the wait bound stops the
/// stream and is EIO. # C: O(wakeups)
/// # Sleeps: yes, unless `nonblock`
pub(crate) fn drain(owner: crate::SoundOwnerKey, device: crate::ops::PcmDevice, nonblock: bool) -> Result<(), XferErr> {
    let state = with(owner, device, |p| p.rt.state()).ok_or(Errno::Enodev)?;
    if state == STATE_OPEN { return Err(Errno::Ebadfd.into()); }
    if state == STATE_PAUSED {
        if !crate::ops::pcm_pause_for(owner, device, false) { return Err(Errno::Eio.into()); }
        with(owner, device, |p| { p.rt.time.stamp_trigger(); p.rt.set_state(STATE_RUNNING); });
    }
    let init = with(owner, device, |p| {
        let queued = u64::from(p.buffer_frames).saturating_sub(p.avail());
        let init = pcm_wait::drain_init(p.rt.state(), queued);
        match init {
            DrainInit::Draining => p.rt.set_state(STATE_DRAINING),
            DrainInit::Setup => p.rt.set_state(STATE_SETUP),
            _ => {}
        }
        init
    }).ok_or(Errno::Enodev)?;
    // A card without a ring position played every frame as it was written.
    let synchronous = crate::ops::pcm_pointer_for(owner, device).is_none();
    match init {
        DrainInit::Fail(e) => return Err(e.into()),
        DrainInit::StartDraining => start_into(owner, device, STATE_DRAINING)?,
        _ => {}
    }
    if matches!(init, DrainInit::Draining | DrainInit::StartDraining) && !crate::ops::pcm_drain_for(owner, device) {
        return Err(Errno::Eio.into());
    }
    if synchronous { with(owner, device, |p| if p.rt.state() == STATE_DRAINING { p.rt.set_state(STATE_SETUP) }); }
    if nonblock { return Err(Errno::Eagain.into()); }
    loop {
        let (sleep, seen, state, wait) = with(owner, device, |p| {
            let sleep = p.rt.sleep();
            let seen = sleep.generation();
            (sleep, seen, p.rt.state(), pcm_wait::wait_ns(p.buffer_frames.into(), p.rate))
        }).ok_or(Errno::Enodev)?;
        if state != STATE_DRAINING { return Ok(()); }
        match sleep.wait(seen, crate::pcm_time::monotonic_ns().saturating_add(wait)) {
            Slept::Woken => {}
            Slept::Interrupted => return Err(XferErr::Interrupted),
            Slept::TimedOut => {
                if with(owner, device, |p| p.rt.state()) != Some(STATE_DRAINING) { return Ok(()); }
                let _ = crate::ops::pcm_trigger_for(owner, device, false);
                with(owner, device, |p| { p.rt.time.stamp_trigger(); p.rt.set_state(STATE_SETUP); });
                return Err(Errno::Eio.into());
            }
        }
    }
}

/// XRUN ioctl: force a running stream into XRUN. # C: O(driver trigger)
pub(crate) fn xrun(owner: crate::SoundOwnerKey, device: crate::ops::PcmDevice) -> Result<(), Errno> {
    let stop = with(owner, device, |p| {
        let stop = pcm_wait::xrun(p.rt.state())?;
        if stop { enter(p, STATE_XRUN); }
        Ok::<_, Errno>(stop)
    }).ok_or(Errno::Enodev)??;
    stop_if(owner, device, Some(Update { moved: false, stop }));
    Ok(())
}

/// XRUN injection: a running (or draining) stream is stopped in XRUN, any
/// other state is left alone. # C: O(driver trigger)
pub(crate) fn inject_xrun(owner: crate::SoundOwnerKey, device: crate::ops::PcmDevice) {
    let stop = with(owner, device, |p| {
        let running = matches!(p.rt.state(), STATE_RUNNING | STATE_DRAINING);
        if running { enter(p, STATE_XRUN); }
        running
    }).unwrap_or(false);
    stop_if(owner, device, Some(Update { moved: false, stop }));
}

/// HWSYNC: re-read the pointer of a running or draining stream, or the
/// error the state reports. # C: O(1) plus a driver stop
pub(crate) fn hwsync(owner: crate::SoundOwnerKey, device: crate::ops::PcmDevice) -> Result<(), Errno> {
    let state = with(owner, device, |p| p.rt.state()).ok_or(Errno::Enodev)?;
    if pcm_wait::hwsync(state, false)? { let _ = update_hw_ptr(owner, device, false); }
    Ok(())
}

/// In-kernel HW_PARAMS for a substream another interface drives (the OSS
/// emulation): the driver accepts the geometry, then the runtime takes it.
/// # C: O(driver hw_params)
pub(crate) fn kernel_hw_params(owner: crate::SoundOwnerKey, device: crate::ops::PcmDevice, format: u32, rate: u32,
                               channels: u8, period_bytes: u32, buffer_bytes: u32) -> bool {
    let fb = crate::format::frame_bytes(format, channels.into());
    if fb == 0 || !crate::ops::pcm_hw_params_for(owner, device, format, rate, channels, period_bytes, buffer_bytes) { return false; }
    with(owner, device, |p| {
        p.access = ACCESS_RW_INTERLEAVED;
        p.configure(format, rate, channels.into(), fb, period_bytes / fb, buffer_bytes / fb);
    }).is_some()
}

/// In-kernel PREPARE. # C: O(driver prepare)
pub(crate) fn kernel_prepare(owner: crate::SoundOwnerKey, device: crate::ops::PcmDevice) -> bool {
    let Some(state) = with(owner, device, |p| p.rt.state()) else { return false };
    if pcm_wait::prepare(state, false).is_err() || !crate::ops::pcm_prepare_for(owner, device) { return false; }
    with(owner, device, |p| { p.rt.reset_ptrs(); p.rt.set_state(STATE_PREPARED); }).is_some()
}

/// In-kernel blocking write of whole frames; bytes written. # C: as [`write`]
pub(crate) fn kernel_write(owner: crate::SoundOwnerKey, device: crate::ops::PcmDevice, bytes: &[u8]) -> usize {
    let fb = with(owner, device, |p| u64::from(p.frame_bytes)).unwrap_or(0);
    if fb == 0 { return 0; }
    write(owner, device, bytes, bytes.len() as u64 / fb, false).map_or(0, |frames| (frames * fb) as usize)
}

/// In-kernel DROP then HW_FREE: stop the hardware, release the geometry,
/// back to OPEN. # C: O(driver trigger + hw_free)
pub(crate) fn kernel_drop(owner: crate::SoundOwnerKey, device: crate::ops::PcmDevice) -> bool {
    if !crate::ops::pcm_trigger_for(owner, device, false) || !crate::ops::pcm_hw_free_for(owner, device) { return false; }
    with(owner, device, |p| { p.rt.reset_ptrs(); p.rt.set_state(STATE_OPEN); }).is_some()
}

#[cfg(test)]
#[path = "tests/pcm_xfer.rs"]
mod tests;
