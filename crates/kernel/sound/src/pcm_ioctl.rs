use syscall::errno::Errno;

use crate::pcm::pcm_refine::{limits_for, refine_params, Hw};
use crate::pcm::pcm_state::{is_registered, with, PCM};
use crate::pcm::pcm_xfer::{self, update_hw_ptr, update_locked, stop_if};
use crate::runtime::BOUNDARY;
use crate::uapi::*;

fn err(e: Errno) -> i64 { -(e.as_i32() as i64) }

fn caps(owner: crate::SoundOwnerKey, device: crate::ops::PcmDevice) -> Option<(u64, u64, u8, u8)> { crate::ops::pcm_caps_for(owner, device) }

fn refine(owner: crate::SoundOwnerKey, device: crate::ops::PcmDevice, b: &UserBuf, commit: bool) -> i64 {
    let Some((vf, vr, ch_min, ch_max)) = caps(owner, device) else { return err(Errno::Enodev); };
    let mmap = if crate::ops::pcm_mmap_available(owner, device) { PCM_INFO_MMAP | PCM_INFO_MMAP_VALID } else { 0 };
    let hw = Hw::new(vf, vr, ch_min, ch_max, &limits_for(owner, device), crate::ops::info_flags_for(owner, device) | mmap);
    let r = match refine_params(b, &hw, commit) { Ok(Some(r)) => r, Ok(None) => return 0, Err(e) => return e };
    if commit {
        if !crate::ops::pcm_hw_params_for(owner, device, r.format, r.rate, r.channels as u8, r.period_bytes, r.buffer_bytes) {
            return err(Errno::Eio);
        }
        let set = with(owner, device, |p| {
            p.access = r.access;
            p.configure(r.format, r.rate, r.channels, r.frame_bytes, r.period_frames, r.buffer_frames);
        });
        if set.is_none() { return err(Errno::Enodev); }
    }
    0
}

/// Resolve one PCM mmap offset to the sound-core status/control page or the
/// driver-owned DMA page. # C: O(1)
pub(crate) fn mmap_frame(owner: crate::SoundOwnerKey, device: crate::ops::PcmDevice, offset: u64) -> Option<u64> {
    let mut guard = PCM.lock();
    let p = guard.iter_mut().find(|p| p.owner == owner && p.device == device)?;
    if let Some(pa) = p.rt.frame(offset) { return Some(pa); }
    if p.rt.state() == STATE_OPEN || p.access != ACCESS_MMAP_INTERLEAVED { return None; }
    drop(guard);
    crate::ops::pcm_mmap_frame_for(owner, device, false, offset)
}

/// [`ioctl`] on a blocking descriptor. # C: as [`ioctl`]
#[cfg(test)]
pub(crate) fn handle(owner: crate::SoundOwnerKey, card: u32, device: crate::ops::PcmDevice, nr: u64, arg: u64) -> i64 {
    ioctl(owner, card, device, nr, arg, false)
}

/// Handle one `SNDRV_PCM_IOCTL_*` on the playback substream; `nonblock` is
/// the descriptor's O_NONBLOCK.
/// # C: O(1) excluding the blocking transfer in WRITEI and DRAIN
pub(crate) fn ioctl(owner: crate::SoundOwnerKey, card: u32, device: crate::ops::PcmDevice, nr: u64, arg: u64, nonblock: bool) -> i64 {
    match nr {
        PCM_PVERSION => write_int(arg, SNDRV_PCM_VERSION),
        PCM_INFO => pcm_info(owner, card, device, arg),
        PCM_TSTAMP | PCM_TTSTAMP => tstamp(owner, device, arg),
        PCM_USER_PVERSION => read_user_pversion(arg),
        PCM_HW_REFINE => match UserBuf::new(arg, HW_PARAMS_SIZE) { Some(b) => refine(owner, device, &b, false), None => err(Errno::Efault) },
        PCM_HW_PARAMS => match UserBuf::new(arg, HW_PARAMS_SIZE) { Some(b) => refine(owner, device, &b, true), None => err(Errno::Efault) },
        PCM_HW_FREE => hw_free(owner, device),
        PCM_SW_PARAMS => sw_params(owner, device, arg),
        PCM_PREPARE => prepare(owner, device),
        PCM_START => start(owner, device),
        PCM_DROP => drop_stream(owner, device),
        PCM_DRAIN => match pcm_xfer::drain(owner, device, nonblock) { Ok(()) => 0, Err(e) => e.rv() },
        PCM_XRUN => match pcm_xfer::xrun(owner, device) { Ok(()) => 0, Err(e) => err(e) },
        PCM_PAUSE => pause(owner, device, arg),
        PCM_RESET => reset(owner, device),
        PCM_HWSYNC => match pcm_xfer::hwsync(owner, device) { Ok(()) => 0, Err(e) => err(e) },
        PCM_DELAY => delay(owner, device, arg),
        PCM_STATUS => pcm_status(owner, device, arg),
        PCM_STATUS_EXT => crate::pcm_channel::status_ext(arg, |arg| pcm_status(owner, device, arg)),
        PCM_CHANNEL_INFO => crate::pcm_channel::channel_info(arg, |channel| {
            let mmap = crate::ops::pcm_mmap_available(owner, device);
            let guard = PCM.lock();
            let Some(p) = guard.iter().find(|p| p.owner == owner && p.device == device) else { return Err(Errno::Enodev); };
            crate::pcm_channel::channel_area(p.rt.state(), p.channels, p.frame_bytes, mmap, channel)
        }),
        PCM_SYNC_PTR => sync_ptr(owner, device, arg),
        PCM_WRITEI => writei(owner, device, arg, nonblock),
        PCM_READI => err(Errno::Ebadf),
        _ => err(Errno::Enotty),
    }
}

/// Raw `write(2)` on the pcm fd: whole frames only, returning bytes.
/// # C: O(bytes) plus period waits
/// # Sleeps: yes, unless `nonblock`
pub fn write_bytes(owner: crate::SoundOwnerKey, device: crate::ops::PcmDevice, buf: &[u8], nonblock: bool) -> Result<usize, i64> {
    let Some((state, fb)) = with(owner, device, |p| (p.rt.state(), u64::from(p.frame_bytes))) else { return Err(err(Errno::Enodev)); };
    if state == STATE_OPEN { return Err(err(Errno::Ebadfd)); }
    if fb == 0 || buf.len() as u64 % fb != 0 { return Err(err(Errno::Einval)); }
    match pcm_xfer::write(owner, device, buf, buf.len() as u64 / fb, nonblock) {
        Ok(frames) => Ok((frames * fb) as usize),
        Err(e) => Err(e.rv()),
    }
}

/// Readiness of a playback descriptor: writable once `avail_min` frames are
/// free while prepared, running or paused; any other state is an error.
/// # C: O(1)
pub(crate) fn poll_mask(owner: crate::SoundOwnerKey, device: crate::ops::PcmDevice) -> u32 {
    let ok = vfs::POLL_OUT | vfs::POLL_WRNORM;
    let guard = PCM.lock();
    let Some(p) = guard.iter().find(|p| p.owner == owner && p.device == device) else { return ok | vfs::POLL_ERR; };
    crate::pcm_elapsed::ready_mask(p.rt.state(), p.rt.avail(p.buffer_frames, false), p.rt.avail_min(), false, ok)
}

/// SNDRV_PCM_IOCTL_DELAY: frames queued ahead of the hardware.
fn delay(owner: crate::SoundOwnerKey, device: crate::ops::PcmDevice, arg: u64) -> i64 {
    if let Err(e) = pcm_xfer::hwsync(owner, device) { return err(e); }
    let guard = PCM.lock();
    let Some(p) = guard.iter().find(|p| p.owner == owner && p.device == device) else { return err(Errno::Enodev); };
    write_long(arg, p.rt.delay(p.buffer_frames, false))
}

/// SNDRV_PCM_IOCTL_PAUSE: `arg` non-zero pauses, zero releases.
fn pause(owner: crate::SoundOwnerKey, device: crate::ops::PcmDevice, arg: u64) -> i64 {
    let want_pause = arg != 0;
    if crate::ops::info_flags_for(owner, device) & PCM_INFO_PAUSE == 0 { return err(Errno::Enosys); }
    {
        let guard = PCM.lock();
        let Some(p) = guard.iter().find(|p| p.owner == owner && p.device == device) else { return err(Errno::Enodev); };
        if want_pause && p.rt.state() != STATE_RUNNING { return err(Errno::Ebadfd); }
        if !want_pause && p.rt.state() != STATE_PAUSED { return err(Errno::Ebadfd); }
    }
    if !crate::ops::pcm_pause_for(owner, device, want_pause) { return err(Errno::Enotty); }
    let mut guard = PCM.lock();
    let Some(p) = guard.iter_mut().find(|p| p.owner == owner && p.device == device) else { return err(Errno::Enodev); };
    p.rt.time.stamp_trigger();
    p.rt.set_state(if want_pause { STATE_PAUSED } else { STATE_RUNNING });
    0
}

/// SNDRV_PCM_IOCTL_RESET: zero the pointers without leaving PREPARED.
fn reset(owner: crate::SoundOwnerKey, device: crate::ops::PcmDevice) -> i64 {
    let mut guard = PCM.lock();
    let Some(p) = guard.iter_mut().find(|p| p.owner == owner && p.device == device) else { return err(Errno::Enodev); };
    p.rt.reset_ptrs();
    0
}

fn hw_free(owner: crate::SoundOwnerKey, device: crate::ops::PcmDevice) -> i64 {
    if !crate::ops::pcm_hw_free_for(owner, device) { return err(Errno::Eio); }
    let mut guard = PCM.lock();
    let Some(p) = guard.iter_mut().find(|p| p.owner == owner && p.device == device) else { return err(Errno::Enodev); };
    p.rt.set_state(STATE_OPEN);
    0
}

/// PREPARE: a paused stream is released and stopped first; a running (or
/// draining) stream is EBUSY; an XRUN recovers here. # C: O(driver prepare)
fn prepare(owner: crate::SoundOwnerKey, device: crate::ops::PcmDevice) -> i64 {
    let Some(state) = with(owner, device, |p| p.rt.state()) else { return err(Errno::Enodev); };
    if state == STATE_PAUSED {
        let _ = crate::ops::pcm_pause_for(owner, device, false);
        let _ = crate::ops::pcm_trigger_for(owner, device, false);
        with(owner, device, |p| p.rt.set_state(STATE_SETUP));
    }
    let Some(state) = with(owner, device, |p| p.rt.state()) else { return err(Errno::Enodev); };
    if let Err(e) = crate::pcm_wait::prepare(state, false) { return err(e); }
    if !crate::ops::pcm_prepare_for(owner, device) { return err(Errno::Eio); }
    let mut guard = PCM.lock();
    let Some(p) = guard.iter_mut().find(|p| p.owner == owner && p.device == device) else { return err(Errno::Enodev); };
    p.rt.reset_ptrs();
    p.rt.set_state(STATE_PREPARED);
    0
}

fn start(owner: crate::SoundOwnerKey, device: crate::ops::PcmDevice) -> i64 {
    if !crate::ops::pcm_trigger_for(owner, device, true) { return err(Errno::Eio); }
    let mut guard = PCM.lock();
    let Some(p) = guard.iter_mut().find(|p| p.owner == owner && p.device == device) else { return err(Errno::Enodev); };
    p.rt.time.stamp_trigger();
    p.rt.set_state(STATE_RUNNING);
    0
}

fn drop_stream(owner: crate::SoundOwnerKey, device: crate::ops::PcmDevice) -> i64 {
    if !crate::ops::pcm_trigger_for(owner, device, false) { return err(Errno::Eio); }
    let mut guard = PCM.lock();
    let Some(p) = guard.iter_mut().find(|p| p.owner == owner && p.device == device) else { return err(Errno::Enodev); };
    p.rt.time.stamp_trigger();
    p.rt.reset_ptrs();
    p.rt.set_state(STATE_SETUP);
    0
}

/// The protocol version the caller speaks; alsa-lib refuses the open when
/// a 2.0.14+ device rejects it. The version only gates status/control mmap
/// for a substream advertising application-pointer sync, which no substream
/// here does, so reading it is the whole contract. # C: O(1)
pub(crate) fn read_user_pversion(arg: u64) -> i64 {
    match UserBuf::new(arg, 4) { Some(b) => { let _ = b.r32(0); 0 } None => err(Errno::Efault) }
}

fn write_int(arg: u64, v: u32) -> i64 {
    match UserBuf::new(arg, 4) { Some(b) => { b.w32(0, v); 0 } None => err(Errno::Efault) }
}

fn write_long(arg: u64, v: u64) -> i64 {
    match UserBuf::new(arg, 8) { Some(b) => { b.w64(0, v); 0 } None => err(Errno::Efault) }
}

fn tstamp(owner: crate::SoundOwnerKey, device: crate::ops::PcmDevice, arg: u64) -> i64 {
    let b = match UserBuf::new(arg, 4) { Some(b) => b, None => return err(Errno::Efault) };
    let mut guard = PCM.lock();
    let Some(p) = guard.iter_mut().find(|p| p.owner == owner && p.device == device) else { return err(Errno::Enodev); };
    match p.rt.time.set_kind(b.r32(0)) { Ok(()) => 0, Err(e) => err(e) }
}

fn pcm_info(owner: crate::SoundOwnerKey, card: u32, device: crate::ops::PcmDevice, arg: u64) -> i64 {
    if caps(owner, device).is_none() || !is_registered(owner) { return err(Errno::Enodev); }
    let b = match UserBuf::new(arg, PCM_INFO_SIZE) { Some(b) => b, None => return err(Errno::Efault) };
    let Some(ident) = crate::ops::identity(owner) else { return err(Errno::Enodev); };
    crate::pcm_info::write(&b, card, device, STREAM_PLAYBACK, &ident.id,
                           &crate::identity::pcm_stream_name(&ident, false));
    0
}

/// SW_PARAMS: an unconfigured stream is EBADFD; a zero `avail_min` or an
/// inconsistent silence pair is EINVAL; a running stream re-checks its
/// thresholds at once (an `avail` already past the new `stop_threshold` is
/// XRUN and EPIPE). The boundary is written back either way.
/// # C: O(1) plus a driver stop
fn sw_params(owner: crate::SoundOwnerKey, device: crate::ops::PcmDevice, arg: u64) -> i64 {
    let b = match UserBuf::new(arg, SW_PARAMS_SIZE) { Some(b) => b, None => return err(Errno::Efault) };
    let r = with(owner, device, |p| {
        if p.rt.state() == STATE_OPEN { return Err(Errno::Ebadfd); }
        let (silence_threshold, silence_size) = (b.r64(SWP_SILENCE_THRESHOLD), b.r64(SWP_SILENCE_SIZE));
        let mut time = p.rt.time;
        time.apply_sw(&b)?;
        if b.r64(SWP_AVAIL_MIN) == 0 { return Err(Errno::Einval); }
        if silence_size >= BOUNDARY { if silence_threshold != 0 { return Err(Errno::Einval); } }
        else if silence_size > silence_threshold || silence_threshold > u64::from(p.buffer_frames) { return Err(Errno::Einval); }
        p.rt.time = time;
        p.rt.set_avail_min(b.r64(SWP_AVAIL_MIN));
        p.start_threshold = b.r64(SWP_START_THRESHOLD);
        p.stop_threshold = b.r64(SWP_STOP_THRESHOLD);
        b.w64(SWP_BOUNDARY, BOUNDARY);
        let running = matches!(p.rt.state(), STATE_RUNNING | STATE_DRAINING | STATE_PAUSED);
        let ended = running && crate::ops::pcm_pointer_for(owner, device).is_some() && pcm_xfer::settle(p);
        Ok(ended)
    });
    match r {
        None => err(Errno::Enodev),
        Some(Err(e)) => err(e),
        Some(Ok(stop)) => {
            stop_if(owner, device, Some(pcm_xfer::Update { moved: false, stop }));
            if stop { err(Errno::Epipe) } else { 0 }
        }
    }
}

fn pcm_status(owner: crate::SoundOwnerKey, device: crate::ops::PcmDevice, arg: u64) -> i64 {
    let b = match UserBuf::new(arg, STATUS_SIZE) { Some(b) => b, None => return err(Errno::Efault) };
    let _ = update_hw_ptr(owner, device, false);
    let guard = PCM.lock();
    let Some(p) = guard.iter().find(|p| p.owner == owner && p.device == device) else { return err(Errno::Enodev); };
    b.zero(0, STATUS_SIZE);
    let avail = p.rt.avail(p.buffer_frames, false);
    b.w32(ST_STATE, p.rt.state());
    b.w64(ST_APPL_PTR, p.rt.appl_ptr());
    b.w64(ST_HW_PTR, p.rt.hw_ptr());
    b.w64(ST_AVAIL, avail);
    b.w64(ST_AVAIL_MAX, avail);
    p.rt.time.write_status(&b, p.rt.state());
    0
}

fn sync_ptr(owner: crate::SoundOwnerKey, device: crate::ops::PcmDevice, arg: u64) -> i64 {
    let b = match UserBuf::new(arg, SYNC_PTR_SIZE) { Some(b) => b, None => return err(Errno::Efault) };
    let flags = b.r32(SP_FLAGS);
    if flags & SYNC_PTR_HWSYNC != 0 {
        if let Err(e) = pcm_xfer::hwsync(owner, device) { return err(e); }
    }
    let mut stop = false;
    let mut guard = PCM.lock();
    let Some(p) = guard.iter_mut().find(|p| p.owner == owner && p.device == device) else { return err(Errno::Enodev); };
    if flags & SYNC_PTR_APPL == 0 { p.rt.set_appl_ptr(b.r64(SP_CONTROL_APPL_PTR)); }
    if flags & SYNC_PTR_AVAIL_MIN == 0 { p.rt.set_avail_min(b.r64(SP_CONTROL_AVAIL_MIN)); }
    if p.access == ACCESS_MMAP_INTERLEAVED {
        let committed = crate::ops::pcm_ack_for(owner, device, false, p.rt.appl_ptr(), p.rt.hw_ptr(),
                                                p.frame_bytes, p.buffer_frames);
        let u = update_locked(owner, p, false);
        if u.is_none() {
            if let Some(hw) = committed { p.rt.set_hw_ptr(hw); }
        }
        stop = u.is_some_and(|u| u.stop);
    }
    b.w32(SP_STATUS_STATE, p.rt.state());
    b.w64(SP_STATUS_HW_PTR, p.rt.hw_ptr());
    b.w64(SP_CONTROL_APPL_PTR, p.rt.appl_ptr());
    b.w64(SP_CONTROL_AVAIL_MIN, p.rt.avail_min());
    p.rt.time.write_sync(&b, p.rt.state());
    drop(guard);
    stop_if(owner, device, Some(pcm_xfer::Update { moved: false, stop }));
    0
}

/// WRITEI: the result word is zeroed first and carries the frames written;
/// the ioctl itself returns 0, or the error when nothing was written.
/// # C: O(frames) plus period waits
/// # Sleeps: yes, unless `nonblock`
fn writei(owner: crate::SoundOwnerKey, device: crate::ops::PcmDevice, arg: u64, nonblock: bool) -> i64 {
    let Some(state) = with(owner, device, |p| p.rt.state()) else { return err(Errno::Enodev); };
    if state == STATE_OPEN { return err(Errno::Ebadfd); }
    let Some(xf) = UserBuf::new(arg, XFERI_SIZE) else { return err(Errno::Efault) };
    xf.w64(XFERI_RESULT, 0);
    let frames = xf.r64(XFERI_FRAMES);
    let fb = with(owner, device, |p| u64::from(p.frame_bytes)).unwrap_or(0);
    let src: Option<UserBuf> = usize::try_from(frames.saturating_mul(fb)).ok().and_then(|n| UserBuf::new(xf.r64(XFERI_BUF), n));
    let result = pcm_xfer::write(owner, device, &src, frames, nonblock);
    match result {
        Ok(n) => { xf.w64(XFERI_RESULT, n); 0 }
        Err(e) => { xf.w64(XFERI_RESULT, e.rv() as u64); e.rv() }
    }
}
