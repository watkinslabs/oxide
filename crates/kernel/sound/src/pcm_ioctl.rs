use syscall::errno::Errno;

use crate::pcm::pcm_refine::{limits_for, refine_params, Hw};
use crate::pcm::pcm_state::{is_registered, PCM};
use crate::pcm_hwptr::Geometry;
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
        let mut guard = PCM.lock();
        let Some(p) = guard.iter_mut().find(|p| p.owner == owner && p.device == device) else { return err(Errno::Enodev); };
        p.access = r.access;
        p.format = r.format;
        p.rate = r.rate;
        p.channels = r.channels;
        p.frame_bytes = r.frame_bytes;
        p.period_frames = r.period_frames;
        p.buffer_frames = r.buffer_frames;
        p.rt.reset_ptrs();
        p.rt.set_state(STATE_SETUP);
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

/// Handle one `SNDRV_PCM_IOCTL_*` on the playback substream.
/// # C: O(1) excluding the blocking transfer in WRITEI
pub fn handle(owner: crate::SoundOwnerKey, card: u32, device: crate::ops::PcmDevice, nr: u64, arg: u64) -> i64 {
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
        PCM_DRAIN => drain(owner, device),
        PCM_PAUSE => pause(owner, device, arg),
        PCM_RESET => reset(owner, device),
        PCM_HWSYNC => { let _ = update_hw_ptr(owner, device, false); 0 }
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
        PCM_WRITEI => writei(owner, device, arg),
        PCM_READI => err(Errno::Ebadf),
        _ => err(Errno::Enotty),
    }
}

/// Raw `write(2)` on the pcm fd.
/// # C: O(bytes/period × TXQ round-trip)
pub fn write_bytes(owner: crate::SoundOwnerKey, device: crate::ops::PcmDevice, buf: &[u8]) -> usize {
    let (fb, state) = {
        let guard = PCM.lock();
        let Some(p) = guard.iter().find(|p| p.owner == owner && p.device == device) else { return 0; };
        (p.frame_bytes as u64, p.rt.state())
    };
    if state == STATE_OPEN || state == STATE_SETUP { return 0; }
    if state == STATE_PREPARED {
        if !crate::ops::pcm_trigger_for(owner, device, true) { return 0; }
        let mut guard = PCM.lock();
        let Some(p) = guard.iter_mut().find(|p| p.owner == owner && p.device == device) else { return 0; };
        p.rt.time.stamp_trigger();
        p.rt.set_state(STATE_RUNNING);
    }
    let n = crate::ops::pcm_submit_for(owner, device, buf);
    if n > 0 { transferred(owner, device, n as u64 / fb.max(1)); }
    n
}

/// Account `frames` the application just handed the card. A card that
/// reports no ring position consumed them synchronously, so `hw_ptr` follows
/// `appl_ptr`; otherwise the position is re-read. # C: O(1)
fn transferred(owner: crate::SoundOwnerKey, device: crate::ops::PcmDevice, frames: u64) {
    let mut guard = PCM.lock();
    let Some(p) = guard.iter_mut().find(|p| p.owner == owner && p.device == device) else { return; };
    p.rt.advance_appl(frames);
    if update_locked(owner, p, false).is_none() {
        let appl = p.rt.appl_ptr();
        p.rt.set_hw_ptr(appl);
    }
}

/// Fold the card's ring position into `hw_ptr` while the stream runs. `None`
/// when the card reports no position. # C: O(1)
fn update_locked(owner: crate::SoundOwnerKey, p: &mut crate::pcm::pcm_state::Pcm, elapsed: bool) -> Option<bool> {
    let pos = crate::ops::pcm_pointer_for(owner, p.device)?;
    let state = p.rt.state();
    if state != STATE_RUNNING && state != STATE_DRAINING { return Some(false); }
    let g = Geometry { buffer: p.buffer_frames.into(), period: p.period_frames.into(), rate: p.rate };
    Some(p.rt.update_hw_ptr(pos, g, elapsed))
}

/// Refresh `hw_ptr` from the card's ring position (HWSYNC, STATUS, DELAY,
/// period elapsed). True when it moved. # C: O(1)
pub(crate) fn update_hw_ptr(owner: crate::SoundOwnerKey, device: crate::ops::PcmDevice, elapsed: bool) -> bool {
    let mut guard = PCM.lock();
    let Some(p) = guard.iter_mut().find(|p| p.owner == owner && p.device == device) else { return false; };
    update_locked(owner, p, elapsed).unwrap_or(false)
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
    let _ = update_hw_ptr(owner, device, false);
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

/// SNDRV_PCM_IOCTL_DRAIN: play out what is queued, then stop.
fn drain(owner: crate::SoundOwnerKey, device: crate::ops::PcmDevice) -> i64 {
    let state = {
        let guard = PCM.lock();
        let Some(p) = guard.iter().find(|p| p.owner == owner && p.device == device) else { return err(Errno::Enodev); };
        p.rt.state()
    };
    if state == STATE_OPEN { return err(Errno::Ebadfd); }
    if state == STATE_RUNNING && !crate::ops::pcm_drain_for(owner, device) { return err(Errno::Eio); }
    drop_stream(owner, device)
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

fn prepare(owner: crate::SoundOwnerKey, device: crate::ops::PcmDevice) -> i64 {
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

fn sw_params(owner: crate::SoundOwnerKey, device: crate::ops::PcmDevice, arg: u64) -> i64 {
    let b = match UserBuf::new(arg, SW_PARAMS_SIZE) { Some(b) => b, None => return err(Errno::Efault) };
    let st = b.r64(SWP_START_THRESHOLD);
    let mut guard = PCM.lock();
    let Some(p) = guard.iter_mut().find(|p| p.owner == owner && p.device == device) else { return err(Errno::Enodev); };
    if let Err(e) = p.rt.time.apply_sw(&b) { return err(e); }
    p.rt.set_avail_min(b.r64(SWP_AVAIL_MIN));
    p.start_threshold = if st == 0 { 1 } else { st };
    b.w64(SWP_BOUNDARY, BOUNDARY);
    0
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
    if flags & SYNC_PTR_HWSYNC != 0 { let _ = update_hw_ptr(owner, device, false); }
    let mut guard = PCM.lock();
    let Some(p) = guard.iter_mut().find(|p| p.owner == owner && p.device == device) else { return err(Errno::Enodev); };
    if flags & SYNC_PTR_APPL == 0 { p.rt.set_appl_ptr(b.r64(SP_CONTROL_APPL_PTR)); }
    if flags & SYNC_PTR_AVAIL_MIN == 0 { p.rt.set_avail_min(b.r64(SP_CONTROL_AVAIL_MIN)); }
    if p.access == ACCESS_MMAP_INTERLEAVED {
        let committed = crate::ops::pcm_mmap_commit_for(owner, device, false, p.rt.appl_ptr(), p.rt.hw_ptr(),
                                                        p.frame_bytes, p.buffer_frames);
        if update_locked(owner, p, false).is_none() {
            if let Some(hw) = committed { p.rt.set_hw_ptr(hw); }
        }
    }
    b.w32(SP_STATUS_STATE, p.rt.state());
    b.w64(SP_STATUS_HW_PTR, p.rt.hw_ptr());
    b.w64(SP_CONTROL_APPL_PTR, p.rt.appl_ptr());
    b.w64(SP_CONTROL_AVAIL_MIN, p.rt.avail_min());
    p.rt.time.write_sync(&b, p.rt.state());
    0
}

fn writei(owner: crate::SoundOwnerKey, device: crate::ops::PcmDevice, arg: u64) -> i64 {
    let xf = match UserBuf::new(arg, XFERI_SIZE) { Some(b) => b, None => return err(Errno::Efault) };
    let ubuf = xf.r64(XFERI_BUF);
    let frames = xf.r64(XFERI_FRAMES);
    let (fb, mut state, start_thr) = {
        let guard = PCM.lock();
        let Some(p) = guard.iter().find(|p| p.owner == owner && p.device == device) else { return err(Errno::Enodev); };
        (p.frame_bytes as u64, p.rt.state(), p.start_threshold)
    };
    if fb == 0 || frames == 0 { return 0; }
    let bytes = frames * fb;
    let src = match UserBuf::new(ubuf, bytes as usize) { Some(b) => b, None => return err(Errno::Efault) };
    if state == STATE_OPEN || state == STATE_SETUP { return err(Errno::Ebadf); }

    if state == STATE_PREPARED {
        let appl = {
            let guard = PCM.lock();
            let Some(p) = guard.iter().find(|p| p.owner == owner && p.device == device) else { return err(Errno::Enodev); };
            p.rt.appl_ptr()
        };
        if appl + frames >= start_thr {
            if !crate::ops::pcm_trigger_for(owner, device, true) { return err(Errno::Eio); }
            let mut guard = PCM.lock();
            let Some(p) = guard.iter_mut().find(|p| p.owner == owner && p.device == device) else { return err(Errno::Enodev); };
            p.rt.time.stamp_trigger();
            p.rt.set_state(STATE_RUNNING);
            state = STATE_RUNNING;
        }
    }
    if state != STATE_RUNNING {}

    let mut staged = [0u8; hal::PAGE_SIZE_BYTES as usize];
    let mut done: u64 = 0;
    while done < bytes {
        let chunk = ((bytes - done) as usize).min(staged.len());
        for i in 0..chunk { staged[i] = src.r8(done as usize + i); }
        let n = crate::ops::pcm_submit_for(owner, device, &staged[..chunk]);
        if n == 0 { break; }
        done += n as u64;
        if n < chunk { break; }
    }
    let wrote_frames = done / fb;
    transferred(owner, device, wrote_frames);
    xf.w64(XFERI_RESULT, wrote_frames);
    if wrote_frames == 0 { err(Errno::Eio) } else { wrote_frames as i64 }
}
