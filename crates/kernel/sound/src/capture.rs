// ALSA PCM core for virtio-snd INPUT substreams (card N, dev 0 capture).
// Mirror of pcm.rs for the RXQ direction: substream state machine + the
// SNDRV_PCM_IOCTL_* ABI, sharing pcm::refine_params (the device-free
// refinement) and driving the card driver's capture ops (cap_hw_params /
// cap_prepare / cap_trigger / cap_hw_free / pcm_recv).
//
// Transfer model: blocking interleaved readi — pcm_recv posts an RXQ buffer
// and blocks until the device fills it, so a READI returns one period of
// captured PCM (silence when the host audiodev has no input source).

use alloc::vec::Vec;
use sync::{Spinlock, TaskList as L};
use syscall::errno::Errno;

use crate::uapi::*;
use crate::pcm::{limits_for, refine_params, Hw};
use crate::pcm_hwptr::Geometry;
use crate::runtime::{Runtime, BOUNDARY};

struct Cap {
    owner: crate::SoundOwnerKey,
    device: crate::ops::PcmDevice,
    access: u32,
    format: u32,
    subformat: u32,
    rate_num: u32,
    rate_den: u32,
    channels: u32,
    frame_bytes: u32,
    period_frames: u32,
    buffer_frames: u32,
    rate: u32,
    rt: Runtime,
}
static CAP: Spinlock<Vec<Cap>, L> = Spinlock::new(Vec::new());

fn initial(owner: crate::SoundOwnerKey, device: crate::ops::PcmDevice) -> Cap {
    Cap { owner, device, access: ACCESS_RW_INTERLEAVED, format: FMT_S16_LE, subformat: 0, rate_num: 44100, rate_den: 1, channels: 2, frame_bytes: 4, period_frames: 512, buffer_frames: 1024, rate: 44100, rt: Runtime::new() }
}

/// # C: O(cards)
pub(crate) fn register_card(owner: crate::SoundOwnerKey) {
    let card = crate::card_number(owner).unwrap_or(0);
    let mut guard = CAP.lock();
    if !guard.iter().any(|c| c.owner == owner) {
        let count = crate::ops::pcm_devices(owner).max(1);
        for device in 0..count {
            if device == 0 || crate::ops::cap_caps_for(owner, device).is_some() {
                let mut c = initial(owner, device);
                c.rt.card = card;
                guard.push(c);
            }
        }
    }
}

/// # C: O(cards)
pub(crate) fn unregister_card(owner: crate::SoundOwnerKey) {
    let mut guard = CAP.lock();
    for c in guard.iter_mut().filter(|c| c.owner == owner) { c.rt.release(); }
    guard.retain(|c| c.owner != owner);
}

#[cfg(test)]
/// # C: O(cards)
pub(crate) fn registered_count() -> usize {
    CAP.lock().len()
}

/// Run `f` on `device`'s capture runtime and geometry under the registry
/// lock. # C: O(cards)
pub(crate) fn with<R>(owner: crate::SoundOwnerKey, device: crate::ops::PcmDevice,
                      f: impl FnOnce(&mut Runtime, crate::substream::HwView) -> R) -> Option<R> {
    let mut guard = CAP.lock();
    let c = guard.iter_mut().find(|c| c.owner == owner && c.device == device)?;
    let hw = crate::substream::HwView {
        access: c.access, format: c.format, subformat: c.subformat, channels: c.channels, rate: c.rate,
        rate_num: c.rate_num, rate_den: c.rate_den, period: c.period_frames, buffer: c.buffer_frames,
    };
    Some(f(&mut c.rt, hw))
}

fn is_registered(owner: crate::SoundOwnerKey) -> bool {
    CAP.lock().iter().any(|c| c.owner == owner)
}

/// Resolve one capture PCM mmap offset to the sound-core status/control page
/// or the driver-owned DMA page. # C: O(1)
pub(crate) fn mmap_frame(owner: crate::SoundOwnerKey, device: crate::ops::PcmDevice, offset: u64) -> Option<u64> {
    let mut guard = CAP.lock();
    let c = guard.iter_mut().find(|c| c.owner == owner && c.device == device)?;
    if let Some(pa) = c.rt.frame(offset) { return Some(pa); }
    if c.rt.state() == STATE_OPEN || c.access != ACCESS_MMAP_INTERLEAVED { return None; }
    drop(guard);
    crate::ops::pcm_mmap_frame_for(owner, device, true, offset)
}

#[cfg(test)]
/// # C: O(cards)
pub(crate) fn has_card(owner: crate::SoundOwnerKey) -> bool { is_registered(owner) }

fn err(e: Errno) -> i64 { -(e.as_i32() as i64) }

/// Device INPUT caps `(virtio_formats, virtio_rates, ch_min, ch_max)`.
fn caps(owner: crate::SoundOwnerKey, device: crate::ops::PcmDevice) -> Option<(u64, u64, u8, u8)> { crate::ops::cap_caps_for(owner, device) }

/// Capture HW_REFINE/HW_PARAMS: refine against the INPUT caps; on commit
/// apply via the capture ops + record geometry. # C: O(CONTROLQ)
fn refine(owner: crate::SoundOwnerKey, device: crate::ops::PcmDevice, b: &UserBuf, commit: bool) -> i64 {
    let Some((vf, vr, ch_min, ch_max)) = caps(owner, device) else {
        return err(Errno::Enodev);
    };
    let mmap = if crate::ops::pcm_mmap_available(owner, device) { PCM_INFO_MMAP | PCM_INFO_MMAP_VALID } else { 0 };
    let hw = Hw::new(vf, vr, ch_min, ch_max, &limits_for(owner, device), crate::ops::info_flags_for(owner, device) | mmap);
    let r = match refine_params(b, &hw, commit) { Ok(Some(r)) => r, Ok(None) => return 0, Err(e) => return e };
    if commit {
        if !crate::ops::cap_hw_params_for(owner, device, r.format, r.rate,
                                      r.channels as u8, r.period_bytes, r.buffer_bytes) {
            return err(Errno::Eio);
        }
        let mut guard = CAP.lock();
        let Some(c) = guard.iter_mut().find(|c| c.owner == owner && c.device == device) else {
            return err(Errno::Enodev);
        };
        c.access = r.access; c.channels = r.channels; c.frame_bytes = r.frame_bytes; c.buffer_frames = r.buffer_frames;
        c.period_frames = r.period_frames; c.rate = r.rate; c.format = r.format;
        (c.subformat, c.rate_num, c.rate_den) = (r.subformat, r.rate_num, r.rate_den);
        c.rt.sw = crate::runtime::SwParams::for_buffer(r.buffer_frames.into());
        c.rt.reset_ptrs(); c.rt.set_state(STATE_SETUP);
    }
    0
}

/// Handle one `SNDRV_PCM_IOCTL_*` on the capture substream. # C: O(1)
/// excluding the blocking transfer in READI
pub fn handle(owner: crate::SoundOwnerKey, card: u32, device: crate::ops::PcmDevice, nr: u64, arg: u64) -> i64 {
    match nr {
        PCM_PVERSION => match UserBuf::new(arg, 4) { Some(b) => { b.w32(0, SNDRV_PCM_VERSION); 0 } None => err(Errno::Efault) },
        PCM_INFO => pcm_info(owner, card, device, arg),
        PCM_TSTAMP | PCM_TTSTAMP => tstamp(owner, device, arg),
        PCM_USER_PVERSION => crate::pcm::read_user_pversion(arg),
        PCM_HW_REFINE => match UserBuf::new(arg, HW_PARAMS_SIZE) { Some(b) => refine(owner, device, &b, false), None => err(Errno::Efault) },
        PCM_HW_PARAMS => match UserBuf::new(arg, HW_PARAMS_SIZE) { Some(b) => refine(owner, device, &b, true), None => err(Errno::Efault) },
        PCM_HW_FREE => {
            if !crate::ops::cap_hw_free_for(owner, device) {
                return err(Errno::Eio);
            }
            let mut guard = CAP.lock();
            let Some(c) = guard.iter_mut().find(|c| c.owner == owner && c.device == device) else {
                return err(Errno::Enodev);
            };
            c.rt.set_state(STATE_OPEN);
            0
        }
        PCM_SW_PARAMS => sw_params(owner, device, arg),
        PCM_PREPARE => {
            if !crate::ops::cap_prepare_for(owner, device) { return err(Errno::Eio); }
            let mut guard = CAP.lock();
            let Some(c) = guard.iter_mut().find(|c| c.owner == owner && c.device == device) else {
                return err(Errno::Enodev);
            };
            c.rt.reset_ptrs(); c.rt.set_state(STATE_PREPARED); 0
        }
        PCM_START => {
            if !crate::ops::cap_trigger_for(owner, device, true) { return err(Errno::Eio); }
            let mut guard = CAP.lock();
            let Some(c) = guard.iter_mut().find(|c| c.owner == owner && c.device == device) else {
                return err(Errno::Enodev);
            };
            c.rt.time.stamp_trigger(); c.rt.set_state(STATE_RUNNING); 0
        }
        PCM_DROP | PCM_DRAIN => {
            if !crate::ops::cap_trigger_for(owner, device, false) {
                return err(Errno::Eio);
            }
            let mut guard = CAP.lock();
            let Some(c) = guard.iter_mut().find(|c| c.owner == owner && c.device == device) else {
                return err(Errno::Enodev);
            };
            c.rt.time.stamp_trigger(); c.rt.reset_ptrs(); c.rt.set_state(STATE_SETUP); 0
        }
        PCM_HWSYNC => { let _ = update_hw_ptr(owner, device, false); 0 }
        PCM_DELAY => delay(owner, device, arg),
        PCM_STATUS => status(owner, device, arg),
        PCM_STATUS_EXT => crate::pcm_channel::status_ext(arg, |arg| status(owner, device, arg)),
        PCM_CHANNEL_INFO => crate::pcm_channel::channel_info(arg, |channel| {
            let mmap = crate::ops::pcm_mmap_available(owner, device);
            let guard = CAP.lock();
            let Some(c) = guard.iter().find(|c| c.owner == owner && c.device == device) else { return Err(Errno::Enodev); };
            crate::pcm_channel::channel_area(c.rt.state(), c.channels, c.frame_bytes, mmap, channel)
        }),
        PCM_SYNC_PTR => sync_ptr(owner, device, arg),
        PCM_READI => readi(owner, device, arg),
        PCM_WRITEI => err(Errno::Ebadf),
        _ => err(Errno::Enotty),
    }
}

fn pcm_info(owner: crate::SoundOwnerKey, card: u32, device: crate::ops::PcmDevice, arg: u64) -> i64 {
    if caps(owner, device).is_none() || !is_registered(owner) {
        return err(Errno::Enodev);
    }
    let b = match UserBuf::new(arg, PCM_INFO_SIZE) { Some(b) => b, None => return err(Errno::Efault) };
    let Some(ident) = crate::ops::identity(owner) else { return err(Errno::Enodev); };
    crate::pcm_info::write(&b, &crate::pcm_info::info(owner, card, device, STREAM_CAPTURE, &ident));
    0
}

fn tstamp(owner: crate::SoundOwnerKey, device: crate::ops::PcmDevice, arg: u64) -> i64 {
    let b = match UserBuf::new(arg, 4) { Some(b) => b, None => return err(Errno::Efault) };
    let mut guard = CAP.lock();
    let Some(c) = guard.iter_mut().find(|c| c.owner == owner && c.device == device) else { return err(Errno::Enodev); };
    match c.rt.time.set_kind(b.r32(0)) { Ok(()) => 0, Err(e) => err(e) }
}

fn sw_params(owner: crate::SoundOwnerKey, device: crate::ops::PcmDevice, arg: u64) -> i64 {
    let b = match UserBuf::new(arg, SW_PARAMS_SIZE) { Some(b) => b, None => return err(Errno::Efault) };
    let mut guard = CAP.lock();
    let Some(c) = guard.iter_mut().find(|c| c.owner == owner && c.device == device) else { return err(Errno::Enodev); };
    if let Err(e) = c.rt.time.apply_sw(&b) { return err(e); }
    c.rt.set_avail_min(b.r64(SWP_AVAIL_MIN));
    c.rt.sw = crate::runtime::SwParams::load(&b);
    b.w64(SWP_BOUNDARY, BOUNDARY);
    0
}

/// Fold the card's capture ring position into `hw_ptr` while the stream
/// runs. `None` when the card reports no position. # C: O(1)
fn update_locked(c: &mut Cap, elapsed: bool) -> Option<bool> {
    let pos = crate::ops::cap_pointer_for(c.owner, c.device)?;
    let state = c.rt.state();
    if state != STATE_RUNNING && state != STATE_DRAINING { return Some(false); }
    let g = Geometry { buffer: c.buffer_frames.into(), period: c.period_frames.into(), rate: c.rate };
    let moved = c.rt.update_hw_ptr(pos, g, elapsed);
    let err = c.rt.take_ptr_error();
    crate::pcm_debug::report(c.rt.xrun_debug(), c.rt.card, c.device, true, elapsed, err, false);
    Some(moved)
}

/// Refresh `hw_ptr` from the card's capture position (HWSYNC, STATUS, DELAY,
/// period elapsed); a card without one keeps the core's accounting. True
/// when it moved. # C: O(1)
pub(crate) fn update_hw_ptr(owner: crate::SoundOwnerKey, device: crate::ops::PcmDevice, elapsed: bool) -> bool {
    let mut guard = CAP.lock();
    let Some(c) = guard.iter_mut().find(|c| c.owner == owner && c.device == device) else { return false; };
    update_locked(c, elapsed).unwrap_or(false)
}

/// Account `frames` the application just read. A card that reports no ring
/// position delivered them synchronously, so `hw_ptr` follows `appl_ptr`.
/// # C: O(1)
fn transferred(owner: crate::SoundOwnerKey, device: crate::ops::PcmDevice, frames: u64) {
    let mut guard = CAP.lock();
    let Some(c) = guard.iter_mut().find(|c| c.owner == owner && c.device == device) else { return; };
    c.rt.advance_appl(frames);
    if update_locked(c, false).is_none() {
        let appl = c.rt.appl_ptr();
        c.rt.set_hw_ptr(appl);
    }
}

/// Readiness of a capture descriptor: readable once `avail_min` frames are
/// captured while prepared, running or paused. A card that reports no ring
/// position delivers on demand in a blocking read, so it is always readable
/// there. # C: O(1)
pub(crate) fn poll_mask(owner: crate::SoundOwnerKey, device: crate::ops::PcmDevice) -> u32 {
    let ok = vfs::POLL_IN | vfs::POLL_RDNORM;
    let positioned = crate::ops::cap_pointer_for(owner, device).is_some();
    let guard = CAP.lock();
    let Some(c) = guard.iter().find(|c| c.owner == owner && c.device == device) else { return ok | vfs::POLL_ERR; };
    let avail = if positioned { c.rt.avail(c.buffer_frames, true) } else { u64::MAX };
    crate::pcm_elapsed::ready_mask(c.rt.state(), avail, c.rt.avail_min(), true, ok)
}

/// SNDRV_PCM_IOCTL_DELAY: captured frames the application has not read.
fn delay(owner: crate::SoundOwnerKey, device: crate::ops::PcmDevice, arg: u64) -> i64 {
    let Some(b) = UserBuf::new(arg, 8) else { return err(Errno::Efault); };
    let _ = update_hw_ptr(owner, device, false);
    let guard = CAP.lock();
    let Some(c) = guard.iter().find(|c| c.owner == owner && c.device == device) else { return err(Errno::Enodev); };
    b.w64(0, c.rt.delay(c.buffer_frames, true));
    0
}

fn status(owner: crate::SoundOwnerKey, device: crate::ops::PcmDevice, arg: u64) -> i64 {
    let b = match UserBuf::new(arg, STATUS_SIZE) { Some(b) => b, None => return err(Errno::Efault) };
    match status_snap(owner, device) { Some(st) => { st.write(&b); 0 } None => err(Errno::Enodev) }
}

/// STATUS on the capture substream: refresh, then snapshot. # C: O(1)
pub(crate) fn status_snap(owner: crate::SoundOwnerKey, device: crate::ops::PcmDevice) -> Option<crate::runtime::StatusSnap> {
    let _ = update_hw_ptr(owner, device, false);
    let mut guard = CAP.lock();
    let c = guard.iter_mut().find(|c| c.owner == owner && c.device == device)?;
    Some(c.rt.status(c.buffer_frames, true))
}

fn sync_ptr(owner: crate::SoundOwnerKey, device: crate::ops::PcmDevice, arg: u64) -> i64 {
    let b = match UserBuf::new(arg, SYNC_PTR_SIZE) { Some(b) => b, None => return err(Errno::Efault) };
    let flags = b.r32(SP_FLAGS);
    if flags & SYNC_PTR_HWSYNC != 0 { let _ = update_hw_ptr(owner, device, false); }
    let mut guard = CAP.lock();
    let Some(c) = guard.iter_mut().find(|c| c.owner == owner && c.device == device) else {
        return err(Errno::Enodev);
    };
    if flags & SYNC_PTR_APPL == 0 { c.rt.set_appl_ptr(b.r64(SP_CONTROL_APPL_PTR)); }
    if flags & SYNC_PTR_AVAIL_MIN == 0 { c.rt.set_avail_min(b.r64(SP_CONTROL_AVAIL_MIN)); }
    if c.access == ACCESS_MMAP_INTERLEAVED {
        let committed = crate::ops::pcm_ack_for(owner, device, true, c.rt.appl_ptr(), c.rt.hw_ptr(),
                                                        c.frame_bytes, c.buffer_frames);
        if update_locked(c, false).is_none() {
            if let Some(hw) = committed { c.rt.set_hw_ptr(hw); }
        }
    }
    b.w32(SP_STATUS_STATE, c.rt.state());
    b.w64(SP_STATUS_HW_PTR, c.rt.hw_ptr());
    b.w64(SP_CONTROL_APPL_PTR, c.rt.appl_ptr());
    b.w64(SP_CONTROL_AVAIL_MIN, c.rt.avail_min());
    c.rt.time.write_sync(&b, c.rt.state());
    0
}

/// SNDRV_PCM_IOCTL_READI_FRAMES — interleaved blocking capture. Auto-starts a
/// PREPARED stream, pulls frames from the device, copies them into the app
/// buffer, advances appl_ptr/hw_ptr. Returns frames captured.
fn readi(owner: crate::SoundOwnerKey, device: crate::ops::PcmDevice, arg: u64) -> i64 {
    let xf = match UserBuf::new(arg, XFERI_SIZE) { Some(b) => b, None => return err(Errno::Efault) };
    let ubuf = xf.r64(XFERI_BUF);
    let frames = xf.r64(XFERI_FRAMES);
    let (fb, state) = {
        let guard = CAP.lock();
        let Some(c) = guard.iter().find(|c| c.owner == owner && c.device == device) else {
            return err(Errno::Enodev);
        };
        (c.frame_bytes as u64, c.rt.state())
    };
    if fb == 0 || frames == 0 { return 0; }
    let bytes = frames * fb;
    let dst = match UserBuf::new(ubuf, bytes as usize) { Some(b) => b, None => return err(Errno::Efault) };
    if state == STATE_OPEN || state == STATE_SETUP { return err(Errno::Ebadf); }
    if state == STATE_PREPARED {
        if !crate::ops::cap_trigger_for(owner, device, true) { return err(Errno::Eio); }
        let mut guard = CAP.lock();
        let Some(c) = guard.iter_mut().find(|c| c.owner == owner && c.device == device) else {
            return err(Errno::Enodev);
        };
        c.rt.time.stamp_trigger();
        c.rt.set_state(STATE_RUNNING);
    }

    let mut staged = [0u8; hal::PAGE_SIZE_BYTES as usize];
    let mut done: u64 = 0;
    while done < bytes {
        let chunk = ((bytes - done) as usize).min(staged.len());
        let got = crate::ops::pcm_recv_for(owner, device, &mut staged[..chunk]);
        if got == 0 { break; }
        dst.wbytes(done as usize, &staged[..got]);
        done += got as u64;
        if got < chunk { break; }
    }
    let got_frames = done / fb;
    transferred(owner, device, got_frames);
    xf.w64(XFERI_RESULT, got_frames);
    if got_frames == 0 { err(Errno::Eio) } else { got_frames as i64 }
}

/// Raw `read(2)` on the capture fd — the byte-stream equivalent of READI.
/// Auto-starts a PREPARED stream and returns captured bytes. # C: O(bytes/period)
pub fn read_bytes(owner: crate::SoundOwnerKey, device: crate::ops::PcmDevice, buf: &mut [u8]) -> usize {
    let state = {
        let guard = CAP.lock();
        let Some(c) = guard.iter().find(|c| c.owner == owner && c.device == device) else {
            return 0;
        };
        c.rt.state()
    };
    if state == STATE_OPEN || state == STATE_SETUP { return 0; }
    if state == STATE_PREPARED {
        if !crate::ops::cap_trigger_for(owner, device, true) { return 0; }
        let mut guard = CAP.lock();
        let Some(c) = guard.iter_mut().find(|c| c.owner == owner && c.device == device) else {
            return 0;
        };
        c.rt.set_state(STATE_RUNNING);
    }
    let fb = {
        let guard = CAP.lock();
        let Some(c) = guard.iter().find(|c| c.owner == owner && c.device == device) else {
            return 0;
        };
        c.frame_bytes as u64
    };
    let n = crate::ops::pcm_recv_for(owner, device, buf);
    if n > 0 { transferred(owner, device, n as u64 / fb.max(1)); }
    n
}
